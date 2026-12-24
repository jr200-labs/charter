use anyhow::{Context, Result, ensure};
use charter_core::Policy;
use charter_github::Github;
use charter_runtime::{public, scan, store::Store};
use clap::{Parser, Subcommand};
use serde_json::json;
#[derive(Parser)]
#[command(version = charter_core::version())]
struct Args {
    #[arg(long, default_value = "charter.yaml")]
    policy: String,
    #[arg(long, default_value = "charter.db")]
    db: String,
    #[command(subcommand)]
    cmd: Cmd,
}
#[derive(Subcommand)]
enum Cmd {
    Validate,
    Render {
        #[arg(long)]
        registrations: String,
    },
    RegistryApps,
    /// Inspect, install or recover an approved environment.
    Bootstrap(charter_bootstrap::Args),
    Inventory {
        org: String,
    },
    Applications {
        org: String,
    },
    Discover {
        org: String,
    },
    Import {
        org: String,
    },
    Audit {
        org: String,
    },
    Explain {
        org: String,
        repo: String,
    },
    Plan {
        org: String,
    },
    Apply {
        org: String,
        id: String,
        ticket: String,
    },
    Serve {
        #[arg(long, default_value = "127.0.0.1:8080")]
        listen: String,
    },
}
fn main() -> Result<()> {
    let args = Args::parse();
    if let Cmd::Bootstrap(ref b) = args.cmd {
        let out = charter_bootstrap::run(b)?;
        println!("{}", serde_json::to_string_pretty(&out)?);
        if out["pending"].is_string() {
            std::process::exit(3)
        }
        return Ok(());
    }
    if let Cmd::Render { registrations } = &args.cmd {
        println!(
            "{}",
            serde_json::to_string_pretty(&charter_bootstrap::render(
                &std::fs::read(&args.policy)?,
                &std::fs::read(registrations)?
            )?)?
        );
        return Ok(());
    }
    let p = Policy::parse(&std::fs::read(args.policy)?)?;
    let out = match &args.cmd {
        Cmd::Bootstrap(_) | Cmd::Render { .. } => unreachable!(),
        Cmd::RegistryApps => charter_bootstrap::registry_apps(&p)?,
        Cmd::Inventory { org } => p.inventory(org)?,
        Cmd::Applications { org } => {
            ensure!(p.organisations.contains_key(org), "unknown organisation");
            json!(charter_runtime::apps::audit(
                &Github::connect(org, &p, false)?,
                &p,
                org
            )?)
        }
        Cmd::Validate => json!({"valid":true,"policy":charter_core::hash(&p)}),
        Cmd::Serve { listen } => return charter_server::serve(p, args.db, listen.clone()),
        Cmd::Apply { org, id, ticket } => {
            ensure!(
                std::env::var("CHARTER_MODE").as_deref() == Ok("enforce")
                    && std::env::var_os("CHARTER_BROKER").is_none(),
                "standalone writes disabled"
            );
            let until = Store::open(&args.db)?.consume(org, id, ticket, false)?;
            public(&charter_runtime::apply_until(
                charter_runtime::ApplyClients {
                    audit: &Github::connect(org, &p, false)?,
                    writer: &Github::connect(org, &p, true)?,
                },
                &p,
                org,
                None,
                id,
                false,
                until,
            )?)
        }
        Cmd::Plan { org }
        | Cmd::Discover { org }
        | Cmd::Import { org }
        | Cmd::Audit { org }
        | Cmd::Explain { org, .. } => {
            p.organisations.get(org).context("unknown organisation")?;
            let filter = if let Cmd::Explain { repo, .. } = &args.cmd {
                Some(repo.as_str())
            } else {
                None
            };
            let plan = public(&scan(&Github::connect(org, &p, false)?, &p, org, filter)?);
            match args.cmd {
                Cmd::Plan { .. } => {
                    json!({"approval":Store::open(&args.db)?.issue(org,plan["id"].as_str().unwrap())?,"plan":plan})
                }
                Cmd::Discover { .. } | Cmd::Import { .. } => plan["inventory"].clone(),
                _ => plan,
            }
        }
    };
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}
