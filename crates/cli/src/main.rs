use anyhow::{Context, Result, ensure};
use charter_core::Policy;
use charter_github::Github;
use charter_runtime::{public, scan, store::Store};
use clap::{Parser, Subcommand};
use serde_json::json;
#[derive(Parser)]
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
    /// Register an application. The controller is selected when no name is given.
    Bootstrap {
        app: Option<String>,
        #[arg(long)]
        recipient: String,
        #[arg(long)]
        output: std::path::PathBuf,
    },
    /// Verify installations. An optional local provider receives secrets via stdin.
    Provision {
        app: String,
        #[arg(long)]
        identity: String,
        #[arg(long)]
        bundle: String,
        #[arg(long)]
        provider: Option<String>,
    },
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
    let p = Policy::parse(&std::fs::read(args.policy)?)?;
    let out = match &args.cmd {
        Cmd::Bootstrap {
            app,
            recipient,
            output,
        } => charter_server::bootstrap::start(
            &p,
            app.as_ref()
                .or(p.controller_app.as_ref())
                .context("specify an app")?,
            recipient,
            output,
        )?,
        Cmd::Provision {
            app,
            identity,
            bundle,
            provider,
        } => charter_runtime::apps::provision(
            p.applications.get(app).context("unknown app")?,
            app,
            &std::fs::read(bundle)?,
            &std::fs::read_to_string(identity)?,
            provider.as_deref(),
        )?,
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
                std::env::var("CHARTER_ENABLE_WRITES").as_deref() == Ok("true")
                    && std::env::var_os("CHARTER_BROKER").is_none(),
                "standalone writes disabled"
            );
            let until = Store::open(&args.db)?.consume(org, id, ticket, false)?;
            public(&charter_runtime::apply_until(
                &Github::connect(org, &p, true)?,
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
