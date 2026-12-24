use crate::{now, public};
use anyhow::{Result, ensure};
use charter_core::diagnostics::{self, Failure};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use std::{collections::BTreeMap, fmt::Write as _};
pub struct Store(Connection);

fn audit_counts(data: &Value) -> BTreeMap<&'static str, usize> {
    let states = [
        "compliant",
        "drift",
        "excluded",
        "expired",
        "pending",
        "unsupported",
        "unverified",
    ];
    let mut counts: BTreeMap<_, _> = states.into_iter().map(|state| (state, 0)).collect();
    for repo in data["inventory"].as_array().into_iter().flatten() {
        if let Some(count) = repo["state"]
            .as_str()
            .and_then(|state| counts.get_mut(state))
        {
            *count += 1;
        }
    }
    counts
}

pub struct ScanJob {
    pub org: String,
    pub traceparent: Option<String>,
}
impl Store {
    pub fn open(path: &str) -> Result<Self> {
        let c = Connection::open(path)?;
        c.execute_batch("PRAGMA journal_mode=WAL;
 CREATE TABLE IF NOT EXISTS jobs(org TEXT PRIMARY KEY,due INTEGER);
 CREATE TABLE IF NOT EXISTS deliveries(id TEXT PRIMARY KEY,ts INTEGER);
 CREATE TABLE IF NOT EXISTS runs(seq INTEGER PRIMARY KEY,org TEXT,ts INTEGER,status TEXT,data TEXT);
 CREATE TABLE IF NOT EXISTS registrations(name TEXT PRIMARY KEY,state TEXT UNIQUE,policy TEXT,expires INTEGER,bundle BLOB);
 CREATE TABLE IF NOT EXISTS tickets(key TEXT PRIMARY KEY,org TEXT,id TEXT,until INTEGER,state TEXT);")?;
        let fields: i64 = c.query_row(
            "SELECT count(*) FROM pragma_table_info('jobs') WHERE name='traceparent'",
            [],
            |row| row.get(0),
        )?;
        if fields == 0 {
            c.execute("ALTER TABLE jobs ADD COLUMN traceparent TEXT", [])?;
        }
        // A deadline makes abandoned work retryable. Only a new event should
        // keep a successfully completed scan in the queue, however long it took.
        if !c.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('jobs') WHERE name='claimed')",
            [],
            |row| row.get::<_, bool>(0),
        )? {
            c.execute(
                "ALTER TABLE jobs ADD COLUMN claimed INTEGER NOT NULL DEFAULT 0",
                [],
            )?;
        }
        Ok(Self(c))
    }
    pub fn enqueue(&mut self, org: &str, delivery: Option<&str>, delay: u64) -> Result<()> {
        diagnostics::observe("scan_enqueue", Some(org), || {
            self.enqueue_job(org, delivery, delay)
        })
    }

    fn enqueue_job(&mut self, org: &str, delivery: Option<&str>, delay: u64) -> Result<()> {
        let tx = self.0.transaction()?;
        if let Some(d) = delivery {
            if tx.execute(
                "INSERT OR IGNORE INTO deliveries VALUES(?,?)",
                params![d, now()],
            )? == 0
            {
                return Ok(());
            }
            tx.execute(
                "DELETE FROM deliveries WHERE ts<?",
                [now().saturating_sub(604800)],
            )?;
        }
        tx.execute(
            "INSERT INTO jobs(org,due,traceparent) VALUES(?,?,?) ON CONFLICT(org) DO UPDATE SET
                claimed=0, traceparent=CASE WHEN claimed=1 OR excluded.due < due THEN excluded.traceparent
                                ELSE coalesce(traceparent,excluded.traceparent) END,
                due=min(due,excluded.due)",
            params![org, now() + delay, diagnostics::traceparent()],
        )?;
        tx.commit()?;
        Ok(())
    }
    pub fn take(&mut self) -> Result<Option<ScanJob>> {
        Ok(self.0.query_row(
            "UPDATE jobs SET claimed=1,due=? WHERE org=(SELECT org FROM jobs WHERE due<=? ORDER BY due,org LIMIT 1)
             RETURNING org,traceparent",
            params![now()+120,now()],
            |r| Ok(ScanJob { org: r.get(0)?, traceparent: r.get(1)? }),
        ).optional()?)
    }

    pub fn queue_metrics(&self) -> Result<String> {
        let now = now();
        let (ready, deferred, oldest): (u64, u64, Option<u64>) = self.0.query_row(
            "SELECT count(CASE WHEN due<=?1 THEN 1 END), count(CASE WHEN due>?1 THEN 1 END),
                    min(CASE WHEN due<=?1 THEN due END) FROM jobs",
            [now],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        Ok(format!(
            "# TYPE charter_scan_queue_jobs gauge\ncharter_scan_queue_jobs{{state=\"ready\"}} {ready}\ncharter_scan_queue_jobs{{state=\"deferred\"}} {deferred}\n# TYPE charter_scan_queue_oldest_ready_seconds gauge\ncharter_scan_queue_oldest_ready_seconds {}\n",
            oldest.map_or(0, |due| now.saturating_sub(due)),
        ))
    }
    pub fn finish(&self, org: &str) -> Result<()> {
        self.0
            .execute("DELETE FROM jobs WHERE org=? AND claimed=1", [org])?;
        Ok(())
    }
    pub fn record(&self, org: &str, status: &str, data: &Value) -> Result<()> {
        let timestamp = now();
        self.0.execute(
            "INSERT INTO runs(org,ts,status,data) VALUES(?,?,?,?)",
            params![org, timestamp, status, public(data).to_string()],
        )?;
        let mut event = json!({
            "operation":"record_run","target":org,"state":status,"timestamp":timestamp,
            "trace_id":data["trace_id"].as_str().map(str::to_owned).or_else(diagnostics::trace_id),
        });
        if data["inventory"].is_array() {
            event["repositories"] = json!(audit_counts(data));
            event["proposed_changes"] = json!(data["changes"].as_array().map_or(0, Vec::len));
        }
        eprintln!("{event}");
        Ok(())
    }
    pub fn record_apply(
        &self,
        org: &str,
        id: &str,
        automatic: bool,
        result: &Result<Value>,
    ) -> Result<()> {
        self.record(
            org,
            if result.is_ok() {
                "applied"
            } else {
                "apply_failed"
            },
            &json!({"id":id, "automatic":automatic, "trace_id":diagnostics::trace_id(),
                    "failure":result.as_ref().err().map(diagnostics::failure)}),
        )
    }
    pub fn metrics(&self, org: &str) -> Result<String> {
        let last:Option<(u64,String,String)>=self.0.query_row("SELECT ts,status,data FROM runs WHERE org=? AND status IN ('scanned','failed') ORDER BY seq DESC LIMIT 1",[org],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
        let (ts, status, data) = last.unwrap_or((0, String::new(), "null".into()));
        let apply: Option<(u64, String)> = self.0.query_row(
            "SELECT ts,status FROM runs WHERE org=? AND status IN ('applied','apply_failed') ORDER BY seq DESC LIMIT 1",
            [org],
            |r| Ok((r.get(0)?, r.get(1)?)),
        ).optional()?;
        let (apply_at, apply_status) = apply.unwrap_or_default();
        let (success_at, data) = if status == "scanned" {
            (ts, data)
        } else {
            self.0.query_row(
                "SELECT ts,data FROM runs WHERE org=? AND status='scanned' ORDER BY seq DESC LIMIT 1",
                [org], |r| Ok((r.get(0)?, r.get(1)?)),
            ).optional()?.unwrap_or((0, "null".into()))
        };
        let data: Value = serde_json::from_str(&data)?;
        let counts = audit_counts(&data);
        let count: usize = counts
            .iter()
            .filter(|(state, _)| !matches!(**state, "compliant" | "excluded"))
            .map(|(_, count)| count)
            .sum();
        let proposed = data["changes"].as_array().map_or(0, Vec::len);
        let mut metrics = format!(
            "charter_last_attempt_seconds{{org={org:?}}} {ts}\ncharter_scan_failed{{org={org:?}}} {}\ncharter_attention_repositories{{org={org:?}}} {count}\ncharter_last_apply_seconds{{org={org:?}}} {apply_at}\ncharter_apply_failed{{org={org:?}}} {}\n",
            u8::from(status != "scanned"),
            u8::from(apply_status == "apply_failed")
        );
        writeln!(
            metrics,
            "charter_audit_timestamp_seconds{{org={org:?}}} {success_at}"
        )?;
        writeln!(
            metrics,
            "charter_audit_proposed_changes{{org={org:?}}} {proposed}"
        )?;
        for (state, count) in counts {
            writeln!(
                metrics,
                "charter_audit_repositories{{org={org:?},state={state:?}}} {count}"
            )?;
        }
        Ok(metrics)
    }
    pub fn history(&self, org: &str) -> Result<Value> {
        let mut q = self.0.prepare(
            "SELECT seq,ts,status,data FROM runs WHERE org=? ORDER BY seq DESC LIMIT 50",
        )?;
        let rows=q.query_map([org],|r|Ok(json!({"run":r.get::<_,u64>(0)?,"time":r.get::<_,u64>(1)?,"status":r.get::<_,String>(2)?,"data":serde_json::from_str::<Value>(&r.get::<_,String>(3)?).unwrap_or_default()})))?;
        Ok(Value::Array(rows.collect::<rusqlite::Result<Vec<_>>>()?))
    }
    pub fn issue(&self, org: &str, id: &str) -> Result<Value> {
        let until = now() + 900;
        let key: String = self.0.query_row(
            "INSERT INTO tickets VALUES(lower(hex(randomblob(32))),?,?,?,'open') RETURNING key",
            params![org, id, until],
            |r| r.get(0),
        )?;
        Ok(json!({"ticket":key,"expires":until,"id":id}))
    }
    pub fn consume(&self, org: &str, id: &str, key: &str, cancel: bool) -> Result<u64> {
        ensure!(self.0.execute("UPDATE tickets SET state=? WHERE key=? AND org=? AND id=? AND until>? AND state='open'",params![if cancel{"cancelled"}else{"used"},key,org,id,now()])?==1,Failure::new("invalid_approval", "Approval is invalid, expired, or already used"));
        Ok(self
            .0
            .query_row("SELECT until FROM tickets WHERE key=?", [key], |r| r.get(0))?)
    }
}
#[test]
fn audit_metrics_keep_last_successful_coverage_after_failure() {
    let store = Store::open(":memory:").unwrap();
    store
        .record(
            "example",
            "scanned",
            &json!({
                "inventory":[{"state":"unverified"},{"state":"compliant"}],"changes":[{}]
            }),
        )
        .unwrap();
    store.record("example", "failed", &json!({})).unwrap();
    let metrics = store.metrics("example").unwrap();
    assert!(metrics.contains("charter_scan_failed{org=\"example\"} 1"));
    assert!(metrics.contains("charter_audit_repositories{org=\"example\",state=\"unverified\"} 1"));
    assert!(metrics.contains("charter_audit_proposed_changes{org=\"example\"} 1"));
}

#[test]
fn durable() {
    let mut s = Store::open(":memory:").unwrap();
    let inbound = "00-11111111111111111111111111111111-2222222222222222-01";
    diagnostics::with_traceparent(Some(inbound), || s.enqueue("example", Some("a"), 0)).unwrap();
    let job = s.take().unwrap().unwrap();
    assert_eq!(job.org, "example");
    let trace = job.traceparent.unwrap();
    assert!(trace.starts_with("00-11111111111111111111111111111111-"));
    assert!(s.queue_metrics().unwrap().contains("state=\"deferred\"} 1"));
    s.finish("example").unwrap();
    s.enqueue("example", Some("a"), 0).unwrap();
    assert!(s.take().unwrap().is_none());
    let t = s.issue("example", "123").unwrap();
    let key = t["ticket"].as_str().unwrap();
    assert!(s.consume("other", "123", key, false).is_err());
    s.consume("example", "123", key, true).unwrap();
    assert!(s.consume("example", "123", key, false).is_err());
}

impl Store {
    pub fn begin(&self, name: &str, policy: &str) -> Result<String> {
        let state = crate::apps::nonce()?;
        ensure!(self.0.execute("INSERT INTO registrations VALUES(?,?,?,?,NULL) ON CONFLICT(name) DO UPDATE SET state=excluded.state,policy=excluded.policy,expires=excluded.expires WHERE registrations.bundle IS NULL AND registrations.expires<=?",params![name,state,policy,now()+600,now()])?==1,"registration already pending or completed");
        Ok(state)
    }
    pub fn claim(&self, state: &str, policy: &str) -> Result<String> {
        Ok(self.0.query_row("UPDATE registrations SET state=NULL WHERE state=? AND policy=? AND expires>? AND bundle IS NULL RETURNING name",params![state,policy,now()],|r|r.get(0))?)
    }
    pub fn save_bundle(&self, name: &str, bundle: &[u8]) -> Result<()> {
        ensure!(self.0.execute("UPDATE registrations SET bundle=? WHERE name=? AND state IS NULL AND bundle IS NULL",params![bundle,name])?==1,"registration conflict");
        Ok(())
    }
    pub fn delivered(&self, name: &str) -> Result<()> {
        self.0.execute(
            "DELETE FROM registrations WHERE name=? AND bundle IS NOT NULL",
            [name],
        )?;
        Ok(())
    }
    pub fn bundle(&self, name: &str) -> Result<Vec<u8>> {
        Ok(self.0.query_row(
            "SELECT bundle FROM registrations WHERE name=? AND bundle IS NOT NULL",
            [name],
            |r| r.get(0),
        )?)
    }
}

#[test]
fn registration_claims_expire_and_cannot_be_replayed() {
    let s = Store::open(":memory:").unwrap();
    let first = s.begin("example", "policy").unwrap();
    assert!(s.begin("example", "policy").is_err());
    assert!(s.claim(&first, "changed").is_err());
    s.0.execute("UPDATE registrations SET expires=0", [])
        .unwrap();
    assert!(s.claim(&first, "policy").is_err());
    let state = s.begin("example", "policy").unwrap();
    assert_eq!(s.claim(&state, "policy").unwrap(), "example");
    assert!(s.claim(&state, "policy").is_err());
    s.save_bundle("example", b"encrypted").unwrap();
    assert!(s.save_bundle("example", b"other").is_err());
    assert_eq!(s.bundle("example").unwrap(), b"encrypted");
    s.delivered("example").unwrap();
    assert!(s.bundle("example").is_err());
}

#[test]
fn long_scan_finishes_once_and_preserves_new_events() {
    let mut s = Store::open(":memory:").unwrap();
    for requeued in [false, true] {
        s.enqueue("example", None, 0).unwrap();
        s.take().unwrap().unwrap();
        // Simulate a scan that took longer than the retry interval.
        s.0.execute("UPDATE jobs SET due=0", []).unwrap();
        if requeued {
            s.enqueue("example", Some("new-event"), 0).unwrap();
        }
        s.finish("example").unwrap();
        assert_eq!(s.take().unwrap().is_some(), requeued);
    }
}

#[test]
fn scan_success_does_not_hide_a_failed_automatic_apply() {
    let store = Store::open(":memory:").unwrap();
    store
        .record_apply(
            "example",
            "plan",
            true,
            &Err(anyhow::anyhow!("writer failed")),
        )
        .unwrap();
    store.record("example", "scanned", &json!({})).unwrap();
    assert!(
        store
            .metrics("example")
            .unwrap()
            .contains(r#"charter_apply_failed{org="example"} 1"#)
    );
    store
        .record_apply("example", "plan", true, &Ok(json!({})))
        .unwrap();
    assert!(
        store
            .metrics("example")
            .unwrap()
            .contains(r#"charter_apply_failed{org="example"} 0"#)
    );
}
