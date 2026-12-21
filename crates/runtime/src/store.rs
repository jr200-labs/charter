use crate::{now, public};
use anyhow::{Result, ensure};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
pub struct Store(Connection);
impl Store {
    pub fn open(path: &str) -> Result<Self> {
        let c = Connection::open(path)?;
        c.execute_batch("PRAGMA journal_mode=WAL;
 CREATE TABLE IF NOT EXISTS jobs(org TEXT PRIMARY KEY,due INTEGER);
 CREATE TABLE IF NOT EXISTS deliveries(id TEXT PRIMARY KEY,ts INTEGER);
 CREATE TABLE IF NOT EXISTS runs(seq INTEGER PRIMARY KEY,org TEXT,ts INTEGER,status TEXT,data TEXT);
 CREATE TABLE IF NOT EXISTS tickets(key TEXT PRIMARY KEY,org TEXT,id TEXT,until INTEGER,state TEXT);")?;
        Ok(Self(c))
    }
    pub fn enqueue(&mut self, org: &str, delivery: Option<&str>, delay: u64) -> Result<()> {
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
            "INSERT INTO jobs VALUES(?,?) ON CONFLICT(org) DO UPDATE SET due=min(due,excluded.due)",
            params![org, now() + delay],
        )?;
        tx.commit()?;
        Ok(())
    }
    pub fn take(&mut self) -> Result<Option<String>> {
        Ok(self.0.query_row("UPDATE jobs SET due=? WHERE org=(SELECT org FROM jobs WHERE due<=? ORDER BY due,org LIMIT 1) RETURNING org",params![now()+120,now()],|r|r.get(0)).optional()?)
    }
    pub fn finish(&self, org: &str) -> Result<()> {
        self.0.execute(
            "DELETE FROM jobs WHERE org=? AND due>?",
            params![org, now()],
        )?;
        Ok(())
    }
    pub fn record(&self, org: &str, status: &str, data: &Value) -> Result<()> {
        self.0.execute(
            "INSERT INTO runs(org,ts,status,data) VALUES(?,?,?,?)",
            params![org, now(), status, public(data).to_string()],
        )?;
        Ok(())
    }
    pub fn metrics(&self, org: &str) -> Result<String> {
        let last:Option<(u64,String,String)>=self.0.query_row("SELECT ts,status,data FROM runs WHERE org=? AND status IN ('scanned','failed') ORDER BY seq DESC LIMIT 1",[org],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
        let (ts, status, data) = last.unwrap_or((0, String::new(), "null".into()));
        let v: Value = serde_json::from_str(&data)?;
        let count = v["inventory"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|r| r["state"] != "compliant" && r["state"] != "excluded")
            .count();
        Ok(format!(
            "charter_last_attempt_seconds{{org={org:?}}} {ts}\ncharter_scan_failed{{org={org:?}}} {}\ncharter_attention_repositories{{org={org:?}}} {count}\n",
            u8::from(status != "scanned")
        ))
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
        ensure!(self.0.execute("UPDATE tickets SET state=? WHERE key=? AND org=? AND id=? AND until>? AND state='open'",params![if cancel{"cancelled"}else{"used"},key,org,id,now()])?==1,"invalid or expired approval");
        Ok(self
            .0
            .query_row("SELECT until FROM tickets WHERE key=?", [key], |r| r.get(0))?)
    }
}
#[test]
fn durable() {
    let mut s = Store::open(":memory:").unwrap();
    s.enqueue("example", Some("a"), 0).unwrap();
    assert!(s.take().unwrap().is_some());
    s.finish("example").unwrap();
    s.enqueue("example", Some("a"), 0).unwrap();
    assert!(s.take().unwrap().is_none());
    let t = s.issue("example", "123").unwrap();
    let key = t["ticket"].as_str().unwrap();
    assert!(s.consume("other", "123", key, false).is_err());
    s.consume("example", "123", key, true).unwrap();
    assert!(s.consume("example", "123", key, false).is_err());
}
