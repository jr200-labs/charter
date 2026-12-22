use super::*;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Release {
    pub namespace: String,
    pub name: String,
    pub credentials: String,
    pub image: String,
    pub mode: String,
}
impl Release {
    pub fn validate(&self, c: &Config) -> Result<()> {
        ensure!(
            slug(&self.namespace)
                && slug(&self.name)
                && matches!(self.mode.as_str(), "observe" | "enforce")
                && c.secrets
                    .iter()
                    .any(|s| s.namespace == self.namespace && s.name == self.credentials)
                && c.audit
                    .as_ref()
                    .is_some_and(|a| a.namespace == self.namespace && a.deployment == self.name)
                && !self.image.is_empty(),
            "invalid release target"
        );
        Ok(())
    }
}
pub fn condition(hr: &Value, kind: &str, reason: Option<&str>) -> bool {
    hr["status"]["conditions"].as_array().is_some_and(|cs| {
        cs.iter().any(|v| {
            v["type"] == kind && v["status"] == "True" && reason.is_none_or(|s| v["reason"] == s)
        })
    })
}
pub fn ready(hr: &Value, deployment: &Value, r: &Release) -> bool {
    condition(hr, "Ready", None)
        && !condition(hr, "Stalled", None)
        && hr["metadata"]["generation"].is_u64()
        && hr["metadata"]["generation"] == hr["status"]["observedGeneration"]
        && deployment["spec"]["template"]["spec"]["containers"][0]["image"] == r.image
        && deployment["status"]["readyReplicas"] == 1
        && deployment["status"]["updatedReplicas"] == 1
        && deployment["metadata"]["generation"].is_u64()
        && deployment["status"]["observedGeneration"] == deployment["metadata"]["generation"]
}
#[test]
fn stale_or_stalled_release_is_not_ready() {
    let mut hr = json!({"metadata":{"generation":2},"status":{"observedGeneration":1,"conditions":[{"type":"Ready","status":"True"}]}});
    let r:Release=serde_json::from_value(json!({"namespace":"example","name":"demo","credentials":"example","image":"test:v1","mode":"observe"})).unwrap();
    let d = json!({"spec":{"template":{"spec":{"containers":[{"image":"test:v1"}]}}},"metadata":{"generation":3},"status":{"readyReplicas":1,"updatedReplicas":1,"observedGeneration":3}});
    assert!(!ready(&hr, &d, &r));
    hr["status"]["observedGeneration"] = json!(2);
    assert!(ready(&hr, &d, &r));
    hr["status"]["conditions"]
        .as_array_mut()
        .unwrap()
        .push(json!({"type":"Stalled","status":"True","reason":"RetriesExceeded"}));
    assert!(condition(&hr, "Stalled", Some("RetriesExceeded")));
    assert!(!ready(&hr, &d, &r));
}
