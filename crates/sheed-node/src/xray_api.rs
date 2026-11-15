//! Xray hot updates through its local API.
//!
//! Inbound listener changes still require a restart, but user, outbound, and
//! routing-rule changes are applied through the Xray API. Rules are replaced
//! atomically; existing connections are not interrupted.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};

use crate::data_plane::write_atomic;
use crate::wireguard_apply::{CommandRunner, CommandSpec, SystemRunner};
use crate::xray::{RenderedInbound, RenderedXray};

#[derive(Debug, Clone, PartialEq)]
pub enum ApiOp {
    AddUser { inbound: Value, email: String },
    RemoveUser { tag: String, email: String },
    AddOutbound { outbound: Value },
    RemoveOutbound { tag: String },
    ReplaceRules { rules: Vec<Value> },
}

pub fn plan(old: &RenderedXray, new: &RenderedXray) -> Vec<ApiOp> {
    let mut ops = Vec::new();
    let old_inbounds: BTreeMap<&str, &RenderedInbound> = old
        .inbounds
        .iter()
        .map(|inbound| (inbound.tag.as_str(), inbound))
        .collect();
    let new_inbounds: BTreeMap<&str, &RenderedInbound> = new
        .inbounds
        .iter()
        .map(|inbound| (inbound.tag.as_str(), inbound))
        .collect();

    for (tag, old_inbound) in &old_inbounds {
        let Some(new_inbound) = new_inbounds.get(tag) else {
            continue;
        };
        let emails: BTreeSet<&String> = old_inbound
            .clients
            .keys()
            .chain(new_inbound.clients.keys())
            .collect();
        for email in emails {
            let old_client = old_inbound.clients.get(email);
            let new_client = new_inbound.clients.get(email);
            if old_client.is_some() && old_client != new_client {
                ops.push(ApiOp::RemoveUser {
                    tag: (*tag).to_owned(),
                    email: email.clone(),
                });
            }
            if let Some(client) = new_client
                && old_client != new_client
            {
                let mut inbound = new_inbound.config.clone();
                if let Some(settings) = inbound.get_mut("settings").and_then(Value::as_object_mut) {
                    settings.insert("clients".into(), json!([client]));
                }
                ops.push(ApiOp::AddUser {
                    inbound,
                    email: email.clone(),
                });
            }
        }
    }

    let old_tags: BTreeSet<&String> = old.outbounds.keys().collect();
    let new_tags: BTreeSet<&String> = new.outbounds.keys().collect();
    for tag in old_tags.union(&new_tags) {
        let old_outbound = old.outbounds.get(*tag);
        let new_outbound = new.outbounds.get(*tag);
        if old_outbound.is_some() && old_outbound != new_outbound {
            ops.push(ApiOp::RemoveOutbound {
                tag: (*tag).clone(),
            });
        }
        if let Some(outbound) = new_outbound
            && old_outbound != new_outbound
        {
            ops.push(ApiOp::AddOutbound {
                outbound: outbound.clone(),
            });
        }
    }

    if old.rules != new.rules {
        ops.push(ApiOp::ReplaceRules {
            rules: new.rules.clone(),
        });
    }
    ops
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct XrayTraffic {
    pub uplink: u64,
    pub downlink: u64,
}

pub struct XrayApi {
    program: String,
    api: String,
    temp_dir: PathBuf,
    runner: Box<dyn CommandRunner>,
    sequence: u64,
}

impl XrayApi {
    pub fn new(program: impl Into<String>, api: impl Into<String>, temp_dir: PathBuf) -> Self {
        Self::with_runner(program, api, temp_dir, Box::new(SystemRunner))
    }

    pub fn with_runner(
        program: impl Into<String>,
        api: impl Into<String>,
        temp_dir: PathBuf,
        runner: Box<dyn CommandRunner>,
    ) -> Self {
        Self {
            program: program.into(),
            api: api.into(),
            temp_dir,
            runner,
            sequence: 0,
        }
    }

    /// Read cumulative inbound traffic from the Xray stats API.
    ///
    /// Kernel marks remain the billing source of truth; this is used for
    /// per-core health and request/byte counters in the fleet view.
    pub fn traffic(&mut self) -> Result<XrayTraffic> {
        let output = self
            .runner
            .run(&CommandSpec::new(
                &self.program,
                [
                    "api".to_owned(),
                    "statsquery".to_owned(),
                    format!("--server={}", self.api),
                    "-pattern".to_owned(),
                    String::new(),
                ],
            ))
            .with_context(|| format!("running {} api statsquery", self.program))?;
        if !output.success {
            bail!("Xray stats query failed: {}", output.detail());
        }
        Ok(parse_traffic(&String::from_utf8_lossy(&output.stdout)))
    }

    pub fn apply(&mut self, ops: &[ApiOp]) -> Result<()> {
        for op in ops {
            self.apply_one(op)?;
        }
        Ok(())
    }

    fn apply_one(&mut self, op: &ApiOp) -> Result<()> {
        let mut temp = None;
        let args = match op {
            ApiOp::AddUser { inbound, .. } => {
                let path = self.write_temp(&json!({ "inbounds": [inbound] }))?;
                let args = vec![
                    "api".into(),
                    "adu".into(),
                    format!("--server={}", self.api),
                    path.display().to_string(),
                ];
                temp = Some(path);
                args
            }
            ApiOp::RemoveUser { tag, email } => vec![
                "api".into(),
                "rmu".into(),
                format!("--server={}", self.api),
                format!("-tag={tag}"),
                email.clone(),
            ],
            ApiOp::AddOutbound { outbound } => {
                let path = self.write_temp(&json!({ "outbounds": [outbound] }))?;
                let args = vec![
                    "api".into(),
                    "ado".into(),
                    format!("--server={}", self.api),
                    path.display().to_string(),
                ];
                temp = Some(path);
                args
            }
            ApiOp::RemoveOutbound { tag } => vec![
                "api".into(),
                "rmo".into(),
                format!("--server={}", self.api),
                tag.clone(),
            ],
            ApiOp::ReplaceRules { rules } => {
                let path = self.write_temp(&json!({ "routing": { "rules": rules } }))?;
                let args = vec![
                    "api".into(),
                    "adrules".into(),
                    format!("--server={}", self.api),
                    path.display().to_string(),
                ];
                temp = Some(path);
                args
            }
        };
        let result = self.run(CommandSpec::new(&self.program, args));
        if let Some(path) = temp {
            let _ = std::fs::remove_file(path);
        }
        result
    }

    fn write_temp(&mut self, value: &Value) -> Result<PathBuf> {
        self.sequence = self.sequence.saturating_add(1);
        let path = self.temp_dir.join(format!(
            "xray-api-{}-{}.json",
            std::process::id(),
            self.sequence
        ));
        let bytes = serde_json::to_vec(value).context("encoding Xray API request")?;
        write_atomic(&path, &bytes, true)?;
        Ok(path)
    }

    fn run(&mut self, command: CommandSpec) -> Result<()> {
        let output = self
            .runner
            .run(&command)
            .with_context(|| format!("running {} {}", command.program, command.args.join(" ")))?;
        if !output.success {
            bail!("Xray API command failed: {}", output.detail());
        }
        Ok(())
    }
}

pub fn temp_dir_for(config_path: &Path) -> PathBuf {
    config_path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn parse_traffic(output: &str) -> XrayTraffic {
    let Ok(value) = serde_json::from_str::<Value>(output) else {
        return XrayTraffic::default();
    };
    let mut traffic = XrayTraffic::default();
    for stat in value
        .get("stat")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(name) = stat.get("name").and_then(Value::as_str) else {
            continue;
        };
        if !name.starts_with("inbound>>>") {
            continue;
        }
        let Some(amount) = stat.get("value").and_then(Value::as_u64) else {
            continue;
        };
        if name.ends_with(">>>traffic>>>uplink") {
            traffic.uplink = traffic.uplink.saturating_add(amount);
        } else if name.ends_with(">>>traffic>>>downlink") {
            traffic.downlink = traffic.downlink.saturating_add(amount);
        }
    }
    traffic
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use sheed_control::{InboundSpec, InboundUser, PolicyRoute};
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    fn inbound(users: Vec<InboundUser>) -> InboundSpec {
        InboundSpec {
            id: "inbound-1".into(),
            name: "vless".into(),
            protocol: "vless".into(),
            enabled: true,
            settings: json!({ "port": 443 }).to_string(),
            users,
        }
    }

    fn user(id: &str) -> InboundUser {
        InboundUser {
            subscription_id: 1,
            enabled: true,
            credentials: json!({ "id": id }).to_string(),
        }
    }

    fn route(mark: u64) -> PolicyRoute {
        PolicyRoute {
            subscription_id: 1,
            fwmark: mark,
            inbound_id: None,
            outbound_id: "outbound-1".into(),
            blackhole: false,
        }
    }

    fn rendered(users: Vec<InboundUser>, mark: u64) -> RenderedXray {
        crate::xray::render(&[&inbound(users)], &[route(mark)], "127.0.0.1:10085").unwrap()
    }

    struct FakeRunner {
        calls: Arc<Mutex<Vec<CommandSpec>>>,
        responses: VecDeque<bool>,
        outputs: VecDeque<String>,
    }

    impl FakeRunner {
        fn with(responses: Vec<bool>) -> (Self, Arc<Mutex<Vec<CommandSpec>>>) {
            let calls = Arc::new(Mutex::new(Vec::new()));
            (
                Self {
                    calls: calls.clone(),
                    responses: responses.into(),
                    outputs: VecDeque::new(),
                },
                calls,
            )
        }

        fn with_output(output: String) -> Self {
            Self {
                calls: Arc::new(Mutex::new(Vec::new())),
                responses: VecDeque::from([true]),
                outputs: VecDeque::from([output]),
            }
        }
    }

    impl CommandRunner for FakeRunner {
        fn run(&mut self, spec: &CommandSpec) -> Result<crate::wireguard_apply::CommandOutput> {
            self.calls.lock().unwrap().push(spec.clone());
            Ok(crate::wireguard_apply::CommandOutput {
                success: self.responses.pop_front().unwrap_or(true),
                stdout: self.outputs.pop_front().unwrap_or_default().into_bytes(),
                stderr: Vec::new(),
            })
        }
    }

    #[test]
    fn plan_adds_and_removes_users_and_rules() {
        let old = rendered(
            vec![user("11111111-1111-1111-1111-111111111111")],
            1_000_000,
        );
        let new = rendered(
            vec![user("22222222-2222-2222-2222-222222222222")],
            2_000_000,
        );
        let ops = plan(&old, &new);
        assert!(ops.iter().any(|op| matches!(
            op,
            ApiOp::RemoveUser { email, .. } if email == "sheed-1-1000000"
        )));
        assert!(ops.iter().any(|op| matches!(
            op,
            ApiOp::AddUser { email, .. } if email == "sheed-1-2000000"
        )));
        assert!(
            ops.iter().any(
                |op| matches!(op, ApiOp::RemoveOutbound { tag } if tag == "sheed-route-1000000")
            )
        );
        assert!(ops.iter().any(|op| matches!(op, ApiOp::AddOutbound { outbound } if outbound["tag"] == "sheed-route-2000000")));
        assert!(
            ops.iter()
                .any(|op| matches!(op, ApiOp::ReplaceRules { .. }))
        );
    }

    #[test]
    fn rotating_one_credential_only_touches_that_user() {
        fn subscriber(subscription_id: u64, id: &str) -> InboundUser {
            InboundUser {
                subscription_id,
                enabled: true,
                credentials: json!({ "id": id }).to_string(),
            }
        }
        fn route_for(subscription_id: u64, mark: u64) -> PolicyRoute {
            PolicyRoute {
                subscription_id,
                fwmark: mark,
                inbound_id: None,
                outbound_id: "outbound-1".into(),
                blackhole: false,
            }
        }
        let spec = inbound(vec![
            subscriber(1, "11111111-1111-1111-1111-111111111111"),
            subscriber(2, "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"),
        ]);
        let routes = [route_for(1, 1_000_000), route_for(2, 2_000_000)];
        let old = crate::xray::render(&[&spec], &routes, "127.0.0.1:10085").unwrap();

        let mut rotated = spec.clone();
        rotated.users[0].credentials =
            json!({ "id": "22222222-2222-2222-2222-222222222222" }).to_string();
        let new = crate::xray::render(&[&rotated], &routes, "127.0.0.1:10085").unwrap();

        let ops = plan(&old, &new);
        assert_eq!(ops.len(), 2, "{ops:?}");
        assert!(ops.iter().any(|op| matches!(
            op,
            ApiOp::RemoveUser { email, .. } if email == "sheed-1-1000000"
        )));
        assert!(ops.iter().any(|op| matches!(
            op,
            ApiOp::AddUser { email, .. } if email == "sheed-1-1000000"
        )));
        assert!(
            !ops.iter().any(|op| matches!(
                op,
                ApiOp::RemoveUser { email, .. } | ApiOp::AddUser { email, .. }
                    if email == "sheed-2-2000000"
            )),
            "the other subscriber must not be touched: {ops:?}"
        );
    }

    #[test]
    fn unchanged_render_has_no_api_ops() {
        let state = rendered(
            vec![user("11111111-1111-1111-1111-111111111111")],
            1_000_000,
        );
        assert!(plan(&state, &state).is_empty());
    }

    #[test]
    fn api_commands_use_temporary_files_and_clean_them_up() {
        let dir = tempfile::tempdir().unwrap();
        let old = rendered(
            vec![user("11111111-1111-1111-1111-111111111111")],
            1_000_000,
        );
        let new = rendered(
            vec![user("22222222-2222-2222-2222-222222222222")],
            2_000_000,
        );
        let ops = plan(&old, &new);
        let (runner, calls) = FakeRunner::with(vec![]);
        let mut api = XrayApi::with_runner(
            "xray",
            "127.0.0.1:10085",
            dir.path().to_path_buf(),
            Box::new(runner),
        );
        api.apply(&ops).unwrap();
        let calls = calls.lock().unwrap();
        assert!(
            calls
                .iter()
                .any(|call| call.args.get(1) == Some(&"adu".to_owned()))
        );
        assert!(
            calls
                .iter()
                .any(|call| call.args.get(1) == Some(&"rmu".to_owned()))
        );
        assert!(
            calls
                .iter()
                .any(|call| call.args.get(1) == Some(&"ado".to_owned()))
        );
        assert!(
            calls
                .iter()
                .any(|call| call.args.get(1) == Some(&"rmo".to_owned()))
        );
        assert!(
            calls
                .iter()
                .any(|call| call.args.get(1) == Some(&"adrules".to_owned()))
        );
        assert!(std::fs::read_dir(dir.path()).unwrap().next().is_none());
    }

    #[test]
    fn traffic_sums_inbound_uplink_and_downlink() {
        let output = json!({
            "stat": [
                {"name": "inbound>>>vless-in>>>traffic>>>uplink", "value": 100},
                {"name": "inbound>>>vless-in>>>traffic>>>downlink", "value": 250},
                {"name": "inbound>>>api>>>traffic>>>uplink", "value": 5},
                {"name": "inbound>>>other>>>traffic>>>downlink"},
                {"name": "user>>>alice>>>traffic>>>uplink", "value": 999}
            ]
        })
        .to_string();
        let mut api = XrayApi::with_runner(
            "xray",
            "127.0.0.1:10085",
            PathBuf::from("."),
            Box::new(FakeRunner::with_output(output)),
        );
        assert_eq!(
            api.traffic().unwrap(),
            XrayTraffic {
                uplink: 105,
                downlink: 250,
            }
        );
    }

    #[test]
    fn failed_api_command_reports_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let (runner, _) = FakeRunner::with(vec![false]);
        let mut api = XrayApi::with_runner(
            "xray",
            "127.0.0.1:10085",
            dir.path().to_path_buf(),
            Box::new(runner),
        );
        let error = api
            .apply(&[ApiOp::ReplaceRules { rules: vec![] }])
            .unwrap_err();
        assert!(error.to_string().contains("Xray API command failed"));
    }
}
