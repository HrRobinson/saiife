//! Parking a developer-mode ask deny with the personal broker (first-run
//! phase 2). The developer hook calls [`park`] for a deny whose rule is in
//! the developer `[guard] ask` and that only ask rules deny. The broker
//! (`saiife daemon --user`) owns the approval store and the one-use grants,
//! exactly as the locked daemon does for `check --managed`: `grant.consume`
//! first (an approved grant for this exact call), else `approval.create`.
//! The broker computes the grant key from the peer and the call's agent,
//! project root, tool and exact command (`raw_sha256`); the hook never
//! sends a key.
//!
//! Every failure is an `Err`: the caller keeps its plain deny (fail closed).
//! A locked host never parks here (its daemon judges managed agents).

use std::path::Path;
use std::time::{Duration, Instant};

use saiife_ipc::client::ClientError;
use saiife_ipc::msg::{ErrorCode, OP_APPROVAL_CREATE, OP_GRANT_CONSUME};
use serde_json::{Map, Value};

use crate::broker::{self, Target};

/// The whole park (connect, consume, create) must finish within this.
const PARK_TIMEOUT: Duration = Duration::from_secs(3);
/// The longest session id sent (masked, then cut).
const MAX_SESSION: usize = 256;

/// What the broker did with the call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Parked {
    /// An approved grant for this exact call was used up: allow once.
    Granted(u64),
    /// A new pending request: deny, naming it.
    Pending(u64),
    /// This user already has the most pending requests the broker keeps.
    TooMany,
}

/// The denied call, as the hook judged it. `input` is the exact command,
/// already known to be shown whole in the record (nothing masked or cut).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Call<'a> {
    pub agent: &'a str,
    pub tool: &'a str,
    pub input: &'a str,
    pub session: Option<&'a str>,
    pub pack: &'a str,
    pub rule_id: &'a str,
    pub cwd: &'a Path,
}

/// Park `call` with the personal broker of this user. `system_config`
/// decides locked mode as every CLI command decides it (a locked host:
/// `Err`).
pub(crate) fn park(call: &Call, system_config: &Path) -> Result<Parked, String> {
    let target = broker::resolve(None, system_config, &|k| std::env::var_os(k))?;
    if target.is_locked() {
        return Err("this host is in locked mode".into());
    }
    let (cwd, root) = scope(call.cwd).ok_or("the project root cannot be resolved")?;
    let deadline = Instant::now() + crate::deadline_scale::scaled(PARK_TIMEOUT);
    let mut client = broker::connect(&target, deadline).map_err(|e| unreachable(&target, &e))?;
    let args = args(call, &cwd, &root);
    let ans = client
        .call(OP_GRANT_CONSUME, args.clone(), deadline)
        .map_err(|e| failed(&target, &e))?;
    match ans.get("granted") {
        Some(Value::Bool(true)) => ans
            .get("approval")
            .and_then(Value::as_u64)
            .map(Parked::Granted)
            .ok_or_else(|| "the broker sent a grant without its approval".into()),
        Some(Value::Bool(false)) => match client.call(OP_APPROVAL_CREATE, args, deadline) {
            Ok(ans) => ans
                .get("request")
                .and_then(Value::as_u64)
                .map(Parked::Pending)
                .ok_or_else(|| "the broker's answer has no request".into()),
            Err(ClientError::Refused { code, message })
                if code == ErrorCode::Denied.as_str() && message.starts_with("approvals_full") =>
            {
                Ok(Parked::TooMany)
            }
            Err(e) => Err(failed(&target, &e)),
        },
        _ => Err("the broker's answer has no granted".into()),
    }
}

/// The canonical cwd and the canonical project root above it (else the cwd):
/// the grant's scope, as `check --managed` sends it.
fn scope(cwd: &Path) -> Option<(String, String)> {
    let canon = |p: &Path| {
        std::fs::canonicalize(p)
            .ok()
            .and_then(|p| p.to_str().map(str::to_string))
    };
    let root = saiife_agents::config::find_project_root(cwd).unwrap_or_else(|| cwd.to_path_buf());
    Some((canon(cwd)?, canon(&root)?))
}

/// The arguments of `grant.consume` and `approval.create`: the call's
/// record fields (`project` is the canonical cwd), the SHA-256 of the
/// exact command and the canonical project root.
fn args(call: &Call, cwd: &str, root: &str) -> Map<String, Value> {
    let mut rec = Map::new();
    rec.insert("agent".into(), call.agent.into());
    rec.insert("project".into(), cwd.into());
    rec.insert("tool".into(), call.tool.into());
    rec.insert("input".into(), call.input.into());
    if let Some(s) = call.session {
        rec.insert(
            "session".into(),
            saiife_audit::mask::mask_cut(s, MAX_SESSION).into(),
        );
    }
    rec.insert("pack".into(), call.pack.into());
    rec.insert("rule_id".into(), call.rule_id.into());
    let mut a = Map::new();
    a.insert("rec".into(), Value::Object(rec));
    a.insert(
        "raw_sha256".into(),
        saiife_audit::chain::sha256_hex(call.input.as_bytes()).into(),
    );
    a.insert("project".into(), root.into());
    a
}

fn unreachable(t: &Target, e: &ClientError) -> String {
    crate::text::sanitize(&broker::unreachable(t, e))
}

fn failed(t: &Target, e: &ClientError) -> String {
    match e {
        ClientError::Refused { message, .. } => {
            format!(
                "the personal broker refused it: {}",
                crate::text::sanitize(message)
            )
        }
        other => unreachable(t, other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn args_carry_the_exact_command_hash_and_scope() {
        let call = Call {
            agent: "claude",
            tool: "Bash",
            input: "git push --force",
            session: Some("s1"),
            pack: "core.git",
            rule_id: "force-push",
            cwd: Path::new("/p/sub"),
        };
        let a = args(&call, "/p/sub", "/p");
        assert_eq!(a["project"], "/p");
        assert_eq!(
            a["raw_sha256"],
            saiife_audit::chain::sha256_hex(b"git push --force")
        );
        let rec = &a["rec"];
        assert_eq!(rec["project"], "/p/sub");
        assert_eq!(rec["input"], "git push --force");
        assert_eq!(rec["pack"], "core.git");
        assert_eq!(rec["rule_id"], "force-push");
        assert_eq!(rec["agent"], "claude");
        assert_eq!(rec["tool"], "Bash");
        assert_eq!(rec["session"], "s1");
    }

    #[test]
    fn a_locked_host_never_parks() {
        let t = tempfile::tempdir().unwrap();
        let cfg = t.path().join("config.toml");
        std::fs::write(&cfg, "version = 2\nlocked = true\n").unwrap();
        let call = Call {
            agent: "claude",
            tool: "Bash",
            input: "x",
            session: None,
            pack: "p",
            rule_id: "r",
            cwd: t.path(),
        };
        assert!(park(&call, &cfg).is_err());
    }
}
