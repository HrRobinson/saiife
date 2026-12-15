//! `/etc/saiife/config.toml` (spec §8.1). Every section rejects unknown keys
//! (typos in a security config are errors) and every default is the §8.1
//! value.

use crate::environment::EnvironmentCfg;
use crate::mcp::McpServerCfg;
use crate::service::{SecretCfg, ServiceCfg};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

/// The whole system config after drop-ins are merged.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SystemConfig {
    /// Must be 2.
    pub version: u32,
    #[serde(default)]
    pub locked: bool,
    #[serde(default)]
    pub daemon: DaemonCfg,
    #[serde(default)]
    pub admin: AdminCfg,
    #[serde(default)]
    pub guard: GuardCfg,
    #[serde(default)]
    pub audit: AuditCfg,
    #[serde(default)]
    pub approval: ApprovalCfg,
    #[serde(default)]
    pub notify: NotifyCfg,
    #[serde(default, skip_serializing_if = "DoctorCfg::is_default")]
    pub doctor: DoctorCfg,
    #[serde(default)]
    pub gateway: GatewayCfg,
    /// `[workspace]` (plan 31): the origins a browser may touch from. Left
    /// out of the serialised form (and so the policy hash) while default.
    #[serde(default, skip_serializing_if = "WorkspaceCfg::is_default")]
    pub workspace: WorkspaceCfg,
    /// `[blind]` (plan 43): the Data Shield. Left out of the hash while default.
    #[serde(default, skip_serializing_if = "crate::blind::BlindCfg::is_default")]
    pub blind: crate::blind::BlindCfg,
    #[serde(default)]
    pub services: BTreeMap<String, ServiceCfg>,
    /// `[mcp.<name>]`: gateway servers (plan 17). Locked mode only.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub mcp: BTreeMap<String, McpServerCfg>,
    /// `[secrets.<name>]`: per-secret admin settings (`run_allow`).
    #[serde(default)]
    pub secrets: BTreeMap<String, SecretCfg>,
    #[serde(default)]
    pub scope: Vec<Scope>,
    /// `policy.d/packs/*.toml`, filled by the loader (never a config key; the
    /// hash covers them through [`crate::PackInfo::sha256`]).
    #[serde(skip)]
    pub user_packs: Vec<crate::userpacks::UserPackFile>,
    #[serde(default)]
    pub example: Vec<Example>,
    /// `[environments.<name>]` (spec §6.11): overlays bound to a scope by
    /// `[[scope]] env`. Only `config.toml` may define them.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub environments: BTreeMap<String, EnvironmentCfg>,
    /// `[account_rules]`: the pinned rule chain. Only
    /// `config.toml` may set it; left out of the hash while unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_rules: Option<AccountRulesCfg>,
    /// The applied account layer (`account-rules/current.json`), filled by
    /// the loader (never a config key; the hash covers it through the
    /// effective policy's `"account"`).
    #[serde(skip)]
    pub account: Option<AccountApplied>,
}

/// `[account_rules]`: the account rule chain this machine follows.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AccountRulesCfg {
    /// `sha256:<64 hex>`: the chain id.
    pub chain: String,
    /// `sha256:<64 hex>`: the pinned head.
    pub head: String,
    /// Absent: `local` when `locked = true`, else `signed` (set by the
    /// loader).
    #[serde(default)]
    pub loosen: Loosen,
}

impl AccountRulesCfg {
    /// `chain` and `head` are `sha256:` + 64 lowercase hex.
    pub fn validate(&self) -> Result<(), String> {
        for (key, v) in [("chain", &self.chain), ("head", &self.head)] {
            if !is_sha256_ref(v) {
                return Err(format!(
                    "[account_rules] {key} {v:?} is not sha256:<64 lowercase hex>"
                ));
            }
        }
        Ok(())
    }
}

/// `sha256:` + 64 lowercase hex.
pub fn is_sha256_ref(v: &str) -> bool {
    v.strip_prefix("sha256:").is_some_and(|h| {
        h.len() == 64
            && h.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// How loosening items of a new statement are applied.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Loosen {
    #[default]
    Signed,
    Local,
    Never,
}

/// The account layer the loader merged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountApplied {
    pub chain: String,
    pub seq: u64,
    /// [`crate::account::bundle_sha256`] of the canonical bundle.
    pub sha256: String,
    /// The account-origin `[guard] ask` entries merged.
    pub ask: Vec<String>,
}

/// Service names a config may not use (plan 14 decision 11): they are
/// `saiife api` subcommands (`collection`, `result`, `token`) or the tool
/// itself.
pub const RESERVED_SERVICES: &[&str] = &["collection", "result", "token", "saiife"];

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct DaemonCfg {
    pub user: String,
    pub socket_dir: PathBuf,
}

/// The daemon's account on Windows (§5.3a, W10). `saiife_system::layout`,
/// which this crate cannot depend on, checks it against `WIN_DAEMON_ACCOUNT`.
pub const WINDOWS_DAEMON_USER: &str = r"NT SERVICE\saiifed";
/// `[daemon] socket_dir` on Windows. Nothing listens here (the endpoint is a
/// pipe, W11); the name stays bound inside the protected tree, so `core.lock`'s
/// `$SAIIFE_RUN` rules still have a value.
pub const WINDOWS_SOCKET_DIR: &str = r"C:\ProgramData\saiife\run";
/// `[audit] dir` on Windows (W9).
pub const WINDOWS_AUDIT_DIR: &str = r"C:\ProgramData\saiife\log\audit";

impl DaemonCfg {
    /// The defaults on Windows, whatever OS this runs on.
    pub fn windows_default() -> Self {
        DaemonCfg {
            user: WINDOWS_DAEMON_USER.to_string(),
            socket_dir: PathBuf::from(WINDOWS_SOCKET_DIR),
        }
    }
}

impl Default for DaemonCfg {
    /// The §5.2 values; on macOS the §5.3 ones (`_saiife`, and the socket
    /// dir `/var/db/saiife-run`, plan 13 decision 2); on Windows the §5.3a
    /// ones. Kept in step with `saiife_system::layout` (`MACOS_DAEMON_USER`,
    /// `RUN_DIR`), which this crate cannot depend on.
    fn default() -> Self {
        if cfg!(windows) {
            return DaemonCfg::windows_default();
        }
        let (user, socket_dir) = if cfg!(target_os = "macos") {
            ("_saiife", "/var/db/saiife-run")
        } else {
            ("saiife", "/run/saiife")
        };
        DaemonCfg {
            user: user.to_string(),
            socket_dir: PathBuf::from(socket_dir),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct AdminCfg {
    pub groups: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct GuardCfg {
    pub packs: Vec<String>,
    pub ask: Vec<String>,
    pub budget_ms: u64,
    pub fail: Fail,
    pub mcp: McpCfg,
}

impl Default for GuardCfg {
    fn default() -> Self {
        GuardCfg {
            packs: Vec::new(),
            ask: Vec::new(),
            budget_ms: 50,
            fail: Fail::Closed,
            mcp: McpCfg::default(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct McpCfg {
    pub allow_servers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct AuditCfg {
    pub dir: PathBuf,
    /// Not supported: [`AuditCfg::validate`] refuses it. Kept as a field so that a
    /// config setting it gets that plain message, not "unknown field".
    #[serde(serialize_with = "retention_as_before")]
    pub retention_months: Option<u32>,
    pub checkpoint_every: u64,
    #[serde(with = "crate::duration::as_secs")]
    pub checkpoint_interval: Duration,
    pub min_free_mb: u64,
    pub fsync: Fsync,
    pub forward: BTreeMap<String, ForwardCfg>,
}

impl Default for AuditCfg {
    fn default() -> Self {
        AuditCfg {
            // On Windows `\var\log` would be on the current drive, in a dir
            // any user could have created first.
            dir: PathBuf::from(if cfg!(windows) {
                WINDOWS_AUDIT_DIR
            } else {
                "/var/log/saiife/audit"
            }),
            retention_months: None,
            checkpoint_every: 1000,
            checkpoint_interval: Duration::from_secs(15 * 60),
            min_free_mb: 512,
            fsync: Fsync::Checkpoint,
            forward: BTreeMap::new(),
        }
    }
}

/// `[audit.forward.<name>]` (spec §6.5): where a copy of the audit log goes.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
pub enum ForwardCfg {
    Syslog {
        /// `unix:/dev/log` or `tls://host:port`.
        address: String,
        #[serde(default)]
        format: SyslogFormat,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        facility: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ca: Option<PathBuf>,
    },
    File {
        path: PathBuf,
    },
    Https {
        url: String,
        /// Vault secret holding the `Authorization` header value.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        auth_secret: Option<String>,
        #[serde(default)]
        format: HttpsFormat,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ca: Option<PathBuf>,
    },
    /// Activity counts to the hub (T-R1). At most one such target.
    Hub {
        #[serde(default)]
        level: HubLevel,
    },
}

/// How much of the audit log a `hub` target sends.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
pub enum HubLevel {
    #[default]
    #[serde(rename = "counts")]
    Counts,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
pub enum SyslogFormat {
    #[default]
    #[serde(rename = "rfc5424")]
    Rfc5424,
    #[serde(rename = "rfc5424-json")]
    Rfc5424Json,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
pub enum HttpsFormat {
    #[default]
    #[serde(rename = "json")]
    Json,
    #[serde(rename = "splunk-hec")]
    SplunkHec,
}

fn has_ws(s: &str) -> bool {
    s.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// `host:port` (split on the last `:`), port 1..=65535. An IPv6 host must be
/// bracketed. With `port_required` false the port may be absent (URLs).
fn valid_host_port(hp: &str, port_required: bool) -> bool {
    if hp.is_empty() || has_ws(hp) || hp.contains(['/', '@', '?', '#']) {
        return false;
    }
    let (host, port) = if hp.starts_with('[') {
        match hp.find(']') {
            Some(i) if i + 1 == hp.len() => (hp, None),
            Some(i) => match hp[i + 1..].strip_prefix(':') {
                Some(p) => (&hp[..=i], Some(p)),
                None => return false,
            },
            None => return false,
        }
    } else {
        match hp.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (hp, None),
        }
    };
    let host_ok = if let Some(inner) = host.strip_prefix('[') {
        inner.strip_suffix(']').is_some_and(|i| {
            !i.is_empty()
                && i.chars()
                    .all(|c| c.is_ascii_hexdigit() || c == ':' || c == '.')
        })
    } else {
        !host.is_empty() && !host.contains([':', '[', ']'])
    };
    let port_ok = match port {
        Some(p) => p.parse::<u16>().is_ok_and(|n| n >= 1) && p.bytes().all(|b| b.is_ascii_digit()),
        None => !port_required,
    };
    host_ok && port_ok
}

fn valid_https_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    if has_ws(url) {
        return false;
    }
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    valid_host_port(&rest[..end], false)
}

/// The syslog facility number for a validated name (RFC 5424): `user` 1,
/// `daemon` 3, `local0`..`local7` 16..23. `None` for anything else; the
/// forwarder uses `facility_code(f).unwrap_or(16)` (default `local0`).
pub fn facility_code(name: Option<&str>) -> Option<u8> {
    match name {
        None => Some(16),
        Some("user") => Some(1),
        Some("daemon") => Some(3),
        Some(f) => {
            let n: u8 = f.strip_prefix("local")?.parse().ok()?;
            let canonical = f.len() == "local0".len();
            (n <= 7 && canonical).then_some(16 + n)
        }
    }
}

/// What a platform refuses in a `command` notification target. Windows has no check yet of
/// who can replace the file, so every delivery would fail: a load error says so at once.
pub fn command_target_problem(windows: bool) -> Option<&'static str> {
    windows.then_some("command notifications are not available on Windows yet")
}

/// What a platform refuses in a syslog address: Windows has no local syslog socket.
pub fn syslog_address_problem(address: &str, windows: bool) -> Option<&'static str> {
    (windows && address.starts_with("unix:")).then_some(
        "syslog to a local socket is not available on Windows; use a tls://host:port target",
    )
}

/// `retention_months` as the effective policy has always shown it: unset is the old
/// default 24, so the policy hash of every config that loads stays the same.
fn retention_as_before<S: serde::Serializer>(v: &Option<u32>, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_u32(v.unwrap_or(24))
}

/// Why `[audit] retention_months` is refused. Deleting old month files would cut the
/// start of the hash chain, and `saiife audit verify` would then report the log as
/// broken, so saiife keeps every month file.
pub const RETENTION_REFUSED: &str = "[audit] retention_months is not supported: saiife keeps \
     every audit month file, because deleting old ones would break saiife audit verify; \
     remove the line";

impl AuditCfg {
    /// The checks a parse cannot make; `Err` names the target.
    pub fn validate(&self) -> Result<(), String> {
        if self.retention_months.is_some() {
            return Err(RETENTION_REFUSED.into());
        }
        let mut hubs = 0;
        for (name, t) in &self.forward {
            let bad = |why: &str| Err(format!("[audit.forward.{name}]: {why}"));
            if name.is_empty()
                || name.len() > 32
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
            {
                return bad("target name must match [a-z0-9_-]{1,32}");
            }
            let abs = |p: &PathBuf| p.is_absolute();
            match t {
                ForwardCfg::Syslog {
                    address,
                    facility,
                    ca,
                    ..
                } => {
                    if let Some(why) = syslog_address_problem(address, cfg!(windows)) {
                        return bad(why);
                    }
                    let unix = address.starts_with("unix:");
                    let ok = match address.strip_prefix("unix:") {
                        Some(p) => p.starts_with('/') && p.len() > 1 && !has_ws(p),
                        None => address
                            .strip_prefix("tls://")
                            .is_some_and(|hp| valid_host_port(hp, true)),
                    };
                    if !ok {
                        return bad("address must be unix:/absolute/path or tls://host:port");
                    }
                    if unix && ca.is_some() {
                        return bad("ca applies to tls:// addresses only");
                    }
                    if let Some(f) = facility {
                        if facility_code(Some(f)).is_none() {
                            return bad("facility must be local0..local7, user or daemon");
                        }
                    }
                    if ca.as_ref().is_some_and(|p| !abs(p)) {
                        return bad("ca must be an absolute path");
                    }
                }
                ForwardCfg::File { path } => {
                    if !abs(path) {
                        return bad("path must be absolute");
                    }
                }
                ForwardCfg::Https {
                    url,
                    auth_secret,
                    ca,
                    ..
                } => {
                    if !valid_https_url(url) {
                        return bad("url must be https://host[:port]/... with a host");
                    }
                    if auth_secret.as_deref() == Some("") {
                        return bad("auth_secret must not be empty");
                    }
                    if ca.as_ref().is_some_and(|p| !abs(p)) {
                        return bad("ca must be an absolute path");
                    }
                }
                ForwardCfg::Hub { .. } => {
                    if hubs > 0 {
                        return bad("only one type = \"hub\" target is allowed");
                    }
                    hubs += 1;
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct ApprovalCfg {
    pub approvers: Vec<String>,
    pub same_user: SameUser,
    #[serde(with = "crate::duration::as_secs")]
    pub timeout: Duration,
    #[serde(with = "crate::duration::as_secs")]
    pub grant_ttl: Duration,
}

impl Default for ApprovalCfg {
    fn default() -> Self {
        ApprovalCfg {
            approvers: Vec::new(),
            same_user: SameUser::Deny,
            timeout: Duration::from_secs(30 * 60),
            grant_ttl: Duration::from_secs(15 * 60),
        }
    }
}

impl ApprovalCfg {
    /// Each `approvers` entry is a user name or `group:<name>`; a name is not
    /// empty, does not start with `-` and holds no `:`, whitespace or control
    /// characters. `Err` names the first bad entry.
    pub fn check_approvers(&self) -> Result<(), String> {
        for e in &self.approvers {
            if !valid_principal(e) {
                return Err(format!(
                    "[approval] approvers entry {e:?} is not a user name or group:<name>"
                ));
            }
        }
        Ok(())
    }
}

/// A user name or `group:<name>` entry.
pub(crate) fn valid_principal(e: &str) -> bool {
    valid_name(e.strip_prefix("group:").unwrap_or(e))
}

/// A user or group name (as `users::valid_name`).
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('-')
        && !name
            .chars()
            .any(|c| c == ':' || c.is_whitespace() || c.is_control())
}

/// The load warning when `[guard] ask` routes calls to approval but
/// `[approval] approvers` is empty.
pub const NO_APPROVERS_WARNING: &str = "[approval] approvers is empty: nobody can approve requests";

/// `[workspace]`: the web origins a Workspace touch may come from (plan 31),
/// and whether the hub link may ask the hub for content-free push wake-ups.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceCfg {
    #[serde(default = "default_origins")]
    pub origins: Vec<String>,
    /// `push`: when a box waits in the inbox or an approval is created, the
    /// hub link sends the hub `{"t":"wake"}` (no content) so it pushes a
    /// fixed alert to the owner's phone. Off by default; left out of the
    /// serialised form (and so the policy hash) while off.
    #[serde(default, skip_serializing_if = "is_false")]
    pub push: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// The default origin: the plan 29 UI port on localhost.
pub fn default_origins() -> Vec<String> {
    vec!["http://localhost:47810".to_string()]
}

impl Default for WorkspaceCfg {
    fn default() -> Self {
        WorkspaceCfg {
            origins: default_origins(),
            push: false,
        }
    }
}

impl WorkspaceCfg {
    pub fn is_default(&self) -> bool {
        *self == WorkspaceCfg::default()
    }

    /// Each origin is `http://localhost:<1..=65535>` or `https://<host>[:port]`
    /// with a lowercase DNS host; no path, query, userinfo or trailing slash.
    pub fn validate(&self) -> Result<(), String> {
        for o in &self.origins {
            if !valid_origin(o) {
                return Err(format!(
                    "[workspace] origins: {o:?} is not http://localhost:<port> or https://<lowercase host>[:port]"
                ));
            }
        }
        Ok(())
    }
}

fn valid_port(p: &str) -> bool {
    !p.is_empty()
        && !p.starts_with('0')
        && p.len() <= 5
        && p.bytes().all(|b| b.is_ascii_digit())
        && p.parse::<u32>().is_ok_and(|n| (1..=65535).contains(&n))
}

fn valid_dns_host(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

fn valid_origin(o: &str) -> bool {
    if let Some(port) = o.strip_prefix("http://localhost:") {
        return valid_port(port);
    }
    let Some(rest) = o.strip_prefix("https://") else {
        return false;
    };
    match rest.split_once(':') {
        Some((host, port)) => valid_dns_host(host) && valid_port(port),
        None => valid_dns_host(rest),
    }
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct GatewayCfg {
    pub tcp: String,
    pub max_response_bytes: u64,
    #[serde(with = "crate::duration::as_secs")]
    pub upstream_timeout: Duration,
}

impl Default for GatewayCfg {
    fn default() -> Self {
        GatewayCfg {
            tcp: String::new(),
            max_response_bytes: 5_242_880,
            upstream_timeout: Duration::from_secs(30),
        }
    }
}

impl GatewayCfg {
    /// `tcp` as a socket address: `Ok(None)` when empty (no listener). An
    /// address that is not an IP literal with a port, or whose IP is not
    /// loopback (`127.0.0.0/8`, `::1`), is an error. Port 0 (an ephemeral
    /// port, which the daemon reports in `status`) is accepted.
    pub fn tcp_addr(&self) -> Result<Option<SocketAddr>, String> {
        let t = self.tcp.trim();
        if t.is_empty() {
            return Ok(None);
        }
        let a: SocketAddr = t.parse().map_err(|_| {
            format!(
                "[gateway] tcp = {t:?} is not an IP address with a port (like \"127.0.0.1:7431\")"
            )
        })?;
        if !a.ip().is_loopback() {
            return Err(format!(
                "[gateway] tcp = {t:?} is not a loopback address (127.0.0.0/8 or ::1)"
            ));
        }
        Ok(Some(a))
    }
}

/// One `[[scope]]`. A uid matches at most one scope (builder's call 6).
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub name: String,
    /// OS user names or `group:<name>`.
    #[serde(default)]
    pub users: Vec<String>,
    /// Attribution only; never selects a scope or an environment.
    #[serde(default)]
    pub projects: Vec<String>,
    #[serde(default)]
    pub services: Vec<String>,
    #[serde(default)]
    pub env: Option<String>,
}

/// One `[[example]]` (spec §8.1), run by `saiife policy test`: either a
/// connector `request` (`<service> <op> [k=v ...]`) or a shell `command`
/// (with the `agent` that runs it), for `user`, and the verdict expected.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Example {
    pub user: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    pub expect: Expect,
}

/// The verdict an `[[example]]` expects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Expect {
    Allow,
    Ask,
    Deny,
}

impl Expect {
    pub fn as_str(self) -> &'static str {
        match self {
            Expect::Allow => "allow",
            Expect::Ask => "ask",
            Expect::Deny => "deny",
        }
    }
}

/// What a notification is about (spec §6.10.3). Unknown names are errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Event {
    ApprovalCreated,
    LimitReached,
    ErrorDeniedBurst,
    ChainBreak,
    ForwardFailing,
    Lockdown,
    /// An OAuth2 refresh failed (plan 14, decision 8).
    RefreshFailed,
    /// A box waits for a touch in the Workspace inbox (plan 31). Carries the
    /// box id and a short code; never a link.
    BoxWaiting,
}

impl Event {
    /// The events sent when `[notify] on` is absent. `BoxWaiting` is not in
    /// it: adding it would change the policy hash of every existing config.
    pub const ALL: [Event; 7] = [
        Event::ApprovalCreated,
        Event::LimitReached,
        Event::ErrorDeniedBurst,
        Event::ChainBreak,
        Event::ForwardFailing,
        Event::Lockdown,
        Event::RefreshFailed,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Event::ApprovalCreated => "approval_created",
            Event::LimitReached => "limit_reached",
            Event::ErrorDeniedBurst => "error_denied_burst",
            Event::ChainBreak => "chain_break",
            Event::ForwardFailing => "forward_failing",
            Event::Lockdown => "lockdown",
            Event::RefreshFailed => "refresh_failed",
            Event::BoxWaiting => "box_waiting",
        }
    }
}

/// `[doctor]`: hints for `saiife doctor`; no effect on enforcement.
#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct DoctorCfg {
    /// Users that are dedicated agent accounts although they have a login
    /// shell. Accounts without one (`nologin`, `false`) are always dedicated.
    pub dedicated_accounts: Vec<String>,
}

impl DoctorCfg {
    fn is_default(&self) -> bool {
        self.dedicated_accounts.is_empty()
    }
}

/// `[notify]`: which events are sent, and where.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct NotifyCfg {
    /// Every event when absent.
    pub on: Vec<Event>,
    pub targets: BTreeMap<String, TargetCfg>,
}

impl Default for NotifyCfg {
    fn default() -> Self {
        NotifyCfg {
            on: Event::ALL.to_vec(),
            targets: BTreeMap::new(),
        }
    }
}

/// One `[notify.targets.<name>]`.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum TargetCfg {
    Webhook(WebhookCfg),
    Smtp(SmtpCfg),
    Command(CommandCfg),
}

/// Exactly one of `url` and `url_secret` (a vault secret holding the URL).
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookCfg {
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub url_secret: Option<String>,
}

/// `secret` names a vault secret of kind `basic` (`AUTH PLAIN`).
/// `starttls = false` means implicit TLS (port 465). When absent it follows
/// the port: implicit TLS on 465, STARTTLS on anything else (587, 25).
/// `starttls = false` on 587 or 25 is refused at load.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SmtpCfg {
    pub host: String,
    pub port: u16,
    pub from: String,
    pub to: Vec<String>,
    pub secret: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub starttls: Option<bool>,
}

impl SmtpCfg {
    /// STARTTLS (true) or implicit TLS (false), after the port default.
    pub fn starttls(&self) -> bool {
        self.starttls.unwrap_or(self.port != 465)
    }
}

/// A mail address the notifier will put in an SMTP command: 1 to 254
/// printable ASCII characters, none of `,;"<>` and no space.
pub fn valid_address(a: &str) -> bool {
    !a.is_empty()
        && a.len() <= 254
        && a.bytes()
            .all(|b| b.is_ascii_graphic() && !b",;\"<>".contains(&b))
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CommandCfg {
    pub path: PathBuf,
}

impl NotifyCfg {
    /// The checks a parse cannot make; `Err` names the target.
    pub fn validate(&self) -> Result<(), String> {
        for (name, t) in &self.targets {
            let bad = |why: &str| Err(format!("[notify.targets.{name}]: {why}"));
            match t {
                TargetCfg::Webhook(w) => match (&w.url, &w.url_secret) {
                    (Some(_), Some(_)) | (None, None) => {
                        return bad("set exactly one of url and url_secret")
                    }
                    (Some(u), None) if !u.starts_with("https://") => {
                        return bad("url must start with https://")
                    }
                    _ => {}
                },
                TargetCfg::Smtp(s) => {
                    if s.host.is_empty() || s.from.is_empty() || s.secret.is_empty() {
                        return bad("host, from and secret must not be empty");
                    }
                    if s.to.is_empty() {
                        return bad("to needs at least one address");
                    }
                    if !valid_address(&s.from) || !s.to.iter().all(|a| valid_address(a)) {
                        return bad(
                            "addresses must be printable ASCII without space or any of , ; \" < >",
                        );
                    }
                    if s.starttls == Some(false) && matches!(s.port, 587 | 25) {
                        return bad("starttls = false is refused on port 587 and 25");
                    }
                }
                TargetCfg::Command(c) => {
                    if !c.path.is_absolute() {
                        return bad("command path must be absolute");
                    }
                    if let Some(why) = command_target_problem(cfg!(windows)) {
                        return bad(why);
                    }
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Fail {
    Open,
    Closed,
}

impl Fail {
    /// `[guard] fail` of a parsed `config.toml`, for every reader of the key:
    /// `Ok(None)` when absent, `Err` for anything but exactly `"open"` or
    /// `"closed"`, naming the key and both values. A reader never takes an
    /// `Err` for open: the loader refuses the config (locked mode then denies
    /// every call), and the developer hook fails closed.
    pub fn read(config: &toml::Table) -> Result<Option<Fail>, String> {
        const USE: &str = "use \"closed\" or \"open\"";
        let value = match config.get("guard") {
            None => return Ok(None),
            Some(toml::Value::Table(g)) => match g.get("fail") {
                None => return Ok(None),
                Some(v) => v,
            },
            Some(other) => {
                return Err(format!(
                    "[guard] fail cannot be read: guard is {}, not one [guard] table; {USE}",
                    other.type_str()
                ))
            }
        };
        match value.as_str() {
            Some("open") => Ok(Some(Fail::Open)),
            Some("closed") => Ok(Some(Fail::Closed)),
            Some(s) => {
                let shown: String = s.chars().take(40).collect();
                Err(format!(
                    "[guard] fail = {shown:?} is not a known value: {USE}"
                ))
            }
            None => Err(format!(
                "[guard] fail is of type {}, not a known value: {USE}",
                value.type_str()
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Fsync {
    Always,
    Checkpoint,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SameUser {
    Deny,
    Reauth,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "macos")]
    #[test]
    fn daemon_cfg_default_macos() {
        let d = DaemonCfg::default();
        assert_eq!(d.user, "_saiife");
        assert_eq!(d.socket_dir, PathBuf::from("/var/db/saiife-run"));
    }

    #[test]
    fn daemon_cfg_default_windows() {
        let d = DaemonCfg::windows_default();
        assert_eq!(d.user, r"NT SERVICE\saiifed");
        assert_eq!(d.socket_dir, PathBuf::from(r"C:\ProgramData\saiife\run"));
        assert_eq!(WINDOWS_AUDIT_DIR, r"C:\ProgramData\saiife\log\audit");
        #[cfg(windows)]
        {
            assert_eq!(DaemonCfg::default(), d);
            assert_eq!(AuditCfg::default().dir, PathBuf::from(WINDOWS_AUDIT_DIR));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn daemon_cfg_default_linux() {
        let d = DaemonCfg::default();
        assert_eq!(d.user, "saiife");
        assert_eq!(d.socket_dir, PathBuf::from("/run/saiife"));
    }

    #[test]
    fn enums_are_lowercase() {
        let c: SystemConfig = toml::from_str(
            "version = 2\n[guard]\nfail = \"open\"\n[audit]\nfsync = \"always\"\n[approval]\nsame_user = \"reauth\"\n",
        )
        .unwrap();
        assert_eq!(c.guard.fail, Fail::Open);
        assert_eq!(c.audit.fsync, Fsync::Always);
        assert_eq!(c.approval.same_user, SameUser::Reauth);
        assert!(toml::from_str::<SystemConfig>("version = 2\n[guard]\nfail = \"Open\"\n").is_err());
    }

    fn fwd(body: &str) -> Result<SystemConfig, toml::de::Error> {
        toml::from_str(&format!("version = 2\n{body}"))
    }

    fn fwd_valid(body: &str) -> Result<(), String> {
        fwd(body).unwrap().audit.validate()
    }

    // The locked-mode config with POSIX paths: `/usr/bin/x` is not absolute to a Windows
    // host. Windows reads no locked config until plan 19b, which brings its own fixtures.
    #[cfg(unix)]
    #[test]
    fn forward_types_parse() {
        let c = fwd(concat!(
            "[audit.forward.siem]\ntype = \"syslog\"\naddress = \"tls://log.test:6514\"\n",
            "format = \"rfc5424-json\"\nfacility = \"local3\"\nca = \"/etc/saiife/ca/x.pem\"\n",
            "[audit.forward.local]\ntype = \"syslog\"\naddress = \"unix:/dev/log\"\n",
            "[audit.forward.copy]\ntype = \"file\"\npath = \"/mnt/x\"\n",
            "[audit.forward.hec]\ntype = \"https\"\nurl = \"https://h.test/e\"\n",
            "auth_secret = \"splunk\"\nformat = \"splunk-hec\"\n",
        ))
        .unwrap();
        assert!(c.audit.validate().is_ok());
        assert_eq!(c.audit.forward.len(), 4);
        assert!(matches!(
            &c.audit.forward["siem"],
            ForwardCfg::Syslog { format: SyslogFormat::Rfc5424Json, facility: Some(f), .. } if f == "local3"
        ));
        assert!(matches!(
            &c.audit.forward["local"],
            ForwardCfg::Syslog {
                format: SyslogFormat::Rfc5424,
                facility: None,
                ca: None,
                ..
            }
        ));
        assert!(matches!(
            &c.audit.forward["hec"],
            ForwardCfg::Https {
                format: HttpsFormat::SplunkHec,
                auth_secret: Some(_),
                ..
            }
        ));
    }

    #[test]
    fn hub_forward_parses() {
        let c = fwd("[audit.forward.h]\ntype = \"hub\"\n").unwrap();
        assert!(c.audit.validate().is_ok());
        assert_eq!(
            c.audit.forward["h"],
            ForwardCfg::Hub {
                level: HubLevel::Counts
            }
        );
        let c = fwd("[audit.forward.h]\ntype = \"hub\"\nlevel = \"counts\"\n").unwrap();
        assert_eq!(
            c.audit.forward["h"],
            ForwardCfg::Hub {
                level: HubLevel::Counts
            }
        );
    }

    #[test]
    fn hub_forward_refusals() {
        assert!(fwd("[audit.forward.h]\ntype = \"hub\"\nlevel = \"full\"\n").is_err());
        assert!(fwd("[audit.forward.h]\ntype = \"hub\"\nurl = \"https://h\"\n").is_err());
        let e = fwd_valid("[audit.forward.a]\ntype = \"hub\"\n[audit.forward.b]\ntype = \"hub\"\n")
            .unwrap_err();
        assert!(e.contains("only one"), "{e}");
    }

    #[test]
    fn unknown_key_is_error() {
        assert!(fwd("[audit.forward.a]\ntype = \"file\"\npath = \"/x\"\nextra = 1\n").is_err());
        assert!(fwd("[audit.forward.a]\ntype = \"file\"\n").is_err());
        assert!(fwd("[audit.forward.a]\ntype = \"kafka\"\n").is_err());
        assert!(fwd("[audit.forward.a]\npath = \"/x\"\n").is_err());
        assert!(fwd(
            "[audit.forward.a]\ntype = \"https\"\nurl = \"https://h\"\nformat = \"xml\"\n"
        )
        .is_err());
        // keys of another type are unknown here
        assert!(
            fwd("[audit.forward.a]\ntype = \"file\"\npath = \"/x\"\nurl = \"https://h\"\n")
                .is_err()
        );
    }

    #[test]
    fn http_url_refused() {
        assert!(
            fwd_valid("[audit.forward.a]\ntype = \"https\"\nurl = \"http://h.test/\"\n").is_err()
        );
        assert!(fwd_valid("[audit.forward.a]\ntype = \"https\"\nurl = \"https://\"\n").is_err());
        assert!(
            fwd_valid("[audit.forward.a]\ntype = \"https\"\nurl = \"https://h.test/\"\n").is_ok()
        );
        assert!(
            fwd_valid("[audit.forward.a]\ntype = \"syslog\"\naddress = \"tcp://h:514\"\n").is_err()
        );
        assert!(
            fwd_valid("[audit.forward.a]\ntype = \"syslog\"\naddress = \"tls://h\"\n").is_err()
        );
        assert!(
            fwd_valid("[audit.forward.a]\ntype = \"syslog\"\naddress = \"unix:dev/log\"\n")
                .is_err()
        );
    }

    #[test]
    fn url_negatives() {
        for u in [
            "https:///x",
            "https://:443",
            "https://ho st/",
            "https://user@/",
            "https://h.test:0/",
            "https://h.test:99999/",
            "https://h.test:/",
            "https://::1/",
        ] {
            let b = format!("[audit.forward.a]\ntype = \"https\"\nurl = \"{u}\"\n");
            assert!(fwd_valid(&b).is_err(), "{u}");
        }
        for u in [
            "https://h.test",
            "https://h.test:8443/x?y#z",
            "https://[::1]:8443/",
        ] {
            let b = format!("[audit.forward.a]\ntype = \"https\"\nurl = \"{u}\"\n");
            assert!(fwd_valid(&b).is_ok(), "{u}");
        }
    }

    /// Retention is not built: deleting month files would break `saiife audit verify`, so
    /// the key is refused at load instead of being silently ignored.
    #[test]
    fn retention_months_is_refused() {
        let e = fwd_valid("[audit]\nretention_months = 24\n").unwrap_err();
        assert!(e.starts_with("[audit] retention_months"), "{e}");
        assert!(e.contains("not supported"), "{e}");
        assert!(fwd_valid("[audit]\nmin_free_mb = 1\n").is_ok());
    }

    #[test]
    fn command_target_refused_on_windows() {
        assert!(command_target_problem(true).is_some());
        assert_eq!(command_target_problem(false), None);
    }

    #[test]
    fn local_syslog_refused_on_windows() {
        assert_eq!(
            syslog_address_problem("unix:/dev/log", true),
            Some(
                "syslog to a local socket is not available on Windows; use a tls://host:port target"
            )
        );
        assert_eq!(syslog_address_problem("tls://log.test:6514", true), None);
        assert_eq!(syslog_address_problem("unix:/dev/log", false), None);
    }

    /// W13: Windows serves the gateway on loopback TCP only. No `socket` key exists in
    /// `[gateway]`, so a config that sets one fails to parse, on every OS.
    #[test]
    fn gateway_socket_setting_refused_on_windows() {
        let e = toml::from_str::<GatewayCfg>("socket = \"/run/saiife/gateway.sock\"\n")
            .unwrap_err()
            .to_string();
        assert!(e.contains("unknown field"), "{e}");
    }

    #[test]
    fn bad_syslog_address_refused() {
        for a in [
            "tls://h",
            "tls://h:0",
            "tls://h:65536",
            "tls://:6514",
            "tls://h/x:6514",
            "tls://h h:6514",
            "tls://::1:6514",
            "tls://[::1]",
            "unix:/",
            "unix:dev/log",
            "unix:",
            "udp://h:514",
        ] {
            let b = format!("[audit.forward.a]\ntype = \"syslog\"\naddress = \"{a}\"\n");
            assert!(fwd_valid(&b).is_err(), "{a}");
        }
        for a in ["tls://[::1]:6514", "tls://h.test:6514", "tls://h:65535"] {
            let b = format!("[audit.forward.a]\ntype = \"syslog\"\naddress = \"{a}\"\n");
            assert!(fwd_valid(&b).is_ok(), "{a}");
        }
        let local = "[audit.forward.a]\ntype = \"syslog\"\naddress = \"unix:/dev/log\"\n";
        assert_eq!(fwd_valid(local).is_ok(), cfg!(unix));
        let b =
            "[audit.forward.a]\ntype = \"syslog\"\naddress = \"unix:/dev/log\"\nca = \"/x.pem\"\n";
        assert!(fwd_valid(b).is_err());
    }

    #[test]
    fn facility_codes() {
        assert_eq!(facility_code(None), Some(16));
        assert_eq!(facility_code(Some("user")), Some(1));
        assert_eq!(facility_code(Some("daemon")), Some(3));
        assert_eq!(facility_code(Some("local0")), Some(16));
        assert_eq!(facility_code(Some("local7")), Some(23));
        assert_eq!(facility_code(Some("local8")), None);
        assert_eq!(facility_code(Some("local07")), None);
        assert_eq!(facility_code(Some("kern")), None);
    }

    #[test]
    fn relative_path_refused() {
        assert!(fwd_valid("[audit.forward.a]\ntype = \"file\"\npath = \"out\"\n").is_err());
        assert!(fwd_valid(
            "[audit.forward.a]\ntype = \"https\"\nurl = \"https://h\"\nca = \"ca.pem\"\n"
        )
        .is_err());
        assert!(fwd_valid(
            "[audit.forward.a]\ntype = \"syslog\"\naddress = \"unix:/dev/log\"\nca = \"ca.pem\"\n"
        )
        .is_err());
    }

    #[test]
    fn bad_facility_refused() {
        for f in ["local8", "kern", "LOCAL0", "local", ""] {
            let b = format!(
                "[audit.forward.a]\ntype = \"syslog\"\naddress = \"unix:/dev/log\"\nfacility = \"{f}\"\n"
            );
            assert!(fwd_valid(&b).is_err(), "{f}");
        }
        for f in ["local0", "local7", "user", "daemon"] {
            let b = format!(
                "[audit.forward.a]\ntype = \"syslog\"\naddress = \"tls://h.test:6514\"\nfacility = \"{f}\"\n"
            );
            assert!(fwd_valid(&b).is_ok(), "{f}");
        }
    }

    // The locked-mode config with POSIX paths: `/usr/bin/x` is not absolute to a Windows
    // host. Windows reads no locked config until plan 19b, which brings its own fixtures.
    #[cfg(unix)]
    #[test]
    fn bad_target_name_refused() {
        for n in ["Siem", "a.b", "has space", &"a".repeat(33)] {
            let b = format!("[audit.forward.\"{n}\"]\ntype = \"file\"\npath = \"/x\"\n");
            assert!(fwd_valid(&b).is_err(), "{n}");
        }
        for n in ["a", "siem_1-b", &"a".repeat(32)] {
            let b = format!("[audit.forward.\"{n}\"]\ntype = \"file\"\npath = \"/x\"\n");
            assert!(fwd_valid(&b).is_ok(), "{n}");
        }
    }

    #[test]
    fn box_waiting_event_parses() {
        let c: SystemConfig =
            toml::from_str("version = 2\n[notify]\non = [\"box_waiting\"]\n").unwrap();
        assert_eq!(c.notify.on, vec![Event::BoxWaiting]);
        assert_eq!(Event::BoxWaiting.as_str(), "box_waiting");
        // Opt in: the default list is unchanged, so the policy hash of an
        // existing config is too.
        assert!(!Event::ALL.contains(&Event::BoxWaiting));
    }

    #[test]
    fn config_unknown_event_is_error() {
        let t = |body: &str| toml::from_str::<SystemConfig>(&format!("version = 2\n{body}"));
        assert!(t("[notify]\non = [\"approval_created\"]\n").is_ok());
        assert!(t("[notify]\non = [\"nope\"]\n").is_err());
        assert!(t("[notify]\nonn = []\n").is_err());
        assert!(t("[notify.targets.a]\ntype = \"pager\"\n").is_err());
        assert!(t("[notify.targets.a]\ntype = \"command\"\npath = \"/x\"\nextra = 1\n").is_err());
        let c = t("[notify.targets.a]\ntype = \"webhook\"\nurl = \"https://h.test/x\"\n").unwrap();
        assert!(c.notify.validate().is_ok());
        assert_eq!(c.notify.on.len(), 7);
        assert!(c.notify.on.contains(&Event::RefreshFailed));
        assert!(t("[notify]\non = [\"refresh_failed\"]\n").is_ok());
    }

    // The locked-mode config with POSIX paths: `/usr/bin/x` is not absolute to a Windows
    // host. Windows reads no locked config until plan 19b, which brings its own fixtures.
    #[cfg(unix)]
    #[test]
    fn notify_targets_are_validated() {
        let v = |body: &str| {
            toml::from_str::<SystemConfig>(&format!("version = 2\n[notify.targets.a]\n{body}"))
                .unwrap()
                .notify
                .validate()
        };
        assert!(v("type = \"webhook\"\n").is_err());
        assert!(v("type = \"webhook\"\nurl = \"https://h.test\"\nurl_secret = \"s\"\n").is_err());
        assert!(v("type = \"webhook\"\nurl = \"http://h.test\"\n").is_err());
        assert!(v("type = \"webhook\"\nurl_secret = \"s\"\n").is_ok());
        assert!(v("type = \"command\"\npath = \"rel/x\"\n").is_err());
        assert!(v("type = \"command\"\npath = \"/usr/bin/logger\"\n").is_ok());
        let smtp =
            "type = \"smtp\"\nhost = \"m.test\"\nport = 465\nfrom = \"a@b\"\nsecret = \"s\"\n";
        assert!(v(&format!("{smtp}to = [\"c@d\"]\n")).is_ok());
        assert!(v(&format!("{smtp}to = []\n")).is_err());
        for bad in [
            "a b@c.test",
            "a,b@c.test",
            "a;b@c.test",
            "\\\"a\\\"@c.test",
            "<a@c.test>",
            "\\u00e9@c.test",
            "a\\n@c.test",
            "a\\u0001@c.test",
        ] {
            assert!(v(&format!("{smtp}to = [\"{bad}\"]\n")).is_err(), "{bad}");
        }
        // starttls follows the port; false is refused on 587 and 25.
        let on = |port: u16, extra: &str| {
            format!("type = \"smtp\"\nhost = \"m.test\"\nport = {port}\nfrom = \"a@b\"\nto = [\"c@d\"]\nsecret = \"s\"\n{extra}")
        };
        assert!(v(&on(587, "starttls = false\n")).is_err());
        assert!(v(&on(25, "starttls = false\n")).is_err());
        assert!(v(&on(587, "")).is_ok() && v(&on(465, "starttls = false\n")).is_ok());
        let st = |port, extra: &str| {
            let c = toml::from_str::<SystemConfig>(&format!(
                "version = 2\n[notify.targets.a]\n{}",
                on(port, extra)
            ))
            .unwrap();
            match &c.notify.targets["a"] {
                TargetCfg::Smtp(s) => s.starttls(),
                _ => unreachable!(),
            }
        };
        assert!(st(587, "") && st(25, "") && !st(465, ""));
    }

    #[test]
    fn approvers_entries_are_names_or_groups() {
        let a = |v: &[&str]| ApprovalCfg {
            approvers: v.iter().map(|s| s.to_string()).collect(),
            ..ApprovalCfg::default()
        };
        a(&[]).check_approvers().unwrap();
        a(&["alice", "group:ops", "svc-bot", "j.doe"])
            .check_approvers()
            .unwrap();
        for bad in [
            "",
            "group:",
            "-x",
            "group:-x",
            "a b",
            "a:b",
            "group:a:b",
            "x\n",
        ] {
            let e = a(&["alice", bad]).check_approvers().unwrap_err();
            assert!(e.contains("approvers"), "{bad:?}: {e}");
        }
    }

    #[test]
    fn tcp_off_by_default() {
        let c: SystemConfig = toml::from_str("version = 2\n").unwrap();
        assert_eq!(c.gateway.tcp, "");
        assert_eq!(c.gateway.tcp_addr(), Ok(None));
    }

    #[test]
    fn non_loopback_tcp_is_config_error() {
        let g = |t: &str| GatewayCfg {
            tcp: t.into(),
            ..GatewayCfg::default()
        };
        for ok in [
            "127.0.0.1:7431",
            "127.0.0.1:0",
            "127.9.8.7:80",
            "[::1]:7431",
        ] {
            assert!(g(ok).tcp_addr().unwrap().is_some(), "{ok}");
        }
        for bad in [
            "0.0.0.0:7431",
            "[::]:7431",
            "192.168.1.5:7431",
            "10.0.0.1:1",
            "[::ffff:127.0.0.1]:7431",
            "localhost:7431",
            "127.0.0.1",
            "7431",
        ] {
            assert!(g(bad).tcp_addr().is_err(), "{bad}");
        }
        assert!(g("0.0.0.0:1").tcp_addr().unwrap_err().contains("loopback"));
    }

    #[test]
    fn scope_rejects_unknown_key() {
        let e = toml::from_str::<SystemConfig>(
            "version = 2\n[[scope]]\nname = \"a\"\nuser = [\"x\"]\n",
        )
        .unwrap_err();
        assert!(e.to_string().contains("user"), "{e}");
    }
}
