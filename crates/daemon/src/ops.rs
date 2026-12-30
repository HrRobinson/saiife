//! The control-socket ops (spec §8.7) and the state they share.

use crate::disk;
use crate::limits::{ConnLimits, Limits};
use crate::sessions::{agent_ancestor, Proc, Sessions};
use crate::vault::VaultState;
use crate::writer::{WriterConfig, WriterHandle};
use saiife_audit::{DecisionKind, NewRecord, Record};
use saiife_broker::limits::Limiter;
use saiife_broker::pipeline::{PolicySnapshot, Pools};
use saiife_broker::upstream::Upstream;
use saiife_broker::Catalog;
use saiife_ipc::msg::{
    err, ok, ErrorCode, Request, OP_API_CALL, OP_API_LIST, OP_API_RESULT, OP_API_TOKEN,
    OP_APPROVAL_CREATE, OP_APPROVAL_DECIDE, OP_APPROVAL_LIST, OP_APPROVAL_SHOW, OP_AUDIT_APPEND,
    OP_AUDIT_ROTATE_KEY, OP_CLOUD_LEASE, OP_GRANT_CONSUME, OP_HELLO, OP_HOOK_BEGIN, OP_HOOK_BIND,
    OP_LOCKDOWN_SET, OP_MCP_CALL, OP_MCP_LIST, OP_POLICY_RELOAD, OP_POLICY_SHOW, OP_SECRET_ADD,
    OP_SECRET_LEASE, OP_SECRET_LIST, OP_SECRET_REMOVE, OP_SECRET_ROTATE, OP_STATUS, PROTO,
};
use saiife_ipc::peer::{comm, PeerCred};
use saiife_policy::Mode as PolicyMode;
use saiife_policy::{
    active_packs, effective_policy, env_for, environment, policy_hash, Directory, LoadedPolicy,
    PackInfo, SystemConfig,
};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
/// The locked daemon's record `mode`; a context's own is [`Ctx::mode`].
pub const MODE: &str = "locked";

/// Which daemon this is: the locked system daemon, or the personal broker
/// (`saiife daemon --user`, plan 16).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Locked,
    Personal,
}

impl Mode {
    /// The record and `hello` `mode`.
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Locked => "locked",
            Mode::Personal => "personal",
        }
    }

    /// How the policy decides: the personal broker lets project overlays
    /// `allow`, as developer mode does (decision 7).
    pub fn policy_mode(self) -> PolicyMode {
        match self {
            Mode::Locked => PolicyMode::Locked,
            Mode::Personal => PolicyMode::Developer,
        }
    }
}

/// How long a user or group lookup is trusted.
const LOOKUP_TTL: Duration = Duration::from_secs(60);
/// Largest `rec` `audit.append` takes, serialized: the hook's records are
/// a few KiB; 1 MiB ones at 1 000/s per uid would fill the audit volume
/// for everyone. Shared with the hook, which shrinks its records to fit.
pub use saiife_ipc::msg::MAX_RECORD_BYTES;
/// At most one `rate_limited` / `low_disk` record per uid per this.
const NOTICE_EVERY: Duration = Duration::from_secs(60);

/// The connector side of a valid policy: the snapshot every call takes when
/// it starts (the base config, and one per `[environments.<name>]` with
/// that environment applied and its own hash), and the connector catalog
/// checked against them.
#[derive(Debug)]
pub struct GatewayPolicy {
    pub snap: PolicySnapshot,
    pub by_env: BTreeMap<String, PolicySnapshot>,
    pub catalog: Catalog,
}

impl GatewayPolicy {
    /// The base snapshot and one per environment of `config`. `Err` when an
    /// environment does not apply (a config that passed `load_system`
    /// always does).
    pub fn build(
        config: &SystemConfig,
        packs: &[PackInfo],
        catalog: Catalog,
        mode: PolicyMode,
    ) -> Result<GatewayPolicy, String> {
        let catalog_digest = catalog.digest();
        let snap_of = |cfg: SystemConfig, env: Option<&str>| {
            let (active, _) = active_packs(&cfg, packs, None);
            let hash = policy_hash(&effective_policy(&cfg, &active, None, env));
            PolicySnapshot {
                catalog_digest: catalog_digest.clone(),
                config: cfg,
                hash,
                mode,
                env: env.map(str::to_string),
            }
        };
        let mut by_env = BTreeMap::new();
        for name in config.environments.keys() {
            let applied = environment::apply(config, name).map_err(|e| e.to_string())?;
            by_env.insert(name.clone(), snap_of(applied, Some(name)));
        }
        Ok(GatewayPolicy {
            snap: snap_of(config.clone(), None),
            by_env,
            catalog,
        })
    }

    /// Every `[[scope]] users` entry that names a user (not a `group:`), in the
    /// base snapshot and each environment's, once each.
    pub fn scope_user_entries(&self) -> Vec<String> {
        let mut out: Vec<String> = std::iter::once(&self.snap)
            .chain(self.by_env.values())
            .flat_map(|s| s.config.scope.iter())
            .flat_map(|s| s.users.iter())
            .filter(|e| !e.starts_with("group:"))
            .cloned()
            .collect();
        out.sort_unstable();
        out.dedup();
        out
    }

    /// The snapshot of environment `env`; the base one for `None` or a
    /// name with no snapshot. Callers take the name from [`select_env`],
    /// which never hands a locked caller a name without a snapshot.
    ///
    /// [`select_env`]: GatewayPolicy::select_env
    pub fn snapshot_for(&self, env: Option<&str>) -> &PolicySnapshot {
        env.and_then(|e| self.by_env.get(e)).unwrap_or(&self.snap)
    }

    /// Which environment a call by `user` runs under, and a warning for
    /// the answer. `Locked`: the environment of the user's scope; a
    /// project `env` is ignored (the project path never chooses it).
    /// `Developer` (the personal broker, spec §6.11): the project `env`
    /// the client sends; an undefined one falls back to the base config
    /// with a warning (the only path that falls back to the base).
    ///
    /// `Err(rule)`: a locked scope bound to an environment with no
    /// snapshot (impossible after `load_system`); the call is denied
    /// rather than run under the looser base config.
    pub fn select_env<'a>(
        &'a self,
        mode: PolicyMode,
        dir: &dyn Directory,
        user: &str,
        project_env: Option<&'a str>,
    ) -> Result<(Option<&'a str>, Option<String>), &'static str> {
        match mode {
            PolicyMode::Locked => match env_for(&self.snap.config, dir, user) {
                Ok(Some(e)) => match self.by_env.get_key_value(e) {
                    Some((k, _)) => Ok((Some(k.as_str()), None)),
                    None => Err(UNKNOWN_ENV_RULE),
                },
                // A scope conflict leaves the base: step 3 denies the call.
                Ok(None) | Err(_) => Ok((None, None)),
            },
            PolicyMode::Developer => Ok(match project_env {
                None => (None, None),
                Some(e) if self.by_env.contains_key(e) => (Some(e), None),
                Some(e) => (
                    None,
                    Some(format!(
                        "environment {e:?} is not defined; the base config is used"
                    )),
                ),
            }),
        }
    }
}

/// The deny rule of a locked call whose scope environment has no snapshot.
pub const UNKNOWN_ENV_RULE: &str = "policy_invalid";

/// The policy in force.
#[derive(Debug, Clone)]
pub struct PolicyState {
    /// `None` while no valid policy was ever loaded.
    pub hash: Option<String>,
    pub ok: bool,
    pub min_free_mb: u64,
    pub admin_groups: Vec<String>,
    /// The merged system config (scopes, `[secrets.*] run_allow`); `None`
    /// while no valid policy was ever loaded.
    pub system: Option<Arc<SystemConfig>>,
    /// `None` while no valid policy was ever loaded (connectors are denied
    /// with `policy_invalid`).
    pub gateway: Option<Arc<GatewayPolicy>>,
}

impl PolicyState {
    /// No valid policy was ever loaded: audit only, connectors denied.
    pub fn invalid(min_free_mb: u64) -> PolicyState {
        PolicyState {
            hash: None,
            ok: false,
            min_free_mb,
            admin_groups: Vec::new(),
            system: None,
            gateway: None,
        }
    }

    /// The state of a loaded policy whose services passed
    /// [`check_services`], for the locked daemon.
    ///
    /// Each environment gets its own snapshot. One that does not apply
    /// (impossible after `load_system`) leaves connectors denied rather
    /// than running its callers under the base config, and the policy not
    /// `ok` (status reports it).
    pub fn from_loaded(l: &LoadedPolicy, catalog: &[PackInfo], connectors: Catalog) -> PolicyState {
        PolicyState::from_loaded_in(l, catalog, connectors, Mode::Locked)
    }

    /// [`PolicyState::from_loaded`] for a daemon of `mode`: the connector
    /// snapshot decides with [`Mode::policy_mode`].
    pub fn from_loaded_in(
        l: &LoadedPolicy,
        catalog: &[PackInfo],
        connectors: Catalog,
        mode: Mode,
    ) -> PolicyState {
        let (packs, _) = active_packs(&l.config, catalog, None);
        let hash = policy_hash(&effective_policy(&l.config, &packs, None, None));
        let built = GatewayPolicy::build(&l.config, catalog, connectors, mode.policy_mode());
        let gateway = match built {
            Ok(g) => Some(Arc::new(g)),
            Err(e) => {
                eprintln!("saiife: warning: connectors denied: {e}");
                None
            }
        };
        PolicyState {
            hash: Some(hash),
            ok: gateway.is_some(),
            min_free_mb: l.config.audit.min_free_mb,
            admin_groups: l.config.admin.groups.clone(),
            system: Some(Arc::new(l.config.clone())),
            gateway,
        }
    }
}

/// The connector catalog for a loaded policy: the built-in manifests plus
/// the admin's in `<config dir>/connectors` (root-owned), with every
/// `[services.*]` checked against it, for the base config and for each
/// environment applied to it. An error makes the policy invalid (at a
/// reload: `rejected`, the old policy stays). Warnings go to stderr.
pub fn check_services(l: &LoadedPolicy, config_path: &std::path::Path) -> Result<Catalog, String> {
    check_services_owned(l, config_path, 0)
}

/// [`check_services`] with the uid that must own `<config dir>/connectors`:
/// root for the locked daemon, the user for the personal broker.
pub fn check_services_owned(
    l: &LoadedPolicy,
    config_path: &std::path::Path,
    owner: u32,
) -> Result<Catalog, String> {
    let dir = config_path
        .parent()
        .unwrap_or(std::path::Path::new("/"))
        .join("connectors");
    let local = saiife_broker::manifest::load_local_with(&dir, saiife_broker::builtin(), owner)
        .map_err(|e| e.to_string())?;
    let cat = Catalog::new(saiife_broker::builtin(), local);
    for w in check_catalog(&l.config, &cat)? {
        eprintln!("saiife: warning: {w}");
    }
    Ok(cat)
}

/// `catalog::validate` for `cfg` and for every environment applied to it
/// (plan 14 decision 10): an environment's secret, params or rule lists
/// get the checks the base ones get. The warnings, each environment's
/// prefixed with its name.
pub fn check_catalog(cfg: &SystemConfig, cat: &Catalog) -> Result<Vec<String>, String> {
    let mut warnings = saiife_broker::catalog::validate(cfg, cat).map_err(|e| e.to_string())?;
    for name in cfg.environments.keys() {
        let applied = environment::apply(cfg, name).map_err(|e| e.to_string())?;
        let w = saiife_broker::catalog::validate(&applied, cat)
            .map_err(|e| format!("environment {name}: {e}"))?;
        warnings.extend(
            w.into_iter()
                .filter(|w| !warnings.contains(w))
                .map(|w| format!("environment {name}: {w}"))
                .collect::<Vec<_>>(),
        );
    }
    Ok(warnings)
}

type Cache<K, V> = Mutex<HashMap<K, (Instant, V)>>;

/// What every connection shares.
pub struct Ctx {
    pub writer: WriterHandle,
    /// The writer settings in force since start (a reload cannot change
    /// them).
    pub writer_cfg: WriterConfig,
    pub limits: Limits,
    pub conns: ConnLimits,
    pub directory: Arc<dyn Directory + Send + Sync>,
    /// Locked daemon or personal broker.
    pub mode: Mode,
    pub own_uid: u32,
    /// Windows: this process's SID, the identity behind `own_uid`. `None` elsewhere.
    pub own_sid: Option<String>,
    pub own_user: String,
    pub audit_dir: PathBuf,
    pub socket_dir: PathBuf,
    pub key_path: PathBuf,
    pub config_path: PathBuf,
    pub catalog: Vec<PackInfo>,
    pub started: Instant,
    /// Shared with the hook table's record sink, which checks the disk
    /// floor against it.
    pub policy: Arc<Mutex<PolicyState>>,
    /// Agent process -> session, for attributing connector requests.
    pub sessions: Sessions,
    pub proc: Box<dyn Proc + Send + Sync>,
    /// The credential vault (plan 10); `Unavailable` keeps the daemon up.
    pub vault: crate::vault::Shared,
    /// Where `vault.bin` lives (named in the `VaultUnavailable` message).
    pub vault_path: PathBuf,
    /// Connector limits, rebuilt at start from the last 24 h of records.
    pub limiter: Limiter,
    /// The upstream client (the native roots plus `<config dir>/ca`), or
    /// why it could not be built.
    pub upstream: Result<Upstream, String>,
    /// At most 4 upstream calls in flight per service.
    pub pools: Pools,
    /// OAuth2 access tokens and minted cloud credentials, by (secret,
    /// scope), in memory only (plan 14 Task 7, plan 15 Task 9).
    pub oauth: crate::oauth::TokenCache,
    /// Where `secret.add` keeps the backups of imported files.
    pub backup_dir: PathBuf,
    /// Bearer tokens of the loopback TCP listener (`api.token`).
    pub tokens: Arc<crate::tokens::Tokens>,
    /// The lockdown flag (spec §6.18).
    pub lockdown: crate::lockdown::Store,
    /// The `[gateway] tcp` the daemon started with, and what it bound.
    pub tcp: Mutex<TcpState>,
    /// The `[gateway] upstream_timeout` of the running HTTPS client, set
    /// once at start.
    pub upstream_timeout: std::sync::OnceLock<Duration>,
    /// Connector calls in flight; a stop waits for them (bounded) before
    /// the stop record.
    pub calls: InFlight,
    /// Notifications (webhook, SMTP, command); started by `serve`.
    pub notifier: crate::notifier::Notifier,
    /// The audit forwarding workers (`[audit.forward.*]`); configured and
    /// started by the daemon's start, matched to the policy at reload.
    pub forwarders: crate::forwarder::Forwarders,
    /// A place for each decision whether a `status` caller sees the activity
    /// owner's name ([`OWNER_NAME_LOOKUPS`]).
    pub owner_names: Arc<tokio::sync::Semaphore>,
    /// The turns of the hub link's claim reports.
    pub claim_turns: crate::workspace_link::ClaimTurns,
    /// The activity batch the hub link sends next (plan T-R1).
    pub activity: Arc<crate::activity::Outbox>,
    /// Account rules: the hub link's `rules` outbox and the engine.
    /// Off until the start (or `Rules::open`) installs a pinned chain.
    pub account_rules: Arc<crate::account_rules::Rules>,
    /// The approval request store (`<state>/approvals/`), or why it could
    /// not be opened: then every `ask` is denied (fail closed).
    pub approvals: Result<crate::approvals::Store, String>,
    /// Same-user re-authentication for approvals (polkit `pkcheck`; tests
    /// replace it before the context is shared).
    pub reauth: Arc<dyn crate::reauth::Reauth>,
    /// Per-uid re-authentication cooldowns after a failed prompt.
    pub reauth_cooldowns: Mutex<crate::reauth::Cooldowns>,
    /// One-use command grants (`[guard] ask`, spec §6.10.4).
    pub grants: crate::grants::Grants,
    /// Which hook runs belong to one tool call (personal mode).
    pub hook_calls: crate::hook_calls::HookCalls,
    /// The touch devices, the instance id and the live touch challenges.
    pub touch: Arc<crate::touch::TouchState>,
    /// The per-uid "touch required" marker (`crate::touch_required`).
    pub touch_required: Arc<crate::touch_required::Marker>,
    /// The Workspace's web touches: request ids, spent challenges and steer
    /// windows (plan 31).
    pub web_touch: Arc<crate::workspace_touch::WebTouches>,
    /// Dedupe state of the `limit_reached` and `error_denied_burst` producers.
    pub signals: crate::signals::Signals,
    /// Held for the whole of a policy reload (SIGHUP and `policy.reload`),
    /// so two reloads never interleave: each loads, applies and records
    /// in turn, in the order they asked (the lock is fair).
    pub reloads: tokio::sync::Mutex<()>,
    /// The MCP gateway's children (plan 17, Task 6).
    pub mcp: Arc<crate::mcp_gateway::Gateway>,
    /// What `mcp.list` and `mcp.call` (and the send of an approved mcp
    /// request) reach the servers through: [`Ctx::mcp`]; tests replace it
    /// before the context is shared.
    pub tool_caller: Arc<dyn crate::mcp_gateway::ToolCaller>,
    /// The MCP tool pins (`<state>/state/mcp_pins.json`): a gateway tool
    /// that is new or changed since its pin is withheld until approved.
    pub mcp_pins: Arc<crate::mcp_pins::Pins>,
    /// Locked mode: every socket peer of the daemon's own uid is closed
    /// before it is read (no client runs as the daemon user; gateway
    /// children do). Set by the daemon's start; off in test contexts.
    pub refuse_own_uid_peers: bool,
    /// The managed hooks' connections and verdicts (plan 20).
    pub hooks: Arc<crate::hooks::HookTable>,
    /// The Claude Code co-signer's address or bind error, and its record
    /// folding (plan 20).
    pub cosign: Mutex<crate::cosign::CosignState>,
    /// The box manager behind the `box.*` ops (plan 34); `None`: boxes are
    /// unavailable, and [`Ctx::box_unavailable`] says why when it can.
    pub box_manager: Option<Arc<saiife_boxes::manager::Manager>>,
    /// Why there is no box manager when the box preflight failed (plan 35):
    /// what every `box.*` op answers instead of the fixed `unavailable`.
    pub box_unavailable: Option<String>,
    /// The template files skipped at start, for `box.templates`.
    pub box_template_warnings: Vec<saiife_boxes::template::TemplateWarning>,
    /// The box image store's dirs (plan 36); `None`: the `box.image.*`
    /// ops are unavailable. Set whenever this build and mode have boxes,
    /// with or without a manager (`box_ops::image_paths`).
    pub box_images: Option<crate::box_images::ImagePaths>,
    /// Where the boxes' disks are (`box_ops::Built::disk_root`); `None`:
    /// the manager's store root.
    pub box_disk_root: Option<PathBuf>,
    /// The Workspace serves the fake demo boxes (`fake-boxes` test builds),
    /// not the manager: frames then read `boxes` as it is.
    pub workspace_demo: bool,
    /// The land book (plan 39), set once the context is shared
    /// (`box_ops::attach_lands`): it needs the box's guest channel, which
    /// only a daemon with real boxes has. Empty: lands are unavailable.
    #[cfg(unix)]
    pub box_lands: std::sync::OnceLock<Arc<crate::box_land::Lands>>,
    names: Cache<u32, Option<String>>,
    groups: Cache<String, Vec<String>>,
    notices: Notices,
    // Workspace (plan 29)
    /// The machine key, paired devices, pairing offers and frame verifier.
    pub workspace: Arc<crate::workspace::Workspace>,
    /// What Workspace frames act on (no boxes unless a build wires some).
    pub boxes: Arc<dyn saiife_wire::BoxSource>,
    /// Data Shield (plan 47): `<state>/blind`.
    #[cfg(target_os = "linux")]
    pub blind: Arc<crate::blind::Blind>,
}

/// When each (uid, kind) notice was last written; shared with the hook
/// table's record sink.
type Notices = Arc<Mutex<HashMap<(u32, Notice), Instant>>>;

pub struct CtxInit {
    pub writer: WriterHandle,
    pub writer_cfg: WriterConfig,
    pub directory: Arc<dyn Directory + Send + Sync>,
    /// Locked daemon or personal broker.
    pub mode: Mode,
    pub own_uid: u32,
    /// Windows: this process's SID, the identity behind `own_uid`. `None` elsewhere.
    pub own_sid: Option<String>,
    pub own_user: String,
    pub audit_dir: PathBuf,
    pub socket_dir: PathBuf,
    pub key_path: PathBuf,
    pub config_path: PathBuf,
    pub catalog: Vec<PackInfo>,
    pub policy: PolicyState,
    pub proc: Box<dyn Proc + Send + Sync>,
    pub vault: VaultState,
    pub vault_path: PathBuf,
    pub limiter: Limiter,
    pub upstream: Result<Upstream, String>,
    pub backup_dir: PathBuf,
    pub tokens: Arc<crate::tokens::Tokens>,
    pub approvals: Result<crate::approvals::Store, String>,
    /// The lockdown flag (spec §6.18).
    pub lockdown: crate::lockdown::Store,
    /// One-use command grants (`<state>/state/grants.json`).
    pub grants: crate::grants::Grants,
    /// The touch state (`<state>/state/touch`).
    pub touch: Arc<crate::touch::TouchState>,
    /// The "touch required" marker. `minimal` opens it under `state_dir`
    /// (not seeded).
    pub touch_required: Arc<crate::touch_required::Marker>,
    /// The MCP gateway (plan 17, Task 6); attached to the context by
    /// [`Ctx::new`]'s caller once the context is shared.
    pub mcp: Arc<crate::mcp_gateway::Gateway>,
    /// See [`Ctx::mcp_pins`]. `minimal` opens it under `state_dir`.
    pub mcp_pins: Arc<crate::mcp_pins::Pins>,
    /// See [`Ctx::refuse_own_uid_peers`]. `minimal` leaves it off.
    pub refuse_own_uid_peers: bool,
    // Workspace (plan 29)
    pub workspace: Arc<crate::workspace::Workspace>,
    pub boxes: Arc<dyn saiife_wire::BoxSource>,
    /// See [`Ctx::box_manager`]. `minimal` leaves it `None`.
    pub box_manager: Option<Arc<saiife_boxes::manager::Manager>>,
    /// See [`Ctx::box_unavailable`]. `minimal` leaves it `None`.
    pub box_unavailable: Option<String>,
    /// See [`Ctx::box_template_warnings`].
    pub box_template_warnings: Vec<saiife_boxes::template::TemplateWarning>,
    /// See [`Ctx::box_images`]. `minimal` leaves it `None`.
    pub box_images: Option<crate::box_images::ImagePaths>,
    /// See [`Ctx::box_disk_root`]. `minimal` leaves it `None`.
    pub box_disk_root: Option<PathBuf>,
    /// The Workspace serves the fake demo boxes (`fake-boxes` test builds),
    /// not the manager: frames then read `boxes` as it is.
    pub workspace_demo: bool,
    /// See [`Ctx::blind`]. `minimal` opens it at `state_dir/blind`.
    #[cfg(target_os = "linux")]
    pub blind: Arc<crate::blind::Blind>,
}

impl CtxInit {
    /// Every optional part at its default (decision 15): locked mode, this
    /// process's uid, no user name, every path under `state_dir`, no vault,
    /// no upstream, no approvals, an invalid policy, and tokens, lockdown
    /// and grants opened under `state_dir`. Literals take the rest with
    /// `..CtxInit::minimal(…)`.
    pub fn minimal(
        writer: WriterHandle,
        writer_cfg: WriterConfig,
        directory: Arc<dyn Directory + Send + Sync>,
        state_dir: &std::path::Path,
    ) -> CtxInit {
        CtxInit {
            writer,
            writer_cfg,
            directory,
            mode: Mode::Locked,
            own_uid: crate::fsx::process_uid(),
            own_sid: None,
            own_user: String::new(),
            audit_dir: state_dir.join("audit"),
            socket_dir: state_dir.join("run"),
            key_path: state_dir.join("keys").join("audit.ed25519"),
            config_path: state_dir.join("config.toml"),
            catalog: Vec::new(),
            policy: PolicyState::invalid(0),
            proc: Box::new(crate::sessions::RealProc::new(state_dir.join("proc"))),
            vault: VaultState::Unavailable("not configured".into()),
            vault_path: state_dir.join("vault").join("vault.bin"),
            limiter: Limiter::default(),
            upstream: Err("not configured".into()),
            backup_dir: crate::import_backup::dir_in(state_dir),
            tokens: Arc::new(
                crate::tokens::Tokens::open(
                    crate::tokens::path_in(state_dir),
                    crate::tokens::system_clock(),
                )
                .0,
            ),
            approvals: Err("not configured".into()),
            lockdown: crate::lockdown::Store::open(crate::lockdown::path_in(state_dir)).0,
            grants: crate::grants::Grants::open(
                crate::grants::path_in(state_dir),
                std::time::SystemTime::now(),
            )
            .0,
            touch: Arc::new(crate::touch::TouchState::open(state_dir).0),
            touch_required: Arc::new(
                crate::touch_required::Marker::open(crate::touch_required::path_in(state_dir)).0,
            ),
            mcp: Arc::new(crate::mcp_gateway::Gateway::new(
                crate::mcp_gateway::GatewaySetup::in_state(state_dir),
            )),
            mcp_pins: Arc::new(crate::mcp_pins::Pins::open(crate::mcp_pins::path_in(state_dir)).0),
            refuse_own_uid_peers: false,
            // Workspace (plan 29)
            workspace: Arc::new(crate::workspace::Workspace::memory()),
            boxes: Arc::new(saiife_wire::source::NoBoxes),
            box_manager: None,
            box_unavailable: None,
            box_template_warnings: Vec::new(),
            box_images: None,
            box_disk_root: None,
            workspace_demo: false,
            #[cfg(target_os = "linux")]
            blind: Arc::new(crate::blind::Blind::open(&state_dir.join("blind"))),
        }
    }
}

/// A count of work in flight that a stop waits for.
#[derive(Default)]
pub struct InFlight {
    count: std::sync::atomic::AtomicUsize,
    idle: tokio::sync::Notify,
}

/// One unit of [`InFlight`] work, until dropped.
pub struct Busy<'a>(&'a InFlight);

impl Drop for Busy<'_> {
    fn drop(&mut self) {
        if self
            .0
            .count
            .fetch_sub(1, std::sync::atomic::Ordering::AcqRel)
            == 1
        {
            self.0.idle.notify_waiters();
        }
    }
}

impl InFlight {
    pub fn enter(&self) -> Busy<'_> {
        self.count.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        Busy(self)
    }

    pub fn count(&self) -> usize {
        self.count.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Wait until nothing is in flight, at most `limit`; `true` when idle.
    pub async fn wait_idle(&self, limit: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + limit;
        loop {
            let idle = self.idle.notified();
            tokio::pin!(idle);
            // Registered before the check: a drop in between still wakes us.
            idle.as_mut().enable();
            if self.count() == 0 {
                return true;
            }
            if tokio::time::timeout_at(deadline, idle).await.is_err() {
                return self.count() == 0;
            }
        }
    }
}

/// The optional loopback TCP listener of the gateway.
#[derive(Debug, Clone, Default)]
pub struct TcpState {
    /// `[gateway] tcp` at start (a reload cannot change it).
    pub configured: String,
    /// The address bound (the real port when `:0` was asked for).
    pub bound: Option<std::net::SocketAddr>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// A `daemon` record of this daemon's own identity, as [`Ctx::record`]
/// makes it.
fn daemon_record(
    policy: &Mutex<PolicyState>,
    mode: Mode,
    own: (u32, Option<&str>, &str),
    kind: &str,
    input: &str,
) -> Record {
    let hash = lock(policy).hash.clone();
    let mut r = Record::new(
        NewRecord {
            agent: "",
            project: "",
            session: None,
            tool: kind,
            input,
            decision: DecisionKind::Allow,
            pack: None,
            rule: None,
            reason: None,
            mode: mode.as_str(),
            policy: hash.as_deref(),
            permission_mode: None,
        },
        VERSION,
    );
    r.kind = Some(kind.to_string());
    r.uid = Some(own.0);
    r.sid = own.1.map(str::to_string);
    r.user = Some(own.2.to_string());
    r
}

/// Where the hook table's hooks without a verdict go: a `hook` record,
/// written off the caller, with the peer's name looked up as
/// [`Ctx::peer_name`] does (uncached: these are rare).
///
/// The record is the peer's, so it passes the disk floor as an
/// `audit.append` of that peer would: below `[audit] min_free_mb` only the
/// table's in-memory count keeps it, and a `low_disk` notice (once a
/// minute per uid) says so.
fn no_verdict_sink(
    i: &CtxInit,
    policy: &Arc<Mutex<PolicyState>>,
    notices: &Notices,
) -> crate::hooks::Sink {
    let writer = i.writer.clone();
    let directory = Arc::clone(&i.directory);
    let mode = i.mode;
    let (own_uid, own_sid, own_user) = (i.own_uid, i.own_sid.clone(), i.own_user.clone());
    let audit_dir = i.audit_dir.clone();
    let (policy, notices) = (Arc::clone(policy), Arc::clone(notices));
    Box::new(move |nv: crate::hooks::NoVerdict| {
        let Ok(rt) = tokio::runtime::Handle::try_current() else {
            eprintln!("saiifed: warning: cannot record a hook without a verdict: no runtime");
            return;
        };
        let (writer, directory, own_user, own_sid) = (
            writer.clone(),
            Arc::clone(&directory),
            own_user.clone(),
            own_sid.clone(),
        );
        let (audit_dir, policy, notices) =
            (audit_dir.clone(), Arc::clone(&policy), Arc::clone(&notices));
        rt.spawn(async move {
            let peer = nv.peer.clone();
            let min_free = lock(&policy).min_free_mb;
            let is_own = same_principal(peer.uid, peer.sid.as_deref(), own_uid, own_sid.as_deref());
            // Fail closed: an unknown free space counts as too little.
            let free = disk::free_mb(&audit_dir).unwrap_or(0);
            if disk::disk_gate(free, min_free, is_own).is_err() {
                if notice_due(
                    &mut lock(&notices),
                    peer.uid,
                    Notice::LowDisk,
                    Instant::now(),
                ) {
                    let n = Notice::LowDisk;
                    let own = (own_uid, own_sid.as_deref(), own_user.as_str());
                    let mut r = daemon_record(&policy, mode, own, "daemon", n.event());
                    r.extra.insert("event".into(), n.event().into());
                    r.reason = Some(n.reason(peer.uid));
                    r.sid = peer.sid.clone();
                    if let Err(e) = writer.append(r).await {
                        eprintln!("saiifed: warning: cannot write low_disk record: {e}");
                    }
                }
                return;
            }
            let mode = mode.as_str();
            let user = match peer.sid {
                None if !cfg!(windows) && peer.uid == own_uid => Some(own_user),
                None => tokio::task::spawn_blocking(move || directory.name_of(peer.uid))
                    .await
                    .ok()
                    .flatten(),
                Some(sid) => tokio::task::spawn_blocking(move || directory.name_of_sid(&sid))
                    .await
                    .ok()
                    .flatten(),
            };
            let rec = crate::hooks::no_verdict_record(&nv, mode, user, VERSION);
            if let Err(e) = writer.append(rec).await {
                eprintln!("saiifed: warning: cannot write a hook no_verdict record: {e}");
            }
        });
    })
}

impl Ctx {
    pub fn new(i: CtxInit) -> Ctx {
        let tool_caller: Arc<dyn crate::mcp_gateway::ToolCaller> = i.mcp.clone();
        let policy = Arc::new(Mutex::new(i.policy.clone()));
        let notices: Notices = Arc::default();
        let hooks = Arc::new(crate::hooks::HookTable::new(no_verdict_sink(
            &i, &policy, &notices,
        )));
        Ctx {
            writer: i.writer,
            writer_cfg: i.writer_cfg,
            limits: Limits::new(),
            conns: ConnLimits::from_rlimit(),
            directory: i.directory,
            mode: i.mode,
            own_uid: i.own_uid,
            own_sid: i.own_sid,
            own_user: i.own_user,
            audit_dir: i.audit_dir,
            socket_dir: i.socket_dir,
            key_path: i.key_path,
            config_path: i.config_path,
            catalog: i.catalog,
            started: Instant::now(),
            policy,
            sessions: Sessions::new(),
            proc: i.proc,
            vault: crate::vault::Shared::new(i.vault),
            vault_path: i.vault_path,
            limiter: i.limiter,
            upstream: i.upstream,
            pools: Pools::new(),
            oauth: Default::default(),
            backup_dir: i.backup_dir,
            tokens: i.tokens,
            lockdown: i.lockdown,
            tcp: Mutex::new(TcpState::default()),
            upstream_timeout: Default::default(),
            calls: InFlight::default(),
            notifier: crate::notifier::Notifier::new(),
            forwarders: crate::forwarder::Forwarders::default(),
            owner_names: Arc::new(tokio::sync::Semaphore::new(OWNER_NAME_LOOKUPS)),
            claim_turns: Default::default(),
            activity: Arc::default(),
            account_rules: Arc::default(),
            approvals: i.approvals,
            // polkit on Linux, `security authorize` on macOS.
            reauth: crate::reauth::host_reauth(),
            reauth_cooldowns: Mutex::default(),
            grants: i.grants,
            hook_calls: Default::default(),
            touch: i.touch,
            touch_required: i.touch_required,
            web_touch: Arc::new(crate::workspace_touch::WebTouches::new()),
            signals: Default::default(),
            reloads: tokio::sync::Mutex::new(()),
            mcp: i.mcp,
            tool_caller,
            mcp_pins: i.mcp_pins,
            refuse_own_uid_peers: i.refuse_own_uid_peers,
            hooks,
            cosign: Mutex::default(),
            box_manager: i.box_manager,
            box_unavailable: i.box_unavailable,
            box_template_warnings: i.box_template_warnings,
            box_images: i.box_images,
            box_disk_root: i.box_disk_root,
            workspace_demo: i.workspace_demo,
            #[cfg(unix)]
            box_lands: std::sync::OnceLock::new(),
            names: Mutex::new(HashMap::new()),
            groups: Mutex::new(HashMap::new()),
            notices,
            // Workspace (plan 29)
            workspace: i.workspace,
            boxes: i.boxes,
            #[cfg(target_os = "linux")]
            blind: i.blind,
        }
    }

    pub fn policy(&self) -> PolicyState {
        lock(&self.policy).clone()
    }

    /// Whether `snap`, which a call was decided under, is still the policy
    /// in force for its environment: its config and the connector manifests.
    /// Checked after every wait for an upstream slot: the wait can outlast a
    /// reload.
    pub fn snapshot_in_force(&self, snap: &PolicySnapshot) -> bool {
        lock(&self.policy).gateway.as_ref().is_some_and(|g| {
            let now = g.snapshot_for(snap.env.as_deref());
            now.hash == snap.hash && now.catalog_digest == snap.catalog_digest
        })
    }

    /// The deny rule that stops a gateway call after its wait for a slot of
    /// the child: lockdown (spec §6.18) or a moved policy.
    pub fn stopped_after_wait(&self, snap: &PolicySnapshot) -> Option<&'static str> {
        if self.lockdown.get().is_some() {
            Some("lockdown")
        } else if !self.snapshot_in_force(snap) {
            Some("policy_changed")
        } else {
            None
        }
    }

    /// A record the daemon writes about itself: `tool` = kind, `input` =
    /// a short summary, its own uid and user, the current policy hash.
    pub fn record(&self, kind: &str, input: &str) -> Record {
        let own = (
            self.own_uid,
            self.own_sid.as_deref(),
            self.own_user.as_str(),
        );
        daemon_record(&self.policy, self.mode, own, kind, input)
    }

    /// An `approval` record of `action` for request `r` (§6.10.1): the
    /// requester, the id (`id` and `approval`) and the masked summary.
    pub fn approval_record(&self, r: &crate::approvals::Request, action: &str) -> Record {
        let base = self.record("approval", &crate::approvals::summary(r));
        crate::approvals::record_for(base, r, action)
    }

    /// Write an `approval`/`expired` record for each request a sweep (or
    /// a late decision) expired. A failed write is one stderr line.
    pub async fn record_expired(&self, reqs: Vec<crate::approvals::Request>) {
        for r in reqs {
            if let Err(e) = self
                .writer
                .append(self.approval_record(&r, "expired"))
                .await
            {
                eprintln!(
                    "saiife: warning: cannot record the expiry of approval #{}: {e}",
                    r.id
                );
            }
        }
    }

    /// A `daemon` record with `event`.
    pub fn event(&self, event: &str) -> Record {
        let mut r = self.record("daemon", event);
        r.extra.insert("event".into(), event.into());
        r
    }

    /// `name_of(uid)`, cached per uid: a name for good, a miss for 60 s.
    pub async fn name_of(&self, uid: u32) -> Option<String> {
        // Windows: a label, which two SIDs can share. The directory knows which it has
        // seen and answers nothing for a shared one, so nothing here may remember it.
        if cfg!(windows) {
            return self.directory.name_of(uid);
        }
        if uid == self.own_uid {
            return Some(self.own_user.clone());
        }
        if let Some((at, v)) = lock(&self.names).get(&uid) {
            if v.is_some() || at.elapsed() < LOOKUP_TTL {
                return v.clone();
            }
        }
        let dir = Arc::clone(&self.directory);
        let v = tokio::task::spawn_blocking(move || dir.name_of(uid))
            .await
            .ok()
            .flatten();
        lock(&self.names).insert(uid, (Instant::now(), v.clone()));
        v
    }

    /// The user's groups, cached for at most 60 s. A failed lookup is an
    /// empty list (so: not an admin), and is not cached.
    pub(crate) async fn groups_of(&self, user: &str) -> Vec<String> {
        self.try_groups_of(user).await.unwrap_or_default()
    }

    /// [`Ctx::groups_of`], a failed lookup an error. Only an answer is
    /// cached: a lookup that failed is tried again on the next call, never
    /// remembered as "no groups" for the TTL.
    pub async fn try_groups_of(&self, user: &str) -> Result<Vec<String>, String> {
        if let Some((at, v)) = lock(&self.groups).get(user) {
            if at.elapsed() < LOOKUP_TTL {
                return Ok(v.clone());
            }
        }
        let dir = Arc::clone(&self.directory);
        let name = user.to_string();
        let v = tokio::task::spawn_blocking(move || dir.try_groups_of(&name))
            .await
            .map_err(|e| format!("group lookup did not finish: {e}"))??;
        lock(&self.groups).insert(user.to_string(), (Instant::now(), v.clone()));
        Ok(v)
    }

    /// The name of a principal: from its SID on Windows, from its uid elsewhere.
    pub(crate) async fn principal_name(&self, uid: u32, sid: Option<&str>) -> Option<String> {
        let Some(sid) = sid else {
            return self.name_of(uid).await;
        };
        let dir = Arc::clone(&self.directory);
        let sid = sid.to_string();
        tokio::task::spawn_blocking(move || dir.name_of_sid(&sid))
            .await
            .ok()
            .flatten()
    }

    /// The name of a peer, which only the daemon's own lookups give.
    pub(crate) async fn peer_name(&self, peer: &PeerCred) -> Option<String> {
        self.principal_name(peer.uid, peer.sid.as_deref()).await
    }

    /// Whether `peer` is this daemon's own identity.
    pub(crate) fn peer_is_own(&self, peer: &PeerCred) -> bool {
        self.is_own(peer.uid, peer.sid.as_deref())
    }

    /// Whether this uid and SID are this daemon's own identity.
    pub(crate) fn is_own(&self, uid: u32, sid: Option<&str>) -> bool {
        same_principal(uid, sid, self.own_uid, self.own_sid.as_deref())
    }

    /// [`Ctx::is_admin`] for a peer. On Windows the uid is a label, so this decides on
    /// the token: `Administrators` where it counts (`peer_facts` removes it from a
    /// low-integrity or restricted token, SYSTEM's included, and a real SYSTEM token holds
    /// it), or an `[admin] groups` group's SID. Any lookup failure denies. Elsewhere it is
    /// [`Ctx::is_admin`].
    pub async fn peer_is_admin(&self, peer: &PeerCred) -> bool {
        if peer.sid.is_none() {
            return self.is_admin(peer.uid).await;
        }
        if self.mode == Mode::Personal {
            return self.peer_is_own(peer);
        }
        saiife_win::sid::token_is_admin(&peer.group_sids)
            || self
                .token_in_any_group(&peer.group_sids, &self.policy().admin_groups)
                .await
    }

    /// Whether a token's groups hold the SID of any of the local groups `names` (W12).
    /// A name that cannot be resolved matches nothing. With the peer's own SID as
    /// `token` and user names as `names`, it says whether one of them is the peer.
    pub(crate) async fn token_in_any_group(&self, token: &[String], names: &[String]) -> bool {
        if names.is_empty() {
            return false;
        }
        let dir = Arc::clone(&self.directory);
        let names = names.to_vec();
        let sids = tokio::task::spawn_blocking(move || {
            names
                .iter()
                .filter_map(|n| dir.sid_of(n))
                .collect::<Vec<_>>()
        })
        .await
        .unwrap_or_default();
        sids.iter().any(|s| token.contains(s))
    }

    /// Who must own `<config dir>/ca` and `connectors/`: root for the
    /// locked daemon, the user for the personal broker. A debug build of
    /// the locked daemon (the test suite) honours
    /// `SAIIFE_TEST_CA_OWNER=<uid>`; a release build has no such seam.
    pub fn trusted_owner(&self) -> u32 {
        trusted_owner_in(self.mode, self.own_uid)
    }

    /// The locked daemon: uid 0, or a member of an `[admin] groups` group;
    /// any lookup failure denies. The personal broker: its own uid only.
    pub async fn is_admin(&self, uid: u32) -> bool {
        if self.mode == Mode::Personal {
            return uid == self.own_uid;
        }
        if uid == 0 {
            return true;
        }
        let admin = self.policy().admin_groups;
        if admin.is_empty() {
            return false;
        }
        let Some(name) = self.name_of(uid).await else {
            return false;
        };
        self.groups_of(&name)
            .await
            .iter()
            .any(|g| admin.iter().any(|a| a == g))
    }

    /// Write the record of notice `n` for `uid`, at most once per uid and
    /// notice per minute, without waiting for it.
    pub fn notice(&self, uid: u32, n: Notice) {
        self.notice_sid(uid, None, n)
    }

    /// [`Ctx::notice`], naming the SID behind the label on Windows.
    pub fn notice_sid(&self, uid: u32, sid: Option<&str>, n: Notice) {
        if !notice_due(&mut lock(&self.notices), uid, n, Instant::now()) {
            return;
        }
        let event = n.event();
        let mut r = self.event(event);
        r.reason = Some(n.reason(uid));
        r.sid = sid.map(str::to_string);
        let writer = self.writer.clone();
        tokio::spawn(async move {
            if let Err(e) = writer.append(r).await {
                eprintln!("saiifed: warning: cannot write {event} record: {e}");
            }
        });
    }
}

/// Why a uid was refused, for its `rate_limited` / `low_disk` record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Notice {
    /// Over the in-flight or per-second request limit.
    Requests,
    /// Over the open-connection cap (per uid or the daemon's total).
    Connections,
    /// The audit volume is below `[audit] min_free_mb`.
    LowDisk,
    /// The HTTP gateway refused a request before the pipeline (no
    /// `connector` record is written for it).
    Gateway(GatewayRefusal),
    /// A peer that is a gateway MCP child (or, in locked mode, any process
    /// of the daemon's own uid) was closed at the accept.
    McpChildPeer(crate::mcp_gateway::PeerSocket),
}

/// Why the HTTP gateway refused a request before the pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GatewayRefusal {
    /// 400 (or 408): a request that cannot be read as a call.
    BadRequest,
    /// 413: a body over 1 MiB.
    TooLarge,
    /// 401: no valid bearer token on the TCP listener.
    Token,
    /// 403: a browser-like request on the TCP listener.
    Origin,
    /// 405: the wrong method for the route.
    Method,
}

/// The uid of a [`Notice`] about a TCP client that showed no valid token.
pub const UNKNOWN_UID: u32 = u32::MAX;

impl Notice {
    /// The record's `event`.
    pub fn event(self) -> &'static str {
        match self {
            Notice::Requests | Notice::Connections => "rate_limited",
            Notice::LowDisk => "low_disk",
            Notice::Gateway(_) => "gateway_refused",
            Notice::McpChildPeer(_) => "mcp_child_peer",
        }
    }

    /// The record's `reason`.
    pub fn reason(self, uid: u32) -> String {
        match self {
            Notice::Requests => {
                format!("uid {uid} is over its request limits (64 in flight, 1000/s)")
            }
            Notice::Connections => format!(
                "uid {uid} is over its connection limits (32 open per uid, or the daemon's total)"
            ),
            Notice::LowDisk => format!("uid {uid}: audit volume below [audit] min_free_mb"),
            Notice::Gateway(r) => {
                let who = if uid == UNKNOWN_UID {
                    "a TCP client without a valid token".to_string()
                } else {
                    format!("uid {uid}")
                };
                let what = match r {
                    GatewayRefusal::BadRequest => "a request that could not be read (400)",
                    GatewayRefusal::TooLarge => "a request body over 1 MiB (413)",
                    GatewayRefusal::Token => "a missing, expired or unknown token (401)",
                    GatewayRefusal::Origin => "a browser-like request (403 origin)",
                    GatewayRefusal::Method => "a method the route does not take (405)",
                };
                format!("the HTTP gateway refused {what} from {who}; at most one record a minute")
            }
            Notice::McpChildPeer(on) => {
                let who = if uid == UNKNOWN_UID {
                    "an unidentified TCP peer".to_string()
                } else {
                    format!("uid {uid}")
                };
                format!(
                    "the {} closed a connection from {who}: a gateway MCP server, a process it started, or (locked mode) another process of the daemon's own uid; at most one record a minute",
                    on.as_str()
                )
            }
        }
    }
}

/// Whether notice `n` for `uid` is due at `now` (none in the last minute);
/// records `now` when it is.
fn notice_due(
    last: &mut HashMap<(u32, Notice), Instant>,
    uid: u32,
    n: Notice,
    now: Instant,
) -> bool {
    if last
        .get(&(uid, n))
        .is_some_and(|at| now.saturating_duration_since(*at) < NOTICE_EVERY)
    {
        return false;
    }
    last.insert((uid, n), now);
    true
}

/// Now, in the record format: UTC, `YYYY-MM-DDTHH:MM:SS.mmmZ`.
pub fn now_ts() -> String {
    const F: &[time::format_description::FormatItem<'static>] = time::macros::format_description!(
        "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:3]Z"
    );
    time::OffsetDateTime::now_utc()
        .format(F)
        .unwrap_or_default()
}

/// [`Ctx::trusted_owner`] before there is a context.
/// Whether two principals are one: by SID when they have them (Windows, where the uid is
/// a label two SIDs can share), by uid when neither has (Linux, macOS). One with a SID and
/// one without are not known to be the same, so they are not.
pub(crate) fn same_principal(
    a_uid: u32,
    a_sid: Option<&str>,
    b_uid: u32,
    b_sid: Option<&str>,
) -> bool {
    match (a_sid, b_sid) {
        (None, None) => a_uid == b_uid,
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

pub(crate) fn trusted_owner_in(mode: Mode, own_uid: u32) -> u32 {
    if mode == Mode::Personal {
        return own_uid;
    }
    #[cfg(debug_assertions)]
    if let Some(uid) = std::env::var("SAIIFE_TEST_CA_OWNER")
        .ok()
        .and_then(|v| v.parse().ok())
    {
        return uid;
    }
    0
}

/// The locked daemon's `hello` answer.
pub fn hello(id: u64) -> Value {
    hello_in(id, MODE)
}

/// The `hello` answer of a daemon whose record `mode` is `mode`.
pub fn hello_in(id: u64, mode: &str) -> Value {
    let mut m = Map::new();
    m.insert("proto".into(), PROTO.into());
    m.insert("daemon".into(), VERSION.into());
    m.insert("mode".into(), mode.into());
    ok(id, m)
}

/// A control connection's caller: its peer credentials, and the peer
/// process's start time read when the connection was accepted (for the
/// re-authentication of a same-user approval; `None` when unknown, which
/// refuses that).
#[derive(Debug, Clone)]
pub struct Conn {
    pub peer: PeerCred,
    pub start_time: Option<u64>,
    /// What this connection's hook steps answered, for `audit.append`.
    pub steps: Arc<Mutex<HookSteps>>,
    /// This connection in the hook table.
    pub id: crate::hooks::ConnId,
    /// Fired when the hook table closes this connection (a hook overrun).
    pub close: Arc<tokio::sync::Notify>,
    /// The descriptors the last `box.fds` passed (plan 37), kept for the
    /// next request; closed by any request not in `FD_OPS`, and with the
    /// connection.
    #[cfg(unix)]
    pub fds: Arc<Mutex<Vec<std::os::fd::OwnedFd>>>,
    /// The descriptors an op's `ok` answer carries (plan 39: `box.land`,
    /// `box.land.fetch`): the connection sends them in one fd byte right
    /// after that answer. Emptied before every request.
    #[cfg(unix)]
    pub out_fds: Arc<Mutex<Vec<std::os::fd::OwnedFd>>>,
}

impl Conn {
    pub fn new(peer: PeerCred, start_time: Option<u64>) -> Conn {
        Conn {
            peer,
            start_time,
            steps: Arc::default(),
            id: crate::server::next_conn_id(),
            close: Arc::default(),
            #[cfg(unix)]
            fds: Arc::default(),
            #[cfg(unix)]
            out_fds: Arc::default(),
        }
    }

    /// The descriptors the last `box.fds` passed, the stash emptied. Dropping
    /// them closes them, outside the stash's lock.
    #[cfg(unix)]
    pub fn take_fds(&self) -> Vec<std::os::fd::OwnedFd> {
        std::mem::take(&mut *lock(&self.fds))
    }

    /// Hand `fds` to the connection, to go right after this op's answer.
    #[cfg(unix)]
    pub fn give_fds(&self, fds: Vec<std::os::fd::OwnedFd>) {
        *lock(&self.out_fds) = fds;
    }

    /// What the last op handed over to go after its answer, emptied.
    #[cfg(unix)]
    pub fn take_out_fds(&self) -> Vec<std::os::fd::OwnedFd> {
        std::mem::take(&mut *lock(&self.out_fds))
    }
}

/// Whether `op` takes the descriptors of the `box.fds` before it.
#[cfg(unix)]
fn takes_fds(op: &str) -> bool {
    #[cfg(test)]
    if op == TEST_FDS_OP {
        return true;
    }
    saiife_ipc::msg::FD_OPS.contains(&op)
}

/// `box.fds {n}` once its descriptors `got` are in (the connection reads
/// them, `crate::server`): kept for the next request when `n` is 1 to
/// `MAX_FDS` and names exactly what came, and nothing is kept yet.
/// Otherwise `bad_request`, with every descriptor closed, kept or new.
#[cfg(unix)]
pub fn box_fds(conn: &Conn, req: &Request, got: Vec<std::os::fd::OwnedFd>) -> Value {
    use saiife_ipc::fdpass::MAX_FDS;
    let held = conn.take_fds();
    if !held.is_empty() {
        return err(
            req.id,
            ErrorCode::BadRequest,
            "box.fds was sent twice: both sets of descriptors are closed",
        );
    }
    let n = req.args.get("n").and_then(Value::as_u64);
    let fits = matches!(n, Some(n) if (1..=MAX_FDS as u64).contains(&n) && n == got.len() as u64);
    if !fits {
        let msg = format!(
            "box.fds needs n, 1 to {MAX_FDS}, naming the descriptors passed ({} came)",
            got.len()
        );
        return err(req.id, ErrorCode::BadRequest, &msg);
    }
    *lock(&conn.fds) = got;
    ok(req.id, Map::new())
}

/// A test-only op that takes the stash and answers what each descriptor
/// reads from its start (`fds_reach_the_next_op`).
#[cfg(all(test, unix))]
pub(crate) const TEST_FDS_OP: &str = "test.fds";

#[cfg(all(test, unix))]
fn test_fds(conn: &Conn, id: u64) -> Value {
    use std::os::unix::fs::FileExt;
    let texts: Vec<Value> = conn
        .take_fds()
        .into_iter()
        .map(|fd| {
            let f = std::fs::File::from(fd);
            let mut buf = vec![0u8; 256];
            let n = f.read_at(&mut buf, 0).unwrap();
            String::from_utf8_lossy(&buf[..n]).into_owned().into()
        })
        .collect();
    let mut m = Map::new();
    m.insert("texts".into(), texts.into());
    ok(id, m)
}

/// The last answers of a connection's `grant.consume` and
/// `approval.create`. A guard record with decision `approved` must name the
/// approval the same connection's last `grant.consume` granted, and one
/// with `ask` the request its last `approval.create` made; each is used up
/// by that record. So a client cannot write an `approved` or `ask` record
/// for a call the daemon never granted or asked about.
#[derive(Debug, Clone, Copy, Default)]
pub struct HookSteps {
    pub granted: Option<u64>,
    pub created: Option<u64>,
}

impl Conn {
    pub(crate) fn steps(&self) -> std::sync::MutexGuard<'_, HookSteps> {
        lock(&self.steps)
    }
}

/// Every op but `hello` (which the connection handles itself), for a
/// caller whose process start time is not known.
pub async fn dispatch(ctx: &Arc<Ctx>, peer: &PeerCred, req: Request) -> Value {
    dispatch_conn(ctx, &Conn::new(peer.clone(), None), req).await
}

/// Every op but `hello`.
pub async fn dispatch_conn(ctx: &Arc<Ctx>, conn: &Conn, req: Request) -> Value {
    let peer = &conn.peer;
    // Passed descriptors are for the very next request, and only for one
    // that takes them: any other closes them.
    #[cfg(unix)]
    if !takes_fds(&req.op) {
        drop(conn.take_fds());
    }
    #[cfg(unix)]
    drop(conn.take_out_fds());
    // Each handler's future is boxed: unboxed, this future holds the largest
    // of them inline, and a debug build copies it into every caller's frame
    // (hundreds of KiB: the cloud_sign tests overflowed a 2 MiB test stack).
    match req.op.as_str() {
        #[cfg(all(test, unix))]
        TEST_FDS_OP => test_fds(conn, req.id),
        // The connection reads `box.fds` itself (`crate::server`), on the
        // control socket of a unix daemon only.
        saiife_ipc::msg::OP_BOX_FDS => err(
            req.id,
            ErrorCode::BadRequest,
            "box.fds is taken by a unix control connection only",
        ),
        OP_APPROVAL_LIST | OP_APPROVAL_SHOW | OP_APPROVAL_DECIDE | OP_APPROVAL_CREATE
        | OP_GRANT_CONSUME => Box::pin(crate::approval_ops::handle(ctx, conn, req)).await,
        // Machine local only: the touch admin ops (enrol, remove, list,
        // test) trust that this peer reached the local socket, the only
        // transport `dispatch_conn` serves today (`Conn` names none). A
        // future link transport (plan 29) must not route these ops here.
        saiife_ipc::msg::OP_TOUCH_BEGIN
        | saiife_ipc::msg::OP_TOUCH_ENROL
        | saiife_ipc::msg::OP_TOUCH_REMOVE
        | saiife_ipc::msg::OP_TOUCH_LIST
        | saiife_ipc::msg::OP_TOUCH_CHECK => {
            Box::pin(crate::touch_ops::handle(ctx, conn, req)).await
        }
        OP_HELLO => hello_in(req.id, ctx.mode.as_str()),
        OP_AUDIT_APPEND => Box::pin(append(ctx, conn, req)).await,
        OP_HOOK_BEGIN => hook_begin(ctx, conn, req),
        OP_HOOK_BIND => hook_bind(ctx, conn, req),
        OP_STATUS => Box::pin(status(ctx, peer, req.id)).await,
        OP_AUDIT_ROTATE_KEY => Box::pin(rotate_key(ctx, peer, req.id)).await,
        saiife_ipc::msg::OP_AUDIT_QUERY => {
            Box::pin(crate::audit_query::handle(ctx, peer, req)).await
        }
        OP_SECRET_LEASE => Box::pin(crate::secret_ops::lease(ctx, peer, req)).await,
        OP_CLOUD_LEASE => Box::pin(crate::cloud_ops::lease(ctx, peer, req)).await,
        OP_SECRET_ADD | OP_SECRET_ROTATE | OP_SECRET_REMOVE | OP_SECRET_LIST => {
            Box::pin(crate::secret_ops::handle(ctx, peer, req)).await
        }
        OP_API_CALL | OP_API_LIST | OP_API_RESULT => {
            Box::pin(crate::api_ops::handle(ctx, peer, req)).await
        }
        OP_API_TOKEN => Box::pin(crate::api_ops::token(ctx, peer, req.id)).await,
        OP_MCP_LIST | OP_MCP_CALL => Box::pin(crate::mcp_ops::handle(ctx, peer, req)).await,
        // Machine local: the control socket only.
        saiife_ipc::msg::OP_MCP_PINS => Box::pin(crate::mcp_pins_ops::handle(ctx, conn, req)).await,
        OP_LOCKDOWN_SET => Box::pin(crate::lockdown::set(ctx, conn, req)).await,
        OP_POLICY_SHOW | OP_POLICY_RELOAD => {
            Box::pin(crate::policy_ops::handle(ctx, peer, req)).await
        }
        // Workspace (plan 29): machine side, control socket only.
        saiife_ipc::msg::OP_WORKSPACE_PAIR_BEGIN
        | saiife_ipc::msg::OP_WORKSPACE_PAIR_STATUS
        | saiife_ipc::msg::OP_WORKSPACE_PAIR_CONFIRM
        | saiife_ipc::msg::OP_WORKSPACE_DEVICES
        | saiife_ipc::msg::OP_WORKSPACE_REVOKE
        | saiife_ipc::msg::OP_WORKSPACE_HUB_RELEASE => {
            Box::pin(crate::workspace_ops::handle(ctx, conn, req)).await
        }
        // Account rules: control socket, machine local only.
        op if saiife_ipc::msg::ACCOUNT_RULES_OPS.contains(&op) => {
            Box::pin(crate::account_rules::ops::handle(ctx, &conn.peer, req)).await
        }
        op if crate::box_ops::OPS.contains(&op) => {
            Box::pin(crate::box_ops::handle(ctx, conn, req)).await
        }
        // Data Shield (plan 47): control socket, machine local only.
        op if crate::blind::OPS.contains(&op) => {
            Box::pin(crate::blind::ops::handle(ctx, conn, req)).await
        }
        other => {
            // An fd op this daemon does not serve: what it was passed goes.
            #[cfg(unix)]
            drop(conn.take_fds());
            err(
                req.id,
                ErrorCode::UnknownOp,
                &format!("unknown op {other:?}"),
            )
        }
    }
}

/// The longest `agent`, `event` or `tool` that `hook.begin` and `hook.bind`
/// take.
const MAX_HOOK_NAME: usize = 64;
/// The longest `tool_use_id` that `hook.bind` takes.
const MAX_TOOL_USE_ID: usize = 256;

/// A string argument of at most `max` bytes: `Ok(None)` when absent or
/// null, `Err` when it is something else or longer.
fn short_str(args: &Map<String, Value>, name: &str, max: usize) -> Result<Option<String>, String> {
    match args.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if s.len() <= max => Ok(Some(s.clone())),
        Some(_) => Err(format!("{name} must be a string of at most {max} bytes")),
    }
}

/// `hook.begin {agent, event}` (plan 20): the hook table follows this
/// connection from here.
fn hook_begin(ctx: &Ctx, conn: &Conn, req: Request) -> Value {
    let bad = |m: &str| err(req.id, ErrorCode::BadRequest, m);
    let agent = match short_str(&req.args, "agent", MAX_HOOK_NAME) {
        Ok(Some(a)) if !a.is_empty() => a,
        Ok(_) => return bad("hook.begin needs an agent"),
        Err(e) => return bad(&e),
    };
    let event = match short_str(&req.args, "event", MAX_HOOK_NAME) {
        Ok(e) => e,
        Err(e) => return bad(&e),
    };
    let close = Some(Arc::clone(&conn.close));
    if !ctx
        .hooks
        .begin_closing(conn.id, &conn.peer, &agent, event.as_deref(), close)
    {
        return bad("hook.begin was already sent on this connection");
    }
    ok(req.id, Map::new())
}

/// `hook.bind` with the fields of a `HookKey` (and an optional `tool`):
/// names the call this connection's verdict is for.
fn hook_bind(ctx: &Ctx, conn: &Conn, req: Request) -> Value {
    let bad = |m: &str| err(req.id, ErrorCode::BadRequest, m);
    let key = match serde_json::from_value::<saiife_ipc::hookkey::HookKey>(Value::Object(
        req.args.clone(),
    )) {
        Ok(k) => k,
        Err(e) => return bad(&format!("hook.bind: {e}")),
    };
    let hex = |s: &str| s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    if key.agent.is_empty() || key.agent.len() > MAX_HOOK_NAME {
        return bad("hook.bind needs an agent of at most 64 bytes");
    }
    if key
        .session
        .as_ref()
        .is_some_and(|s| s.len() > crate::sessions::MAX_SESSION_ID)
        || key
            .tool_use_id
            .as_ref()
            .is_some_and(|s| s.len() > MAX_TOOL_USE_ID)
    {
        return bad("hook.bind: session or tool_use_id is too long");
    }
    if !hex(&key.input_sha256) {
        return bad("hook.bind: input_sha256 must be 64 lowercase hex digits");
    }
    let tool = match short_str(&req.args, "tool", MAX_HOOK_NAME) {
        Ok(t) => t,
        Err(e) => return bad(&e),
    };
    if let Err(why) = ctx.hooks.bind_tool(conn.id, key, tool) {
        return bad(why.message());
    }
    ok(req.id, Map::new())
}

/// The `tool_use_id` and `input_sha256` arguments of `audit.append`, each
/// optional: `None` when one is malformed (not a string, an id over
/// `hook.bind`'s limit, a hash that is not 64 lowercase hex digits).
fn verdict_key_args(args: &Map<String, Value>) -> Option<(Option<String>, Option<String>)> {
    let tool_use_id = short_str(args, "tool_use_id", MAX_TOOL_USE_ID).ok()?;
    let input_sha256 = short_str(args, "input_sha256", 64).ok()?;
    let hex = |s: &str| s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    if input_sha256.as_deref().is_some_and(|h| !hex(h)) {
        return None;
    }
    Some((tool_use_id, input_sha256))
}

/// A client-supplied session id over the cap is not remembered (the
/// record is still accepted).
fn storable_session(s: Option<&str>) -> Option<String> {
    s.filter(|s| s.len() <= crate::sessions::MAX_SESSION_ID)
        .map(str::to_string)
}

async fn append(ctx: &Arc<Ctx>, conn: &Conn, req: Request) -> Value {
    let id = req.id;
    let peer = &conn.peer;
    let forbidden = |m: &str| err(id, ErrorCode::Forbidden, m);
    let Some(raw) = req.args.get("rec").and_then(Value::as_object) else {
        return err(
            id,
            ErrorCode::BadRequest,
            "audit.append takes a record object in rec",
        );
    };
    if !matches!(serde_json::to_vec(raw), Ok(b) if b.len() <= MAX_RECORD_BYTES) {
        return err(
            id,
            ErrorCode::BadRequest,
            &format!("rec is larger than {MAX_RECORD_BYTES} bytes"),
        );
    }
    if raw
        .get("kind")
        .is_some_and(|k| !k.is_null() && k.as_str() != Some("guard"))
    {
        return forbidden("audit.append takes only kind \"guard\"");
    }
    let mut raw = raw.clone();
    // The daemon stamps the time: a client's far-future or backdated `ts`
    // would move later records to another month file or falsify the
    // timeline. The client's value is kept, bounded, as `client_ts`.
    let client_ts = raw.remove("ts").map(|v| match v {
        Value::String(s) => s,
        other => other.to_string(),
    });
    raw.insert("ts".into(), now_ts().into());
    let mut rec = match serde_json::from_value::<Record>(Value::Object(raw)) {
        Ok(r) => r,
        Err(e) => return err(id, ErrorCode::BadRequest, &format!("rec: {e}")),
    };
    if rec.kind() != "guard" {
        return forbidden("audit.append takes only kind \"guard\"");
    }
    // The key the verdict is for: the append's own `tool_use_id` and
    // `input_sha256` arguments (plan 20), never written. A plain hash of
    // the input in the log would let a reader test guesses for short
    // secrets, so one a client put in the record goes too. A malformed
    // argument names no call: the record is written, nothing is settled.
    rec.extra.remove("input_sha256");
    let key_args = verdict_key_args(&req.args);
    if let Some(t) = client_ts {
        rec.extra.insert(
            "client_ts".into(),
            t.chars().take(32).collect::<String>().into(),
        );
    }
    // `approved` and `ask` only as this connection's hook steps answered
    // (each answer is used up here, whatever the record says).
    let approval = rec.extra.get("approval").and_then(Value::as_u64);
    let step = {
        let mut s = conn.steps();
        match rec.decision {
            DecisionKind::Approved => Some(("approved", s.granted.take(), "grant.consume granted")),
            DecisionKind::Ask => Some(("ask", s.created.take(), "approval.create made")),
            _ => None,
        }
    };
    if let Some((decision, last, what)) = step {
        if approval.is_none() || last != approval {
            return err(
                id,
                ErrorCode::BadRequest,
                &format!(
                    "a guard record with decision {decision} must name the approval this connection's last {what}"
                ),
            );
        }
    }
    let min_free = ctx.policy().min_free_mb;
    let gate = match disk::free_mb(&ctx.audit_dir) {
        Ok(mb) => disk::disk_gate(mb, min_free, ctx.peer_is_own(peer)),
        // Fail closed: an unknown free space counts as too little.
        Err(_) => disk::disk_gate(0, min_free, ctx.peer_is_own(peer)),
    };
    if let Err(code) = gate {
        ctx.notice_sid(peer.uid, peer.sid.as_deref(), Notice::LowDisk);
        return err(id, code, "the audit volume is below [audit] min_free_mb");
    }
    rec.v = saiife_audit::record::RECORD_VERSION;
    rec.kind = Some("guard".into());
    rec.mode = Some(ctx.mode.as_str().into());
    rec.uid = Some(peer.uid);
    rec.sid = peer.sid.clone();
    rec.user = ctx.peer_name(peer).await;
    rec.seq = None;
    rec.prev = None;
    rec.host = None;
    rec.extra.insert(
        "peer".into(),
        json!({"pid": peer.pid, "comm": comm(peer.pid)}),
    );
    let session = storable_session(rec.session.as_deref());
    // Decision 8: with lockdown `all` the guard record is still written,
    // but as a deny (`rule = lockdown`), and the hook gets `lockdown`.
    let locked = ctx
        .lockdown
        .get()
        .filter(|l| l.scope == saiife_broker::pipeline::LockScope::All)
        .map(|l| format!("saiife lockdown is on: {}", l.reason));
    if locked.is_some() {
        // Keep the verdict the guard reached: `would_have`. A call the
        // guard denied anyway keeps its decision and reason; the rule
        // becomes `lockdown` (`lockdown = true` marks that).
        rec.extra.insert(
            "would_have".into(),
            json!({"decision": rec.decision, "pack": rec.pack, "rule": rec.rule}),
        );
        if matches!(rec.decision, DecisionKind::Deny | DecisionKind::ErrorDenied) {
            rec.extra.insert("lockdown".into(), true.into());
        } else {
            rec.decision = DecisionKind::Deny;
            rec.reason = locked.clone();
        }
        rec.rule = Some("lockdown".into());
    }
    if rec.decision == DecisionKind::ErrorDenied {
        ctx.note_error_denied(peer.uid);
    }
    let verdict = key_args.map(|(t, h)| crate::hooks::Verdict::of_append(&rec, t, h));
    let written = ctx.writer.append(rec).await;
    // The verdict of a hook connection, once its record is written.
    if let (Ok(_), Some(v)) = (&written, &verdict) {
        ctx.hooks.verdict(conn.id, v);
    }
    match written {
        Ok(_) if locked.is_some() => err(id, ErrorCode::Lockdown, &locked.unwrap_or_default()),
        Ok(seq) => {
            if let Some(sid) = session {
                if let Some(a) = agent_ancestor(ctx.proc.as_ref(), peer.pid) {
                    ctx.sessions.record_as(peer.sid.as_deref(), a, &sid);
                }
            }
            let mut m = Map::new();
            m.insert("seq".into(), seq.into());
            ok(id, m)
        }
        Err(e) => err(id, ErrorCode::Internal, &e),
    }
}

/// How long `status` waits for the user and group lookups that decide
/// whether the peer sees the activity owner's name.
const OWNER_NAME_WAIT: Duration = Duration::from_secs(1);
/// How many of these decisions run at once. One that `status` no longer
/// waits for counts until its lookups ended, so hung ones cannot pile up.
pub(crate) const OWNER_NAME_LOOKUPS: usize = 4;

/// Where the activity ownership stands, as `status` shows it to `peer`:
/// `{state, user?}`, `state` one of `none`, `waiting` (for the hub's answer),
/// `on`, `not_confirmed` and `not_saved` (confirmed, but the owner could not
/// be saved). `user`, the owner's name, only for that user and for admins,
/// and not when the lookups take longer than [`OWNER_NAME_WAIT`] or
/// [`OWNER_NAME_LOOKUPS`] of them run already. Never the claim id.
async fn activity_json(ctx: &Arc<Ctx>, peer: &PeerCred) -> Value {
    use crate::workspace::ActivityStatus;
    let owner = match ctx.workspace.activity_status(ctx.workspace.now()) {
        ActivityStatus::None => return json!({"state": "none"}),
        ActivityStatus::Waiting => return json!({"state": "waiting"}),
        ActivityStatus::NotConfirmed => return json!({"state": "not_confirmed"}),
        ActivityStatus::NotSaved => return json!({"state": "not_saved"}),
        ActivityStatus::On(o) => o,
    };
    let unnamed = json!({"state": "on"});
    // Before the first lookup. A lookup cannot be stopped, so the decision is
    // a task of its own that keeps its place until its lookups ended, also
    // when nobody waits for it any more.
    let Ok(place) = Arc::clone(&ctx.owner_names).try_acquire_owned() else {
        return unnamed;
    };
    let user = owner.user.clone();
    let (ctx, peer) = (Arc::clone(ctx), peer.clone());
    let named = tokio::spawn(async move {
        let _place = place;
        crate::workspace_link::is_activity_owner(&ctx, &peer, &owner).await
            || ctx.peer_is_admin(&peer).await
    });
    match tokio::time::timeout(OWNER_NAME_WAIT, named).await {
        Ok(Ok(true)) => json!({"state": "on", "user": user}),
        _ => unnamed,
    }
}

async fn status(ctx: &Arc<Ctx>, peer: &PeerCred, id: u64) -> Value {
    let activity = activity_json(ctx, peer).await;
    let snap = ctx.writer.snapshot();
    let p = ctx.policy();
    let mut m = Map::new();
    m.insert("mode".into(), ctx.mode.as_str().into());
    m.insert("daemon".into(), VERSION.into());
    // The personal broker's config path: `saiife connect` writes there, even
    // when the CLI's XDG_CONFIG_HOME differs from the broker's (a systemd
    // user unit started with another environment).
    if ctx.mode == Mode::Personal {
        m.insert(
            "config".into(),
            ctx.config_path.to_string_lossy().into_owned().into(),
        );
    }
    m.insert("chain".into(), json!(snap.chain));
    m.insert("head_seq".into(), json!(snap.head.as_ref().map(|h| h.0)));
    m.insert("head".into(), json!(snap.head.as_ref().map(|h| &h.1)));
    m.insert(
        "last_checkpoint_seq".into(),
        json!(snap.last_checkpoint_seq),
    );
    m.insert("policy".into(), json!(p.hash));
    m.insert("policy_ok".into(), p.ok.into());
    m.insert("uptime_s".into(), ctx.started.elapsed().as_secs().into());
    // The loopback TCP listener's address, `null` when there is none.
    let tcp = lock(&ctx.tcp).bound;
    m.insert("gateway_tcp".into(), json!(tcp.map(|a| a.to_string())));
    m.insert(
        "lockdown".into(),
        crate::lockdown::status_json(ctx.lockdown.get().as_ref()),
    );
    // The MCP gateway's servers: `[{name, state, tools, since, last_error}]`.
    m.insert("mcp".into(), ctx.mcp.status());
    // Hooks that ended without a verdict since start (plan 20).
    let (n, last) = ctx.hooks.no_verdict_count();
    m.insert(
        "hooks_no_verdict".into(),
        json!({"since_start": n, "last_ts": last}),
    );
    // The co-signer: `{"addr": "127.0.0.1:7433", "error": null, "asker",
    // "rejudge"}`, or the bind error with `addr: null`; and the calls the
    // hook allowed that its own judgment denied (plan 21).
    {
        let c = lock(&ctx.cosign);
        m.insert("cosign".into(), c.status());
        m.insert("hooks_rejudge_denied".into(), c.rejudge_denied_status());
    }
    // Workspace (plan 29): frames refused before their signature verified
    // (never recorded), and the activity owner.
    m.insert(
        "workspace".into(),
        json!({
            "refused_unsigned": ctx.workspace.refused_unsigned(),
            "activity": activity,
            // Whether a worker that makes activity batches runs now, whatever
            // the config file says.
            "activity_sending": ctx.forwarders.hub_running(),
        }),
    );
    ok(id, m)
}

async fn rotate_key(ctx: &Arc<Ctx>, peer: &PeerCred, id: u64) -> Value {
    if ctx.mode == Mode::Personal {
        // §6.4.4: a key in the user's own home proves nothing.
        return err(
            id,
            ErrorCode::BadRequest,
            "personal broker: the audit chain has no signing key to rotate",
        );
    }
    if !ctx.peer_is_admin(peer).await {
        return err(
            id,
            ErrorCode::Forbidden,
            "audit.rotate_key is for root and [admin] groups",
        );
    }
    match ctx.writer.rotate_key(ctx.key_path.clone()).await {
        Ok((seq, key)) => {
            let mut m = Map::new();
            m.insert("seq".into(), seq.into());
            m.insert("key".into(), key.into());
            ok(id, m)
        }
        Err(e) => err(id, ErrorCode::Internal, &e),
    }
}

/// A context for unit tests: a real chain writer in `dir/audit`, every
/// other part from [`CtxInit::minimal`], with `mode` and `own_uid`. The
/// join handle ends when the context (its writer handle) is dropped.
#[cfg(all(test, unix))]
pub(crate) fn test_ctx(
    dir: &std::path::Path,
    mode: Mode,
    own_uid: u32,
) -> (Arc<Ctx>, std::thread::JoinHandle<()>) {
    let cw = saiife_audit::ChainWriter::open(
        &dir.join("audit"),
        saiife_audit::WriterOptions {
            mode: mode.as_str().into(),
            saiife: VERSION.into(),
            key: None,
        },
    )
    .unwrap();
    let cfg = WriterConfig {
        checkpoint_every: 1000,
        checkpoint_interval: Duration::from_secs(900),
        fsync: saiife_policy::Fsync::Always,
    };
    let (handle, join) = crate::writer::spawn(cw, cfg, None).unwrap();
    let dirs: Arc<dyn Directory + Send + Sync> =
        Arc::new(saiife_policy::FixedDirectory::from_text("", ""));
    let ctx = Ctx::new(CtxInit {
        mode,
        own_uid,
        ..CtxInit::minimal(handle, cfg, dirs, &dir.join("state"))
    });
    (Arc::new(ctx), join)
}

#[cfg(test)]
mod principal_tests {
    use super::*;

    const A: &str = "S-1-5-21-1-2-3-1001";
    const B: &str = "S-1-5-21-1-2-3-1002";

    #[test]
    fn unix_principals_are_their_uids() {
        assert!(same_principal(1000, None, 1000, None));
        assert!(!same_principal(1000, None, 1001, None));
    }

    /// All elevated admins share uid 0, and any two SIDs may share a label.
    #[test]
    fn windows_principals_are_their_sids() {
        assert!(!same_principal(0, Some(A), 0, Some(B)));
        assert!(!same_principal(7, Some(A), 7, Some(B)));
        assert!(same_principal(0, Some(A), 7, Some(A)));
    }

    #[test]
    fn a_sid_and_no_sid_are_not_the_same() {
        assert!(!same_principal(7, Some(A), 7, None));
        assert!(!same_principal(7, None, 7, Some(A)));
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn req(op: &str) -> Request {
        Request {
            id: 3,
            op: op.into(),
            args: Map::new(),
        }
    }

    fn peer(uid: u32) -> PeerCred {
        PeerCred {
            uid,
            gid: uid,
            pid: std::process::id(),
            sid: None,
            group_sids: Vec::new(),
        }
    }

    #[tokio::test]
    async fn ctx_init_minimal_builds() {
        let t = tempfile::tempdir().unwrap();
        let (ctx, _join) = test_ctx(t.path(), Mode::Locked, 7);
        assert_eq!(ctx.own_uid, 7);
        assert_eq!(ctx.mode, Mode::Locked);
        assert_eq!(ctx.trusted_owner(), trusted_owner_in(Mode::Locked, 7));
        assert!(!ctx.policy().ok);
        assert_eq!(ctx.key_path, t.path().join("state/keys/audit.ed25519"));
        let a = dispatch(&ctx, &peer(7), req(OP_STATUS)).await;
        assert_eq!(a["ok"], true, "{a}");
        assert_eq!(a["mode"], "locked", "{a}");
        assert_eq!(a["policy_ok"], false, "{a}");
        let h = dispatch(&ctx, &peer(7), req(OP_HELLO)).await;
        assert_eq!(h["mode"], "locked", "{h}");
    }

    #[tokio::test]
    async fn personal_ctx_answers_personal_and_admits_own_uid_only() {
        let t = tempfile::tempdir().unwrap();
        let (ctx, _join) = test_ctx(t.path(), Mode::Personal, 4242);
        assert_eq!(ctx.trusted_owner(), 4242);
        assert!(ctx.is_admin(4242).await);
        assert!(!ctx.is_admin(0).await);
        assert!(!ctx.is_admin(4243).await);
        assert!(crate::approval_ops::is_approver(&ctx, &peer(4242)).await);
        assert!(!crate::approval_ops::is_approver(&ctx, &peer(0)).await);
        let a = dispatch(&ctx, &peer(4242), req(OP_STATUS)).await;
        assert_eq!(a["mode"], "personal", "{a}");
        assert_eq!(hello_in(1, ctx.mode.as_str())["mode"], "personal");
        assert_eq!(ctx.record("daemon", "x").mode.as_deref(), Some("personal"));
        // No signing key to rotate.
        let r = dispatch(&ctx, &peer(4242), req(OP_AUDIT_ROTATE_KEY)).await;
        assert_eq!(r["ok"], false, "{r}");
    }

    #[test]
    fn mode_names_and_policy_modes() {
        assert_eq!(Mode::Locked.as_str(), "locked");
        assert_eq!(Mode::Personal.as_str(), "personal");
        assert_eq!(Mode::Locked.policy_mode(), PolicyMode::Locked);
        assert_eq!(Mode::Personal.policy_mode(), PolicyMode::Developer);
        assert_eq!(hello(1)["mode"], MODE);
    }

    #[tokio::test]
    async fn stop_waits_for_calls_in_flight() {
        let f = Arc::new(InFlight::default());
        assert!(f.wait_idle(Duration::from_millis(10)).await);
        let f2 = Arc::clone(&f);
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let call = tokio::spawn(async move {
            let _busy = f2.enter();
            let _ = rx.await;
        });
        tokio::task::yield_now().await;
        assert_eq!(f.count(), 1);
        // Bounded: still busy after the limit.
        assert!(!f.wait_idle(Duration::from_millis(50)).await);
        // Woken as soon as the last call ends.
        let waiter = {
            let f = Arc::clone(&f);
            tokio::spawn(async move { f.wait_idle(Duration::from_secs(10)).await })
        };
        tokio::task::yield_now().await;
        tx.send(()).unwrap();
        call.await.unwrap();
        assert!(waiter.await.unwrap());
        assert_eq!(f.count(), 0);
    }

    #[test]
    fn overlong_session_id_is_not_stored() {
        assert_eq!(storable_session(Some("abc")).as_deref(), Some("abc"));
        assert_eq!(storable_session(None), None);
        let long = "x".repeat(crate::sessions::MAX_SESSION_ID + 1);
        assert_eq!(storable_session(Some(&long)), None);
    }

    #[test]
    fn notices_at_most_once_per_uid_and_kind_per_minute() {
        let mut m = HashMap::new();
        let t0 = Instant::now();
        assert!(notice_due(&mut m, 1000, Notice::Requests, t0));
        assert!(!notice_due(
            &mut m,
            1000,
            Notice::Requests,
            t0 + Duration::from_secs(59)
        ));
        // Another uid, or another kind, has its own minute.
        assert!(notice_due(&mut m, 1001, Notice::Requests, t0));
        assert!(notice_due(&mut m, 1000, Notice::LowDisk, t0));
        assert!(notice_due(
            &mut m,
            1000,
            Notice::Requests,
            t0 + Duration::from_secs(60)
        ));
        assert!(!notice_due(
            &mut m,
            1000,
            Notice::Requests,
            t0 + Duration::from_secs(61)
        ));
    }

    #[test]
    fn notice_reasons_are_exact() {
        assert_eq!(
            Notice::Requests.reason(1000),
            "uid 1000 is over its request limits (64 in flight, 1000/s)"
        );
        assert_eq!(
            Notice::Connections.reason(1000),
            "uid 1000 is over its connection limits (32 open per uid, or the daemon's total)"
        );
        assert_eq!(
            Notice::LowDisk.reason(1000),
            "uid 1000: audit volume below [audit] min_free_mb"
        );
        assert_eq!(Notice::Requests.event(), "rate_limited");
        assert_eq!(Notice::Connections.event(), "rate_limited");
        assert_eq!(Notice::LowDisk.event(), "low_disk");
    }

    #[test]
    fn connection_and_request_notices_dedupe_separately() {
        let mut m = HashMap::new();
        let t0 = Instant::now();
        assert!(notice_due(&mut m, 1000, Notice::Connections, t0));
        let t1 = t0 + Duration::from_secs(1);
        assert!(notice_due(&mut m, 1000, Notice::Requests, t1));
        assert!(!notice_due(&mut m, 1000, Notice::Connections, t1));
        assert!(!notice_due(&mut m, 1000, Notice::Requests, t1));
    }
}
