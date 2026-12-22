//! Loading `config.toml` plus `policy.d/*.toml` (spec §8.1 "Merging").

use crate::capability::validate_pattern;
use crate::effective::PackInfo;
use crate::mcp::McpServerCfg;
use crate::service::{
    is_interpreter, valid_external_id, valid_role_arn, CloudMode, SecretCfg, ServiceCfg,
    AUTH_KINDS, AZURE_AUTHORITIES,
};
use crate::system::{
    AccountApplied, Example, Fail, Loosen, McpCfg, Scope, SystemConfig, NO_APPROVERS_WARNING,
    RESERVED_SERVICES,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};

/// The merged system config, the files it came from (path, sha256 hex, in
/// read order) and load warnings.
#[derive(Debug, Clone)]
pub struct LoadedPolicy {
    pub config: SystemConfig,
    pub files: Vec<(String, String)>,
    pub warnings: Vec<String>,
}

/// Why a policy file was refused. Its text (`Display`) is safe for an agent
/// and the audit log: the file and the place, in fixed words, and nothing a
/// file holds, where a secret may have landed. [`PolicyError::for_person`]
/// has the rest.
#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    #[error("{}: {source}", path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("{}: {place}", path.display())]
    Parse {
        path: PathBuf,
        detail: String,
        place: String,
    },
    #[error("{}: {}", path.display(), safe_detail(detail))]
    Invalid { path: PathBuf, detail: String },
    #[error("{}: {key} is reserved for v3", path.display())]
    Reserved { path: PathBuf, key: String },
    #[error("a service is defined in {first} and again in {second}")]
    DuplicateService {
        name: String,
        first: String,
        second: String,
    },
    #[error("a run_allow entry runs arbitrary code (interpreters and shells are refused)")]
    RunAllowInterpreter { secret: String, entry: PathBuf },
    #[error("user {user} matches more than one scope")]
    ScopeConflict { user: String, scopes: Vec<String> },
    #[error("environment {env}: {detail}")]
    Environment {
        env: String,
        detail: String,
        /// The service of the config that it is about.
        service: Option<String>,
    },
    #[error("uid collision between two user names; rename one or tell the saiife maintainers")]
    UidCollision { a: String, b: String },
}

impl PolicyError {
    pub(crate) fn toml(path: &Path, text: &str, e: &toml::de::Error) -> Self {
        Self::Parse {
            path: path.to_path_buf(),
            detail: e.to_string(),
            place: toml_place(text, e),
        }
    }

    pub(crate) fn not_utf8(path: &Path) -> Self {
        Self::Parse {
            path: path.to_path_buf(),
            detail: "not valid UTF-8".to_string(),
            place: "not valid UTF-8".to_string(),
        }
    }

    /// The whole error, which may quote the file: only for a command that a
    /// person runs and for the daemon's own log, never for a hook's answer or
    /// a record.
    pub fn for_person(&self) -> String {
        match self {
            Self::Parse { path, detail, .. } | Self::Invalid { path, detail } => {
                format!("{}: {detail}", path.display())
            }
            Self::DuplicateService {
                name,
                first,
                second,
            } => format!("service {name} is defined in {first} and again in {second}"),
            Self::RunAllowInterpreter { secret, entry } => format!(
                "secret {secret}: run_allow entry {} runs arbitrary code (interpreters and shells are refused)",
                entry.display()
            ),
            Self::ScopeConflict { user, scopes } => format!(
                "user {user} matches more than one scope: {}",
                scopes.join(", ")
            ),
            Self::UidCollision { a, b } => format!(
                "uid collision between {a} and {b}; rename one or tell the saiife maintainers"
            ),
            Self::Environment {
                service: Some(name),
                ..
            } => format!("{self} (service {name})"),
            Self::Io { .. } | Self::Reserved { .. } | Self::Environment { .. } => self.to_string(),
        }
    }
}

const NOT_REGULAR: &str = "not a regular file (symlinks are not followed)";
const TOO_BIG: &str = "larger than 1 MiB";
const CHANGED: &str = "it was removed or replaced while it was read";
const LINKED_DIR: &str = "is a symlink (symlinks are not followed)";
const NOT_DIR: &str = "not a directory";

/// `detail` when it is about the file itself; else it may quote what the file
/// holds, and fixed words take its place.
fn safe_detail(detail: &str) -> &str {
    if [NOT_REGULAR, TOO_BIG, CHANGED, LINKED_DIR, NOT_DIR].contains(&detail) {
        detail
    } else {
        "it holds something that is not valid; `saiife policy check` says what"
    }
}

/// An error about what a file holds, with the same two forms as
/// [`PolicyError`]: `Display` is safe for an agent and the audit log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileError {
    safe: String,
    whole: String,
}

impl FileError {
    fn new(safe: impl Into<String>, whole: impl Into<String>) -> Self {
        Self {
            safe: safe.into(),
            whole: whole.into(),
        }
    }

    /// See [`PolicyError::for_person`].
    pub fn for_person(&self) -> &str {
        &self.whole
    }
}

/// `text` holds nothing from the file.
impl From<String> for FileError {
    fn from(text: String) -> Self {
        Self::new(text.clone(), text)
    }
}

impl From<&str> for FileError {
    fn from(text: &str) -> Self {
        Self::new(text, text)
    }
}

impl std::fmt::Display for FileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.safe)
    }
}

/// Where `text` stops being what saiife reads, in fixed words. The parser's
/// own message can quote the line, a key or a value.
pub(crate) fn toml_place(text: &str, e: &toml::de::Error) -> String {
    let what = "not valid TOML, or a setting saiife does not know or cannot read";
    let Some(before) = e.span().and_then(|s| text.get(..s.start)) else {
        return what.to_string();
    };
    let line = 1 + before.matches('\n').count();
    let column = 1 + before.chars().rev().take_while(|c| *c != '\n').count();
    format!("line {line}, column {column}: {what}")
}

/// Largest config file or drop-in read (1 MiB).
pub const MAX_FILE_BYTES: u64 = 1024 * 1024;

/// Keys only `config.toml` may set; a drop-in setting one is `Invalid`.
const CONFIG_ONLY: &[&str] = &[
    "version",
    "locked",
    "daemon",
    "admin",
    "audit",
    "approval",
    "notify",
    "gateway",
    "doctor",
    "environments",
    "workspace",
    "account_rules",
];
const CONFIG_ONLY_GUARD: &[&str] = &["budget_ms", "fail"];

/// What a drop-in may hold: `[guard] packs/ask`, `[guard.mcp] allow_servers`,
/// `[services.*]`, `[[scope]]` and `[[example]]`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DropIn {
    #[serde(default)]
    guard: DropGuard,
    #[serde(default)]
    services: BTreeMap<String, ServiceCfg>,
    #[serde(default)]
    mcp: BTreeMap<String, McpServerCfg>,
    #[serde(default)]
    secrets: BTreeMap<String, SecretCfg>,
    #[serde(default)]
    scope: Vec<Scope>,
    #[serde(default)]
    example: Vec<Example>,
    #[serde(default)]
    blind: crate::blind::BlindCfg,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct DropGuard {
    packs: Vec<String>,
    ask: Vec<String>,
    mcp: McpCfg,
}

/// The account rules dir, next to `config.toml`.
pub const ACCOUNT_RULES_DIR: &str = "account-rules";
/// The applied account rules in [`ACCOUNT_RULES_DIR`].
pub const CURRENT_FILE: &str = "current.json";

/// Where the account rule layer comes from.
#[derive(Debug, Clone, Copy)]
pub enum AccountSrc<'a> {
    /// `<config dir>/account-rules/current.json` when `[account_rules]` is
    /// set; nothing otherwise.
    Disk,
    /// This canonical bundle at this seq instead of the file (a bundle about
    /// to be applied); an error without `[account_rules]`.
    Given { seq: u64, bundle: &'a [u8] },
    /// No account layer (the local config alone).
    Off,
}

/// Reads `config_file`, then `<its dir>/policy.d/*.toml` in name order.
/// Only regular files are read (symlinks are refused), each at most 1 MiB.
pub fn load_system(config_file: &Path) -> Result<LoadedPolicy, PolicyError> {
    let dropins = config_file
        .parent()
        .unwrap_or_else(|| Path::new(""))
        .join("policy.d");
    load_system_with(config_file, &dropins)
}

/// [`load_system`] with the drop-ins from `dropin_dir` instead of the
/// config's own `policy.d`: a config checked before it is copied into
/// place meets the drop-ins it will be loaded with.
pub fn load_system_with(
    config_file: &Path,
    dropin_dir: &Path,
) -> Result<LoadedPolicy, PolicyError> {
    load_system_full(config_file, dropin_dir, AccountSrc::Disk)
}

/// [`load_system_with`] with the account rule layer from `account`. The
/// layer is merged after the local user packs and before the checks
/// ([`crate::account::merge_account`]).
pub fn load_system_full(
    config_file: &Path,
    dropin_dir: &Path,
    account: AccountSrc,
) -> Result<LoadedPolicy, PolicyError> {
    let mut files = Vec::new();
    let mut warnings = Vec::new();

    let text = read_policy_file(config_file, &mut files)?;
    let table = parse_table(config_file, &text)?;
    check_reserved(config_file, &table)?;
    Fail::read(&table).map_err(|why| invalid(config_file, why))?;
    let mut cfg: SystemConfig =
        toml::from_str(&text).map_err(|e| PolicyError::toml(config_file, &text, &e))?;
    if cfg.version != 2 {
        return Err(invalid(
            config_file,
            format!("version must be 2, found {}", cfg.version),
        ));
    }
    if let Some(ar) = &mut cfg.account_rules {
        ar.validate().map_err(|why| invalid(config_file, why))?;
        let loosen_set = table
            .get("account_rules")
            .and_then(toml::Value::as_table)
            .is_some_and(|t| t.contains_key("loosen"));
        if !loosen_set && cfg.locked {
            ar.loosen = Loosen::Local;
        }
    }

    let config_name = config_file.display().to_string();
    let mut service_origin: BTreeMap<String, String> = cfg
        .services
        .keys()
        .map(|k| (k.clone(), config_name.clone()))
        .collect();
    let mut mcp_origin: BTreeMap<String, String> = cfg
        .mcp
        .keys()
        .map(|k| (k.clone(), config_name.clone()))
        .collect();
    let mut secret_origin: BTreeMap<String, String> = cfg
        .secrets
        .keys()
        .map(|k| (k.clone(), config_name.clone()))
        .collect();
    let mut scope_origin: BTreeMap<String, String> = BTreeMap::new();
    for s in &cfg.scope {
        if let Some(first) = scope_origin.insert(s.name.clone(), config_name.clone()) {
            return Err(dup_scope(config_file, &s.name, &first));
        }
    }

    let mut blind_dataset_origin: BTreeMap<String, String> = BTreeMap::new();
    for ds in &cfg.blind.dataset {
        // A duplicate inside config.toml is caught by `BlindCfg::validate`.
        blind_dataset_origin
            .entry(ds.name.clone())
            .or_insert_with(|| config_name.clone());
    }
    let mut blind_key_origin: BTreeMap<&'static str, String> = BTreeMap::new();
    for (key, set) in blind_singletons(&cfg.blind) {
        if set {
            blind_key_origin.insert(key, config_name.clone());
        }
    }

    for path in dropin_paths(dropin_dir)? {
        let text = read_policy_file(&path, &mut files)?;
        let table = parse_table(&path, &text)?;
        check_reserved(&path, &table)?;
        check_dropin_keys(&path, &table)?;
        let d: DropIn = toml::from_str(&text).map_err(|e| PolicyError::toml(&path, &text, &e))?;
        let name = path.display().to_string();

        cfg.guard.packs.extend(d.guard.packs);
        cfg.guard.ask.extend(d.guard.ask);
        cfg.guard
            .mcp
            .allow_servers
            .extend(d.guard.mcp.allow_servers);
        for (svc, t) in d.services {
            if let Some(first) = service_origin.get(&svc) {
                return Err(PolicyError::DuplicateService {
                    name: svc,
                    first: first.clone(),
                    second: name,
                });
            }
            service_origin.insert(svc.clone(), name.clone());
            cfg.services.insert(svc, t);
        }
        for (srv, c) in d.mcp {
            if let Some(first) = mcp_origin.get(&srv) {
                return Err(PolicyError::DuplicateService {
                    name: format!("mcp:{srv}"),
                    first: first.clone(),
                    second: name,
                });
            }
            mcp_origin.insert(srv.clone(), name.clone());
            cfg.mcp.insert(srv, c);
        }
        for (sec, c) in d.secrets {
            if let Some(first) = secret_origin.get(&sec) {
                return Err(invalid(
                    &path,
                    format!("secret {sec:?} is already defined in {first}"),
                ));
            }
            secret_origin.insert(sec.clone(), name.clone());
            cfg.secrets.insert(sec, c);
        }
        for s in d.scope {
            if let Some(first) = scope_origin.get(&s.name) {
                return Err(dup_scope(&path, &s.name, first));
            }
            scope_origin.insert(s.name.clone(), name.clone());
            cfg.scope.push(s);
        }
        cfg.example.extend(d.example);

        let mut b = d.blind;
        for ds in b.dataset.drain(..) {
            if let Some(first) = blind_dataset_origin.get(&ds.name) {
                return Err(invalid(
                    &path,
                    format!("blind dataset {:?} is already defined in {first}", ds.name),
                ));
            }
            blind_dataset_origin.insert(ds.name.clone(), name.clone());
            cfg.blind.dataset.push(ds);
        }
        for (key, set) in blind_singletons(&b) {
            if !set {
                continue;
            }
            if let Some(first) = blind_key_origin.get(key) {
                return Err(invalid(
                    &path,
                    format!("blind.{key} is already set in {first}"),
                ));
            }
            blind_key_origin.insert(key, name.clone());
        }
        cfg.blind.k = cfg.blind.k.or(b.k);
        cfg.blind.list_cap = cfg.blind.list_cap.or(b.list_cap);
        cfg.blind.session_minutes = cfg.blind.session_minutes.or(b.session_minutes);
        cfg.blind.outbox_days = cfg.blind.outbox_days.or(b.outbox_days);
        cfg.blind.ner = cfg.blind.ner.take().or(b.ner);
        cfg.blind.cloud = cfg.blind.cloud.take().or(b.cloud);
        cfg.blind.calc = cfg.blind.calc.take().or(b.calc);
    }

    // User packs (plan 32): read below policy.d/packs, their `ask` rules
    // merged into `[guard] ask` before the shape check and the warning.
    cfg.user_packs = crate::userpacks::read_user_packs(
        &dropin_dir.join(crate::userpacks::USER_PACKS_DIR),
        &mut files,
    )?;
    for u in &cfg.user_packs {
        for r in &u.ask {
            let entry = format!("{}/{r}", u.id);
            if !cfg.guard.ask.contains(&entry) {
                cfg.guard.ask.push(entry);
            }
        }
    }

    // The account layer: after the local user packs, so
    // its ask entries see them, before every check below.
    let account_dir = config_file
        .parent()
        .unwrap_or_else(|| Path::new(""))
        .join(ACCOUNT_RULES_DIR);
    let chain = cfg.account_rules.as_ref().map(|a| a.chain.clone());
    let layer = match (chain, account) {
        (_, AccountSrc::Off) | (None, AccountSrc::Disk) => None,
        (None, AccountSrc::Given { .. }) => {
            return Err(invalid(
                config_file,
                "an account rule layer was given but [account_rules] is not set",
            ))
        }
        (Some(chain), AccountSrc::Given { seq, bundle }) => Some((chain, seq, bundle.to_vec())),
        (Some(chain), AccountSrc::Disk) => {
            check_config_dir(config_file, &account_dir)?;
            match read_current(&account_dir, &chain)? {
                None => None,
                Some((seq, bundle)) => {
                    let text = current_text(&chain, seq, &bundle);
                    files.push((
                        account_dir.join(CURRENT_FILE).display().to_string(),
                        hex(&Sha256::digest(&text)),
                    ));
                    Some((chain, seq, bundle))
                }
            }
        }
    };
    if let Some((chain, seq, bundle)) = layer {
        let path = account_dir.join(CURRENT_FILE);
        let b =
            crate::account::parse_canonical(&bundle).map_err(|e| invalid(&path, e.to_string()))?;
        let merged = crate::account::merge_account(&mut cfg, &b).map_err(|e| invalid(&path, e))?;
        warnings.extend(merged.warnings);
        cfg.account = Some(AccountApplied {
            chain,
            seq,
            sha256: crate::account::bundle_sha256(&bundle),
            ask: merged.account_ask,
        });
    }

    validate_services(config_file, &cfg, &service_origin)?;
    validate_environments(config_file, &cfg, &service_origin)?;
    validate_mcp(config_file, &cfg, &mcp_origin)?;
    cfg.gateway
        .tcp_addr()
        .map_err(|why| invalid(config_file, why))?;
    cfg.workspace
        .validate()
        .map_err(|why| invalid(config_file, why))?;
    cfg.notify
        .validate()
        .map_err(|why| invalid(config_file, why))?;
    cfg.audit
        .validate()
        .map_err(|why| invalid(config_file, why))?;
    cfg.blind
        .validate()
        .map_err(|why| invalid(config_file, why))?;
    for (name, sec) in &cfg.secrets {
        match run_allow_problem(&sec.run_allow) {
            None => {}
            Some((RunAllowBad::Interpreter, entry)) => {
                return Err(PolicyError::RunAllowInterpreter {
                    secret: name.clone(),
                    entry: entry.clone(),
                })
            }
            Some((bad, entry)) => {
                return Err(invalid(
                    config_file,
                    format!("secret {name}: {}", bad.describe(entry)),
                ))
            }
        }
    }

    cfg.approval
        .check_approvers()
        .map_err(|why| invalid(config_file, why))?;
    // The shape here; that each names a rule of an active pack needs the
    // pack catalog ([`check_guard_ask`], run by the daemon).
    if let Some(e) = cfg.guard.ask.iter().find(|e| split_ask(e).is_none()) {
        return Err(invalid(
            config_file,
            format!("[guard] ask entry {e:?} is not <pack>/<rule>"),
        ));
    }
    // `cfg.guard.ask` is the merged value here (config.toml plus every
    // drop-in), so an `ask` rule from policy.d/ triggers the warning too.
    // Without any `ask` rule nothing can need approval, so no warning.
    if cfg.approval.approvers.is_empty() && !cfg.guard.ask.is_empty() {
        warnings.push(format!("{config_name}: {NO_APPROVERS_WARNING}"));
    }

    if cfg.locked && cfg.guard.fail == Fail::Open {
        cfg.guard.fail = Fail::Closed;
        warnings.push(format!(
            "{config_name}: guard.fail = \"open\" ignored: locked = true forces \"closed\""
        ));
    }

    Ok(LoadedPolicy {
        config: cfg,
        files,
        warnings,
    })
}

/// The single-valued `[blind]` keys and whether `b` sets each.
fn blind_singletons(b: &crate::blind::BlindCfg) -> [(&'static str, bool); 7] {
    [
        ("k", b.k.is_some()),
        ("list_cap", b.list_cap.is_some()),
        ("session_minutes", b.session_minutes.is_some()),
        ("outbox_days", b.outbox_days.is_some()),
        ("ner", b.ner.is_some()),
        ("cloud", b.cloud.is_some()),
        ("calc", b.calc.is_some()),
    ]
}

/// The `<pack>/<rule>` of a `[guard] ask` entry (`core.git/force-push`).
pub fn split_ask(entry: &str) -> Option<(&str, &str)> {
    let (pack, rule) = entry.split_once('/')?;
    (!pack.is_empty() && !rule.is_empty() && !rule.contains('/')).then_some((pack, rule))
}

/// Every `[guard] packs` id names a pack: a built-in of `catalog` or a user
/// or account pack of `cfg`. A typo would guard less than the file says, so
/// `Err` (naming the id for a person only): the policy is invalid.
pub fn check_guard_packs(cfg: &SystemConfig, catalog: &[PackInfo]) -> Result<(), FileError> {
    let unknown: Vec<&str> = cfg
        .guard
        .packs
        .iter()
        .filter(|id| {
            !catalog.iter().any(|p| &p.id == *id) && !cfg.user_packs.iter().any(|u| &u.id == *id)
        })
        .map(String::as_str)
        .collect();
    match unknown.first() {
        None => Ok(()),
        Some(id) => Err(FileError::new(
            "[guard] packs names a pack that saiife does not know (`saiife packs` lists them)",
            format!("[guard] packs: unknown pack {id:?} (`saiife packs` lists them)"),
        )),
    }
}

/// Every `[guard] ask` entry names a `[[deny]]` rule id ([`PackInfo`]
/// `rules`) of a pack active under `cfg` (a default-on pack, `core.lock`
/// when locked, or one in `[guard] packs`; project packs never count).
/// Entries in `cfg.account.ask` (from the account layer) are skipped.
/// `Err` names the first entry that does not: the policy is invalid.
pub fn check_guard_ask(cfg: &SystemConfig, catalog: &[PackInfo]) -> Result<(), FileError> {
    if cfg.guard.ask.is_empty() {
        return Ok(());
    }
    let (active, _) = crate::effective::active_packs(cfg, catalog, None);
    // Account-origin entries never fail the policy: the daemon's
    // compile check refuses them when the bundle is applied.
    let account_ask = cfg.account.as_ref().map_or(&[][..], |a| a.ask.as_slice());
    for e in cfg.guard.ask.iter().filter(|e| !account_ask.contains(e)) {
        let Some((pack, rule)) = split_ask(e) else {
            return Err(FileError::new(
                "a [guard] ask entry is not <pack>/<rule>",
                format!("[guard] ask entry {e:?} is not <pack>/<rule>"),
            ));
        };
        match active.iter().find(|p| p.id == pack) {
            None => {
                return Err(FileError::new(
                    "a [guard] ask entry names a pack that is not active",
                    format!("[guard] ask entry {e:?}: pack {pack} is not active"),
                ))
            }
            Some(p) if !p.rules.iter().any(|r| r == rule) => {
                return Err(FileError::new(
                    format!("a [guard] ask entry names a rule that pack {pack} does not have"),
                    format!("[guard] ask entry {e:?}: pack {pack} has no rule {rule}"),
                ))
            }
            Some(_) => {}
        }
    }
    Ok(())
}

/// Checks the typed services after the merge; errors name the file that
/// defined the service.
fn validate_services(
    config_file: &Path,
    cfg: &SystemConfig,
    origin: &BTreeMap<String, String>,
) -> Result<(), PolicyError> {
    for (name, svc) in &cfg.services {
        let file = origin
            .get(name)
            .map(PathBuf::from)
            .unwrap_or_else(|| config_file.to_path_buf());
        if RESERVED_SERVICES.contains(&name.as_str()) {
            return Err(invalid(
                &file,
                format!(
                    "service name {name:?} is reserved ({})",
                    RESERVED_SERVICES.join(", ")
                ),
            ));
        }
        let patterns = svc
            .allow
            .iter()
            .chain(&svc.ask)
            .chain(&svc.deny)
            .chain(&svc.deploy)
            .chain(svc.rule.iter().map(|r| &r.capability));
        for pat in patterns {
            if let Err(why) = validate_pattern(pat) {
                return Err(invalid(
                    &file,
                    format!("service {name}: capability pattern {pat:?}: {why}"),
                ));
            }
        }
        if let Some(a) = &svc.auth {
            if !AUTH_KINDS.contains(&a.kind.as_str()) {
                return Err(invalid(
                    &file,
                    format!(
                        "service {name}: auth kind {:?} is not one of {}",
                        a.kind,
                        AUTH_KINDS.join(", ")
                    ),
                ));
            }
        }
        validate_cloud(&file, name, svc)?;
    }
    Ok(())
}

/// `mode` and `[services.<name>.cloud]` (plan 15). The checks that need the
/// manifest are the daemon's.
/// What is wrong with a `run_allow` entry.
enum RunAllowBad {
    /// Not absolute. `windows`: the Windows wording (W19).
    Relative {
        windows: bool,
    },
    NoName,
    Interpreter,
    /// Windows: a drive path that is no plain `X:\...\name.exe`.
    NotWindowsExe,
    /// Windows: `\\srv\share\...`, or any other path that names no local drive.
    Unc,
    /// macOS: the entry starts with `/etc`, `/var` or `/tmp`, root-owned
    /// symlinks into `/private` there (plan 13 decision 10). The daemon
    /// matches the command's canonical path, so such an entry never
    /// matches, and a link never grants its target.
    ThroughSystemLink {
        link: &'static str,
    },
}

impl RunAllowBad {
    fn describe(&self, entry: &Path) -> String {
        let e = entry.display();
        match self {
            Self::Relative { windows: false } => {
                format!("run_allow entry {e} must be an absolute path")
            }
            Self::Relative { windows: true } | Self::NotWindowsExe | Self::Unc => {
                format!("run_allow entry {e} must be an absolute path to an .exe on a local drive")
            }
            Self::NoName => format!("run_allow entry {e} names no program (no file name)"),
            Self::Interpreter => format!("run_allow entry {e} is an interpreter or shell"),
            Self::ThroughSystemLink { link } => {
                // `/private/<link>` and whatever followed the link.
                let mut hint = Path::new("/private").join(&link[1..]);
                let rest: PathBuf = entry.components().skip(2).collect();
                if !rest.as_os_str().is_empty() {
                    hint.push(rest);
                }
                format!(
                    "run_allow entry {e} goes through the {link} symlink on macOS; write {} instead",
                    hint.display()
                )
            }
        }
    }
}

/// The macOS system symlink (`/etc`, `/var`, `/tmp`) that `p`'s first
/// component is, if any. Any case: the usual macOS file system ignores it
/// (`/VAR` is the link too).
fn system_link_of(p: &Path) -> Option<&'static str> {
    use std::path::Component;
    let mut parts = p.components();
    if parts.next() != Some(Component::RootDir) {
        return None;
    }
    match parts.next()? {
        Component::Normal(n) => ["/etc", "/var", "/tmp"].into_iter().find(|l| {
            n.as_encoded_bytes()
                .eq_ignore_ascii_case(&l.as_bytes()[1..])
        }),
        _ => None,
    }
}

/// The first bad `run_allow` entry, shared by `[secrets]` and
/// `[services.*.cloud]`: not absolute, no file name (`/`, `/usr/bin/..`),
/// or an interpreter; on macOS also one through a system symlink.
fn run_allow_problem(list: &[PathBuf]) -> Option<(RunAllowBad, &PathBuf)> {
    if cfg!(windows) {
        return windows_run_allow_problem(list);
    }
    run_allow_problem_for(list, cfg!(target_os = "macos"))
}

/// What is wrong with a `run_allow` entry on Windows (W19): it must be `X:\...\name.exe`.
/// Read as text, so Linux tests cover it. Whether a drive is local and fixed needs a call
/// off W1's list; at lease time every folder above the file must pass the ACL check.
fn windows_entry_problem(entry: &str) -> Option<RunAllowBad> {
    if entry.starts_with(r"\\") || entry.starts_with("//") {
        return Some(RunAllowBad::Unc);
    }
    let bytes = entry.as_bytes();
    let drive = bytes.first().is_some_and(u8::is_ascii_alphabetic) && bytes.get(1) == Some(&b':');
    if !(drive && bytes.get(2) == Some(&b'\\')) {
        return Some(RunAllowBad::Relative { windows: true });
    }
    let names: Vec<&str> = entry[3..].split('\\').collect();
    // The forms Windows would rewrite. The daemon compares text, so an entry must be the
    // path as Windows spells it: `:` is a data stream, a trailing dot or space vanishes.
    let plain = |n: &str| {
        !n.is_empty()
            && n != "."
            && n != ".."
            && !n.ends_with(['.', ' '])
            && !n.contains([':', '/', '*', '?', '"', '<', '>', '|'])
    };
    let is_exe = names.last().is_some_and(|n| {
        n.len() > 4
            && n.get(n.len() - 4..)
                .is_some_and(|x| x.eq_ignore_ascii_case(".exe"))
    });
    (!is_exe || !names.iter().all(|n| plain(n))).then_some(RunAllowBad::NotWindowsExe)
}

/// The first bad entry on Windows. An interpreter is as bad as on any OS; its name is the
/// entry's last one, since off Windows a `\` is no separator.
fn windows_run_allow_problem(list: &[PathBuf]) -> Option<(RunAllowBad, &PathBuf)> {
    list.iter().find_map(|p| {
        let Some(text) = p.to_str() else {
            return Some((RunAllowBad::NotWindowsExe, p));
        };
        if let Some(bad) = windows_entry_problem(text) {
            return Some((bad, p));
        }
        let name = text.rsplit('\\').next().unwrap_or(text);
        is_interpreter(Path::new(name)).then_some((RunAllowBad::Interpreter, p))
    })
}

/// [`run_allow_problem`] for macOS (`macos`) or Linux. The policy crate
/// cannot see `saiife_system::layout::Platform`, so callers pass a bool.
fn run_allow_problem_for(list: &[PathBuf], macos: bool) -> Option<(RunAllowBad, &PathBuf)> {
    list.iter().find_map(|p| {
        if !p.is_absolute() {
            Some((RunAllowBad::Relative { windows: false }, p))
        } else if p.file_name().is_none() {
            Some((RunAllowBad::NoName, p))
        } else if is_interpreter(p) {
            Some((RunAllowBad::Interpreter, p))
        } else if let Some(link) = system_link_of(p).filter(|_| macos) {
            Some((RunAllowBad::ThroughSystemLink { link }, p))
        } else {
            None
        }
    })
}

fn validate_cloud(file: &Path, name: &str, svc: &ServiceCfg) -> Result<(), PolicyError> {
    let c = &svc.cloud;
    let bad_cloud = |why: String| Err(invalid(file, format!("service {name}: {why}")));
    if let Some(a) = &c.role_arn {
        if !valid_role_arn(a) {
            return bad_cloud(format!("cloud.role_arn {a:?} is not an IAM role ARN"));
        }
    }
    if let Some(e) = &c.external_id {
        if !valid_external_id(e) {
            return bad_cloud("cloud.external_id has characters or a length STS refuses".into());
        }
    }
    if let Some(h) = &c.authority_host {
        if !AZURE_AUTHORITIES.contains(&h.as_str()) {
            return bad_cloud(format!(
                "cloud.authority_host {h:?} is not one of {}",
                AZURE_AUTHORITIES.join(", ")
            ));
        }
    }
    if let Some((bad, entry)) = run_allow_problem(&c.run_allow) {
        return bad_cloud(format!("cloud.{}", bad.describe(entry)));
    }
    if svc.mode == CloudMode::Sts {
        if c.role_arn.is_none() {
            return bad_cloud("mode = \"sts\" needs cloud.role_arn".into());
        }
        if c.run_allow.is_empty() {
            return bad_cloud("mode = \"sts\" needs a non-empty cloud.run_allow".into());
        }
    }
    Ok(())
}

/// `[mcp.*]` (plan 17 decisions 12 to 14): locked mode only, valid servers,
/// and no server both brokered and listed in `[guard.mcp] allow_servers`.
/// `saiife` itself may be listed, spelled exactly so.
fn validate_mcp(
    config_file: &Path,
    cfg: &SystemConfig,
    origin: &BTreeMap<String, String>,
) -> Result<(), PolicyError> {
    crate::mcp::validate_mcp(&cfg.mcp, cfg!(target_os = "linux"))
        .map_err(|why| invalid(config_file, why))?;
    if !cfg.mcp.is_empty() && !cfg.locked {
        return Err(invalid(
            config_file,
            "the MCP gateway needs locked mode: in personal broker mode its servers would run as you",
        ));
    }
    for (name, srv) in &cfg.mcp {
        let file = origin
            .get(name)
            .map(PathBuf::from)
            .unwrap_or_else(|| config_file.to_path_buf());
        srv.validate(name).map_err(|why| invalid(&file, why))?;
    }
    for s in &cfg.guard.mcp.allow_servers {
        // Exactly `saiife` may be listed: on Codex and Gemini CLI, which do
        // not pin its command, the hook then judges its calls like any
        // listed server's. A case variant would reach Claude Code's drop-in
        // by name, next to the pinned command.
        if s != "saiife" && s.eq_ignore_ascii_case("saiife") {
            return Err(invalid(
                config_file,
                format!("[guard.mcp] allow_servers may not contain {s:?}; write \"saiife\""),
            ));
        }
        if let Some(s) = cfg.mcp.keys().find(|k| k.eq_ignore_ascii_case(s)) {
            return Err(invalid(
                config_file,
                format!(
                    "MCP server {s} is both unbrokered ([guard.mcp] allow_servers) and brokered ([mcp.{s}]); remove it from allow_servers"
                ),
            ));
        }
    }
    Ok(())
}

/// `[environments.*]` (plan 14 decision 10): valid names, every
/// `[[scope]] env` defined, and each environment applied to the base config
/// passing the same service checks as the base. The connector-catalog
/// check of each applied config is the daemon's (`catalog::validate`).
fn validate_environments(
    config_file: &Path,
    cfg: &SystemConfig,
    origin: &BTreeMap<String, String>,
) -> Result<(), PolicyError> {
    if let Some(name) = cfg
        .environments
        .keys()
        .find(|n| !crate::environment::valid_env_name(n))
    {
        return Err(invalid(
            config_file,
            format!("environment name {name:?} is not [a-z0-9_-]{{1,64}}"),
        ));
    }
    for s in &cfg.scope {
        if let Some(env) = &s.env {
            if !cfg.environments.contains_key(env) {
                return Err(invalid(
                    config_file,
                    format!(
                        "scope {:?}: env {env:?} is not defined in [environments]",
                        s.name
                    ),
                ));
            }
        }
    }
    for env in cfg.environments.keys() {
        let applied = crate::environment::apply(cfg, env)
            .map_err(|e| invalid(config_file, e.for_person()))?;
        validate_services(config_file, &applied, origin).map_err(|e| match e {
            PolicyError::Invalid { path, detail } => PolicyError::Invalid {
                path,
                detail: format!("environment {env}: {detail}"),
            },
            other => other,
        })?;
    }
    Ok(())
}

pub(crate) fn invalid(path: &Path, detail: impl Into<String>) -> PolicyError {
    PolicyError::Invalid {
        path: path.to_path_buf(),
        detail: detail.into(),
    }
}

fn dup_scope(path: &Path, name: &str, first: &str) -> PolicyError {
    invalid(
        path,
        format!("scope {name:?} is already defined in {first}"),
    )
}

fn parse_table(path: &Path, text: &str) -> Result<toml::Table, PolicyError> {
    toml::from_str(text).map_err(|e| PolicyError::toml(path, text, &e))
}

/// `profile` is reserved for v3 at the top level and in `[[scope]]` (§18).
fn check_reserved(path: &Path, table: &toml::Table) -> Result<(), PolicyError> {
    let reserved = |key: &str| PolicyError::Reserved {
        path: path.to_path_buf(),
        key: key.to_string(),
    };
    if table.contains_key("profile") {
        return Err(reserved("profile"));
    }
    for section in ["services", "secrets"] {
        let Some(toml::Value::Table(entries)) = table.get(section) else {
            continue;
        };
        for (name, v) in entries {
            // `params` and `fixed` hold connector parameters, whose names are
            // free; §18 reserves config keys only.
            if let Some(at) = find_profile(v, section == "services") {
                let key = if at.is_empty() {
                    format!("{section}.{name}.profile")
                } else {
                    format!("{section}.{name}.{at}.profile")
                };
                return Err(reserved(&key));
            }
        }
    }
    if let Some(toml::Value::Array(scopes)) = table.get("scope") {
        for s in scopes {
            if let toml::Value::Table(t) = s {
                if t.contains_key("profile") {
                    return Err(reserved("scope.profile"));
                }
            }
        }
    }
    Ok(())
}

/// Path (dotted, without the final `profile`) of the first `profile` key
/// anywhere below `v`.
fn find_profile(v: &toml::Value, skip_maps: bool) -> Option<String> {
    match v {
        toml::Value::Table(t) => {
            if t.contains_key("profile") {
                return Some(String::new());
            }
            for (k, child) in t {
                if skip_maps && (k == "params" || k == "fixed") {
                    continue;
                }
                if let Some(rest) = find_profile(child, false) {
                    return Some(if rest.is_empty() {
                        k.clone()
                    } else {
                        format!("{k}.{rest}")
                    });
                }
            }
            None
        }
        toml::Value::Array(a) => a.iter().find_map(|x| find_profile(x, false)),
        _ => None,
    }
}

/// Keys of the system config that a drop-in may not set. Keys the config
/// does not know at all are left to the parser (a `Parse` error naming them).
fn check_dropin_keys(path: &Path, table: &toml::Table) -> Result<(), PolicyError> {
    let only = |key: &str| invalid(path, format!("{key} may only be set in config.toml"));
    for (k, v) in table {
        if CONFIG_ONLY.contains(&k.as_str()) {
            return Err(only(k));
        }
        if k == "guard" {
            if let toml::Value::Table(g) = v {
                for gk in g.keys() {
                    if CONFIG_ONLY_GUARD.contains(&gk.as_str()) {
                        return Err(only(&format!("guard.{gk}")));
                    }
                }
            }
        }
    }
    Ok(())
}

/// `<dropin_dir>/*.toml`, sorted by file name (bytes). A missing dir means
/// no drop-ins; a symlinked one is refused, as a symlinked drop-in is.
/// Dot-files (editor lock links such as emacs `.#a.toml`, hidden backups)
/// are skipped.
pub(crate) fn dropin_paths(dropin_dir: &Path) -> Result<Vec<PathBuf>, PolicyError> {
    let dir = dropin_dir.to_path_buf();
    match std::fs::symlink_metadata(&dir) {
        Ok(m) if m.file_type().is_symlink() => return Err(invalid(&dir, LINKED_DIR)),
        Ok(m) if !m.is_dir() => return Err(invalid(&dir, NOT_DIR)),
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(source) => return Err(PolicyError::Io { path: dir, source }),
    }
    let rd = match std::fs::read_dir(&dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(source) => return Err(PolicyError::Io { path: dir, source }),
    };
    let mut names = Vec::new();
    for entry in rd {
        let entry = entry.map_err(|source| PolicyError::Io {
            path: dir.clone(),
            source,
        })?;
        let name = entry.file_name();
        let bytes = name.as_encoded_bytes();
        if bytes.ends_with(b".toml") && !bytes.starts_with(b".") {
            names.push(name);
        }
    }
    names.sort();
    Ok(names.into_iter().map(|n| dir.join(n)).collect())
}

/// Reads one policy file (regular file, no symlink, at most 1 MiB, UTF-8)
/// and records its name and SHA-256 in `files`.
pub(crate) fn read_policy_file(
    path: &Path,
    files: &mut Vec<(String, String)>,
) -> Result<String, PolicyError> {
    let bytes = read_regular(path)?;
    let digest = Sha256::digest(&bytes);
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    files.push((path.display().to_string(), hex));
    String::from_utf8(bytes).map_err(|_| PolicyError::not_utf8(path))
}

/// Why [`open_bounded`] gave no bytes. Names no path.
enum Unread {
    Io(std::io::Error),
    Refused(&'static str),
}

/// Opens `path` without following a symlink and without blocking (a FIFO
/// cannot hang the load); anything the handle does not show as a regular
/// file of at most 1 MiB is refused before it is read.
pub(crate) fn read_regular(path: &Path) -> Result<Vec<u8>, PolicyError> {
    read_regular_meta(path).map(|(bytes, _)| bytes)
}

/// [`read_regular`] plus the metadata of the handle it read.
fn read_regular_meta(path: &Path) -> Result<(Vec<u8>, std::fs::Metadata), PolicyError> {
    open_bounded(path).map_err(|e| match e {
        Unread::Io(source) => PolicyError::Io {
            path: path.to_path_buf(),
            source,
        },
        Unread::Refused(why) => invalid(path, why),
    })
}

/// The one bounded read behind [`read_regular`] and [`read_config_table`].
fn open_bounded(path: &Path) -> Result<(Vec<u8>, std::fs::Metadata), Unread> {
    // Clear message for the common case; O_NOFOLLOW below closes the race.
    if !std::fs::symlink_metadata(path)
        .map_err(Unread::Io)?
        .file_type()
        .is_file()
    {
        return Err(Unread::Refused(NOT_REGULAR));
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_NOFOLLOW);
    }
    let file = match opts.open(path) {
        Ok(f) => f,
        #[cfg(unix)]
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            return Err(Unread::Refused(NOT_REGULAR))
        }
        // It was there a moment ago: not a missing file.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(Unread::Refused(CHANGED)),
        Err(e) => return Err(Unread::Io(e)),
    };
    let meta = file.metadata().map_err(Unread::Io)?;
    if !meta.is_file() {
        return Err(Unread::Refused(NOT_REGULAR));
    }
    if meta.len() > MAX_FILE_BYTES {
        return Err(Unread::Refused(TOO_BIG));
    }
    let mut bytes = Vec::new();
    file.take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(Unread::Io)?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Err(Unread::Refused(TOO_BIG));
    }
    Ok((bytes, meta))
}

/// `config.toml` as a raw table, for every reader that needs a key or two
/// and not the whole policy: the developer hook, `saiife status`, `doctor`
/// and `audit`, the choice between the daemon and the personal broker, and
/// the daemon's start. One function, so they cannot disagree about whether
/// the file is there, and it opens the file as [`load_system`] does.
///
/// - `Ok(None)`: there is no file, so the defaults apply.
/// - `Err`: the file is there and says nothing that can be relied on: not a
///   regular file, over 1 MiB, unreadable, not UTF-8, not TOML, without a
///   single setting, or with a `locked` that is not a boolean. The reason is
///   one line and does not name the path. No caller may take this for the
///   defaults: it counts as fail closed.
///
/// A key it does not know, or a bad value elsewhere, is no error here: that
/// is for [`load_system`].
pub fn read_config_table(path: &Path) -> Result<Option<toml::Table>, FileError> {
    let bytes = match open_bounded(path) {
        Ok((bytes, _)) => bytes,
        Err(Unread::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            return if dangling_parent(path) {
                Err("its folder is a symlink that leads nowhere".into())
            } else {
                Ok(None)
            };
        }
        Err(Unread::Io(e)) => return Err(e.to_string().into()),
        Err(Unread::Refused(why)) => return Err(why.into()),
    };
    let text = String::from_utf8(bytes).map_err(|_| "not valid UTF-8".to_string())?;
    let table: toml::Table = text.parse().map_err(|e: toml::de::Error| {
        let why = e.message().replace('\n', "; ");
        let whole = match e.span().and_then(|s| text.as_bytes().get(..s.start)) {
            Some(before) => {
                let line = 1 + before.iter().filter(|b| **b == b'\n').count();
                format!("not valid TOML (line {line}: {why})")
            }
            None => format!("not valid TOML ({why})"),
        };
        FileError::new(toml_place(&text, &e), whole)
    })?;
    if table.is_empty() {
        return Err("it holds no settings".into());
    }
    match table.get("locked") {
        None | Some(toml::Value::Boolean(_)) => Ok(Some(table)),
        Some(other) => {
            Err(format!("locked is of type {}, not true or false", other.type_str()).into())
        }
    }
}

/// The folder of `path` is a symlink to nothing: the config is out of reach,
/// not absent. Not on Windows, where any user can make such a link in
/// ProgramData.
fn dangling_parent(path: &Path) -> bool {
    cfg!(unix)
        && path.parent().is_some_and(|p| {
            std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink())
                && std::fs::metadata(p).is_err()
        })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The canonical `current.json` bytes: `{"bundle":<bundle>,"chain":…,"seq":N}`,
/// `bundle` being canonical bundle bytes.
pub fn current_text(chain: &str, seq: u64, bundle: &[u8]) -> Vec<u8> {
    let mut out = b"{\"bundle\":".to_vec();
    out.extend_from_slice(bundle);
    out.extend_from_slice(b",\"chain\":");
    // A &str always serializes.
    out.extend_from_slice(serde_json::to_string(chain).unwrap_or_default().as_bytes());
    out.extend_from_slice(format!(",\"seq\":{seq}}}").as_bytes());
    out
}

/// The applied account rules in `dir` (`<config dir>/account-rules`): `None`
/// when the dir or `current.json` is missing (an empty layer), else the
/// seq and the canonical bundle bytes (not yet checked as a bundle). A file
/// not byte-identical to [`current_text`], or of another chain than `chain`,
/// is an error. Unix: the dir is no symlink and not group- or
/// world-writable; the file is regular (not followed), not group- or
/// world-writable and owned by the dir's owner or root. The config dir above
/// is checked by the loader.
pub fn read_current(dir: &Path, chain: &str) -> Result<Option<(u64, Vec<u8>)>, PolicyError> {
    let dir_meta = match std::fs::symlink_metadata(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(PolicyError::Io {
                path: dir.to_path_buf(),
                source,
            })
        }
        Ok(m) => m,
    };
    if dir_meta.file_type().is_symlink() {
        return Err(invalid(dir, "is a symlink (not followed)"));
    }
    if !dir_meta.is_dir() {
        return Err(invalid(dir, "is not a directory"));
    }
    not_writable_by_others(dir, &dir_meta)?;
    let path = dir.join(CURRENT_FILE);
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        _ => {}
    }
    let (bytes, meta) = read_regular_meta(&path)?;
    not_writable_by_others(&path, &meta)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.uid() != 0 && meta.uid() != dir_meta.uid() {
            return Err(invalid(
                &path,
                format!(
                    "owned by uid {}, not by root or the owner of {}",
                    meta.uid(),
                    dir.display()
                ),
            ));
        }
    }
    let bad = |detail: &str| invalid(&path, detail.to_string());
    let v: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| bad("not valid JSON"))?;
    let shape = || bad("must be {\"bundle\":{…},\"chain\":\"sha256:…\",\"seq\":N}");
    let obj = v.as_object().filter(|o| o.len() == 3).ok_or_else(shape)?;
    let got = obj
        .get("chain")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(shape)?;
    let seq = obj
        .get("seq")
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(shape)?;
    let bundle = obj
        .get("bundle")
        .filter(|b| b.is_object())
        .ok_or_else(shape)?;
    if got != chain {
        return Err(invalid(
            &path,
            format!("chain {got} is not the configured chain {chain}"),
        ));
    }
    let bundle = crate::effective::canonical_json(bundle).into_bytes();
    if current_text(chain, seq, &bundle) != bytes {
        return Err(bad("not in canonical form"));
    }
    Ok(Some((seq, bundle)))
}

/// Unix: `meta` (of `path`) has no group or world write bit.
fn not_writable_by_others(path: &Path, meta: &std::fs::Metadata) -> Result<(), PolicyError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o022 != 0 {
            return Err(invalid(path, "is group- or world-writable"));
        }
    }
    #[cfg(not(unix))]
    let _ = (path, meta);
    Ok(())
}

/// Unix, when `account_dir` exists: the config dir holding it is
/// owned by root or by the config file's owner and is not group- or
/// world-writable.
fn check_config_dir(config_file: &Path, account_dir: &Path) -> Result<(), PolicyError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if std::fs::symlink_metadata(account_dir).is_err() {
            return Ok(());
        }
        let parent = match account_dir.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        let io = |path: &Path, source| PolicyError::Io {
            path: path.to_path_buf(),
            source,
        };
        let pm = std::fs::metadata(parent).map_err(|e| io(parent, e))?;
        let cm = std::fs::symlink_metadata(config_file).map_err(|e| io(config_file, e))?;
        if pm.uid() != 0 && pm.uid() != cm.uid() {
            return Err(invalid(
                parent,
                format!(
                    "owned by uid {}, not by root or the owner of {}",
                    pm.uid(),
                    config_file.display()
                ),
            ));
        }
        not_writable_by_others(parent, &pm)?;
    }
    #[cfg(not(unix))]
    let _ = (config_file, account_dir);
    Ok(())
}

// The `run_allow` entries here are POSIX paths; see the comment on the test.
#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// `[guard] packs` naming a pack that does not exist (a typo) makes the
    /// policy invalid: it would guard less than it says. Its safe text names
    /// no id; the person's does.
    #[test]
    fn an_unknown_guard_pack_is_an_error() {
        let pack = |id: &str| PackInfo {
            id: id.into(),
            version: 1,
            default_on: false,
            rules: Vec::new(),
            sha256: None,
        };
        let catalog = vec![pack("core.git"), pack("db.postgres")];
        let c: SystemConfig =
            toml::from_str("version = 2\n[guard]\npacks = [\"db.postgress\"]\n").unwrap();
        let e = check_guard_packs(&c, &catalog).unwrap_err();
        assert!(!e.to_string().contains("postgress"), "{e}");
        assert!(
            e.for_person().contains("db.postgress"),
            "{}",
            e.for_person()
        );
        let c: SystemConfig =
            toml::from_str("version = 2\n[guard]\npacks = [\"db.postgres\"]\n").unwrap();
        assert_eq!(check_guard_packs(&c, &catalog), Ok(()));
    }

    fn problem(list: &[&str], macos: bool) -> Option<String> {
        let list: Vec<PathBuf> = list.iter().map(PathBuf::from).collect();
        run_allow_problem_for(&list, macos).map(|(bad, e)| bad.describe(e))
    }

    /// Plan 13 decision 10: `/etc`, `/var` and `/tmp` are symlinks on
    /// macOS, and a link in `run_allow` never grants its target.
    // The locked-mode config with POSIX paths: `/usr/bin/x` is not absolute to a Windows
    // host. Windows reads no locked config until plan 19b, which brings its own fixtures.
    #[test]
    fn run_allow_through_var_symlink_refused_with_hint() {
        assert_eq!(
            problem(&["/usr/bin/curl", "/var/x"], true).as_deref(),
            Some(
                "run_allow entry /var/x goes through the /var symlink on macOS; \
                 write /private/var/x instead"
            )
        );
        for (entry, link, hint) in [
            ("/etc/saiife/tool", "/etc", "/private/etc/saiife/tool"),
            ("/tmp/bin/t", "/tmp", "/private/tmp/bin/t"),
            ("//var/db/x", "/var", "/private/var/db/x"),
            ("/VAR/db/x", "/var", "/private/var/db/x"),
            ("/etc", "/etc", "/private/etc"),
        ] {
            let got = problem(&[entry], true).unwrap();
            assert!(got.contains(&format!("the {link} symlink")), "{got}");
            assert!(got.ends_with(&format!("write {hint} instead")), "{got}");
        }
        for ok in [
            "/usr/bin/curl",
            "/private/var/x",
            "/opt/homebrew/bin/aws",
            "/variable/x",
            "/usr/var/x",
        ] {
            assert_eq!(problem(&[ok], true), None, "{ok}");
        }
        // Linux has no such links: /var/x is a plain path there.
        assert_eq!(problem(&["/var/x", "/etc/x", "/tmp/x"], false), None);
        // The other checks still come first, on either platform.
        assert!(problem(&["var/x"], true)
            .unwrap()
            .contains("must be an absolute path"));
    }

    /// W19, as text, so it runs anywhere.
    #[test]
    fn run_allow_windows_forms() {
        let text = |e: &str| {
            format!("run_allow entry {e} must be an absolute path to an .exe on a local drive")
        };
        let problem = |e: &str| {
            let list = [PathBuf::from(e)];
            windows_run_allow_problem(&list).map(|(b, p)| b.describe(p))
        };
        for ok in [
            r"C:\Tools\aws.exe",
            r"D:\a b\aws.EXE",
            r"c:\x.exe",
            r"C:\Program Files\Amazon\AWSCLIV2\aws.exe",
        ] {
            assert_eq!(problem(ok), None, "{ok}");
        }
        for bad in [
            r"\\srv\share\x.exe",
            r"\\?\C:\Tools\aws.exe",
            r"\\.\C:\aws.exe",
            "//srv/share/x.exe",
            r"tools\aws.exe",
            r"aws.exe",
            r"\Tools\aws.exe",
            r"C:aws.exe",
            r"C:\Tools\aws",
            r"C:\Tools\aws.bat",
            r"C:\Tools\aws.exe.",
            r"C:\Tools\aws.exe ",
            r"C:\Tools\aws.exe:stream",
            r"C:\Tools\..\aws.exe",
            r"C:\Tools\.\aws.exe",
            r"C:\Tools\\aws.exe",
            r"C:\Tools\.exe",
            "C:/Tools/aws.exe",
            r"C:\To*ls\aws.exe",
        ] {
            assert_eq!(problem(bad), Some(text(bad)), "{bad}");
        }
    }

    /// These names mean the same only on Windows: `run_allow` elsewhere is as it was.
    #[cfg(not(windows))]
    #[test]
    fn windows_only_interpreters_do_not_touch_a_posix_path() {
        for name in ["py", "wsl", "dotnet", "msiexec", "conhost", "wmic", "javaw"] {
            let path = format!("/usr/bin/{name}");
            assert!(!is_interpreter(Path::new(&path)), "{path}");
            let exe = format!("{name}.exe");
            assert!(is_interpreter(Path::new(&exe)), "{exe}");
        }
    }

    #[test]
    fn run_allow_windows_refuses_interpreters() {
        for bad in [
            r"C:\Windows\System32\cmd.exe",
            r"C:\Windows\System32\CMD.EXE",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            r"C:\Program Files\PowerShell\7\pwsh.exe",
            r"C:\Python312\python3.12.exe",
            r"C:\Windows\System32\wscript.exe",
            r"C:\Windows\System32\rundll32.exe",
            r"C:\Program Files\nodejs\node.exe",
            r"C:\Windows\py.exe",
            r"C:\Windows\pyw.exe",
            r"C:\Windows\System32\wsl.exe",
            r"C:\Program Files\dotnet\dotnet.exe",
            r"C:\Windows\System32\msiexec.exe",
            r"C:\Windows\System32\conhost.exe",
            r"C:\Windows\System32\wbem\WMIC.exe",
            r"C:\Program Files\Java\jdk\bin\javaw.exe",
        ] {
            let list = [PathBuf::from(bad)];
            assert!(
                matches!(
                    windows_run_allow_problem(&list),
                    Some((RunAllowBad::Interpreter, _))
                ),
                "{bad}"
            );
        }
    }
}
