//! Box templates (spec §7.8): the TOML format, loading from one trusted
//! directory, and the built-in `claude-code`.
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use saiife_touch::TouchClass;
use serde::{Deserialize, Serialize};

/// A locked box's size tier: its VMM runs in the systemd unit
/// `saiife-box-<name>@<id>.service`, whose fixed `MemoryMax=` and
/// `CPUQuota=` (written by the root installer) are the tier's memory plus
/// the VMM's overhead and one CPU per vCPU. A box gets the smallest tier
/// that holds its vCPUs and memory, so it can exceed its exact size only
/// up to its tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tier {
    pub name: &'static str,
    pub vcpus: u32,
    pub mem_mib: u64,
}

/// The tiers, smallest first; the one source of the unit files, the polkit
/// rule and the template size bounds.
pub const TIERS: &[Tier] = &[
    Tier {
        name: "s",
        vcpus: 1,
        mem_mib: 2048,
    },
    Tier {
        name: "m",
        vcpus: 2,
        mem_mib: 4096,
    },
    Tier {
        name: "l",
        vcpus: 4,
        mem_mib: 8192,
    },
    Tier {
        name: "xl",
        vcpus: 8,
        mem_mib: 16_384,
    },
    Tier {
        name: "xxl",
        vcpus: 16,
        mem_mib: 32_768,
    },
];

/// The smallest tier with at least `vcpus` and `mem_mib`; None above the
/// largest.
pub fn tier_for(vcpus: u32, mem_mib: u64) -> Option<&'static Tier> {
    TIERS
        .iter()
        .find(|t| t.vcpus >= vcpus && t.mem_mib >= mem_mib)
}

/// The tier named `name`.
pub fn tier_named(name: &str) -> Option<&'static Tier> {
    TIERS.iter().find(|t| t.name == name)
}

/// The most vCPUs a template may give a box: the largest tier's (also the
/// VMM helper's hard ceiling).
pub const MAX_VCPUS: u32 = TIERS[TIERS.len() - 1].vcpus;
/// The least memory a template may give a box, in MiB.
pub const MIN_MEM_MIB: u64 = 512;
/// The most memory a template may give a box, in MiB: the largest tier's
/// (also the VMM helper's hard ceiling).
pub const MAX_MEM_MIB: u64 = TIERS[TIERS.len() - 1].mem_mib;
/// Plan 40 C4: whether a template with `login = "subscription"` may spawn.
/// False until the owner has checked Anthropic's current terms for
/// subscription use through a local proxy (spec §7.9, §13). A one-line
/// change in its own commit, or subscription support is removed.
pub const SUBSCRIPTION_LOGIN_CLEARED: bool = false;
/// The refusal while [`SUBSCRIPTION_LOGIN_CLEARED`] is false: at spawn,
/// in the setup of a box whose template was edited to subscription later,
/// and (403) on the model forwarder.
pub const SUBSCRIPTION_GATED: &str = "subscription login is waiting for the owner's terms check (spec §7.9); use login = \"api-key\"";
/// The Gemini billing notice (plan 42 R2/OD2), shown wherever a Gemini
/// template is listed or spawned. The one place the text lives.
pub const GEMINI_KEY_NOTICE: &str = "Gemini: use a billing-enabled API key for private code; on the free tier Google may use prompts and responses to improve its products";
/// Plan 42 D2: the load error for `login = "subscription"` on codex and
/// gemini (the `{}` is the agent kind).
fn subscription_unavailable(kind: &str) -> String {
    format!("login = \"subscription\" is not available for {kind}: only \"api-key\" (the gateway cannot hold its OAuth login yet; plan 42 D2)")
}
const BUILTIN_CLAUDE_CODE: &str = include_str!("builtin/claude-code.toml");
const BUILTIN_CODEX: &str = include_str!("builtin/codex.toml");
const BUILTIN_GEMINI: &str = include_str!("builtin/gemini.toml");
/// Largest template file read.
const MAX_FILE_BYTES: u64 = 64 * 1024;
/// The longest `[idle] stop_after_mins`: a week.
pub const MAX_IDLE_STOP_MINS: u32 = 7 * 24 * 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Size {
    pub vcpus: u32,
    pub mem_mib: u64,
    pub mem_max_mib: u64,
    pub disk_gib: u64,
}

impl Default for Size {
    fn default() -> Self {
        Size {
            vcpus: 2,
            mem_mib: 4096,
            mem_max_mib: 4096,
            disk_gib: 30,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentKind {
    ClaudeCode,
    Codex,
    Gemini,
}

impl AgentKind {
    /// The `kind` value in a template file and on the wire.
    pub fn name(self) -> &'static str {
        match self {
            AgentKind::ClaudeCode => "claude-code",
            AgentKind::Codex => "codex",
            AgentKind::Gemini => "gemini",
        }
    }

    /// Plan 42 D8: the beta label comes only from here.
    pub fn beta(self) -> bool {
        matches!(self, AgentKind::Codex | AgentKind::Gemini)
    }

    /// The model provider this agent talks to (the forwarder's route).
    pub fn provider(self) -> Provider {
        match self {
            AgentKind::ClaudeCode => Provider::Anthropic,
            AgentKind::Codex => Provider::OpenAi,
            AgentKind::Gemini => Provider::Google,
        }
    }

    /// A one-line notice to show with the template (plan 42 R2); Gemini only.
    pub fn notice(self) -> Option<&'static str> {
        match self {
            AgentKind::Gemini => Some(GEMINI_KEY_NOTICE),
            _ => None,
        }
    }

    fn from_name(s: &str) -> Option<AgentKind> {
        [AgentKind::ClaudeCode, AgentKind::Codex, AgentKind::Gemini]
            .into_iter()
            .find(|k| k.name() == s)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provider {
    Anthropic,
    OpenAi,
    Google,
}

impl Provider {
    pub fn name(self) -> &'static str {
        match self {
            Provider::Anthropic => "anthropic",
            Provider::OpenAi => "openai",
            Provider::Google => "google",
        }
    }
}

/// Which model credential a box holds the placeholder of (plan 42 D3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModelCred {
    AnthropicApiKey,
    AnthropicSubscription,
    OpenAiApiKey,
    GoogleApiKey,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Login {
    ApiKey,
    Subscription,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImageRef {
    Default,
    Pinned(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressRule {
    pub host: String,
    pub port: u16,
}

#[derive(Debug, Clone, PartialEq)]
pub struct BoxTemplate {
    pub name: String,
    pub description: String,
    pub agent: AgentKind,
    pub command: Vec<String>,
    pub login: Login,
    pub credential: String,
    pub credential_in_box: bool,
    pub image: ImageRef,
    pub size: Size,
    pub egress: Vec<EgressRule>,
    pub secrets: Vec<String>,
    pub rules_profile: String,
    pub touch: Vec<TouchClass>,
    pub idle_stop_mins: u32,
}

impl BoxTemplate {
    /// How the model credential reaches the box, for `box ls` and the audit
    /// (plan 40 C3, R3): `"gateway"`, the host forwarder adds it, or
    /// `"in_box"`. Spawn refuses `credential_in_box`, so no box has the
    /// latter today; the one place the value is derived.
    pub fn credential_mode(&self) -> &'static str {
        if self.credential_in_box {
            "in_box"
        } else {
            "gateway"
        }
    }

    /// The model credential kind of this template: its agent's provider and
    /// its login.
    pub fn model_cred(&self) -> ModelCred {
        match (self.agent, self.login) {
            (AgentKind::ClaudeCode, Login::ApiKey) => ModelCred::AnthropicApiKey,
            (AgentKind::ClaudeCode, Login::Subscription) => ModelCred::AnthropicSubscription,
            // Parse refuses a subscription login for the others; a template
            // built by hand gets the api-key kind, never an OAuth one.
            (AgentKind::Codex, _) => ModelCred::OpenAiApiKey,
            (AgentKind::Gemini, _) => ModelCred::GoogleApiKey,
        }
    }

    pub fn wire(&self) -> saiife_wire::source::Template {
        saiife_wire::source::Template {
            name: self.name.clone(),
            description: self.description.clone(),
            has_secrets: !self.secrets.is_empty(),
            has_egress: !self.egress.is_empty(),
            login: match self.login {
                Login::ApiKey => "api-key",
                Login::Subscription => "subscription",
            }
            .into(),
            credential_in_box: self.credential_in_box,
            agent: self.agent.name().into(),
            beta: self.agent.beta(),
            credential: self.credential_mode().into(),
            notice: self.agent.notice().unwrap_or_default().into(),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    name: String,
    description: String,
    agent: RawAgent,
    #[serde(default)]
    image: RawImage,
    #[serde(default)]
    size: RawSize,
    #[serde(default)]
    egress: RawEgress,
    #[serde(default)]
    secrets: RawSecrets,
    #[serde(default)]
    rules: RawRules,
    #[serde(default)]
    touch: RawTouch,
    #[serde(default)]
    idle: RawIdle,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAgent {
    kind: String,
    command: Vec<String>,
    login: String,
    credential: String,
    #[serde(default)]
    credential_in_box: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawImage {
    #[serde(default = "default_base")]
    base: String,
}
impl Default for RawImage {
    fn default() -> Self {
        RawImage {
            base: default_base(),
        }
    }
}
fn default_base() -> String {
    "default".into()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, default)]
struct RawSize {
    vcpus: u32,
    mem_mib: u64,
    mem_max_mib: Option<u64>,
    disk_gib: u64,
}
impl Default for RawSize {
    fn default() -> Self {
        let s = Size::default();
        RawSize {
            vcpus: s.vcpus,
            mem_mib: s.mem_mib,
            mem_max_mib: None,
            disk_gib: s.disk_gib,
        }
    }
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawEgress {
    #[serde(default)]
    allow: Vec<String>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawSecrets {
    #[serde(default)]
    names: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRules {
    #[serde(default = "default_profile")]
    profile: String,
}
impl Default for RawRules {
    fn default() -> Self {
        RawRules {
            profile: default_profile(),
        }
    }
}
fn default_profile() -> String {
    "default".into()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTouch {
    #[serde(default = "default_classes")]
    classes: Vec<String>,
}
impl Default for RawTouch {
    fn default() -> Self {
        RawTouch {
            classes: default_classes(),
        }
    }
}
fn default_classes() -> Vec<String> {
    vec!["land".into(), "push_protected".into()]
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawIdle {
    #[serde(default = "default_idle")]
    stop_after_mins: u32,
}
impl Default for RawIdle {
    fn default() -> Self {
        RawIdle {
            stop_after_mins: default_idle(),
        }
    }
}
fn default_idle() -> u32 {
    120
}

/// `[a-z0-9][a-z0-9-]{0,39}`.
fn valid_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 40
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'-'))
}

fn parse_egress(s: &str) -> Result<EgressRule, String> {
    let (host, port) = match s.rsplit_once(':') {
        Some((h, p)) => {
            let port: u16 = p.parse().map_err(|_| format!("egress {s:?}: bad port"))?;
            if port == 0 {
                return Err(format!("egress {s:?}: port 0"));
            }
            (h, port)
        }
        None => (s, 443),
    };
    let rest = host.strip_prefix("*.").unwrap_or(host);
    if rest.is_empty() || rest.len() > 253 {
        return Err(format!("egress {s:?}: bad host"));
    }
    for label in rest.split('.') {
        let b = label.as_bytes();
        let ok = !b.is_empty()
            && b.len() <= 63
            && b[0] != b'-'
            && b[b.len() - 1] != b'-'
            && b.iter()
                .all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'-'));
        if !ok {
            return Err(format!("egress {s:?}: bad host"));
        }
    }
    Ok(EgressRule {
        host: host.to_string(),
        port,
    })
}

/// Refuses the keys nothing reads yet, unless they say what holds without
/// them: a template must not look stricter, or bigger, than its box is.
fn no_effect_yet(raw: &Raw) -> Result<(), String> {
    let refuse =
        |key: &str, what: &str| Err(format!("{key} does nothing yet: {what}; leave it out"));
    if raw.size.mem_max_mib.is_some() {
        return refuse("[size] mem_max_mib", "a box gets mem_mib");
    }
    if !raw.secrets.names.is_empty() {
        return refuse("[secrets] names", "no secret reaches a box this way");
    }
    if raw.rules.profile != default_profile() {
        return refuse("[rules] profile", "it changes no rule in a box");
    }
    let sorted = |c: &[String]| {
        let mut c = c.to_vec();
        c.sort();
        c
    };
    if sorted(&raw.touch.classes) != sorted(&default_classes()) {
        return refuse(
            "[touch] classes",
            "it does not change which actions need a touch",
        );
    }
    Ok(())
}

pub fn parse(name_from_stem: &str, text: &str) -> Result<BoxTemplate, String> {
    let raw: Raw = toml::from_str(text).map_err(|e| {
        let before = e.span().and_then(|s| text.get(..s.start)).unwrap_or("");
        let line = 1 + before.matches('\n').count();
        format!("line {line}: {}", e.message().replace('\n', "; "))
    })?;
    if !valid_name(&raw.name) {
        return Err(format!("bad template name {:?}", raw.name));
    }
    if raw.name != name_from_stem {
        return Err(format!(
            "name {:?} does not match file name {name_from_stem:?}",
            raw.name
        ));
    }
    if raw.description.len() > 200 || raw.description.chars().any(char::is_control) {
        return Err("bad description".into());
    }
    let agent = AgentKind::from_name(&raw.agent.kind)
        .ok_or_else(|| format!("unknown agent kind {:?}", raw.agent.kind))?;
    let login = match raw.agent.login.as_str() {
        "api-key" => Login::ApiKey,
        "subscription" => Login::Subscription,
        other => return Err(format!("unknown login {other:?}")),
    };
    if agent != AgentKind::ClaudeCode && login == Login::Subscription {
        return Err(subscription_unavailable(agent.name()));
    }
    if raw.agent.command.is_empty()
        || raw
            .agent
            .command
            .iter()
            .any(|c| c.is_empty() || c.contains('\0'))
    {
        return Err("command must be non-empty with non-empty elements and no NUL".into());
    }
    if !valid_name(&raw.agent.credential) {
        return Err(format!("bad credential name {:?}", raw.agent.credential));
    }
    let image = if raw.image.base == "default" {
        ImageRef::Default
    } else if let Some(hex) = raw.image.base.strip_prefix("base-") {
        if hex.len() == 64 && hex.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
            ImageRef::Pinned(raw.image.base.clone())
        } else {
            return Err("pinned image must be base-<64 lowercase hex>".into());
        }
    } else {
        return Err(format!("bad image base {:?}", raw.image.base));
    };
    let s = &raw.size;
    if !(1..=MAX_VCPUS).contains(&s.vcpus) {
        return Err(format!(
            "vcpus must be 1..={MAX_VCPUS} (the largest size tier)"
        ));
    }
    if !(MIN_MEM_MIB..=MAX_MEM_MIB).contains(&s.mem_mib) {
        return Err(format!(
            "memory: need {MIN_MEM_MIB} <= mem_mib <= {MAX_MEM_MIB} (the largest size tier)"
        ));
    }
    if !(10..=1024).contains(&s.disk_gib) {
        return Err("disk_gib must be 10..=1024".into());
    }
    no_effect_yet(&raw)?;
    let egress = raw
        .egress
        .allow
        .iter()
        .map(|e| parse_egress(e))
        .collect::<Result<Vec<_>, _>>()?;
    if !(1..=MAX_IDLE_STOP_MINS).contains(&raw.idle.stop_after_mins) {
        return Err(format!(
            "[idle] stop_after_mins must be 1..={MAX_IDLE_STOP_MINS}"
        ));
    }
    let touch = raw
        .touch
        .classes
        .iter()
        .map(|c| TouchClass::from_name(c).ok_or_else(|| format!("unknown touch class {c:?}")))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(BoxTemplate {
        name: raw.name,
        description: raw.description,
        agent,
        command: raw.agent.command,
        login,
        credential: raw.agent.credential,
        credential_in_box: raw.agent.credential_in_box,
        image,
        size: Size {
            vcpus: s.vcpus,
            mem_mib: s.mem_mib,
            mem_max_mib: s.mem_mib,
            disk_gib: s.disk_gib,
        },
        egress,
        secrets: raw.secrets.names,
        rules_profile: raw.rules.profile,
        touch,
        idle_stop_mins: raw.idle.stop_after_mins,
    })
}

pub fn builtin() -> Vec<BoxTemplate> {
    vec![
        parse("claude-code", BUILTIN_CLAUDE_CODE).expect("built-in claude-code template is valid"),
        parse("codex", BUILTIN_CODEX).expect("built-in codex template is valid"),
        parse("gemini", BUILTIN_GEMINI).expect("built-in gemini template is valid"),
    ]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trust {
    RootOwned,
    OwnedBy(u32),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemplateWarning {
    pub file: PathBuf,
    pub reason: String,
    /// The template names this takes out of use.
    pub names: Vec<String>,
    /// `file` is the folder itself: every name is out of use.
    pub whole_folder: bool,
}

/// Why no box starts from the template `name`, for a person: the refused file
/// (or folder) and the reason. `None` when nothing was refused for it.
pub fn refusal(warnings: &[TemplateWarning], name: &str) -> Option<String> {
    let w = warnings
        .iter()
        .find(|w| w.names.iter().any(|n| n == name))
        .or_else(|| warnings.iter().find(|w| w.whole_folder))?;
    Some(format!(
        "the template {name} is out of use: {}: {}. Fix or remove that file, then restart the saiife daemon",
        w.file.display(),
        w.reason
    ))
}

/// Built-ins, replaced by same-named files in `dir`; sorted by name. A file
/// that is refused takes its name out of use, with a warning: the built-in it
/// was meant to replace may allow more than it did. So does the name written
/// in it, unless a good file has that one. A missing directory yields the
/// built-ins only; one that is there and cannot be read yields nothing, for it
/// may hold a file for any name.
pub fn load_dir(dir: &Path, trust: Trust) -> (Vec<BoxTemplate>, Vec<TemplateWarning>) {
    let mut map: BTreeMap<String, BoxTemplate> =
        builtin().into_iter().map(|t| (t.name.clone(), t)).collect();
    let entries = std::fs::read_dir(dir).and_then(|rd| {
        rd.map(|e| e.map(|e| e.path()))
            .collect::<std::io::Result<Vec<PathBuf>>>()
    });
    let mut paths = match entries {
        Ok(p) => p,
        // Not there at all: a dead link is.
        Err(e)
            if e.kind() == std::io::ErrorKind::NotFound
                && std::fs::symlink_metadata(dir)
                    .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) =>
        {
            return (sorted(map), Vec::new())
        }
        Err(e) => {
            let w = TemplateWarning {
                file: dir.to_path_buf(),
                reason: format!("cannot read the folder: {e}"),
                names: Vec::new(),
                whole_folder: true,
            };
            return (Vec::new(), vec![w]);
        }
    };
    paths.retain(|p| p.extension().is_some_and(|x| x == "toml"));
    paths.sort();
    let mut good = BTreeSet::new();
    let mut warnings = Vec::new();
    for path in paths {
        let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        let text = read_file(&path, trust);
        let loaded = text
            .as_deref()
            .map_err(String::clone)
            .and_then(|t| parse(stem, t));
        match loaded {
            Ok(t) => {
                good.insert(t.name.clone());
                map.insert(t.name.clone(), t);
            }
            Err(reason) => {
                let mut names = vec![stem.to_string()];
                names.extend(text.ok().and_then(|t| name_in(&t)).filter(|n| n != stem));
                warnings.push(TemplateWarning {
                    file: path,
                    reason,
                    names,
                    whole_folder: false,
                });
            }
        }
    }
    for w in &mut warnings {
        w.names.retain(|n| !good.contains(n));
        for n in &w.names {
            map.remove(n);
        }
    }
    (sorted(map), warnings)
}

/// The `name` a refused template gives itself.
fn name_in(text: &str) -> Option<String> {
    let t: toml::Table = text.parse().ok()?;
    Some(t.get("name")?.as_str()?.to_string())
}

fn sorted(map: BTreeMap<String, BoxTemplate>) -> Vec<BoxTemplate> {
    map.into_values().collect()
}

#[cfg(unix)]
fn read_file(path: &Path, trust: Trust) -> Result<String, String> {
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;

    if path.file_stem().and_then(|s| s.to_str()).is_none() {
        return Err("file name is not UTF-8".into());
    }
    let lmeta = std::fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if lmeta.file_type().is_symlink() {
        return Err("refusing a symlink".into());
    }
    if !lmeta.is_file() {
        return Err("not a regular file".into());
    }
    let file = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if !meta.is_file() {
        return Err("not a regular file".into());
    }
    if meta.dev() != lmeta.dev() || meta.ino() != lmeta.ino() {
        return Err("file changed while opening".into());
    }
    if meta.len() > MAX_FILE_BYTES {
        return Err(format!("larger than {MAX_FILE_BYTES} bytes"));
    }
    match trust {
        Trust::RootOwned if meta.uid() != 0 => return Err("not owned by root".into()),
        Trust::OwnedBy(uid) if meta.uid() != uid => return Err(format!("not owned by uid {uid}")),
        _ => {}
    }
    if meta.mode() & 0o022 != 0 {
        return Err("group- or world-writable".into());
    }
    let mut buf = Vec::new();
    file.take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    if buf.len() as u64 > MAX_FILE_BYTES {
        return Err(format!("larger than {MAX_FILE_BYTES} bytes"));
    }
    String::from_utf8(buf).map_err(|_| "not UTF-8".to_string())
}

#[cfg(not(unix))]
fn read_file(path: &Path, trust: Trust) -> Result<String, String> {
    let _ = (path, trust, MAX_FILE_BYTES);
    Err("template files are not trusted on this platform".into())
}
