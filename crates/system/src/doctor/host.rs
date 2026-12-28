//! The per-user host checks of `saiife doctor` (spec §5.6, §6.16): for
//! each agent user, local account, no password-less way to root, agent
//! binaries out of the user's reach, agent versions, plaintext credentials,
//! model login and leftover project hooks; once per host, `hidepid`.
//! Read-only. Agent binaries never run as root.

use super::common::{claude_installed, fmt_version, proxy_check, EnvLayer};
pub use super::common::{parse_agent_version, CLAUDE_MIN};
use super::report::{Check, Status};
use super::secrets::{self, read_at, read_under};
use super::Ctx;
use crate::host::{valid_name, SUDO};
use crate::layout::Platform;
use saiife_agents::integrity::Integrity;
use saiife_audit::text::sanitize;
use saiife_ipc::client::{entry_by_name, entry_by_uid, uid_by_name};
use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// One user doctor checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentUser {
    pub name: String,
    pub uid: u32,
    /// The home under the layout's root (the caller's `$HOME` for a
    /// self-check); empty when unknown.
    pub home: PathBuf,
    pub in_passwd: bool,
}

/// Groups whose members can get root (spec §5.6 item 1).
pub const ROOT_EQUIVALENT_GROUPS: [&str; 5] = ["docker", "lxd", "incus", "libvirt", "disk"];

/// The agent programs doctor looks for.
const AGENT_BINARIES: [&str; 3] = ["claude", "codex", "gemini"];
/// Where user-level installers put them, below the home.
const USER_BIN_DIRS: [&str; 4] = [".local/bin", ".claude/local", ".npm-global/bin", ".bun/bin"];
/// Where `saiife init` keeps its integrity records, below the home.
const RECORDS: &str = ".local/share/saiife/projects";
/// What macOS offers instead of the Linux per-uid egress recipe.
const MAC_EGRESS_HINT: &str =
    "macOS has no per-uid firewall in pf; the egress recipe is Linux only";
const PASSWD: &str = "/etc/passwd";
const MOUNTS: &str = "/proc/mounts";
const GROUP_PREFIX: &str = "group:";
const VERSION_TIMEOUT: Duration = Duration::from_secs(5);
const SUDO_TIMEOUT: Duration = Duration::from_secs(10);
const LOCAL_MODEL: &str = "local model";
const OWN_LOGIN: &str = "the agent holds its own model-provider login (not brokered in v2)";
const NO_SECRETS: &str = "no plaintext credentials found";

fn passwd_text(ctx: &Ctx) -> String {
    let mut text = String::new();
    // `/etc/passwd` is root's; the bound only guards a broken test tree.
    if let Ok(f) = fs::File::open(ctx.layout.at(PASSWD)) {
        let _ = f.take(16 * 1024 * 1024).read_to_string(&mut text);
    }
    text
}

fn real_uid() -> u32 {
    rustix::process::getuid().as_raw()
}

/// The calling user's name (not root): `--user` (which the CLI checked is
/// the caller), else the directory's name for the uid, else
/// `/etc/passwd`'s.
fn caller(ctx: &Ctx, passwd: &str) -> Option<String> {
    ctx.opts
        .user
        .clone()
        .or_else(|| ctx.dir.name_of(real_uid()))
        .or_else(|| entry_by_uid(passwd, real_uid()).map(|e| e.name))
}

/// The members of `group:<g>`: its listed members plus the local users
/// whose primary group it is. An `Err` when the primary-group list could
/// not be read: [`checks`] then fails the run (see [`unreadable_groups`]).
fn group_users(ctx: &Ctx, g: &str) -> std::io::Result<Vec<String>> {
    let Some(entry) = ctx.dir.group(g) else {
        return Ok(Vec::new());
    };
    let mut out = entry.members;
    out.extend(ctx.host.users_with_primary_gid(entry.gid)?);
    Ok(out)
}

/// The `group:<g>` scope entries whose members could not be listed, as
/// `(group, why)`. While any is there, the users doctor scans and the
/// scopes they belong to may be partial, so the run fails.
fn unreadable_groups(ctx: &Ctx) -> Vec<(String, String)> {
    let Ok(p) = &ctx.config else {
        return Vec::new();
    };
    let mut out: Vec<(String, String)> = Vec::new();
    for entry in p.config.scope.iter().flat_map(|s| &s.users) {
        if let Some(g) = entry.strip_prefix(GROUP_PREFIX) {
            if let Err(e) = group_users(ctx, g) {
                if !out.iter().any(|(x, _)| x == g) {
                    out.push((g.to_string(), e.to_string()));
                }
            }
        }
    }
    out
}

/// Every user named by a `[[scope]]`, groups expanded. A group whose list
/// cannot be read adds no one here; [`checks`] fails the run for it.
fn scoped_names(ctx: &Ctx) -> BTreeSet<String> {
    let Ok(p) = &ctx.config else {
        return BTreeSet::new();
    };
    let mut out = BTreeSet::new();
    for scope in &p.config.scope {
        for entry in &scope.users {
            match entry.strip_prefix(GROUP_PREFIX) {
                Some(g) => out.extend(group_users(ctx, g).unwrap_or_default()),
                None => {
                    out.insert(entry.clone());
                }
            }
        }
    }
    out
}

/// A path from `/etc/passwd` or the config, below the layout's root.
fn rooted(ctx: &Ctx, p: &Path) -> Option<PathBuf> {
    ctx.layout.try_at(p).ok()
}

fn mac(ctx: &Ctx) -> bool {
    ctx.layout.platform() == Platform::Macos
}

fn agent_user(ctx: &Ctx, passwd: &str, name: &str, is_self: bool) -> Option<AgentUser> {
    let entry = entry_by_name(passwd, name);
    let dir_uid = ctx.dir.user(name).map(|u| u.uid);
    if dir_uid.is_none() && entry.is_none() && !is_self {
        return None;
    }
    let info = ctx.host.user(name);
    // macOS keeps its accounts in Directory Services (local or network
    // nodes), not `/etc/passwd`.
    let local = if mac(ctx) {
        info.is_some()
    } else {
        entry.is_some()
    };
    let uid = dir_uid
        .or_else(|| uid_by_name(passwd, name))
        .or_else(|| info.as_ref().map(|i| i.uid))
        .unwrap_or(if is_self { real_uid() } else { u32::MAX });
    let home = match (&ctx.opts.home, is_self) {
        (Some(h), true) => Some(h.clone()),
        _ => info
            .map(|i| i.home)
            .or_else(|| entry.as_ref().map(|e| e.home.clone()))
            .filter(|h| h.is_absolute())
            .and_then(|h| rooted(ctx, &h)),
    };
    Some(AgentUser {
        name: name.to_string(),
        uid,
        home: home.unwrap_or_default(),
        in_passwd: local,
    })
}

/// The users to check. As root: `--user`, else every scoped user (groups
/// expanded through the directory). Otherwise: the caller only. Unknown
/// names are left out; deduplicated and sorted.
pub fn agent_users(ctx: &Ctx) -> Vec<AgentUser> {
    let passwd = passwd_text(ctx);
    if !ctx.as_root {
        return caller(ctx, &passwd)
            .and_then(|n| agent_user(ctx, &passwd, &n, true))
            .into_iter()
            .collect();
    }
    let names = match &ctx.opts.user {
        Some(u) => BTreeSet::from([u.clone()]),
        None => scoped_names(ctx),
    };
    names
        .iter()
        .filter_map(|n| agent_user(ctx, &passwd, n, false))
        .collect()
}

pub fn checks(ctx: &Ctx) -> Vec<Check> {
    if !ctx.locked() {
        return Vec::new();
    }
    let users = agent_users(ctx);
    let mut out = Vec::new();
    if let Some(u) = ctx.opts.user.as_ref().filter(|_| ctx.as_root) {
        if !users.iter().any(|x| &x.name == u) {
            out.push(Check::new(
                format!("user.{u}.passwd"),
                Status::Fail,
                format!("user {u} in /etc/passwd"),
                format!("{u} is not a known user"),
            ));
        }
    }
    let passwd = passwd_text(ctx);
    let mut egress: Option<Egress> = None;
    let mut any_finding = false;
    let mut incomplete: Vec<String> = Vec::new();
    for (g, why) in unreadable_groups(ctx) {
        out.push(Check::new(
            format!("scope.group.{g}"),
            Status::Fail,
            format!("members of group {g}"),
            format!("could not list members of group {g}: {why}"),
        ));
        incomplete.push(format!("members of group {g} unknown"));
    }
    if users.is_empty() {
        incomplete.push("no agent user to scan".to_string());
    }
    for u in &users {
        let id = |what: &str| format!("user.{}.{what}", u.name);
        out.push(passwd_check(ctx, u, id("passwd")));
        out.push(root_check(ctx, u, id("root")));
        let bins = binaries(ctx, u);
        out.push(binaries_check(u, &bins, id("agent-binaries")));
        out.push(version_check(ctx, u, &bins.found, id("agent-version")));
        if u.home.as_os_str().is_empty() {
            incomplete.push(format!("{}: home directory unknown", u.name));
            out.push(Check::new(
                id("secrets"),
                Status::Info,
                "plaintext credentials",
                "home directory unknown: not scanned",
            ));
        } else {
            let scan = secrets::scan_report(&u.home, &project_roots(ctx, u));
            any_finding |= !scan.findings.is_empty();
            incomplete.extend(scan.incomplete.iter().map(|r| format!("{}: {r}", u.name)));
            out.extend(scan.findings.into_iter().map(|f| {
                Check::new(
                    id("secrets"),
                    Status::Warn,
                    "plaintext credential",
                    format!("{}: {}", f.path.display(), f.what),
                )
            }));
        }
        out.push(model_login(u, id("model-login")));
        if claude_installed(ctx) {
            out.push(proxy(ctx, u, id("proxy")));
        }
        if mac(ctx) {
            out.push(Check::new(
                id("egress"),
                Status::Info,
                format!("egress rules for {}", u.name),
                MAC_EGRESS_HINT,
            ));
        } else if dedicated(ctx, &passwd, u) {
            let table = *egress.get_or_insert_with(|| egress_table(ctx));
            out.push(egress_check(u, table, id("egress")));
        }
        out.push(leftover_hooks(ctx, u, id("leftover-hooks")));
    }
    if !mac(ctx) {
        out.push(hidepid(ctx));
    }
    if !incomplete.is_empty() {
        out.push(Check::new(
            "secrets.incomplete",
            Status::Info,
            "plaintext credentials",
            format!("not fully scanned: {}", incomplete.join("; ")),
        ));
    } else if !any_finding {
        out.push(Check::new(
            "secrets.none",
            Status::Info,
            "plaintext credentials",
            NO_SECRETS,
        ));
    }
    out
}

// ------------------------------------------------------------ checks

/// Linux: the user must be in `/etc/passwd` (an NSS-only account is denied
/// by the locked hooks). macOS: the user must be known to Directory
/// Services, on the local node or a network one (`getpwnam`).
fn passwd_check(ctx: &Ctx, u: &AgentUser, id: String) -> Check {
    let mac = mac(ctx);
    let place = if mac {
        "Directory Services"
    } else {
        "/etc/passwd"
    };
    let title = format!("user {} in {place}", u.name);
    if u.in_passwd {
        Check::new(id, Status::Pass, title, "")
    } else if mac {
        Check::new(
            id,
            Status::Fail,
            title,
            format!(
                "{} is not known to Directory Services (no local or network record): saiife cannot check this user",
                u.name
            ),
        )
    } else {
        Check::new(
            id,
            Status::Fail,
            title,
            format!(
                "{} is not in /etc/passwd (NSS-only): locked-mode hooks deny every call for this user",
                u.name
            ),
        )
    }
}

/// `u` is in group `g`: listed in `/etc/group`, or it is `u`'s primary
/// group in `/etc/passwd`; on the real machine also by the directory
/// (NSS). A test tree uses the fake host's groups only.
fn in_group(ctx: &Ctx, u: &AgentUser, g: &str) -> bool {
    let listed = ctx
        .host
        .group_members(g)
        .is_some_and(|m| m.iter().any(|x| x == &u.name));
    // A primary-group list that cannot be read counts as in the group:
    // this check looks for root-equivalent groups, so it fails closed.
    let primary = ctx.host.group_id(g).is_some_and(|gid| {
        ctx.host
            .users_with_primary_gid(gid)
            .map_or(true, |us| us.contains(&u.name))
    });
    listed
        || primary
        || (ctx.layout.is_system() && ctx.dir.groups_of(&u.name).iter().any(|x| x == g))
}

/// §5.6 item 1: no root-equivalent group, no `NOPASSWD` rule (as root),
/// `sudo -n true` fails (as the user).
fn root_check(ctx: &Ctx, u: &AgentUser, id: String) -> Check {
    const TITLE: &str = "no root without a password";
    let mut bad = Vec::new();
    let mut warn = Vec::new();
    let mut notes = Vec::new();
    if mac(ctx) {
        // macOS has no docker or disk groups; `admin` may use sudo, with
        // its own password.
        if in_group(ctx, u, "admin") {
            warn.push(format!(
                "agent user {} is an admin: sudo needs its password",
                u.name
            ));
        }
    } else {
        for g in ROOT_EQUIVALENT_GROUPS {
            if in_group(ctx, u, g) {
                bad.push(format!("{} is in group {g} (root-equivalent)", u.name));
            }
        }
    }
    if !ctx.layout.at(SUDO).exists() {
        notes.push("sudo not installed".to_string());
    } else if ctx.as_root {
        if !valid_name(&u.name) {
            warn.push(format!(
                "sudo rules not checked: {:?} is not a plain user name",
                u.name
            ));
        } else {
            match ctx
                .host
                .run(SUDO, &["-n", "-l", "-U", &u.name], SUDO_TIMEOUT)
            {
                Ok(o) if o.stdout.contains("NOPASSWD") || o.stdout.contains("!authenticate") => {
                    bad.push(format!(
                        "sudo -l -U {0} lists a NOPASSWD rule or !authenticate: {0} may get root without a password",
                        u.name
                    ))
                }
                Ok(_) => notes.push("no NOPASSWD sudo rule".to_string()),
                Err(e) => warn.push(format!("could not list sudo rules: {e}")),
            }
        }
    } else {
        match ctx.host.run(SUDO, &["-n", "true"], SUDO_TIMEOUT) {
            Ok(o) if o.status == 0 => bad.push(format!(
                "sudo -n true succeeds: {} may get root without a password (NOPASSWD rule or cached sudo)",
                u.name
            )),
            Ok(_) => notes.push("sudo needs a password".to_string()),
            Err(e) => warn.push(format!("could not run sudo -n true: {e}")),
        }
    }
    if !bad.is_empty() {
        bad.extend(warn);
        Check::new(id, Status::Fail, TITLE, bad.join("; "))
    } else if !warn.is_empty() {
        Check::new(id, Status::Warn, TITLE, warn.join("; "))
    } else {
        Check::new(id, Status::Pass, TITLE, notes.join("; "))
    }
}

/// Agent binaries found, in search order: the current `PATH`, then the
/// user's own install dirs.
#[derive(Default)]
struct Bins {
    /// (name, path)
    found: Vec<(&'static str, PathBuf)>,
    /// Found binaries the agent user can change.
    writable: Vec<PathBuf>,
    /// User-owned symlinks root did not follow.
    symlinks: Vec<PathBuf>,
    /// User install dirs that are, or lie below, a symlink.
    symlinked_dirs: Vec<PathBuf>,
}

/// `st_mode` as a `u32` (it is a `u16` on macOS).
#[allow(clippy::useless_conversion)]
fn wide(mode: rustix::fs::RawMode) -> u32 {
    u32::from(mode)
}

/// Owned by `uid`, or writable by group or others.
fn writable_mode(owner: u32, mode: u32, uid: u32) -> bool {
    owner == uid || mode & 0o022 != 0
}

fn writable_by(p: &Path, uid: u32) -> bool {
    fs::metadata(p).is_ok_and(|m| writable_mode(m.uid(), m.mode(), uid))
}

/// The binary, its directory, and (through a symlink) its target and the
/// target's directory: none may be writable by the agent user.
fn binary_writable(p: &Path, uid: u32) -> bool {
    let mut paths = vec![p.to_path_buf()];
    paths.extend(p.parent().map(Path::to_path_buf));
    if let Ok(target) = fs::canonicalize(p) {
        paths.extend(target.parent().map(Path::to_path_buf));
        paths.push(target);
    }
    paths.iter().any(|x| writable_by(x, uid))
}

fn binaries(ctx: &Ctx, u: &AgentUser) -> Bins {
    let mut b = Bins::default();
    let add = |b: &mut Bins, name: &'static str, p: PathBuf, writable: bool| {
        if !b.found.iter().any(|(_, x)| x == &p) {
            if writable {
                b.writable.push(p.clone());
            }
            b.found.push((name, p));
        }
    };
    if let Some(path) = std::env::var_os("PATH") {
        let dirs = std::env::split_paths(&path)
            .filter(|d| d.is_absolute())
            .filter_map(|d| rooted(ctx, &d));
        for d in dirs {
            for name in AGENT_BINARIES {
                let p = d.join(name);
                if fs::symlink_metadata(&p).is_ok() {
                    let w = binary_writable(&p, u.uid);
                    add(&mut b, name, p, w);
                }
            }
        }
    }
    if u.home.as_os_str().is_empty() {
        return b;
    }
    for d in USER_BIN_DIRS {
        let dir = u.home.join(d);
        if !ctx.as_root {
            // The user checking itself: following its own links is safe.
            for name in AGENT_BINARIES {
                let p = dir.join(name);
                if fs::symlink_metadata(&p).is_ok() {
                    let w = binary_writable(&p, u.uid);
                    add(&mut b, name, p, w);
                }
            }
            continue;
        }
        // Root: nothing below the home is followed.
        let fd = match secrets::open_under(&u.home, Path::new(d)) {
            secrets::Node::Dir(fd) => fd,
            secrets::Node::Symlink => {
                b.symlinked_dirs.push(dir);
                continue;
            }
            _ => continue,
        };
        let dir_w = rustix::fs::fstat(&fd)
            .is_ok_and(|st| writable_mode(st.st_uid, wide(st.st_mode), u.uid));
        for name in AGENT_BINARIES {
            let Ok(st) = rustix::fs::statat(&fd, name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)
            else {
                continue;
            };
            let p = dir.join(name);
            if rustix::fs::FileType::from_raw_mode(st.st_mode) == rustix::fs::FileType::Symlink {
                b.symlinks.push(p);
            } else {
                let w = dir_w || writable_mode(st.st_uid, wide(st.st_mode), u.uid);
                add(&mut b, name, p, w);
            }
        }
    }
    b
}

fn binaries_check(u: &AgentUser, b: &Bins, id: String) -> Check {
    const TITLE: &str = "agent binaries not writable by the agent user";
    if b.found.is_empty() && b.symlinks.is_empty() && b.symlinked_dirs.is_empty() {
        return Check::new(id, Status::Info, TITLE, "no agent binary found");
    }
    let mut warn: Vec<String> = b
        .writable
        .iter()
        .map(|p| {
            format!(
                "{} is writable by {}: the agent can patch itself and skip hooks (install agents system-wide)",
                p.display(),
                u.name
            )
        })
        .collect();
    warn.extend(b.symlinks.iter().map(|p| {
        format!(
            "{} is a symlink: not followed (check where it points; install agents system-wide)",
            p.display()
        )
    }));
    warn.extend(b.symlinked_dirs.iter().map(|p| {
        format!(
            "{} is a symlink or lies below one: not followed (check where it points; install agents system-wide)",
            p.display()
        )
    }));
    if warn.is_empty() {
        let list: Vec<String> = b
            .found
            .iter()
            .map(|(_, p)| p.display().to_string())
            .collect();
        Check::new(id, Status::Pass, TITLE, list.join(", "))
    } else {
        Check::new(id, Status::Warn, TITLE, warn.join("; "))
    }
}

/// `claude --version`, only when the caller checks itself: doctor never
/// runs an agent's binary as root (or as anyone else).
fn version_check(ctx: &Ctx, u: &AgentUser, found: &[(&str, PathBuf)], id: String) -> Check {
    const TITLE: &str = "agent versions";
    if ctx.as_root || rustix::process::geteuid().is_root() || u.uid != real_uid() {
        return Check::new(
            id,
            Status::Info,
            TITLE,
            format!("not checked as root (run saiife doctor as {})", u.name),
        );
    }
    let Some((_, bin)) = found.iter().find(|(n, _)| *n == "claude") else {
        return Check::new(id, Status::Info, TITLE, "Claude Code not found");
    };
    let Some(prog) = bin.to_str() else {
        return Check::new(
            id,
            Status::Warn,
            TITLE,
            format!("{}: not a UTF-8 path", bin.display()),
        );
    };
    let out = match ctx.host.run(prog, &["--version"], VERSION_TIMEOUT) {
        Ok(o) if o.status == 0 => o.stdout,
        Ok(o) => {
            return Check::new(
                id,
                Status::Warn,
                TITLE,
                format!("{prog} --version failed (exit {})", o.status),
            )
        }
        Err(e) => return Check::new(id, Status::Warn, TITLE, format!("{prog} --version: {e}")),
    };
    match parse_agent_version(&out) {
        None => Check::new(
            id,
            Status::Warn,
            TITLE,
            format!("no version in the output of {prog} --version"),
        ),
        Some(v) if v < CLAUDE_MIN => Check::new(
            id,
            Status::Fail,
            TITLE,
            format!(
                "Claude Code {} is older than {} (onFailure: \"block\")",
                fmt_version(v),
                fmt_version(CLAUDE_MIN)
            ),
        ),
        Some(v) => Check::new(
            id,
            Status::Pass,
            TITLE,
            format!("Claude Code {}", fmt_version(v)),
        ),
    }
}

/// A scope's `projects` glob up to its first wildcard, as a directory.
fn glob_root(glob: &str) -> Option<&str> {
    let Some(i) = glob.find(['*', '?', '[', '{']) else {
        return Some(glob.trim_end_matches('/'))
            .filter(|s| !s.is_empty())
            .or(Some("/"));
    };
    let cut = glob[..i].rfind('/')?;
    Some(if cut == 0 { "/" } else { &glob[..cut] })
}

/// The project roots of every scope `u` belongs to, below the layout's
/// root (`~/` is `u`'s home).
fn project_roots(ctx: &Ctx, u: &AgentUser) -> Vec<PathBuf> {
    let Ok(p) = &ctx.config else {
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = Vec::new();
    for scope in &p.config.scope {
        let member = scope
            .users
            .iter()
            .any(|e| match e.strip_prefix(GROUP_PREFIX) {
                // Unreadable: no membership here, and `checks` fails the run.
                Some(g) => group_users(ctx, g).is_ok_and(|us| us.contains(&u.name)),
                None => e == &u.name,
            });
        if !member {
            continue;
        }
        for glob in &scope.projects {
            let Some(root) = glob_root(glob) else {
                continue;
            };
            let path = match root.strip_prefix("~/") {
                Some(rel) if !u.home.as_os_str().is_empty() => Some(u.home.join(rel)),
                Some(_) => None,
                None if root.starts_with('/') => rooted(ctx, Path::new(root)),
                None => None,
            };
            if let Some(path) = path.filter(|p| !out.contains(p)) {
                out.push(path);
            }
        }
    }
    out
}

/// The URL's host is this machine.
fn is_local_url(url: &str) -> bool {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let auth = rest.split(['/', '?', '#']).next().unwrap_or("");
    let auth = auth.rsplit_once('@').map_or(auth, |(_, h)| h);
    let host = match auth.strip_prefix('[') {
        Some(r) => r.split(']').next().unwrap_or(""),
        None => auth.split(':').next().unwrap_or(""),
    };
    matches!(
        host.to_ascii_lowercase().as_str(),
        "localhost" | "127.0.0.1" | "::1"
    )
}

/// The proxy Claude Code would use for the co-sign request: the caller's environment on
/// a self-check (as root it is root's, not the agent user's), then the `env` of the
/// user's `~/.claude/settings.json`, which overwrites it.
fn proxy(ctx: &Ctx, u: &AgentUser, id: String) -> Check {
    let mut layers = Vec::new();
    if !ctx.as_root {
        layers.push(EnvLayer::from_lookup("the environment".into(), |k| {
            ctx.host.env_var(k)
        }));
    }
    if !u.home.as_os_str().is_empty() {
        if let Some(b) = read_under(&u.home, ".claude/settings.json") {
            layers.push(EnvLayer::from_settings(
                "~/.claude/settings.json".into(),
                &b,
            ));
        }
    }
    proxy_check(id, &layers)
}

/// Decision 5: the model login is information, never a failure.
fn model_login(u: &AgentUser, id: String) -> Check {
    const TITLE: &str = "model login";
    let mut local = false;
    if !u.home.as_os_str().is_empty() {
        if let Some(v) = read_under(&u.home, ".claude/settings.json")
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        {
            local |= v["env"]["ANTHROPIC_BASE_URL"]
                .as_str()
                .is_some_and(is_local_url);
        }
        if let Some(t) = read_under(&u.home, ".codex/config.toml")
            .and_then(|b| String::from_utf8(b).ok())
            .and_then(|t| t.parse::<toml::Table>().ok())
        {
            local |= t
                .get("model_providers")
                .and_then(|m| m.as_table())
                .is_some_and(|m| {
                    m.values().any(|p| {
                        p.get("base_url")
                            .and_then(|b| b.as_str())
                            .is_some_and(is_local_url)
                    })
                });
        }
    }
    Check::new(
        id,
        Status::Info,
        TITLE,
        if local { LOCAL_MODEL } else { OWN_LOGIN },
    )
}

/// §12: project hooks of a managed agent left from developer mode.
fn leftover_hooks(ctx: &Ctx, u: &AgentUser, id: String) -> Check {
    const TITLE: &str = "no leftover project hooks";
    let managed: Vec<String> = match &ctx.installed {
        Some(i) => i.agents.iter().map(|a| a.agent.clone()).collect(),
        None => AGENT_BINARIES.iter().map(|a| a.to_string()).collect(),
    };
    let mut projects: Vec<String> = Vec::new();
    if !u.home.as_os_str().is_empty() {
        if let Some((dir, names)) = secrets::list_under(&u.home, RECORDS) {
            for name in names
                .iter()
                .filter(|n| n.to_string_lossy().ends_with(".json"))
            {
                let Some(rec) =
                    read_at(&dir, name).and_then(|b| serde_json::from_slice::<Integrity>(&b).ok())
                else {
                    continue;
                };
                let hooked = rec.hooks.iter().any(|(agent, h)| {
                    managed.contains(agent) && (h.error.is_none() || h.off_failed)
                });
                if hooked && !projects.contains(&rec.project) {
                    projects.push(rec.project);
                }
            }
        }
    }
    projects.sort();
    if projects.is_empty() {
        Check::new(id, Status::Pass, TITLE, "")
    } else {
        let list: Vec<String> = projects
            .iter()
            .map(|p| format!("run saiife init --off in {}", shell_quote(&sanitize(p))))
            .collect();
        Check::new(id, Status::Warn, TITLE, list.join("; "))
    }
}

/// `s` in single quotes for a POSIX shell (`'` becomes `'\''`).
fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// The nft binaries looked for, in order.
const NFT_PATHS: [&str; 3] = ["/usr/sbin/nft", "/usr/bin/nft", "/sbin/nft"];
const NFT_TIMEOUT: Duration = Duration::from_secs(10);
/// The table the egress recipe (docs/egress.md) creates.
const EGRESS_TABLE: &str = "saiife_egress";
const EGRESS_HINT: &str = "no egress rules for this dedicated account: it can send data to any host. See docs/egress.md for an nftables recipe (Linux)";

/// A dedicated agent account: no login shell, or named in
/// `[doctor] dedicated_accounts`.
fn dedicated(ctx: &Ctx, passwd: &str, u: &AgentUser) -> bool {
    if let Ok(p) = &ctx.config {
        if p.config.doctor.dedicated_accounts.contains(&u.name) {
            return true;
        }
    }
    let shell = passwd
        .lines()
        .find_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            (f.len() >= 7 && f[0] == u.name).then(|| f[6].to_string())
        })
        .or_else(|| ctx.host.user(&u.name).map(|i| i.shell));
    match shell {
        None => false,
        Some(sh) => {
            let base = sh.rsplit('/').next().unwrap_or("");
            // An empty shell field means /bin/sh: a login shell.
            base == "nologin" || base == "false"
        }
    }
}

#[derive(Clone, Copy)]
enum Egress {
    Present,
    Missing,
    /// Why nothing could be said.
    Unknown(&'static str),
}

/// Looks for the `saiife_egress` table with `nft list tables`: only as
/// root, only from a root-owned binary on the real machine.
fn egress_table(ctx: &Ctx) -> Egress {
    if !ctx.as_root {
        return Egress::Unknown("not checked (run as root)");
    }
    let Some(nft) = NFT_PATHS.iter().find(|p| ctx.layout.at(p).is_file()) else {
        return Egress::Unknown("nft is not installed: egress rules not checked");
    };
    // Only on the real machine is the binary's owner meaningful (a test tree
    // is owned by the test user), so the root-owned, not group/other-writable
    // guard applies there; elsewhere the fake host stands in for `nft`.
    if ctx.layout.is_system() {
        use std::os::unix::fs::MetadataExt;
        let safe = fs::metadata(ctx.layout.at(nft))
            .map(|m| m.uid() == 0 && m.mode() & 0o022 == 0)
            .unwrap_or(false);
        if !safe {
            return Egress::Unknown("nft is not root-owned: egress rules not checked");
        }
    }
    match ctx.host.run(nft, &["list", "tables"], NFT_TIMEOUT) {
        Ok(o) if o.status == 0 => {
            if o.stdout
                .lines()
                .any(|l| l.split_whitespace().last() == Some(EGRESS_TABLE))
            {
                Egress::Present
            } else {
                Egress::Missing
            }
        }
        _ => Egress::Unknown("nft list tables failed: egress rules not checked"),
    }
}

fn egress_check(u: &AgentUser, e: Egress, id: String) -> Check {
    let title = format!("egress rules for {}", u.name);
    match e {
        Egress::Present => Check::new(id, Status::Pass, title, ""),
        Egress::Missing => Check::new(id, Status::Info, title, EGRESS_HINT),
        Egress::Unknown(why) => Check::new(
            id,
            Status::Info,
            title,
            format!("{why}; see docs/egress.md"),
        ),
    }
}

/// §5.6: `/proc` must not hide agent processes from the daemon.
fn hidepid(ctx: &Ctx) -> Check {
    const ID: &str = "proc.hidepid";
    const TITLE: &str = "/proc shows every process to the daemon";
    let mut text = String::new();
    let read = fs::File::open(ctx.layout.at(MOUNTS))
        .and_then(|f| f.take(secrets::MAX_READ).read_to_string(&mut text));
    if let Err(e) = read {
        return Check::new(
            ID,
            Status::Info,
            TITLE,
            format!("cannot read {MOUNTS}: {e}"),
        );
    }
    let hiding = text.lines().any(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        f.len() >= 4
            && f[1] == "/proc"
            && f[2] == "proc"
            && f[3].split(',').any(|o| {
                matches!(
                    o,
                    "hidepid=1"
                        | "hidepid=2"
                        | "hidepid=4"
                        | "hidepid=invisible"
                        | "hidepid=noaccess"
                        | "hidepid=ptraceable"
                )
            })
    });
    if hiding {
        Check::new(
            ID,
            Status::Warn,
            TITLE,
            "/proc is mounted with hidepid: the daemon cannot see agent processes to attribute sessions",
        )
    } else {
        Check::new(ID, Status::Pass, TITLE, "")
    }
}

/// The boxes section (plan 35): the box preflight's checks
/// (`saiife_boxhost::preflight`), one per line, on the paths under the
/// layout. Locked: only once `system install --boxes` wrote the box unit
/// (boxes are optional), each failure a `fail`. Personal: the caller's box
/// layout, each failure `info` (nothing personal needs boxes).
#[cfg(target_os = "linux")]
pub fn boxes(ctx: &Ctx) -> Vec<Check> {
    boxes_with(ctx, &|k| std::env::var_os(k))
}

/// M5: a build without the `boxes` feature says so first.
#[cfg(target_os = "linux")]
fn boxes_with(ctx: &Ctx, env: &dyn Fn(&str) -> Option<std::ffi::OsString>) -> Vec<Check> {
    let mut out = boxes_checks(ctx, env);
    if !ctx.opts.boxes_enabled {
        out.insert(
            0,
            Check::new(
                "boxes.build",
                Status::Info,
                "boxes",
                "this build has boxes disabled (feature `boxes`)",
            ),
        );
    }
    out
}

#[cfg(target_os = "linux")]
fn boxes_checks(ctx: &Ctx, env: &dyn Fn(&str) -> Option<std::ffi::OsString>) -> Vec<Check> {
    use crate::boxes_install::{
        box_unit_path, BOXES_DIR, BOX_STATE_DIR, IMAGES_DIR, VAULT_DIR, VMM_DIR,
    };
    use saiife_boxes::template::TIERS;
    use saiife_boxhost::layout::{image_records_in, Layout as BoxLayout};
    use saiife_boxhost::preflight;
    use saiife_boxhost::tools::Tools;

    const TITLE: &str = "boxes";
    let at = |p: &Path| ctx.layout.try_at(p).unwrap_or_else(|_| p.to_path_buf());
    let locked = ctx.locked();
    let (layout, image_records) = if locked {
        let missing: Vec<String> = TIERS
            .iter()
            .map(box_unit_path)
            .filter(|p| fs::symlink_metadata(ctx.layout.at(p)).is_err())
            .collect();
        if !missing.is_empty() && missing.len() < TIERS.len() {
            return vec![Check::new(
                "boxes.installed",
                Status::Fail,
                TITLE,
                format!(
                    "box units missing ({}): {}",
                    missing.join(", "),
                    preflight::INSTALL_HINT
                ),
            )];
        }
        if !missing.is_empty() {
            return vec![Check::new(
                "boxes.installed",
                Status::Info,
                TITLE,
                format!(
                    "boxes are not installed (optional): {}",
                    preflight::INSTALL_HINT
                ),
            )];
        }
        let records = image_records_in(Path::new(crate::layout::STATE_DIR), true);
        let records = ctx.layout.at(&records.to_string_lossy());
        (
            BoxLayout {
                boxes: ctx.layout.at(BOXES_DIR),
                images: ctx.layout.at(IMAGES_DIR),
                vmm: ctx.layout.at(VMM_DIR),
                vault: ctx.layout.at(VAULT_DIR),
                locked: true,
            },
            records,
        )
    } else {
        let home = ctx.opts.home.as_deref();
        let data_home = env("XDG_DATA_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| {
                home.filter(|h| h.is_absolute())
                    .map(|h| h.join(".local/share"))
            });
        let paths = crate::personal::personal_paths(env, home);
        let (Ok(paths), Some(data_home)) = (paths, data_home) else {
            return vec![Check::new(
                "boxes.installed",
                Status::Info,
                TITLE,
                "cannot find your saiife dirs (HOME, XDG_RUNTIME_DIR): boxes not checked",
            )];
        };
        let p = BoxLayout::personal(&paths.state_dir, &data_home);
        (
            BoxLayout {
                boxes: at(&p.boxes),
                images: at(&p.images),
                vmm: at(&p.vmm),
                vault: at(&p.vault),
                locked: false,
            },
            at(&image_records_in(&paths.state_dir, false)),
        )
    };
    let vmm = layout.vmm.clone();
    let tools = Tools::system(&layout.vmm).map_paths(&|p| {
        if p.starts_with(&vmm) {
            p.to_path_buf()
        } else {
            at(p)
        }
    });
    let found = preflight::checks(
        &layout,
        &image_records,
        &tools,
        &ctx.layout.at("/dev/kvm"),
        crate::sandbox::landlock_abi(),
    );
    // I-B: locked, `/var/lib/saiife-box` is root:saiife-box 0750. A user
    // outside the group cannot see the box dirs or the image store: one
    // Info line, and only the world-readable checks.
    let as_root = ctx.as_root || rustix::process::geteuid().is_root();
    let hidden = locked
        && !as_root
        && matches!(
            fs::read_dir(ctx.layout.at(BOX_STATE_DIR)),
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied
        );
    // The image manifests are the daemon's own (plan 36 R24): locked,
    // `/var/lib/saiife/images` is the daemon user's 0700 dir, so a user
    // who cannot read it gets no image line rather than a false failure.
    let records_hidden = locked
        && !as_root
        && matches!(
            fs::read_dir(&image_records),
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied
        );
    let found: Vec<_> = if hidden {
        found
            .into_iter()
            .filter(|c| {
                matches!(
                    c.name,
                    "vmm" | "firmware" | "qemu-img" | "mke2fs" | "landlock"
                )
            })
            .collect()
    } else if records_hidden {
        found.into_iter().filter(|c| c.name != "image").collect()
    } else {
        found
    };
    let failed = if locked { Status::Fail } else { Status::Info };
    let calc = if locked {
        calc_checks(ctx, !hidden)
    } else {
        Vec::new()
    };
    let head = (hidden || records_hidden).then(|| {
        Check::new(
            "boxes.access",
            Status::Info,
            TITLE,
            "not checked as you (run \"sudo saiife doctor\")",
        )
    });
    head.into_iter()
        .chain(found.into_iter().map(|c| {
            Check::new(
                format!("boxes.{}", c.name),
                if c.ok { Status::Pass } else { failed },
                format!("{TITLE}: {}", c.name),
                sanitize(&c.detail),
            )
        }))
        .chain(calc)
        .collect()
}

/// Locked boxes (plan 52 R52-8): the calculator template unit is there,
/// and `calc/` is the daemon's, group `saiife-calc`, 3770: the dir the
/// daemon makes calculator box dirs in. Any other owner, group or mode is
/// a failure; `dir_readable` is false when `/var/lib/saiife-box` is not
/// ours to read (the dir is then not checked).
#[cfg(target_os = "linux")]
fn calc_checks(ctx: &Ctx, dir_readable: bool) -> Vec<Check> {
    use crate::boxes_install::{
        BOX_GROUP, BOX_USER, CALC_DIR, CALC_GROUP, CALC_UNIT_PATH, CALC_USER, IMAGES_DIR,
        IMAGES_GROUP, MODE_CALC, MODE_RO,
    };
    const TITLE: &str = "boxes: calculator";
    let mut out = Vec::new();
    // D52-2: the two VMM users share no group. A calculator VMM in
    // saiife-box could read the agent boxes' dirs and memory snapshots.
    let has = |group: &str, user: &str| {
        ctx.host
            .group_members(group)
            .is_some_and(|m| m.iter().any(|u| u == user))
    };
    let mut cross = Vec::new();
    for (group, user) in [
        (BOX_GROUP, CALC_USER),
        (CALC_GROUP, BOX_USER),
        (IMAGES_GROUP, CALC_USER),
        (IMAGES_GROUP, BOX_USER),
    ] {
        if has(group, user) {
            cross.push(format!("{user} is in group {group}"));
        }
    }
    out.push(if cross.is_empty() {
        Check::new(
            "boxes.calc-groups",
            Status::Pass,
            TITLE,
            "saiife-calc and saiife-box share no group",
        )
    } else {
        Check::new(
            "boxes.calc-groups",
            Status::Fail,
            TITLE,
            format!(
                "{}: remove the membership (the units name saiife-images themselves)",
                cross.join(", ")
            ),
        )
    });
    let unit = ctx.layout.at(CALC_UNIT_PATH);
    out.push(if fs::symlink_metadata(&unit).is_ok() {
        Check::new(
            "boxes.calc-unit",
            Status::Pass,
            TITLE,
            format!("{CALC_UNIT_PATH} is installed"),
        )
    } else {
        Check::new(
            "boxes.calc-unit",
            Status::Fail,
            TITLE,
            format!(
                "{CALC_UNIT_PATH} is missing: {}",
                saiife_boxhost::preflight::INSTALL_HINT
            ),
        )
    });
    if !dir_readable {
        return out;
    }
    let dir = ctx.layout.at(CALC_DIR);
    let want_uid = ctx.host.user(ctx.layout.daemon_user()).map(|u| u.uid);
    let want_gid = ctx.host.group_id(CALC_GROUP);
    let (status, detail) = match fs::symlink_metadata(&dir) {
        Err(e) => (Status::Fail, format!("{CALC_DIR}: {e}")),
        Ok(m) if !m.is_dir() => (Status::Fail, format!("{CALC_DIR} is not a directory")),
        Ok(m) => {
            let mode = m.mode() & 0o7777;
            let mut bad = Vec::new();
            if Some(m.uid()) != want_uid {
                bad.push(format!(
                    "owner uid {} is not the daemon's ({})",
                    m.uid(),
                    ctx.layout.daemon_user()
                ));
            }
            if Some(m.gid()) != want_gid {
                bad.push(format!("group gid {} is not {CALC_GROUP}", m.gid()));
            }
            if mode != MODE_CALC {
                bad.push(format!("mode {mode:o} is not {MODE_CALC:o}"));
            }
            if bad.is_empty() {
                (
                    Status::Pass,
                    format!(
                        "{CALC_DIR} is {}:{CALC_GROUP} {MODE_CALC:o}",
                        ctx.layout.daemon_user()
                    ),
                )
            } else {
                (
                    Status::Fail,
                    format!(
                        "{CALC_DIR}: {}: {}",
                        bad.join(", "),
                        saiife_boxhost::preflight::INSTALL_HINT
                    ),
                )
            }
        }
    };
    out.push(Check::new("boxes.calc-dir", status, TITLE, detail));
    // images/ is group saiife-images 2750: both VMM units read it through
    // that group alone.
    let images = ctx.layout.at(IMAGES_DIR);
    let want = ctx.host.group_id(IMAGES_GROUP);
    let (status, detail) = match fs::symlink_metadata(&images) {
        Err(e) => (Status::Fail, format!("{IMAGES_DIR}: {e}")),
        Ok(m) => {
            let mode = m.mode() & 0o7777;
            let mut bad = Vec::new();
            if Some(m.gid()) != want {
                bad.push(format!("group gid {} is not {IMAGES_GROUP}", m.gid()));
            }
            if mode != MODE_RO {
                bad.push(format!("mode {mode:o} is not {MODE_RO:o}"));
            }
            if bad.is_empty() {
                (
                    Status::Pass,
                    format!("{IMAGES_DIR} is group {IMAGES_GROUP} {MODE_RO:o}"),
                )
            } else {
                (
                    Status::Fail,
                    format!(
                        "{IMAGES_DIR}: {}: {}",
                        bad.join(", "),
                        saiife_boxhost::preflight::INSTALL_HINT
                    ),
                )
            }
        }
    };
    out.push(Check::new("boxes.images-dir", status, TITLE, detail));
    out
}

// The fixtures are a Linux machine's (`/etc/passwd`, `/proc`, nft).
#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::super::{run, Ctx, DoctorOptions, Report, Status};
    use super::*;
    use crate::host::{CmdOutput, FakeHost, Host, UserInfo};
    use crate::layout::*;
    use crate::testing::fake_install;
    use saiife_agents::integrity::{HookRecord, Integrity, INTEGRITY_VERSION};
    use saiife_policy::installed::read_installed;
    use saiife_policy::{load_and_check, FixedDirectory};
    use std::collections::BTreeMap;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use tempfile::TempDir;

    fn me() -> (u32, u32) {
        (
            rustix::process::getuid().as_raw(),
            rustix::process::getgid().as_raw(),
        )
    }

    /// A fake install with agent users whose homes live under the root.
    struct T {
        _dir: TempDir,
        layout: Layout,
        host: FakeHost,
        passwd: String,
        group: String,
    }

    impl T {
        /// `as_root`: the fake host reports euid 0 (the real process never
        /// is root).
        fn new(as_root: bool) -> T {
            let dir = tempfile::tempdir().unwrap();
            fake_install(dir.path());
            let layout = Layout::under(dir.path());
            let host = FakeHost::open(dir.path()).unwrap();
            if as_root {
                host.set(|s| s.euid = 0);
            }
            let t = T {
                _dir: dir,
                layout,
                host,
                passwd: String::new(),
                group: String::new(),
            };
            fs::write(t.at("/etc/passwd"), "").unwrap();
            t
        }

        fn at(&self, p: &str) -> PathBuf {
            self.layout.at(p)
        }

        /// A user in the directory, the fake host and (`local`) the
        /// root's `/etc/passwd`, with a home at `<root>/home/<name>`.
        fn user(&mut self, name: &str, uid: u32, gid: u32, local: bool) -> PathBuf {
            let line = format!("{name}:x:{uid}:{gid}::/home/{name}:/bin/sh\n");
            self.passwd.push_str(&line);
            if local {
                let mut p = fs::read_to_string(self.at("/etc/passwd")).unwrap();
                p.push_str(&line);
                fs::write(self.at("/etc/passwd"), p).unwrap();
            }
            let home = PathBuf::from(format!("/home/{name}"));
            self.host.set(|s| {
                s.users.insert(
                    name.to_string(),
                    UserInfo {
                        uid,
                        gid,
                        home: home.clone(),
                        shell: "/bin/sh".into(),
                    },
                );
            });
            let h = self.layout.try_at(&home).unwrap();
            fs::create_dir_all(&h).unwrap();
            h
        }

        /// The calling user (the test process's uid). Its primary gid is
        /// not the test gid, which the fake host gives every unknown group.
        fn me(&mut self, name: &str) -> PathBuf {
            let (uid, _) = me();
            self.user(name, uid, 4242, true)
        }

        fn group_line(&mut self, line: &str) {
            self.group.push_str(line);
            self.group.push('\n');
        }

        fn append_config(&self, text: &str) {
            let p = self.at(CONFIG);
            let mut c = fs::read_to_string(&p).unwrap();
            c.push_str(text);
            fs::write(&p, c).unwrap();
        }

        fn canned(&self, line: &str, status: i32, stdout: &str) {
            self.host.set(|s| {
                s.run.insert(
                    line.to_string(),
                    CmdOutput {
                        status,
                        stdout: stdout.to_string(),
                        stderr: String::new(),
                    },
                );
            });
        }

        fn sudo_installed(&self) {
            fs::create_dir_all(self.at("/usr/bin")).unwrap();
            fs::write(self.at(crate::host::SUDO), "").unwrap();
        }

        fn dir(&self) -> FixedDirectory {
            FixedDirectory::from_text(&self.passwd, &self.group)
        }

        fn doctor_opts(&self, opts: DoctorOptions) -> Report {
            run(&self.layout, &self.host, &self.dir(), &opts)
        }

        fn doctor(&self) -> Report {
            self.doctor_opts(DoctorOptions::default())
        }

        fn users(&self) -> Vec<String> {
            let dir = self.dir();
            let opts = DoctorOptions::default();
            let ctx = Ctx {
                layout: &self.layout,
                host: &self.host,
                dir: &dir,
                installed: read_installed(&self.at(INSTALLED)).unwrap(),
                installed_error: None,
                config: load_and_check(&self.at(CONFIG), &dir).map_err(|e| e.to_string()),
                as_root: self.host.euid() == 0,
                opts: &opts,
            };
            agent_users(&ctx).into_iter().map(|u| u.name).collect()
        }
    }

    fn get<'r>(r: &'r Report, id: &str) -> &'r Check {
        r.checks
            .iter()
            .find(|c| c.id == id)
            .unwrap_or_else(|| panic!("no check {id} in\n{}", r.to_text()))
    }

    fn status(r: &Report, id: &str) -> Status {
        get(r, id).status
    }

    #[test]
    fn version_parse() {
        assert_eq!(
            parse_agent_version("2.1.294 (Claude Code)"),
            Some((2, 1, 294))
        );
        assert_eq!(parse_agent_version("codex-cli v0.45.0\n"), Some((0, 45, 0)));
        assert_eq!(
            parse_agent_version("version 1.2 then 3.4.5.6"),
            Some((3, 4, 5))
        );
        assert_eq!(parse_agent_version("no version"), None);
        assert_eq!(parse_agent_version("1.2"), None);
    }

    #[test]
    fn nss_only_user_fails() {
        let mut t = T::new(true);
        t.user("ldapuser", 5001, 5001, false);
        t.user("local", 5002, 5002, true);
        t.append_config(
            "\n[[scope]]\nname = \"a\"\nusers = [\"ldapuser\"]\n[[scope]]\nname = \"b\"\nusers = [\"local\"]\n",
        );
        let r = t.doctor();
        let c = get(&r, "user.ldapuser.passwd");
        assert_eq!(c.status, Status::Fail, "{}", r.to_text());
        assert_eq!(
            c.detail,
            "ldapuser is not in /etc/passwd (NSS-only): locked-mode hooks deny every call for this user"
        );
        assert_eq!(status(&r, "user.local.passwd"), Status::Pass);
    }

    #[test]
    fn unknown_user_option_fails() {
        let t = T::new(true);
        let r = t.doctor_opts(DoctorOptions {
            user: Some("ghost".into()),
            ..Default::default()
        });
        assert_eq!(
            status(&r, "user.ghost.passwd"),
            Status::Fail,
            "{}",
            r.to_text()
        );
    }

    #[test]
    fn docker_group_member_fails() {
        let mut t = T::new(true);
        t.user("agent", 5001, 5001, true);
        t.append_config("\n[[scope]]\nname = \"a\"\nusers = [\"agent\"]\n");
        t.host.set(|s| {
            s.groups.insert("docker".into(), 990);
            s.members.insert("docker".into(), vec!["agent".into()]);
        });
        let r = t.doctor();
        let c = get(&r, "user.agent.root");
        assert_eq!(c.status, Status::Fail, "{}", r.to_text());
        assert!(c.detail.contains("docker"), "{c:?}");
    }

    #[test]
    fn primary_group_root_equivalent_fails() {
        let mut t = T::new(true);
        t.user("agent", 5001, 6, true);
        t.append_config("\n[[scope]]\nname = \"a\"\nusers = [\"agent\"]\n");
        t.host.set(|s| {
            s.groups.insert("disk".into(), 6);
        });
        let r = t.doctor();
        let c = get(&r, "user.agent.root");
        assert_eq!(c.status, Status::Fail, "{}", r.to_text());
        assert!(c.detail.contains("disk"), "{c:?}");
    }

    #[test]
    fn nopasswd_rule_fails() {
        let mut t = T::new(true);
        t.user("agent", 5001, 5001, true);
        t.append_config("\n[[scope]]\nname = \"a\"\nusers = [\"agent\"]\n");
        t.sudo_installed();
        t.canned(
            "/usr/bin/sudo -n -l -U agent",
            0,
            "User agent may run the following commands on host:\n    (ALL) NOPASSWD: ALL\n",
        );
        let r = t.doctor();
        let c = get(&r, "user.agent.root");
        assert_eq!(c.status, Status::Fail, "{}", r.to_text());
        assert!(c.detail.contains("NOPASSWD"), "{c:?}");
        // As root, the user's own `sudo -n true` is never tried.
        let calls = t.host.state().calls;
        assert!(
            !calls.iter().any(|c| c == "/usr/bin/sudo -n true"),
            "{calls:?}"
        );
    }

    #[test]
    fn password_sudo_passes() {
        // As root: rules that need a password.
        let mut t = T::new(true);
        t.user("agent", 5001, 5001, true);
        t.append_config("\n[[scope]]\nname = \"a\"\nusers = [\"agent\"]\n");
        t.sudo_installed();
        t.canned(
            "/usr/bin/sudo -n -l -U agent",
            0,
            "User agent may run the following commands on host:\n    (ALL) ALL\n",
        );
        let r = t.doctor();
        assert_eq!(
            status(&r, "user.agent.root"),
            Status::Pass,
            "{}",
            r.to_text()
        );

        // As the user: `sudo -n true` fails (needs a password).
        let mut t = T::new(false);
        t.me("me");
        t.sudo_installed();
        t.canned("/usr/bin/sudo -n true", 1, "");
        let r = t.doctor();
        assert_eq!(status(&r, "user.me.root"), Status::Pass, "{}", r.to_text());
        // And succeeds without one: fail.
        t.canned("/usr/bin/sudo -n true", 0, "");
        let r = t.doctor();
        assert_eq!(status(&r, "user.me.root"), Status::Fail, "{}", r.to_text());
    }

    #[test]
    fn sudo_missing_passes_with_detail() {
        let mut t = T::new(false);
        t.me("me");
        let r = t.doctor();
        let c = get(&r, "user.me.root");
        assert_eq!(c.status, Status::Pass, "{}", r.to_text());
        assert!(c.detail.contains("sudo not installed"), "{c:?}");
        let calls = t.host.state().calls;
        assert!(!calls.iter().any(|c| c.contains("sudo")), "{calls:?}");
    }

    #[test]
    fn user_writable_agent_binary_warns() {
        let mut t = T::new(true);
        let (uid, gid) = me();
        let home = t.user("agent", uid, gid, true);
        t.append_config("\n[[scope]]\nname = \"a\"\nusers = [\"agent\"]\n");
        let bin = home.join(".local/bin/claude");
        fs::create_dir_all(bin.parent().unwrap()).unwrap();
        fs::write(&bin, "#!/bin/sh\n").unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
        let r = t.doctor();
        let c = get(&r, "user.agent.agent-binaries");
        assert_eq!(c.status, Status::Warn, "{}", r.to_text());
        assert!(
            c.detail.contains(&format!(
                "{} is writable by agent: the agent can patch itself and skip hooks (install agents system-wide)",
                bin.display()
            )),
            "{c:?}"
        );
        // Root never runs the agent's binary.
        let a = get(&r, "user.agent.agent-version");
        assert_eq!(a.status, Status::Info);
        assert_eq!(a.detail, "not checked as root (run saiife doctor as agent)");
        assert!(t.host.state().calls.iter().all(|c| !c.contains("claude")));
    }

    #[test]
    fn claude_version_gate() {
        let mut t = T::new(false);
        let home = t.me("me");
        let bin = home.join(".local/bin/claude");
        fs::create_dir_all(bin.parent().unwrap()).unwrap();
        fs::write(&bin, "").unwrap();
        let line = format!("{} --version", bin.display());

        t.canned(&line, 0, "2.1.294 (Claude Code)\n");
        let r = t.doctor();
        let c = get(&r, "user.me.agent-version");
        assert_eq!(c.status, Status::Fail, "{}", r.to_text());
        assert_eq!(
            c.detail,
            "Claude Code 2.1.294 is older than 2.1.295 (onFailure: \"block\")"
        );

        t.canned(&line, 0, "2.1.308 (Claude Code)\n");
        let r = t.doctor();
        assert_eq!(
            status(&r, "user.me.agent-version"),
            Status::Pass,
            "{}",
            r.to_text()
        );
    }

    #[test]
    fn hidepid_warns() {
        let t = T::new(true);
        fs::create_dir_all(t.at("/proc")).unwrap();
        fs::write(
            t.at("/proc/mounts"),
            "sysfs /sys sysfs rw 0 0\nproc /proc proc rw,hidepid=invisible 0 0\n",
        )
        .unwrap();
        let r = t.doctor();
        assert_eq!(status(&r, "proc.hidepid"), Status::Warn, "{}", r.to_text());

        fs::write(t.at("/proc/mounts"), "proc /proc proc rw,nosuid 0 0\n").unwrap();
        let r = t.doctor();
        assert_eq!(status(&r, "proc.hidepid"), Status::Pass, "{}", r.to_text());
    }

    #[test]
    fn scope_group_users_expanded() {
        let mut t = T::new(true);
        t.user("alice", 5001, 5001, true);
        t.user("bob", 5002, 3000, true);
        t.user("carol", 5003, 5003, true);
        t.group_line("devs:x:3000:alice");
        t.append_config(
            "\n[[scope]]\nname = \"d\"\nusers = [\"group:devs\"]\n[[scope]]\nname = \"c\"\nusers = [\"carol\", \"carol\"]\n",
        );
        assert_eq!(t.users(), ["alice", "bob", "carol"]);
        // Not root: only the caller.
        let mut t = T::new(false);
        t.me("me");
        t.user("alice", 5001, 5001, true);
        t.append_config("\n[[scope]]\nname = \"a\"\nusers = [\"alice\"]\n");
        assert_eq!(t.users(), ["me"]);
    }

    #[test]
    fn unreadable_scope_group_fails_the_scan() {
        let mut t = T::new(true);
        t.user("alice", 5001, 5001, true);
        t.user("bob", 5002, 3000, true);
        t.group_line("devs:x:3000:alice");
        t.append_config("\n[[scope]]\nname = \"d\"\nusers = [\"group:devs\"]\n");
        let r = t.doctor();
        assert!(!r.checks.iter().any(|c| c.id == "scope.group.devs"));
        // The directory cannot list devs' primary members (dscl failing).
        t.host.set(|s| s.fail_primary_gid = vec![3000]);
        let r = t.doctor();
        let c = get(&r, "scope.group.devs");
        assert_eq!(c.status, Status::Fail, "{}", r.to_text());
        assert!(
            c.detail
                .starts_with("could not list members of group devs: "),
            "{c:?}"
        );
        // The partial list is never taken as complete.
        assert!(!r.checks.iter().any(|c| c.id == "secrets.none"));
        assert!(get(&r, "secrets.incomplete")
            .detail
            .contains("members of group devs unknown"));
    }

    fn nologin_user(t: &mut T, name: &str, uid: u32) {
        t.user(name, uid, uid, true);
        let p = t.at("/etc/passwd");
        let text = fs::read_to_string(&p).unwrap().replace(
            &format!("/home/{name}:/bin/sh"),
            &format!("/home/{name}:/usr/sbin/nologin"),
        );
        fs::write(&p, text).unwrap();
    }

    fn fake_nft(t: &T, tables: &str) {
        fs::create_dir_all(t.at("/usr/sbin")).unwrap();
        fs::write(t.at("/usr/sbin/nft"), "").unwrap();
        t.canned("/usr/sbin/nft list tables", 0, tables);
    }

    const SCOPE: &str = "\n[[scope]]\nname = \"a\"\nusers = [\"bot\", \"alice\"]\n";

    #[test]
    fn egress_missing_is_info_with_pointer() {
        let mut t = T::new(true);
        nologin_user(&mut t, "bot", 5001);
        t.user("alice", 5002, 5002, true);
        t.append_config(SCOPE);
        fake_nft(&t, "table inet filter\n");
        let r = t.doctor();
        let x = get(&r, "user.bot.egress");
        assert_eq!(x.status, Status::Info);
        assert!(x.detail.contains("docs/egress.md"), "{}", x.detail);
        assert!(!r.checks.iter().any(|c| c.id == "user.alice.egress"));
        assert!(t
            .host
            .state()
            .calls
            .iter()
            .any(|c| c == "/usr/sbin/nft list tables"));
    }

    #[test]
    fn egress_empty_shell_is_a_login_account() {
        let mut t = T::new(true);
        t.user("bot", 5001, 5001, true);
        let p = t.at("/etc/passwd");
        let text = fs::read_to_string(&p)
            .unwrap()
            .replace("/home/bot:/bin/sh", "/home/bot:");
        fs::write(&p, text).unwrap();
        t.append_config(SCOPE);
        fake_nft(&t, "");
        assert!(!t.doctor().checks.iter().any(|c| c.id == "user.bot.egress"));
    }

    #[test]
    fn egress_table_present_passes() {
        let mut t = T::new(true);
        nologin_user(&mut t, "bot", 5001);
        t.append_config(SCOPE);
        fake_nft(&t, "table inet filter\ntable inet saiife_egress\n");
        assert_eq!(status(&t.doctor(), "user.bot.egress"), Status::Pass);
    }

    #[test]
    fn egress_listed_login_account_is_dedicated() {
        let mut t = T::new(true);
        t.user("alice", 5002, 5002, true);
        t.append_config(&format!(
            "{SCOPE}\n[doctor]\ndedicated_accounts = [\"alice\"]\n"
        ));
        fake_nft(&t, "");
        assert_eq!(status(&t.doctor(), "user.alice.egress"), Status::Info);
    }

    #[test]
    fn egress_without_nft_or_root_runs_nothing() {
        let mut t = T::new(true);
        nologin_user(&mut t, "bot", 5001);
        t.append_config(SCOPE);
        let x = get(&t.doctor(), "user.bot.egress").detail.clone();
        assert!(x.contains("nft is not installed"), "{x}");
        let mut t = T::new(false);
        nologin_user(&mut t, "bot", 5001);
        t.append_config(SCOPE);
        fake_nft(&t, "");
        let r = t.doctor_opts(DoctorOptions {
            user: Some("bot".into()),
            home: None,
            ..Default::default()
        });
        let x = r.checks.iter().find(|c| c.id == "user.bot.egress");
        assert!(x.is_none_or(|c| c.detail.contains("run as root")));
        assert!(t.host.state().calls.iter().all(|c| !c.contains("nft")));
    }

    #[test]
    fn local_model_detected() {
        let mut t = T::new(true);
        let a = t.user("alice", 5001, 5001, true);
        let b = t.user("bob", 5002, 5002, true);
        let c = t.user("carol", 5003, 5003, true);
        t.append_config("\n[[scope]]\nname = \"a\"\nusers = [\"alice\", \"bob\", \"carol\"]\n");
        fs::create_dir_all(a.join(".claude")).unwrap();
        fs::write(
            a.join(".claude/settings.json"),
            r#"{"env":{"ANTHROPIC_BASE_URL":"http://127.0.0.1:11434"}}"#,
        )
        .unwrap();
        fs::create_dir_all(b.join(".codex")).unwrap();
        fs::write(
            b.join(".codex/config.toml"),
            "[model_providers.ollama]\nbase_url = \"http://[::1]:11434/v1\"\n",
        )
        .unwrap();
        fs::create_dir_all(c.join(".claude")).unwrap();
        fs::write(
            c.join(".claude/settings.json"),
            r#"{"env":{"ANTHROPIC_BASE_URL":"https://localhost.evil.example"}}"#,
        )
        .unwrap();
        let r = t.doctor();
        for u in ["alice", "bob"] {
            let x = get(&r, &format!("user.{u}.model-login"));
            assert_eq!((x.status, x.detail.as_str()), (Status::Info, "local model"));
        }
        let x = get(&r, "user.carol.model-login");
        assert_eq!(
            x.detail,
            "the agent holds its own model-provider login (not brokered in v2)"
        );
    }

    #[test]
    fn leftover_project_hook_listed() {
        let mut t = T::new(true);
        let home = t.user("agent", 5001, 5001, true);
        t.append_config("\n[[scope]]\nname = \"a\"\nusers = [\"agent\"]\n");
        let r = t.doctor();
        assert_eq!(status(&r, "user.agent.leftover-hooks"), Status::Pass);

        let record = |project: &str, hooks: &[(&str, Option<&str>)]| Integrity {
            v: INTEGRITY_VERSION,
            project: project.into(),
            saiife_path: "/usr/bin/saiife".into(),
            saiife_version: "0".into(),
            saiife_sha256: String::new(),
            saiife_sha256_error: None,
            config_sha256: String::new(),
            config_written_sha256: String::new(),
            hooks: hooks
                .iter()
                .map(|(a, err)| {
                    (
                        a.to_string(),
                        HookRecord {
                            file: ".claude/settings.json".into(),
                            sha256: "x".into(),
                            error: err.map(str::to_string),
                            off_failed: false,
                            off_outside: None,
                            init_failed: false,
                        },
                    )
                })
                .collect::<BTreeMap<_, _>>(),
            created: vec![],
            claude_blocking: None,
            claude_after_run: None,
            claude_after_failure: None,
            claude_path_check: None,
        };
        let dir = home.join(".local/share/saiife/projects");
        fs::create_dir_all(&dir).unwrap();
        let save = |name: &str, i: &Integrity| {
            fs::write(dir.join(name), serde_json::to_vec(i).unwrap()).unwrap()
        };
        save("a.json", &record("/work/shop", &[("claude", None)]));
        // `init` failed for this agent: no hook was written.
        save(
            "b.json",
            &record("/work/failed", &[("claude", Some("boom"))]),
        );
        // Codex is not a managed agent of this install.
        save("c.json", &record("/work/codex", &[("codex", None)]));
        let r = t.doctor();
        let c = get(&r, "user.agent.leftover-hooks");
        assert_eq!(c.status, Status::Warn, "{}", r.to_text());
        assert_eq!(c.detail, "run saiife init --off in '/work/shop'");
    }

    #[test]
    fn secrets_reported_per_user_and_none_once() {
        let mut t = T::new(true);
        let home = t.user("agent", 5001, 5001, true);
        let proj = t.at("/srv/proj/shop");
        fs::create_dir_all(&proj).unwrap();
        fs::write(proj.join(".env"), "TOKEN=s3cr3t-VALUE\n").unwrap();
        t.append_config(
            "\n[[scope]]\nname = \"a\"\nusers = [\"agent\"]\nprojects = [\"/srv/proj/*\"]\n",
        );
        fs::write(home.join(".netrc"), "machine m password s3cr3t-VALUE\n").unwrap();
        let r = t.doctor();
        let text = r.to_text();
        assert!(!text.contains("s3cr3t-VALUE"), "{text}");
        let found: Vec<&Check> = r
            .checks
            .iter()
            .filter(|c| c.id == "user.agent.secrets")
            .collect();
        assert_eq!(found.len(), 2, "{text}");
        assert!(found.iter().all(|c| c.status == Status::Warn));
        assert!(found.iter().any(|c| c
            .detail
            .starts_with(&home.join(".netrc").display().to_string())));
        assert!(found.iter().any(|c| c
            .detail
            .starts_with(&proj.join(".env").display().to_string())));
        assert!(!r.checks.iter().any(|c| c.id == "secrets.none"), "{text}");

        fs::remove_file(home.join(".netrc")).unwrap();
        fs::remove_file(proj.join(".env")).unwrap();
        let r = t.doctor();
        let c = get(&r, "secrets.none");
        assert_eq!(
            (c.status, c.detail.as_str()),
            (Status::Info, "no plaintext credentials found")
        );
    }

    #[test]
    fn sudo_messages_and_no_authenticate() {
        let mut t = T::new(true);
        t.user("agent", 5001, 5001, true);
        t.append_config("\n[[scope]]\nname = \"a\"\nusers = [\"agent\"]\n");
        t.sudo_installed();
        t.canned(
            "/usr/bin/sudo -n -l -U agent",
            0,
            "Matching Defaults entries for agent on host:\n    env_reset, !authenticate\n\nUser agent may run the following commands on host:\n    (ALL) ALL\n",
        );
        let r = t.doctor();
        let c = get(&r, "user.agent.root");
        assert_eq!(c.status, Status::Fail, "{}", r.to_text());
        assert!(c.detail.contains("!authenticate"), "{c:?}");
        assert!(c.detail.contains("may get root"), "{c:?}");

        let mut t = T::new(false);
        t.me("me");
        t.sudo_installed();
        t.canned("/usr/bin/sudo -n true", 0, "");
        let r = t.doctor();
        let c = get(&r, "user.me.root");
        assert!(
            c.detail
                .contains("may get root without a password (NOPASSWD rule or cached sudo)"),
            "{c:?}"
        );
    }

    #[test]
    fn hidepid_ptraceable_warns() {
        let t = T::new(true);
        fs::create_dir_all(t.at("/proc")).unwrap();
        for opt in ["hidepid=ptraceable", "hidepid=4"] {
            fs::write(
                t.at("/proc/mounts"),
                format!("proc /proc proc rw,{opt} 0 0\n"),
            )
            .unwrap();
            let r = t.doctor();
            assert_eq!(status(&r, "proc.hidepid"), Status::Warn, "{opt}");
        }
    }

    #[test]
    fn leftover_hint_quotes_project() {
        let mut t = T::new(true);
        let home = t.user("agent", 5001, 5001, true);
        t.append_config("\n[[scope]]\nname = \"a\"\nusers = [\"agent\"]\n");
        let dir = home.join(".local/share/saiife/projects");
        fs::create_dir_all(&dir).unwrap();
        let rec = serde_json::json!({
            "v": INTEGRITY_VERSION, "project": "/work/it's here\n", "saiife_path": "/x",
            "saiife_version": "0", "config_sha256": "",
            "hooks": {"claude": {"file": ".claude/settings.json", "sha256": "x"}}
        });
        fs::write(dir.join("a.json"), rec.to_string()).unwrap();
        let r = t.doctor();
        let c = get(&r, "user.agent.leftover-hooks");
        assert_eq!(c.detail, "run saiife init --off in '/work/it'\\''s here⏎'");
    }

    #[test]
    fn root_does_not_follow_user_binary_symlinks() {
        let mut t = T::new(true);
        let home = t.user("agent", 5001, 5001, true);
        t.append_config("\n[[scope]]\nname = \"a\"\nusers = [\"agent\"]\n");
        let target = t.at("/opt/elsewhere/claude");
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        fs::write(&target, "").unwrap();
        fs::create_dir_all(home.join(".local/bin")).unwrap();
        std::os::unix::fs::symlink(&target, home.join(".local/bin/claude")).unwrap();
        std::os::unix::fs::symlink(t.at("/opt/elsewhere"), home.join(".bun")).unwrap();
        let r = t.doctor();
        let c = get(&r, "user.agent.agent-binaries");
        assert_eq!(c.status, Status::Warn, "{}", r.to_text());
        assert!(
            c.detail.contains(&format!(
                "{} is a symlink: not followed",
                home.join(".local/bin/claude").display()
            )),
            "{c:?}"
        );
        assert!(
            c.detail.contains(&format!(
                "{} is a symlink or lies below one: not followed",
                home.join(".bun/bin").display()
            )),
            "{c:?}"
        );
        assert!(!c.detail.contains("/opt/elsewhere"), "{c:?}");
    }

    #[test]
    fn home_project_symlink_not_walked_as_root() {
        let mut t = T::new(true);
        let home = t.user("agent", 5001, 5001, true);
        let secret_dir = t.at("/root/proj");
        fs::create_dir_all(&secret_dir).unwrap();
        fs::write(secret_dir.join(".env"), "X=1\n").unwrap();
        std::os::unix::fs::symlink(t.at("/root"), home.join("code")).unwrap();
        t.append_config(
            "\n[[scope]]\nname = \"a\"\nusers = [\"agent\"]\nprojects = [\"~/code/*\"]\n",
        );
        let r = t.doctor();
        let text = r.to_text();
        assert!(!text.contains(&secret_dir.display().to_string()), "{text}");
        let c = r
            .checks
            .iter()
            .find(|c| c.id == "user.agent.secrets")
            .unwrap_or_else(|| panic!("{text}"));
        assert_eq!(
            c.detail,
            format!(
                "{}: {}",
                home.join("code").display(),
                crate::doctor::secrets::SYMLINK
            )
        );
    }

    #[test]
    fn secrets_none_only_when_fully_scanned() {
        // No agent user at all.
        let t = T::new(true);
        let r = t.doctor();
        assert!(
            !r.checks.iter().any(|c| c.id == "secrets.none"),
            "{}",
            r.to_text()
        );
        let c = get(&r, "secrets.incomplete");
        assert_eq!(c.status, Status::Info);
        assert!(c.detail.starts_with("not fully scanned: "), "{c:?}");

        // A user without a known home.
        let mut t = T::new(true);
        t.user("agent", 5001, 5001, true);
        t.host
            .set(|s| s.users.get_mut("agent").unwrap().home = PathBuf::new());
        t.append_config("\n[[scope]]\nname = \"a\"\nusers = [\"agent\"]\n");
        let r = t.doctor();
        assert!(
            !r.checks.iter().any(|c| c.id == "secrets.none"),
            "{}",
            r.to_text()
        );
        assert!(get(&r, "secrets.incomplete").detail.contains("agent"));

        // A project walk cut at the entry cap.
        let mut t = T::new(true);
        t.user("agent", 5001, 5001, true);
        let proj = t.at("/srv/big");
        fs::create_dir_all(&proj).unwrap();
        for i in 0..(crate::doctor::secrets::MAX_ENTRIES + 10) {
            fs::write(proj.join(format!("f{i}")), "").unwrap();
        }
        t.append_config(
            "\n[[scope]]\nname = \"a\"\nusers = [\"agent\"]\nprojects = [\"/srv/big\"]\n",
        );
        let r = t.doctor();
        assert!(
            !r.checks.iter().any(|c| c.id == "secrets.none"),
            "{}",
            r.to_text()
        );
        assert!(get(&r, "secrets.incomplete")
            .detail
            .contains("10000 entries"));
    }

    #[test]
    fn exec_caps_output_and_ignores_grandchildren() {
        use std::time::{Duration, Instant};
        let started = Instant::now();
        let out = crate::host::RealHost
            .run(
                "/bin/sh",
                &["-c", "sleep 5 & echo hi"],
                Duration::from_secs(10),
            )
            .unwrap();
        assert_eq!(out.stdout, "hi\n");
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "{:?}",
            started.elapsed()
        );
        let out = crate::host::RealHost
            .run(
                "/bin/sh",
                &["-c", "head -c 200000 /dev/zero | tr '\\0' a"],
                Duration::from_secs(10),
            )
            .unwrap();
        assert_eq!(out.status, 0);
        assert_eq!(out.stdout.len(), 64 * 1024);
    }

    #[test]
    fn not_installed_runs_no_user_checks() {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::under(dir.path());
        let host = FakeHost::open(dir.path()).unwrap();
        let r = run(
            &layout,
            &host,
            &FixedDirectory::from_text("", ""),
            &DoctorOptions::default(),
        );
        assert!(r.checks.iter().all(|c| !c.id.starts_with("user.")));
        let _ = Path::new("/");
    }

    #[test]
    fn boxes_not_installed_is_info() {
        let t = T::new(false);
        let r = t.doctor();
        let c = get(&r, "boxes.installed");
        assert_eq!(c.status, Status::Info, "{}", r.to_text());
        assert!(c.detail.contains("install --boxes"), "{}", c.detail);
        assert!(r.checks.iter().all(|c| matches!(
            c.id.as_str(),
            "boxes.installed" | "boxes.build"
        ) || !c.id.starts_with("boxes.")));
    }

    #[test]
    fn boxes_installed_reports_each_check() {
        use crate::boxes_install::{box_unit_path, BOXES_DIR, IMAGES_DIR, VAULT_DIR, VMM_DIR};
        use saiife_boxes::template::TIERS;
        let t = T::new(false);
        fs::create_dir_all(t.at("/etc/systemd/system")).unwrap();
        // one tier unit missing: a broken install, not "not installed"
        for tier in &TIERS[1..] {
            fs::write(t.at(&box_unit_path(tier)), "[Unit]\n").unwrap();
        }
        let r = t.doctor();
        assert_eq!(
            status(&r, "boxes.installed"),
            Status::Fail,
            "{}",
            r.to_text()
        );
        assert!(
            r.to_text().contains("saiife-box-s@.service"),
            "{}",
            r.to_text()
        );
        fs::write(t.at(&box_unit_path(&TIERS[0])), "[Unit]\n").unwrap();
        for d in [BOXES_DIR, IMAGES_DIR, VAULT_DIR, VMM_DIR] {
            fs::create_dir_all(t.at(d)).unwrap();
        }
        let r = t.doctor();
        assert_eq!(
            status(&r, "boxes.installed"),
            Status::Pass,
            "{}",
            r.to_text()
        );
        let v = get(&r, "boxes.vmm");
        assert_eq!(v.status, Status::Fail, "{}", r.to_text());
        assert!(
            v.detail.contains("sudo saiife system install --boxes"),
            "{}",
            v.detail
        );
        assert_eq!(status(&r, "boxes.firmware"), Status::Fail);
        assert_eq!(status(&r, "boxes.image"), Status::Fail);
        assert!(
            r.checks.iter().all(|c| c.id != "boxes.kvm"),
            "locked: no kvm check"
        );
        fs::create_dir_all(t.at("/usr/bin")).unwrap();
        fs::write(t.at("/usr/bin/qemu-img"), "").unwrap();
        let r = t.doctor();
        assert_eq!(
            status(&r, "boxes.qemu-img"),
            Status::Pass,
            "{}",
            r.to_text()
        );
        assert_eq!(status(&r, "boxes.mke2fs"), Status::Fail, "{}", r.to_text());
        assert_eq!(r.exit_code(), 2);
    }

    /// Plan 52 R52-8: with boxes installed, the calculator unit must be
    /// there and `calc/` must be the daemon's, group saiife-calc, 3770.
    #[test]
    fn doctor_flags_bad_calc_dir_mode() {
        use crate::boxes_install::{
            box_unit_path, BOXES_DIR, CALC_DIR, CALC_GROUP, CALC_UNIT_PATH, IMAGES_DIR, VAULT_DIR,
            VMM_DIR,
        };
        let t = T::new(true);
        fs::create_dir_all(t.at("/etc/systemd/system")).unwrap();
        for tier in saiife_boxes::template::TIERS {
            fs::write(t.at(&box_unit_path(tier)), "[Unit]\n").unwrap();
        }
        for d in [BOXES_DIR, IMAGES_DIR, VAULT_DIR, VMM_DIR, CALC_DIR] {
            fs::create_dir_all(t.at(d)).unwrap();
        }
        // the group saiife-calc is the one the test dirs are made in
        let gid = rustix::process::getgid().as_raw();
        t.host.set(|s| {
            s.groups.insert(CALC_GROUP.into(), gid);
        });
        let mode = |m: u32| fs::set_permissions(t.at(CALC_DIR), fs::Permissions::from_mode(m));
        // no calc unit: an install from before the calculator
        mode(0o3770).unwrap();
        let r = t.doctor();
        let u = get(&r, "boxes.calc-unit");
        assert_eq!(u.status, Status::Fail, "{}", r.to_text());
        assert!(
            u.detail.contains("sudo saiife system install --boxes"),
            "{}",
            u.detail
        );
        fs::write(t.at(CALC_UNIT_PATH), "[Unit]\n").unwrap();
        let r = t.doctor();
        assert_eq!(
            status(&r, "boxes.calc-unit"),
            Status::Pass,
            "{}",
            r.to_text()
        );
        assert_eq!(
            status(&r, "boxes.calc-dir"),
            Status::Pass,
            "{}",
            r.to_text()
        );
        // any other mode
        for m in [0o750, 0o770, 0o2770, 0o1770, 0o3777, 0o3771] {
            mode(m).unwrap();
            let r = t.doctor();
            let d = get(&r, "boxes.calc-dir");
            assert_eq!(d.status, Status::Fail, "{m:o}: {}", r.to_text());
            assert!(d.detail.contains("3770"), "{}", d.detail);
        }
        // any other group
        mode(0o3770).unwrap();
        t.host.set(|s| {
            s.groups.insert(CALC_GROUP.into(), 4243);
        });
        let r = t.doctor();
        assert_eq!(
            status(&r, "boxes.calc-dir"),
            Status::Fail,
            "{}",
            r.to_text()
        );
        // a missing dir
        t.host.set(|s| {
            s.groups.remove(CALC_GROUP);
        });
        fs::remove_dir(t.at(CALC_DIR)).unwrap();
        let r = t.doctor();
        assert_eq!(
            status(&r, "boxes.calc-dir"),
            Status::Fail,
            "{}",
            r.to_text()
        );
        // boxes not installed at all: no calc lines
        let t = T::new(true);
        let r = t.doctor();
        assert!(
            r.checks.iter().all(|c| !c.id.starts_with("boxes.calc")),
            "{}",
            r.to_text()
        );
    }

    /// D52-2: the VMM users share no group, and `images/` is group
    /// saiife-images 2750.
    #[test]
    fn doctor_flags_shared_vmm_groups_and_a_bad_images_dir() {
        use crate::boxes_install::{
            box_unit_path, BOXES_DIR, BOX_GROUP, BOX_USER, CALC_DIR, CALC_GROUP, CALC_UNIT_PATH,
            CALC_USER, IMAGES_DIR, IMAGES_GROUP, VAULT_DIR, VMM_DIR,
        };
        let t = T::new(true);
        fs::create_dir_all(t.at("/etc/systemd/system")).unwrap();
        for tier in saiife_boxes::template::TIERS {
            fs::write(t.at(&box_unit_path(tier)), "[Unit]\n").unwrap();
        }
        fs::write(t.at(CALC_UNIT_PATH), "[Unit]\n").unwrap();
        for d in [BOXES_DIR, IMAGES_DIR, VAULT_DIR, VMM_DIR, CALC_DIR] {
            fs::create_dir_all(t.at(d)).unwrap();
        }
        let gid = rustix::process::getgid().as_raw();
        t.host.set(|s| {
            s.groups.insert(CALC_GROUP.into(), gid);
            s.groups.insert(IMAGES_GROUP.into(), gid);
            s.groups.insert(BOX_GROUP.into(), gid);
        });
        let mode = |d: &str, m: u32| fs::set_permissions(t.at(d), fs::Permissions::from_mode(m));
        mode(IMAGES_DIR, 0o2750).unwrap();
        let r = t.doctor();
        for id in ["boxes.calc-groups", "boxes.images-dir"] {
            assert_eq!(status(&r, id), Status::Pass, "{id}: {}", r.to_text());
        }
        // the images dir: any other mode, any other group
        for m in [0o750, 0o2770, 0o2755, 0o755] {
            mode(IMAGES_DIR, m).unwrap();
            let r = t.doctor();
            assert_eq!(
                status(&r, "boxes.images-dir"),
                Status::Fail,
                "{m:o}: {}",
                r.to_text()
            );
        }
        mode(IMAGES_DIR, 0o2750).unwrap();
        t.host.set(|s| {
            s.groups.insert(IMAGES_GROUP.into(), 4243);
        });
        let r = t.doctor();
        assert_eq!(
            status(&r, "boxes.images-dir"),
            Status::Fail,
            "{}",
            r.to_text()
        );
        // cross membership, either way, and a VMM user in saiife-images
        for (group, user) in [
            (BOX_GROUP, CALC_USER),
            (CALC_GROUP, BOX_USER),
            (IMAGES_GROUP, CALC_USER),
            (IMAGES_GROUP, BOX_USER),
        ] {
            t.host.set(|s| {
                s.members.insert(group.into(), vec![user.into()]);
            });
            let r = t.doctor();
            let c = get(&r, "boxes.calc-groups");
            assert_eq!(c.status, Status::Fail, "{group}/{user}: {}", r.to_text());
            assert!(
                c.detail.contains(user) && c.detail.contains(group),
                "{}",
                c.detail
            );
            t.host.set(|s| {
                s.members.remove(group);
            });
        }
    }

    /// I-B: locked, as a user outside saiife-box, `/var/lib/saiife-box`
    /// (0750) cannot be read: one Info line instead of false FAILs, and only
    /// the world-readable checks (pins, tools, Landlock).
    #[test]
    fn locked_boxes_unreadable_as_a_user_are_not_checked() {
        use crate::boxes_install::{
            box_unit_path, BOXES_DIR, BOX_STATE_DIR, IMAGES_DIR, VAULT_DIR, VMM_DIR,
        };
        if rustix::process::geteuid().is_root() {
            return; // root reads a 0000 dir: nothing to test
        }
        let setup = |as_root: bool| {
            let t = T::new(as_root);
            fs::create_dir_all(t.at("/etc/systemd/system")).unwrap();
            for tier in saiife_boxes::template::TIERS {
                fs::write(t.at(&box_unit_path(tier)), "[Unit]\n").unwrap();
            }
            for d in [BOXES_DIR, IMAGES_DIR, VAULT_DIR, VMM_DIR] {
                fs::create_dir_all(t.at(d)).unwrap();
            }
            fs::set_permissions(t.at(BOX_STATE_DIR), fs::Permissions::from_mode(0o000)).unwrap();
            t
        };
        let t = setup(false);
        let r = t.doctor();
        fs::set_permissions(t.at(BOX_STATE_DIR), fs::Permissions::from_mode(0o750)).unwrap();
        let a = get(&r, "boxes.access");
        assert_eq!(a.status, Status::Info, "{}", r.to_text());
        assert_eq!(a.title, "boxes");
        assert_eq!(a.detail, "not checked as you (run \"sudo saiife doctor\")");
        for gone in ["boxes.installed", "boxes.image"] {
            assert!(r.checks.iter().all(|c| c.id != gone), "{}", r.to_text());
        }
        for kept in [
            "boxes.vmm",
            "boxes.firmware",
            "boxes.qemu-img",
            "boxes.mke2fs",
            "boxes.landlock",
        ] {
            get(&r, kept);
        }
        // root (or a readable root dir) gets every check
        let t = setup(true);
        let r = t.doctor();
        fs::set_permissions(t.at(BOX_STATE_DIR), fs::Permissions::from_mode(0o750)).unwrap();
        assert!(
            r.checks.iter().all(|c| c.id != "boxes.access"),
            "{}",
            r.to_text()
        );
        get(&r, "boxes.installed");
        let t = setup(false);
        fs::set_permissions(t.at(BOX_STATE_DIR), fs::Permissions::from_mode(0o750)).unwrap();
        let r = t.doctor();
        assert!(
            r.checks.iter().all(|c| c.id != "boxes.access"),
            "{}",
            r.to_text()
        );
        assert_eq!(
            status(&r, "boxes.installed"),
            Status::Pass,
            "{}",
            r.to_text()
        );
    }

    #[test]
    fn personal_boxes_are_info() {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::under(dir.path());
        let host = FakeHost::open(dir.path()).unwrap();
        let fixed = FixedDirectory::from_text("", "");
        let opts = DoctorOptions {
            home: Some(PathBuf::from("/home/u")),
            ..DoctorOptions::default()
        };
        let ctx = Ctx {
            layout: &layout,
            host: &host,
            dir: &fixed,
            installed: None,
            installed_error: None,
            config: Err("none".into()),
            as_root: false,
            opts: &opts,
        };
        let env = |k: &str| -> Option<std::ffi::OsString> {
            (k == "XDG_RUNTIME_DIR").then(|| "/run/user/1".into())
        };
        let c = boxes_with(&ctx, &env);
        let v = c.iter().find(|c| c.id == "boxes.vmm").expect("a vmm check");
        assert_eq!(v.status, Status::Info, "{v:?}");
        assert!(v.detail.contains("saiife box vmm fetch"), "{v:?}");
        assert!(
            v.detail.contains("/home/u/.local/share/saiife/vmm"),
            "the personal vmm dir under the root: {v:?}"
        );
        assert!(c.iter().any(|c| c.id == "boxes.kvm"), "{c:?}");
        assert!(c.iter().all(|c| c.status != Status::Fail), "{c:?}");
        // the vmm dir is under the layout's root
        fs::create_dir_all(dir.path().join("home/u/.local/share/saiife/vmm")).unwrap();
        fs::write(
            dir.path()
                .join("home/u/.local/share/saiife/vmm/cloud-hypervisor"),
            "x",
        )
        .unwrap();
        let c = boxes_with(&ctx, &env);
        let v = c.iter().find(|c| c.id == "boxes.vmm").unwrap();
        assert!(v.detail.contains("does not match the pin"), "{v:?}");
    }

    /// M5: a build without the `boxes` feature says so in the boxes section,
    /// so a list of PASS lines does not read as "boxes work here".
    #[test]
    fn boxes_disabled_build_says_so() {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::under(dir.path());
        let host = FakeHost::open(dir.path()).unwrap();
        let fixed = FixedDirectory::from_text("", "");
        let ctx = |opts| Ctx {
            layout: &layout,
            host: &host,
            dir: &fixed,
            installed: None,
            installed_error: None,
            config: Err("none".into()),
            as_root: false,
            opts,
        };
        let env = |k: &str| -> Option<std::ffi::OsString> {
            (k == "XDG_RUNTIME_DIR").then(|| "/run/user/1".into())
        };
        let off = DoctorOptions {
            home: Some(PathBuf::from("/home/u")),
            ..DoctorOptions::default()
        };
        let c = boxes_with(&ctx(&off), &env);
        let b = c
            .iter()
            .find(|c| c.id == "boxes.build")
            .expect("a build line");
        assert_eq!(b.status, Status::Info);
        assert!(
            b.detail
                .contains("this build has boxes disabled (feature `boxes`)"),
            "{b:?}"
        );
        let on = DoctorOptions {
            boxes_enabled: true,
            ..off.clone()
        };
        let c = boxes_with(&ctx(&on), &env);
        assert!(c.iter().all(|c| c.id != "boxes.build"), "{c:?}");
    }
}
