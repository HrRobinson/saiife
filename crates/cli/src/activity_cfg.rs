//! The owner's opt-in to activity counts (T-R1, spec §5.4): one
//! `[audit.forward.saiife-activity]` target with `type = "hub"` in the config
//! the daemon serves. The config is the consent: `saiife workspace activity
//! on|off|status`, the prompt after `saiife workspace pair --hosted` and the
//! `activity` step of `saiife setup` all go through [`set`].
//!
//! The text helpers ([`hub_target`], [`enable`], [`disable`]) edit with
//! `toml_edit`, so every other byte of the file, comments included, stays.
//! [`apply`] proves the result loads with the daemon's own loader before an
//! atomic write that keeps the file's mode and owner.

use std::io::ErrorKind;
use std::path::Path;

use serde_json::{Map, Value};
use toml_edit::{value, DocumentMut, InlineTable, Item, Table};

use crate::broker::Target;
use crate::text::sanitize;

/// The name `on` gives the hub target.
pub const TARGET: &str = "saiife-activity";

/// The consent question (spec §5.4); the caller adds `[Y/n]`.
pub const QUESTION: &str =
    "Send content-free activity counts to your saiife account (no commands, files or data)?";

/// Asks [`QUESTION`] on `out` and reads one answer from `input`. An empty
/// line is yes (the spec's default); `y`/`yes` is yes. Anything else is no,
/// and so are end of input and a read error: consent needs a typed answer.
pub fn consent(out: &mut dyn std::io::Write, input: &mut dyn std::io::BufRead) -> bool {
    let _ = write!(out, "{QUESTION} [Y/n] ");
    let _ = out.flush();
    let mut line = String::new();
    matches!(input.read_line(&mut line), Ok(n) if n > 0)
        && matches!(line.trim().to_ascii_lowercase().as_str(), "" | "y" | "yes")
}

fn parse(text: &str) -> Result<DocumentMut, String> {
    text.parse::<DocumentMut>()
        .map_err(|e| format!("the config is not valid TOML: {e}"))
}

fn is_hub(item: &Item) -> bool {
    item.as_table_like()
        .and_then(|t| t.get("type"))
        .and_then(Item::as_str)
        == Some("hub")
}

/// The `[audit.forward]` entries of `doc` that are hub targets, by name.
fn hub_names(doc: &DocumentMut) -> Vec<String> {
    doc.get("audit")
        .and_then(Item::as_table_like)
        .and_then(|a| a.get("forward"))
        .and_then(Item::as_table_like)
        .map(|f| {
            f.iter()
                .filter(|(_, i)| is_hub(i))
                .map(|(k, _)| k.to_string())
                .collect()
        })
        .unwrap_or_default()
}

/// The name of the first `type = "hub"` target in `text`, if any.
pub fn hub_target(text: &str) -> Result<Option<String>, String> {
    Ok(hub_names(&parse(text)?).into_iter().next())
}

/// Whether `text` has any `type = "hub"` target.
pub fn state(text: &str) -> Result<bool, String> {
    hub_target(text).map(|t| t.is_some())
}

/// `parent[key]` as a table, created (empty, implicit) when absent: a
/// `[table]` under a table, an inline table under an inline one.
fn child_table<'a>(parent: &'a mut Item, key: &str, what: &str) -> Result<&'a mut Item, String> {
    let not_table = || format!("{what} is not a table");
    match parent {
        Item::Table(t) => {
            if !t.contains_key(key) {
                let mut new = Table::new();
                new.set_implicit(true);
                t.insert(key, Item::Table(new));
            }
            t.get_mut(key).ok_or_else(not_table)
        }
        Item::Value(toml_edit::Value::InlineTable(t)) => {
            if !t.contains_key(key) {
                t.insert(key, toml_edit::Value::InlineTable(InlineTable::new()));
            }
            // An inline table's values are reached as items through `TableLike`.
            toml_edit::TableLike::get_mut(t, key).ok_or_else(not_table)
        }
        _ => Err(not_table()),
    }
}

/// `text` with `[audit.forward.saiife-activity]` `type = "hub"` added, unless
/// a hub target is there already (then `text` as it is). Every other byte
/// stays.
pub fn enable(text: &str) -> Result<String, String> {
    let mut doc = parse(text)?;
    if !hub_names(&doc).is_empty() {
        return Ok(text.to_string());
    }
    let root = doc.as_item_mut();
    let audit = child_table(root, "audit", "audit")?;
    let forward = child_table(audit, "forward", "audit.forward")?;
    let taken = forward
        .as_table_like()
        .is_some_and(|f| f.contains_key(TARGET));
    if taken {
        return Err(format!(
            "[audit.forward.{TARGET}] exists and is not a hub target; rename it first"
        ));
    }
    match forward {
        Item::Table(f) => {
            let mut t = Table::new();
            t.insert("type", value("hub"));
            // A blank line before the new header.
            t.decor_mut().set_prefix("\n");
            f.insert(TARGET, Item::Table(t));
        }
        Item::Value(toml_edit::Value::InlineTable(f)) => {
            let mut t = InlineTable::new();
            t.insert("type", "hub".into());
            f.insert(TARGET, toml_edit::Value::InlineTable(t));
        }
        _ => return Err("audit.forward is not a table".into()),
    }
    Ok(doc.to_string())
}

/// `text` without any `type = "hub"` target (whatever its name); other
/// targets and every other byte stay.
pub fn disable(text: &str) -> Result<String, String> {
    let mut doc = parse(text)?;
    let names = hub_names(&doc);
    if names.is_empty() {
        return Ok(text.to_string());
    }
    if let Some(f) = doc
        .get_mut("audit")
        .and_then(Item::as_table_like_mut)
        .and_then(|a| a.get_mut("forward"))
        .and_then(Item::as_table_like_mut)
    {
        for n in &names {
            f.remove(n);
        }
    }
    Ok(doc.to_string())
}

/// Why [`apply`] changed nothing, or why [`set`] cannot say "off".
#[derive(Debug)]
pub enum ApplyError {
    /// The config (or a drop-in) is not ours to read or write: root's job.
    NeedsRoot(String),
    Failed(String),
    /// Off is written, but no daemon has said that it sends nothing.
    NotConfirmed(String),
}

impl ApplyError {
    pub fn message(&self) -> &str {
        match self {
            ApplyError::NeedsRoot(m) | ApplyError::Failed(m) | ApplyError::NotConfirmed(m) => m,
        }
    }
}

fn needs_root(path: &Path, on: bool) -> ApplyError {
    let word = if on { "on" } else { "off" };
    ApplyError::NeedsRoot(format!(
        "cannot change {}: permission denied; run it as root: sudo saiife workspace activity {word}",
        path.display()
    ))
}

/// `load_system` over `text` in place of `config`, with `config`'s own
/// drop-ins: what the daemon would load after the write.
fn check_loads(config: &Path, text: &str, on: bool) -> Result<(), ApplyError> {
    use std::os::unix::fs::DirBuilderExt;
    let dropins = config.parent().unwrap_or(Path::new("")).join("policy.d");
    let dir = std::env::temp_dir().join(format!(
        "saiife-activity-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    let fail = |e: String| ApplyError::Failed(format!("the changed config would not load: {e}"));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .map_err(|e| fail(format!("{}: {e}", dir.display())))?;
    let file = dir.join("config.toml");
    let written = (|| {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&file)?;
        f.write_all(text.as_bytes())
    })();
    let result = written
        .map_err(|e| fail(format!("{}: {e}", file.display())))
        .and_then(
            |()| match saiife_policy::load_system_with(&file, &dropins) {
                Ok(_) => Ok(()),
                Err(saiife_policy::PolicyError::Io { source, .. })
                    if source.kind() == ErrorKind::PermissionDenied =>
                {
                    Err(needs_root(config, on))
                }
                Err(e) => Err(fail(
                    e.to_string()
                        .replace(&file.display().to_string(), &config.display().to_string()),
                )),
            },
        );
    let _ = std::fs::remove_dir_all(&dir);
    result
}

/// Turn the hub target on or off in `config`: edit, prove it loads, write
/// atomically. `Ok(true)` when the file changed, `Ok(false)` when it already
/// said so. On any error the file is untouched.
pub fn apply(config: &Path, on: bool) -> Result<bool, ApplyError> {
    let io = |e: std::io::Error| {
        if e.kind() == ErrorKind::PermissionDenied {
            needs_root(config, on)
        } else {
            ApplyError::Failed(format!("{}: {e}", config.display()))
        }
    };
    // Never write through a link: the rename would replace the link, and the
    // daemon would read something else than was checked.
    let meta = std::fs::symlink_metadata(config).map_err(io)?;
    if !meta.file_type().is_file() {
        return Err(ApplyError::Failed(format!(
            "{} is not a regular file (a link?)",
            config.display()
        )));
    }
    let text = std::fs::read_to_string(config).map_err(io)?;
    let new = if on { enable(&text) } else { disable(&text) }.map_err(ApplyError::Failed)?;
    if new == text {
        return Ok(false);
    }
    if state(&new).map_err(ApplyError::Failed)? != on {
        return Err(ApplyError::Failed(
            "the edit did not take; the config is unchanged".into(),
        ));
    }
    check_loads(config, &new, on)?;
    crate::env_cmd::write_atomic(config, new.as_bytes()).map_err(io)?;
    Ok(true)
}

/// Ask the daemon to load the config again. `Err` says why it did not.
fn reload(t: &Target) -> Result<(), String> {
    use crate::secret_cmd::linux::call_to;
    match call_to(t, saiife_ipc::msg::OP_POLICY_RELOAD, Map::new()) {
        Ok(a) if a.get("result").and_then(Value::as_str) == Some("loaded") => Ok(()),
        Ok(a) => Err(format!(
            "the daemon did not load it: {}",
            a.get("reason")
                .and_then(Value::as_str)
                .unwrap_or("rejected")
        )),
        Err(stop) => Err(stop.into_message()),
    }
}

/// Whether the running daemon makes activity batches now, from its `status`
/// answer; `None` when there is no answer or an older daemon does not say.
pub fn sending(answer: Option<&Map<String, Value>>) -> Option<bool> {
    answer?.get("workspace")?.get("activity_sending")?.as_bool()
}

/// Reload the daemon, then hear from the daemon itself that it sends
/// nothing. A "loaded" alone is not enough: the daemon may serve another
/// config file, or be too old to say. A refused reload is no matter when
/// the daemon says that it sends nothing anyway.
fn confirm_off(t: &Target) -> Result<(), String> {
    use crate::secret_cmd::linux::call_to;
    let reloaded = reload(t);
    let answer = call_to(t, saiife_ipc::msg::OP_STATUS, Map::new()).map_err(|s| s.into_message());
    match answer.as_ref().map(|a| sending(Some(a))) {
        Ok(Some(false)) => Ok(()),
        Ok(Some(true)) => {
            reloaded?;
            Err("the daemon still sends; it may use another config file".into())
        }
        Ok(None) => {
            reloaded?;
            Err("the running daemon does not say; if you updated saiife, restart it".into())
        }
        Err(why) => Err(why.clone()),
    }
}

/// [`apply`] to `t`'s config, then `policy.reload`, also when the file
/// already said so: an earlier reload may have failed. One line for the
/// owner.
///
/// On: a reload that is refused or cannot be made is still success, the next
/// one loads it. Off: only the daemon's own word makes it "off"; without it
/// the file is changed and the answer is [`ApplyError::NotConfirmed`].
pub fn set(t: &Target, on: bool) -> Result<String, ApplyError> {
    let changed = apply(t.config(), on)?;
    if !on {
        confirm_off(t).map_err(|why| {
            ApplyError::NotConfirmed(format!(
                "the config says off, but the daemon has not confirmed it, so a running one may \
                 still send activity counts ({}). Run saiife workspace activity off again once \
                 the daemon answers, or restart the daemon",
                sanitize(&why)
            ))
        })?;
        return Ok(if changed {
            "activity counts are off".into()
        } else {
            "activity counts are already off".into()
        });
    }
    let mut line = if changed {
        format!("activity counts are on (target {TARGET}); only new activity is sent")
    } else {
        "activity counts are already on".to_string()
    };
    if let Err(why) = reload(t) {
        line.push_str(&format!(
            "; it takes effect at the next daemon reload ({})",
            sanitize(&why)
        ));
    }
    Ok(line)
}

/// The name of the hub target in `config`, if any.
pub fn configured(config: &Path) -> Result<Option<String>, ApplyError> {
    let text = std::fs::read_to_string(config).map_err(|e| {
        if e.kind() == ErrorKind::PermissionDenied {
            ApplyError::NeedsRoot(format!(
                "cannot read {}: permission denied; run it as root: sudo saiife workspace activity status",
                config.display()
            ))
        } else {
            ApplyError::Failed(format!("{}: {e}", config.display()))
        }
    })?;
    hub_target(&text).map_err(ApplyError::Failed)
}

/// `status`: what the running daemon does (`sending`, `None` when it is not
/// known), and what the config says (`name`) where that differs.
pub fn status_text(name: Option<&str>, sending: Option<bool>) -> String {
    let says = name.map_or("off".to_string(), |n| {
        format!("on (target {})", sanitize(n))
    });
    match (name.is_some(), sending) {
        (true, Some(true)) | (false, Some(false)) => says,
        (true, Some(false)) => format!(
            "off in the running daemon; the config says {says}. To load it, run: saiife policy reload"
        ),
        (false, Some(true)) => "still on in the running daemon, although the config says off. \
             Run: saiife workspace activity off"
            .into(),
        (_, None) => format!(
            "not known: the running daemon did not say what it does; the config says {says}"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    const WITH_COMMENTS: &str = "\
# the machine's policy
version = 2 # inline note

[audit]
# keep room free
min_free_mb = 1024

[audit.forward.siem]
type = \"file\"   # odd spacing stays
path = \"/var/log/x.jsonl\"

[workspace]
# last table
";

    fn hubs(text: &str) -> Vec<String> {
        hub_names(&parse(text).unwrap())
    }

    #[test]
    fn enable_adds_one_hub_target_and_keeps_comments() {
        let out = enable(WITH_COMMENTS).unwrap();
        // Every original line is still there, in order.
        let mut rest = out.as_str();
        for l in WITH_COMMENTS.lines() {
            let at = rest
                .find(l)
                .unwrap_or_else(|| panic!("lost {l:?} in:\n{out}"));
            rest = &rest[at + l.len()..];
        }
        assert_eq!(hubs(&out), [TARGET]);
        assert!(
            out.contains("[audit.forward.saiife-activity]\ntype = \"hub\"\n"),
            "{out}"
        );
        assert!(state(&out).unwrap());
        assert!(!state(WITH_COMMENTS).unwrap());
        let t: toml::Table = toml::from_str(&out).unwrap();
        assert_eq!(t["audit"]["forward"][TARGET]["type"].as_str(), Some("hub"));
        assert_eq!(t["audit"]["forward"]["siem"]["type"].as_str(), Some("file"));

        // No [audit] at all: added at the end.
        let out = enable("version = 2\n").unwrap();
        assert_eq!(hubs(&out), [TARGET]);
        assert!(out.starts_with("version = 2\n"), "{out}");
        // An inline forward table gets an inline entry.
        let out = enable("version = 2\n[audit]\nforward = {}\n").unwrap();
        assert_eq!(hubs(&out), [TARGET]);
        // A non-hub target already using the name is not overwritten.
        let taken = "[audit.forward.saiife-activity]\ntype = \"file\"\npath = \"/x\"\n";
        assert!(enable(taken).unwrap_err().contains("rename it first"));
        assert!(enable("[audit\n").is_err());
    }

    #[test]
    fn enable_is_idempotent() {
        let once = enable(WITH_COMMENTS).unwrap();
        assert_eq!(enable(&once).unwrap(), once);
        // Another hub target, by another name, counts as on.
        let other = "version = 2\n[audit.forward.mine]\ntype = \"hub\"\n";
        assert_eq!(enable(other).unwrap(), other);
        assert_eq!(hub_target(other).unwrap().as_deref(), Some("mine"));
    }

    #[test]
    fn disable_removes_hub_targets_only() {
        let on = enable(WITH_COMMENTS).unwrap();
        let off = disable(&on).unwrap();
        assert!(hubs(&off).is_empty(), "{off}");
        assert!(off.contains("[audit.forward.siem]"), "{off}");
        assert!(off.contains("# odd spacing stays"), "{off}");
        assert!(off.contains("# last table"), "{off}");
        // Every hub target goes, whatever its name, inline or not.
        let two = "version = 2\n[audit.forward.a]\ntype = \"hub\"\n\
                   [audit.forward.f]\ntype = \"file\"\npath = \"/x\"\n\
                   [audit.forward.b]\ntype = \"hub\"\nlevel = \"counts\"\n";
        let off = disable(two).unwrap();
        assert!(hubs(&off).is_empty(), "{off}");
        assert!(off.contains("[audit.forward.f]"), "{off}");
        let inline = "[audit]\nforward = { h = { type = \"hub\" }, f = { type = \"file\", path = \"/x\" } }\n";
        let off = disable(inline).unwrap();
        assert!(
            hubs(&off).is_empty() && off.contains("path = \"/x\""),
            "{off}"
        );
        // Nothing to remove: the text as it is.
        assert_eq!(disable(WITH_COMMENTS).unwrap(), WITH_COMMENTS);
        // enable then disable on a file without [audit] gives it back.
        assert_eq!(
            disable(&enable("version = 2\n").unwrap()).unwrap(),
            "version = 2\n"
        );
    }

    #[test]
    fn consent_needs_a_typed_answer() {
        for (answer, yes) in [
            ("\n", true),
            ("y\n", true),
            ("Yes\n", true),
            ("n\n", false),
            ("maybe\n", false),
            ("", false),
        ] {
            let mut out = Vec::new();
            let mut input = std::io::Cursor::new(answer.as_bytes().to_vec());
            assert_eq!(consent(&mut out, &mut input), yes, "{answer:?}");
            assert_eq!(
                String::from_utf8(out).unwrap(),
                format!("{QUESTION} [Y/n] ")
            );
        }
        /// A reader that fails, as a hung-up terminal does.
        struct Broken;
        impl std::io::Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("EIO"))
            }
        }
        let mut input = std::io::BufReader::new(Broken);
        assert!(!consent(&mut Vec::new(), &mut input));
    }

    #[test]
    fn set_without_a_daemon_writes_but_never_says_off() {
        let d = tempfile::tempdir().unwrap();
        let config = d.path().join("config.toml");
        fs::write(&config, "version = 2\n").unwrap();
        let t = Target::Personal {
            config: config.clone(),
            socket_dir: d.path().join("no-daemon"),
            owner_uid: rustix::process::getuid().as_raw(),
        };
        let line = set(&t, true).unwrap();
        assert!(
            line.starts_with("activity counts are on (target saiife-activity)"),
            "{line}"
        );
        assert!(
            line.contains("it takes effect at the next daemon reload"),
            "{line}"
        );
        assert!(state(&fs::read_to_string(&config).unwrap()).unwrap());
        // Off is written, but nobody has confirmed it, now or the second time.
        for _ in 0..2 {
            let e = set(&t, false).unwrap_err();
            assert!(matches!(e, ApplyError::NotConfirmed(_)), "{e:?}");
            assert!(e.message().contains("has not confirmed"), "{e:?}");
            assert!(!e.message().contains("are off"), "{e:?}");
            assert!(!state(&fs::read_to_string(&config).unwrap()).unwrap());
        }
        // An older daemon's answer does not say what it sends: not "off".
        for (config_on, sending, want) in [
            (true, Some(true), "on (target t)"),
            (false, Some(false), "off"),
            (true, Some(false), "off in the running daemon"),
            (false, Some(true), "still on in the running daemon"),
            (true, None, "not known"),
            (false, None, "not known"),
        ] {
            let line = status_text(config_on.then_some("t"), sending);
            assert!(line.starts_with(want), "{want}: {line}");
        }
    }

    #[test]
    fn enabled_text_passes_policy_validation() {
        let d = tempfile::tempdir().unwrap();
        let config = d.path().join("config.toml");
        fs::write(&config, WITH_COMMENTS).unwrap();
        fs::set_permissions(&config, fs::Permissions::from_mode(0o640)).unwrap();
        let on = enable(WITH_COMMENTS).unwrap();
        check_loads(&config, &on, true).unwrap();
        // The check is real: a second hub target would not load.
        let two = format!("{on}\n[audit.forward.other]\ntype = \"hub\"\n");
        let e = check_loads(&config, &two, true).unwrap_err();
        assert!(e.message().contains("not valid"), "{e:?}");
        assert!(
            e.message().contains(&*config.display().to_string()),
            "{e:?}"
        );

        // apply writes what loads, keeps the mode, and is idempotent.
        assert!(apply(&config, true).unwrap());
        assert_eq!(fs::read_to_string(&config).unwrap(), on);
        assert_eq!(
            fs::metadata(&config).unwrap().permissions().mode() & 0o777,
            0o640
        );
        let loaded = saiife_policy::load_system(&config).unwrap();
        assert!(matches!(
            loaded.config.audit.forward[TARGET],
            saiife_policy::system::ForwardCfg::Hub { .. }
        ));
        assert_eq!(configured(&config).unwrap().as_deref(), Some(TARGET));
        assert!(!apply(&config, true).unwrap());
        assert!(apply(&config, false).unwrap());
        assert_eq!(configured(&config).unwrap(), None);
        // A config that would not load is refused and left as it was.
        let broken = "version = 2\n[audit.forward.b]\ntype = \"file\"\npath = \"relative\"\n";
        fs::write(&config, broken).unwrap();
        assert!(matches!(apply(&config, true), Err(ApplyError::Failed(_))));
        assert_eq!(fs::read_to_string(&config).unwrap(), broken);
    }
}
