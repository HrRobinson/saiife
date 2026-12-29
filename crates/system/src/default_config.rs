//! The `/etc/saiife/config.toml` that `system install` writes when there is
//! none and no `--config` (spec §8.1): `locked = true`, and the keys
//! of the common sections as comments holding their defaults.

use crate::layout::{Layout, Platform, AUDIT_DIR, RUN_DIR};
use saiife_policy::system::{WINDOWS_AUDIT_DIR, WINDOWS_SOCKET_DIR};
use std::path::Path;

/// One section: its header and `(key, default as TOML)` pairs.
type Section = (&'static str, &'static [(&'static str, &'static str)]);

const SECTIONS: &[Section] = &[
    (
        "daemon",
        &[("user", "\"saiife\""), ("socket_dir", "\"/run/saiife\"")],
    ),
    ("admin", &[("groups", "[]")]),
    (
        "guard",
        &[
            ("packs", "[]"),
            ("ask", "[]"),
            ("budget_ms", "50"),
            ("fail", "\"closed\""),
        ],
    ),
    ("guard.mcp", &[("allow_servers", "[]")]),
    (
        "audit",
        &[
            ("dir", "\"/var/log/saiife/audit\""),
            ("checkpoint_every", "1000"),
            ("checkpoint_interval", "\"15m\""),
            ("min_free_mb", "512"),
            ("fsync", "\"checkpoint\""),
        ],
    ),
    (
        "approval",
        &[
            ("approvers", "[]"),
            ("same_user", "\"deny\""),
            ("timeout", "\"30m\""),
            ("grant_ttl", "\"15m\""),
        ],
    ),
    (
        "gateway",
        &[
            ("tcp", "\"\""),
            ("max_response_bytes", "5242880"),
            ("upstream_timeout", "\"30s\""),
        ],
    ),
];

const HEADER: &str = "\
# saiife system config (spec §8.1). The sections below show their keys with the
# defaults: to change one, remove the leading \"# \" of its line and of its
# section's line. Not shown here, see the docs: [workspace], [notify],
# also [doctor], [blind], [environments], [account_rules], [audit.forward],
# and [services], [mcp], [secrets], [[scope]] and [[example]]. Drop-ins in
# policy.d/*.toml are read after this file, in name order.
";

fn toml_str(s: &str) -> String {
    toml::Value::String(s.to_string()).to_string()
}

/// The default config. `approvers` (user names or `group:<name>`, checked by
/// the caller) are written uncommented. Under a test root the daemon user,
/// socket dir and audit dir are written uncommented too, pointing below the
/// root, so a test never points at the real `/run` or `/var`.
///
/// `reauth` (polkit present) writes `same_user = "reauth"` on Linux only.
/// On macOS a same-user approval is always refused, so the config keeps the
/// default `"deny"` there and approvals need a second account.
pub fn default_config(layout: &Layout, approvers: &[String], reauth: bool) -> String {
    let mut set: Vec<(&str, &str, String)> = Vec::new();
    if reauth && layout.platform() == Platform::Linux {
        set.push(("approval", "same_user", toml_str("reauth")));
    }
    if !approvers.is_empty() {
        let list: Vec<String> = approvers.iter().map(|a| toml_str(a)).collect();
        set.push(("approval", "approvers", format!("[{}]", list.join(", "))));
    }
    if !layout.is_system() {
        let at = |p: &str| toml_str(&layout.at(p).to_string_lossy());
        set.push(("daemon", "user", toml_str(&own_user_name())));
        let socket_dir = match layout.platform() {
            // No run dir on Windows; see `WINDOWS_SOCKET_DIR`.
            Platform::Windows => layout
                .try_at(Path::new(WINDOWS_SOCKET_DIR))
                .map(|p| toml_str(&p.to_string_lossy()))
                .unwrap_or_else(|e| panic!("{e}")),
            Platform::Linux | Platform::Macos => at(RUN_DIR),
        };
        set.push(("daemon", "socket_dir", socket_dir));
        set.push(("audit", "dir", at(AUDIT_DIR)));
    }
    let mut out = String::from("version = 2\nlocked = true\n\n");
    out.push_str(HEADER);
    for (section, keys) in SECTIONS {
        let overridden = set.iter().any(|(s, _, _)| s == section);
        out.push('\n');
        if overridden {
            out.push_str(&format!("[{section}]\n"));
        } else {
            out.push_str(&format!("# [{section}]\n"));
        }
        for (key, default) in *keys {
            match set.iter().find(|(s, k, _)| s == section && k == key) {
                Some((_, _, v)) => out.push_str(&format!("{key} = {v}\n")),
                None => out.push_str(&format!(
                    "# {key} = {}\n",
                    platform_default(layout, section, key, default)
                )),
            }
        }
    }
    out
}

/// The default shown for `section.key`: the daemon user and socket dir are
/// the layout's platform values (`_saiife`, `/var/db/saiife-run` on macOS),
/// and on Windows the audit dir too. Every other key is the one in
/// [`SECTIONS`].
fn platform_default(layout: &Layout, section: &str, key: &str, default: &str) -> String {
    match (section, key, layout.platform()) {
        ("daemon", "user", Platform::Macos) => toml_str(layout.daemon_user()),
        ("daemon", "socket_dir", Platform::Macos) => toml_str(layout.logical(RUN_DIR)),
        ("daemon", "user", Platform::Windows) => toml_str(layout.daemon_user()),
        ("daemon", "socket_dir", Platform::Windows) => toml_str(WINDOWS_SOCKET_DIR),
        ("audit", "dir", Platform::Windows) => toml_str(WINDOWS_AUDIT_DIR),
        _ => default.to_string(),
    }
}

/// This process's user name, for a test tree's config.
#[cfg(not(unix))]
fn own_user_name() -> String {
    std::env::var("USERNAME").unwrap_or_else(|_| "nobody".to_string())
}

/// This process's user name from `/etc/passwd` (else `$USER`).
#[cfg(unix)]
fn own_user_name() -> String {
    let uid = rustix::process::getuid().as_raw();
    std::fs::read_to_string("/etc/passwd")
        .ok()
        .and_then(|t| {
            t.lines().find_map(|l| {
                let f: Vec<&str> = l.split(':').collect();
                (f.len() >= 3 && f[2].parse::<u32>().ok() == Some(uid)).then(|| f[0].to_string())
            })
        })
        .or_else(|| std::env::var("USER").ok())
        .unwrap_or_else(|| "nobody".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use saiife_policy::system::SystemConfig;

    fn load(text: &str) -> SystemConfig {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("config.toml");
        std::fs::write(&p, text).unwrap();
        saiife_policy::load_system(&p)
            .unwrap_or_else(|e| panic!("{e}\n{text}"))
            .config
    }

    fn defaults() -> SystemConfig {
        let mut c: SystemConfig = toml::from_str("version = 2\nlocked = true\n").unwrap();
        c.locked = true;
        c
    }

    /// Every commented key and header, uncommented.
    fn uncomment(text: &str) -> String {
        text.lines()
            .map(|l| match l.strip_prefix("# ") {
                Some(rest)
                    if rest.starts_with('[')
                        || rest.split_once(" = ").is_some_and(|(k, _)| {
                            k.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
                        }) =>
                {
                    rest
                }
                _ => l,
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn system_default_is_locked_and_all_defaults() {
        let t = default_config(&Layout::system(), &[], false);
        assert!(t.starts_with("version = 2\nlocked = true\n"), "{t}");
        assert_eq!(load(&t), defaults());
        // Every key shown is a real key holding its default.
        let all = uncomment(&t);
        assert!(all.contains("\n[guard.mcp]\nallow_servers = []\n"), "{all}");
        assert_eq!(load(&all), defaults());
        // Every key of every section is listed.
        let n_keys: usize = SECTIONS.iter().map(|(_, k)| k.len()).sum();
        assert_eq!(
            t.lines()
                .filter(|l| l.contains(" = ") && l.starts_with("# "))
                .count(),
            n_keys
        );
    }

    /// The header is true: every section is shown, or named as not shown, and
    /// a shown section shows all its keys.
    #[test]
    fn the_header_names_what_is_not_shown() {
        // A new section does not compile here until it is on the list.
        let SystemConfig {
            version: _,
            locked: _,
            daemon: _,
            admin: _,
            guard: _,
            audit: _,
            approval: _,
            notify: _,
            doctor: _,
            gateway: _,
            workspace: _,
            blind: _,
            services: _,
            mcp: _,
            secrets: _,
            scope: _,
            user_packs: _,
            example: _,
            environments: _,
            account_rules: _,
            account: _,
        } = defaults();
        for s in [
            "[notify]",
            "[doctor]",
            "[workspace]",
            "[blind]",
            "[services]",
            "[mcp]",
            "[secrets]",
            "[[scope]]",
            "[[example]]",
            "[environments]",
            "[account_rules]",
            "[audit.forward]",
        ] {
            assert!(HEADER.contains(s), "{s}");
        }
        let all = toml::Value::try_from(defaults()).unwrap();
        for (section, shown) in SECTIONS {
            let t = section.split('.').fold(&all, |t, k| &t[k]);
            for key in t.as_table().unwrap().keys() {
                // Refused by the loader; a table of its own; in the header.
                let elsewhere = ["audit.retention_months", "guard.mcp", "audit.forward"]
                    .contains(&format!("{section}.{key}").as_str());
                assert!(
                    elsewhere || shown.iter().any(|(k, _)| k == key),
                    "[{section}] {key}"
                );
            }
        }
    }

    #[test]
    fn approvers_are_written_uncommented() {
        let t = default_config(
            &Layout::system(),
            &["alice".into(), "group:saiife-approvers".into()],
            false,
        );
        let c = load(&t);
        assert_eq!(c.approval.approvers, ["alice", "group:saiife-approvers"]);
        assert!(
            t.contains(
                "\n[approval]\napprovers = [\"alice\", \"group:saiife-approvers\"]\n# same_user"
            ),
            "{t}"
        );
        assert_eq!(load(&uncomment(&t)).approval.approvers.len(), 2);
    }

    #[test]
    fn reauth_default_when_polkit_exists() {
        use saiife_policy::SameUser;
        let t = default_config(&Layout::system_for(Platform::Linux), &[], true);
        assert_eq!(load(&t).approval.same_user, SameUser::Reauth);
        assert!(t.contains("same_user = \"reauth\"\n"), "{t}");
        let t = default_config(&Layout::system(), &[], false);
        assert_eq!(load(&t).approval.same_user, SameUser::Deny);
        // Never on macOS, even with the authorization right registered.
        let t = default_config(&Layout::system_for(Platform::Macos), &[], true);
        assert_eq!(load(&t).approval.same_user, SameUser::Deny);
        assert!(!t.contains("same_user = \"reauth\""), "{t}");
    }

    #[test]
    fn macos_defaults_are_the_macos_daemon_values() {
        let t = default_config(&Layout::system_for(Platform::Macos), &[], false);
        assert!(
            t.contains(
                "\n# [daemon]\n# user = \"_saiife\"\n# socket_dir = \"/var/db/saiife-run\"\n"
            ),
            "{t}"
        );
        let t = default_config(&Layout::system_for(Platform::Linux), &[], false);
        assert!(
            t.contains("\n# [daemon]\n# user = \"saiife\"\n# socket_dir = \"/run/saiife\"\n"),
            "{t}"
        );
        // Under a test root the socket dir is the macOS one, below the root.
        let d = tempfile::tempdir().unwrap();
        let l = Layout::under_for(d.path(), Platform::Macos);
        let c = load(&default_config(&l, &[], false));
        assert_eq!(c.daemon.socket_dir, l.root().join("var/db/saiife-run"));
        // The policy crate's own defaults are this platform's layout values.
        // Windows has no run dir (`RUN_DIR` has no Windows spelling), so its
        // socket dir is `WINDOWS_SOCKET_DIR`; Linux and macOS use `RUN_DIR`.
        let sys = Layout::system();
        let d = saiife_policy::system::DaemonCfg::default();
        assert_eq!(d.user, sys.daemon_user());
        let socket_dir = match sys.platform() {
            Platform::Windows => WINDOWS_SOCKET_DIR,
            Platform::Linux | Platform::Macos => sys.logical(RUN_DIR),
        };
        assert_eq!(d.socket_dir, Path::new(socket_dir));
    }

    #[test]
    fn windows_defaults_are_the_windows_values() {
        use crate::layout::{windows_path, WIN_DAEMON_ACCOUNT};
        use saiife_policy::system::DaemonCfg;
        let t = default_config(&Layout::system_for(Platform::Windows), &[], false);
        // The commented defaults are the policy crate's Windows values, read
        // back through TOML (the backslashes must survive).
        let all = uncomment(&t);
        let c = load(&all);
        assert_eq!(c.daemon, DaemonCfg::windows_default());
        assert_eq!(c.daemon.user, WIN_DAEMON_ACCOUNT);
        assert_eq!(
            c.audit.dir,
            Path::new(windows_path(AUDIT_DIR).unwrap()),
            "{all}"
        );
        assert!(c.locked);
        // Under a test root, nothing points at the real machine.
        let d = tempfile::tempdir().unwrap();
        let l = Layout::under_for(d.path(), Platform::Windows);
        let c = load(&default_config(&l, &[], false));
        assert_eq!(
            c.daemon.socket_dir,
            l.root().join("C/ProgramData/saiife/run")
        );
        assert_eq!(c.audit.dir, l.at(AUDIT_DIR));
        assert_ne!(c.daemon.user, WIN_DAEMON_ACCOUNT);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn test_root_points_below_the_root() {
        let d = tempfile::tempdir().unwrap();
        let l = Layout::under(d.path());
        let t = default_config(&l, &[], false);
        let c = load(&t);
        assert_eq!(c.daemon.socket_dir, l.root().join("run/saiife"));
        assert_eq!(c.audit.dir, l.root().join("var/log/saiife/audit"));
        assert_eq!(c.daemon.user, own_user_name());
        assert_ne!(c.daemon.user, "saiife");
        assert!(c.locked);
        assert!(!t.contains("\n# [daemon]"), "{t}");
        assert!(Path::new(&c.daemon.socket_dir).starts_with(l.root()));
    }
}
