use saiife_policy::{load_system, read_config_table, Fail, Fsync, PolicyError, SystemConfig};
use std::fs;
#[cfg(unix)]
use std::path::Path;
use std::path::PathBuf;
use std::time::Duration;

#[cfg(unix)]
fn fixture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/etc/config.toml")
}

/// A temp /etc/saiife with `config` as config.toml and the given drop-ins.
fn etc(config: &str, dropins: &[(&str, &str)]) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("config.toml");
    fs::write(&cfg, config).unwrap();
    if !dropins.is_empty() {
        fs::create_dir(dir.path().join("policy.d")).unwrap();
        for (name, text) in dropins {
            fs::write(dir.path().join("policy.d").join(name), text).unwrap();
        }
    }
    (dir, cfg)
}

#[cfg(unix)]
fn is_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

// The locked-mode config with POSIX paths: `/usr/bin/x` is not absolute to a Windows
// host. Windows reads no locked config until plan 19b, which brings its own fixtures.
#[cfg(unix)]
#[test]
fn spec_example_parses() {
    let p = load_system(&fixture()).unwrap();
    let c = &p.config;
    assert_eq!(c.version, 2);
    assert!(c.locked);
    assert_eq!(c.audit.checkpoint_every, 1000);
    assert_eq!(c.audit.checkpoint_interval, Duration::from_secs(900));
    assert_eq!(c.audit.min_free_mb, 512);
    assert_eq!(c.audit.fsync, Fsync::Checkpoint);
    assert!(c.audit.forward.contains_key("siem"));
    assert_eq!(c.daemon.user, "saiife");
    assert_eq!(c.scope.len(), 1);
    assert_eq!(c.scope[0].name, "shop-agent");
    assert_eq!(c.scope[0].users, vec!["agent-shop"]);
    assert_eq!(c.scope[0].env.as_deref(), Some("prod"));
    assert_eq!(c.guard.packs, vec!["db.postgres"]);
    assert_eq!(c.guard.ask, vec!["core.git/force-push"]);
    assert!(c.services.contains_key("shopify"));
    assert_eq!(c.example.len(), 2);
    assert_eq!(c.approval.timeout, Duration::from_secs(1800));
    assert_eq!(c.gateway.upstream_timeout, Duration::from_secs(30));
    assert_eq!(p.files.len(), 2);
    assert!(p.files[0].0.ends_with("config.toml"), "{:?}", p.files);
    assert!(p.files[1].0.ends_with("shopify.toml"), "{:?}", p.files);
    assert!(p.files.iter().all(|(_, h)| is_hex64(h)), "{:?}", p.files);
}

#[test]
fn defaults_when_sections_missing() {
    let (_d, cfg) = etc("version = 2\nlocked = true\n", &[]);
    let p = load_system(&cfg).unwrap();
    let c = &p.config;
    assert_eq!(c.audit.checkpoint_every, 1000);
    assert_eq!(c.audit.checkpoint_interval, Duration::from_secs(900));
    assert_eq!(c.audit.min_free_mb, 512);
    assert_eq!(c.audit.fsync, Fsync::Checkpoint);
    assert_eq!(c.audit.retention_months, None);
    // Windows has no `/var` to speak of: that path would resolve on the current drive,
    // where any user could create it first (W9).
    let audit_dir = if cfg!(windows) {
        r"C:\ProgramData\saiife\log\audit"
    } else {
        "/var/log/saiife/audit"
    };
    assert_eq!(c.audit.dir, PathBuf::from(audit_dir));
    // The platform's daemon user and socket dir (spec §5.3 on macOS, §5.3a on Windows).
    let (user, socket_dir) = if cfg!(windows) {
        (r"NT SERVICE\saiifed", r"C:\ProgramData\saiife\run")
    } else if cfg!(target_os = "macos") {
        ("_saiife", "/var/db/saiife-run")
    } else {
        ("saiife", "/run/saiife")
    };
    assert_eq!(c.daemon.user, user);
    assert_eq!(c.daemon.socket_dir, PathBuf::from(socket_dir));
    assert_eq!(c.guard.budget_ms, 50);
    assert_eq!(c.guard.fail, Fail::Closed);
    assert_eq!(c.approval.timeout, Duration::from_secs(1800));
    assert_eq!(c.approval.grant_ttl, Duration::from_secs(900));
    assert_eq!(c.gateway.tcp, "");
    assert_eq!(c.gateway.max_response_bytes, 5_242_880);
    assert_eq!(c.gateway.upstream_timeout, Duration::from_secs(30));
    assert!(c.scope.is_empty() && c.services.is_empty());
    assert_eq!(p.files.len(), 1);
}

#[test]
fn unknown_key_is_error() {
    let (_d, cfg) = etc("version = 2\n[audit]\ncheckpoint_evry = 5\n", &[]);
    match load_system(&cfg) {
        Err(PolicyError::Parse { detail, .. }) => {
            assert!(detail.contains("checkpoint_evry"), "{detail}")
        }
        other => panic!("expected Parse, got {other:?}"),
    }
}

#[test]
fn bad_duration_is_error() {
    let (_d, cfg) = etc("version = 2\n[audit]\ncheckpoint_interval = \"0m\"\n", &[]);
    assert!(matches!(load_system(&cfg), Err(PolicyError::Parse { .. })));
}

#[test]
fn version_must_be_2() {
    for text in ["version = 1\n", "version = 3\n"] {
        let (_d, cfg) = etc(text, &[]);
        assert!(
            matches!(load_system(&cfg), Err(PolicyError::Invalid { .. })),
            "{text}"
        );
    }
    let (_d, cfg) = etc("locked = true\n", &[]);
    assert!(matches!(load_system(&cfg), Err(PolicyError::Parse { .. })));
}

#[test]
fn profile_is_reserved() {
    let (_d, cfg) = etc("version = 2\nprofile = \"x\"\n", &[]);
    match load_system(&cfg) {
        Err(PolicyError::Reserved { key, .. }) => assert!(key.contains("profile")),
        other => panic!("expected Reserved, got {other:?}"),
    }
    let (_d, cfg) = etc(
        "version = 2\n[[scope]]\nname = \"a\"\nprofile = \"x\"\n",
        &[],
    );
    assert!(matches!(
        load_system(&cfg),
        Err(PolicyError::Reserved { .. })
    ));
    // In a drop-in scope too.
    let (_d, cfg) = etc(
        "version = 2\n",
        &[("a.toml", "[[scope]]\nname = \"a\"\nprofile = \"x\"\n")],
    );
    let e = load_system(&cfg).unwrap_err();
    assert!(matches!(e, PolicyError::Reserved { .. }), "{e:?}");
    assert!(e.for_person().contains("reserved for v3"), "{e}");
}

/// The loader refuses an unknown `[guard] fail` (locked mode then denies
/// every call), and the error names the key and the accepted values.
#[test]
fn unknown_guard_fail_is_refused_by_name() {
    for value in ["\"Closed\"", "\"\"", "true", "1", "[\"open\"]"] {
        for locked in ["", "locked = true\n"] {
            let (_d, cfg) = etc(
                &format!("version = 2\n{locked}[guard]\nfail = {value}\n"),
                &[],
            );
            let e = load_system(&cfg).unwrap_err().for_person();
            for part in ["[guard] fail", "\"open\"", "\"closed\""] {
                assert!(e.contains(part), "{value}: {part}: {e}");
            }
        }
    }
}

#[test]
fn locked_forces_fail_closed() {
    let (_d, cfg) = etc(
        "version = 2\nlocked = true\n[guard]\nfail = \"open\"\n",
        &[],
    );
    let p = load_system(&cfg).unwrap();
    assert_eq!(p.config.guard.fail, Fail::Closed);
    assert!(!p.warnings.is_empty());
    let (_d, cfg) = etc("version = 2\n[guard]\nfail = \"open\"\n", &[]);
    assert_eq!(load_system(&cfg).unwrap().config.guard.fail, Fail::Open);
}

#[test]
fn dropins_join_guard_arrays_in_name_order() {
    let (_d, cfg) = etc(
        "version = 2\n[guard]\npacks = [\"db.postgres\"]\n",
        &[
            ("20-b.toml", "[guard]\npacks = [\"y\"]\n[guard.mcp]\nallow_servers = [\"s2\"]\n"),
            ("10-a.toml", "[guard]\npacks = [\"x\"]\nask = [\"a/b\"]\n[guard.mcp]\nallow_servers = [\"s1\"]\n"),
            ("notes.txt", "this is not toml ["),
        ],
    );
    let p = load_system(&cfg).unwrap();
    assert_eq!(p.config.guard.packs, vec!["db.postgres", "x", "y"]);
    assert_eq!(p.config.guard.ask, vec!["a/b"]);
    assert_eq!(p.config.guard.mcp.allow_servers, vec!["s1", "s2"]);
    let names: Vec<_> = p.files.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(names.len(), 3);
    assert!(
        names[1].ends_with("10-a.toml") && names[2].ends_with("20-b.toml"),
        "{names:?}"
    );
}

#[test]
fn dropins_join_scopes_and_examples() {
    let (_d, cfg) = etc(
        "version = 2\n[[scope]]\nname = \"a\"\n",
        &[(
            "x.toml",
            "[[scope]]\nname = \"b\"\n[[example]]\nuser = \"u\"\ncommand = \"ls\"\nexpect = \"allow\"\n",
        )],
    );
    let p = load_system(&cfg).unwrap();
    let names: Vec<_> = p.config.scope.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(names, vec!["a", "b"]);
    assert_eq!(p.config.example.len(), 1);
}

#[test]
fn duplicate_scope_name_is_error() {
    let (_d, cfg) = etc(
        "version = 2\n[[scope]]\nname = \"a\"\n",
        &[("x.toml", "[[scope]]\nname = \"a\"\n")],
    );
    assert!(matches!(
        load_system(&cfg),
        Err(PolicyError::Invalid { .. })
    ));
}

#[test]
fn service_defined_twice_is_error() {
    let (_d, cfg) = etc(
        "version = 2\n",
        &[
            (
                "10-one.toml",
                "[services.shopify]\nconnector = \"shopify\"\n",
            ),
            (
                "20-two.toml",
                "[services.shopify]\nconnector = \"shopify\"\n",
            ),
        ],
    );
    let e = load_system(&cfg).unwrap_err();
    match &e {
        PolicyError::DuplicateService {
            name,
            first,
            second,
        } => {
            assert_eq!(name, "shopify");
            assert!(first.ends_with("10-one.toml"), "{first}");
            assert!(second.ends_with("20-two.toml"), "{second}");
        }
        other => panic!("expected DuplicateService, got {other:?}"),
    }
    let msg = e.for_person();
    assert!(
        msg.contains("10-one.toml") && msg.contains("20-two.toml"),
        "{msg}"
    );
}

#[test]
fn service_in_config_and_dropin_is_error() {
    let (_d, cfg) = etc(
        "version = 2\n[services.shopify]\nconnector = \"shopify\"\n",
        &[("x.toml", "[services.shopify]\nconnector = \"shopify\"\n")],
    );
    assert!(matches!(
        load_system(&cfg),
        Err(PolicyError::DuplicateService { .. })
    ));
}

#[test]
fn dropin_cannot_set_daemon() {
    let (_d, cfg) = etc(
        "version = 2\n",
        &[("x.toml", "[daemon]\nuser = \"root\"\n")],
    );
    match load_system(&cfg) {
        Err(PolicyError::Invalid { path, detail }) => {
            assert!(path.ends_with("x.toml"), "{path:?}");
            assert_eq!(detail, "daemon may only be set in config.toml");
        }
        other => panic!("expected Invalid, got {other:?}"),
    }
    for (text, key) in [
        ("locked = false\n", "locked"),
        ("[guard]\nfail = \"open\"\n", "guard.fail"),
        ("[guard]\nbudget_ms = 1\n", "guard.budget_ms"),
        ("[audit]\nmin_free_mb = 1\n", "audit"),
        ("[workspace]\norigins = [\"https://x.test\"]\n", "workspace"),
    ] {
        let (_d, cfg) = etc("version = 2\n", &[("x.toml", text)]);
        match load_system(&cfg) {
            Err(PolicyError::Invalid { detail, .. }) => {
                assert_eq!(detail, format!("{key} may only be set in config.toml"))
            }
            other => panic!("{text}: expected Invalid, got {other:?}"),
        }
    }
}

#[test]
fn dropin_unknown_key_is_parse_error() {
    let (_d, cfg) = etc("version = 2\n", &[("x.toml", "[guard]\npaks = [\"x\"]\n")]);
    match load_system(&cfg) {
        Err(PolicyError::Parse { detail, .. }) => assert!(detail.contains("paks"), "{detail}"),
        other => panic!("expected Parse, got {other:?}"),
    }
}

#[cfg(unix)]
#[test]
fn symlinked_dropin_is_refused() {
    let (d, cfg) = etc("version = 2\n", &[("a.toml", "[guard]\npacks = [\"x\"]\n")]);
    let target = d.path().join("elsewhere.toml");
    fs::write(&target, "[guard]\npacks = [\"evil\"]\n").unwrap();
    std::os::unix::fs::symlink(&target, d.path().join("policy.d/b.toml")).unwrap();
    match load_system(&cfg) {
        Err(PolicyError::Invalid { path, .. }) => assert!(path.ends_with("b.toml"), "{path:?}"),
        other => panic!("expected Invalid, got {other:?}"),
    }
}

#[cfg(unix)]
#[test]
fn directory_named_toml_is_refused() {
    let (d, cfg) = etc("version = 2\n", &[("a.toml", "")]);
    fs::create_dir(d.path().join("policy.d/sub.toml")).unwrap();
    assert!(matches!(
        load_system(&cfg),
        Err(PolicyError::Invalid { .. })
    ));
}

#[test]
fn oversized_file_is_refused() {
    let big = format!("version = 2\n#{}\n", "x".repeat(1024 * 1024));
    let (_d, cfg) = etc(&big, &[]);
    assert!(matches!(
        load_system(&cfg),
        Err(PolicyError::Invalid { .. })
    ));
}

#[test]
fn missing_config_is_io_error() {
    let d = tempfile::tempdir().unwrap();
    assert!(matches!(
        load_system(&d.path().join("config.toml")),
        Err(PolicyError::Io { .. })
    ));
}

/// Editor droppings (`.#a.toml` emacs lock links, `.a.toml.swp`-style
/// hidden files) are skipped, not loaded and not refused (M3).
#[cfg(unix)]
#[test]
fn dotfiles_in_policy_d_are_skipped() {
    let (d, cfg) = etc(
        "version = 2\n",
        &[
            ("a.toml", "[guard]\npacks = [\"x\"]\n"),
            (".hidden.toml", "not toml at all ["),
        ],
    );
    std::os::unix::fs::symlink(
        "alice@host.1234:1700000000",
        d.path().join("policy.d/.#a.toml"),
    )
    .unwrap();
    let l = load_system(&cfg).unwrap();
    assert_eq!(l.files.len(), 2, "{:?}", l.files);
    assert!(
        l.files.iter().all(|(n, _)| !n.contains("policy.d/.")),
        "{:?}",
        l.files
    );
}

/// A symlinked `policy.d` is refused like a symlinked drop-in (M3).
#[cfg(unix)]
#[test]
fn symlinked_policy_d_is_refused() {
    let (d, cfg) = etc("version = 2\n", &[]);
    let real = d.path().join("elsewhere");
    fs::create_dir(&real).unwrap();
    fs::write(real.join("a.toml"), "[guard]\npacks = [\"evil\"]\n").unwrap();
    std::os::unix::fs::symlink(&real, d.path().join("policy.d")).unwrap();
    match load_system(&cfg) {
        Err(PolicyError::Invalid { path, .. }) => assert!(path.ends_with("policy.d"), "{path:?}"),
        other => panic!("expected Invalid, got {other:?}"),
    }
}

#[test]
fn typed_services_reject_unknown_key() {
    let (_d, cfg) = etc(
        "version = 2\n",
        &[(
            "10-shop.toml",
            "[services.shopify]\nconnector = \"shopify\"\nallwo = []\n",
        )],
    );
    let e = load_system(&cfg).unwrap_err();
    let msg = e.for_person();
    assert!(matches!(e, PolicyError::Parse { .. }), "{msg}");
    assert!(
        msg.contains("allwo") && msg.contains("10-shop.toml"),
        "{msg}"
    );
    // Nested typed tables too.
    let (_d, cfg) = etc(
        "version = 2\n[services.s]\nconnector = \"c\"\n[services.s.limits]\nrequests_per_min = 1\n",
        &[],
    );
    let msg = load_system(&cfg).unwrap_err().for_person();
    assert!(
        msg.contains("requests_per_min") && msg.contains("config.toml"),
        "{msg}"
    );
}

#[test]
fn profile_key_reserved() {
    for text in [
        "version = 2\n[services.s]\nconnector = \"c\"\nprofile = \"x\"\n",
        "version = 2\n[services.s]\nconnector = \"c\"\n[services.s.limits]\nprofile = 1\n",
        "version = 2\n[services.s]\nconnector = \"c\"\n[[services.s.rule]]\ncapability = \"a:read\"\naction = \"allow\"\nprofile = \"x\"\n",
        "version = 2\n[secrets.k]\nprofile = \"x\"\n",
    ] {
        let (_d, cfg) = etc(text, &[]);
        let e = load_system(&cfg).unwrap_err();
        assert!(matches!(e, PolicyError::Reserved { .. }), "{text}: {e:?}");
        assert!(e.for_person().contains("reserved for v3"), "{e}");
    }
    let (_d, cfg) = etc(
        "version = 2\n",
        &[(
            "a.toml",
            "[services.s]\nconnector = \"c\"\nprofile = \"x\"\n",
        )],
    );
    assert!(matches!(
        load_system(&cfg),
        Err(PolicyError::Reserved { .. })
    ));
}

// The locked-mode config with POSIX paths: `/usr/bin/x` is not absolute to a Windows
// host. Windows reads no locked config until plan 19b, which brings its own fixtures.
#[cfg(unix)]
#[test]
fn run_allow_refuses_interpreters() {
    for bad in [
        "/usr/bin/python3",
        "/usr/bin/python3.12",
        "/bin/sh",
        "/usr/bin/env",
        "/usr/bin/osascript",
        "/bin/busybox",
        "/usr/bin/ash",
        "/usr/bin/mksh",
        "/usr/bin/rbash",
        "/usr/bin/pwsh",
        "/usr/bin/awk",
        "/usr/bin/gawk",
        "/usr/bin/mawk",
        "/usr/bin/nawk",
        "/usr/bin/xargs",
        "/usr/bin/find",
        "/usr/bin/timeout",
        "/usr/bin/nice",
        "/usr/bin/nohup",
        "/usr/bin/stdbuf",
        "/usr/bin/setsid",
        "/usr/bin/sudo",
        "/usr/bin/doas",
        "/usr/sbin/chroot",
        "/usr/bin/irb",
        "/usr/bin/java",
        "/usr/bin/jshell",
        "/usr/bin/Rscript",
        "/usr/bin/expect",
        "/usr/bin/wish",
        "/usr/bin/vim",
        "/usr/bin/vi",
        "/usr/bin/ed",
        "/usr/bin/gdb",
        "/usr/bin/make",
        "/usr/bin/coreutils",
    ] {
        let (_d, cfg) = etc(
            &format!("version = 2\n[secrets.k]\nrun_allow = [\"/usr/bin/curl\", \"{bad}\"]\n"),
            &[],
        );
        let e = load_system(&cfg).unwrap_err();
        assert!(
            matches!(&e, PolicyError::RunAllowInterpreter { secret, .. } if secret == "k"),
            "{bad}: {e:?}"
        );
    }
    // A drop-in is checked too.
    let (_d, cfg) = etc(
        "version = 2\n",
        &[("a.toml", "[secrets.k]\nrun_allow = [\"/usr/bin/node\"]\n")],
    );
    assert!(matches!(
        load_system(&cfg),
        Err(PolicyError::RunAllowInterpreter { .. })
    ));
    let (_d, cfg) = etc(
        "version = 2\n[secrets.k]\nrun_allow = [\"/usr/bin/curl\", \"/opt/tools/pylint-wrapper\"]\n",
        &[],
    );
    let c = load_system(&cfg).unwrap().config;
    assert_eq!(c.secrets["k"].run_allow.len(), 2);
}

#[test]
fn secret_defined_twice_and_bad_auth_kind() {
    let (_d, cfg) = etc(
        "version = 2\n[secrets.k]\nrun_allow = []\n",
        &[("a.toml", "[secrets.k]\nrun_allow = []\n")],
    );
    assert!(matches!(
        load_system(&cfg),
        Err(PolicyError::Invalid { .. })
    ));
    let (_d, cfg) = etc(
        "version = 2\n[services.s]\nconnector = \"c\"\nauth = { kind = \"magic\" }\n",
        &[],
    );
    assert!(matches!(
        load_system(&cfg),
        Err(PolicyError::Invalid { .. })
    ));
}

#[test]
fn spec_shopify_dropin_types() {
    let (_d, cfg) = etc(
        "version = 2\n",
        &[(
            "shopify.toml",
            "[services.shopify]\nconnector = \"shopify\"\nsecret = \"shopify-prod\"\nparams = { shop = \"acme\" }\n\
             allow = [\"orders:read\"]\ndeny = [\"*:delete\"]\n\
             [services.shopify.limits]\nrequests_per_minute = 60\namount_per_day = { max = 500, currency = \"EUR\" }\n\
             [services.shopify.redact]\nfields = [\"customer.email\"]\n",
        )],
    );
    let c = load_system(&cfg).unwrap().config;
    let s = &c.services["shopify"];
    assert_eq!(s.params["shop"], "acme");
    assert_eq!(s.limits.requests_per_minute, Some(60));
    assert_eq!(s.limits.amount_per_day.as_ref().unwrap().max, 500);
    assert_eq!(s.redact.fields, vec!["customer.email"]);
}

#[test]
fn patterns_are_validated_at_load() {
    for (field, pat) in [
        ("deny", "customers:exprot"),
        ("allow", "orders"),
        ("ask", "Orders:read"),
        ("allow", "*"),
        ("deny", "orders:read:"),
    ] {
        let (_d, cfg) = etc(
            "version = 2\n",
            &[(
                "10-s.toml",
                &format!("[services.s]\nconnector = \"c\"\n{field} = [\"{pat}\"]\n"),
            )],
        );
        let e = load_system(&cfg).unwrap_err();
        let msg = e.for_person();
        assert!(matches!(e, PolicyError::Invalid { .. }), "{pat}: {msg}");
        assert!(msg.contains("10-s.toml") && msg.contains(pat), "{msg}");
    }
    let (_d, cfg) = etc(
        "version = 2\n[services.s]\nconnector = \"c\"\n[[services.s.rule]]\ncapability = \"issues:wirte\"\naction = \"deny\"\n",
        &[],
    );
    assert!(matches!(
        load_system(&cfg),
        Err(PolicyError::Invalid { .. })
    ));
}

/// Final review Important 1: a `deploy` mark is a touch mark, so a pattern
/// that can never match (`run` is no verb) must not load and quietly turn
/// the mark off.
#[test]
fn deploy_patterns_are_validated_at_load() {
    for pat in ["deploy:run", "deploy", "Deploy:*"] {
        let (_d, cfg) = etc(
            "version = 2\n",
            &[(
                "10-s.toml",
                &format!("[services.s]\nconnector = \"c\"\ndeploy = [\"{pat}\"]\n"),
            )],
        );
        let e = load_system(&cfg).unwrap_err();
        let msg = e.for_person();
        assert!(matches!(e, PolicyError::Invalid { .. }), "{pat}: {msg}");
        assert!(msg.contains("10-s.toml") && msg.contains(pat), "{msg}");
    }
    for pat in ["deploy:*", "deploy:write", "objects:write"] {
        let (_d, cfg) = etc(
            &format!("version = 2\n[services.s]\nconnector = \"c\"\ndeploy = [\"{pat}\"]\n"),
            &[],
        );
        let c = load_system(&cfg).unwrap().config;
        assert_eq!(c.services["s"].deploy, vec![pat.to_string()], "{pat}");
    }
}

#[test]
fn profile_as_param_name_is_fine() {
    let (_d, cfg) = etc(
        "version = 2\n[services.s]\nconnector = \"c\"\nparams = { profile = \"p\" }\nfixed = { profile = \"q\" }\n",
        &[],
    );
    let c = load_system(&cfg).unwrap().config;
    assert_eq!(c.services["s"].params["profile"], "p");
    // A service named like a map is still checked.
    let (_d, cfg) = etc(
        "version = 2\n[services.params]\nconnector = \"c\"\nprofile = \"x\"\n",
        &[],
    );
    assert!(matches!(
        load_system(&cfg),
        Err(PolicyError::Reserved { .. })
    ));
}

// The locked-mode config with POSIX paths: `/usr/bin/x` is not absolute to a Windows
// host. Windows reads no locked config until plan 19b, which brings its own fixtures.
#[cfg(unix)]
#[test]
fn run_allow_hardening() {
    for bad in [
        "/usr/bin/python2",
        "/usr/bin/ruby3.2",
        "/usr/bin/perl5.36",
        "/usr/bin/lua5.4",
        "/usr/bin/php8.2",
        "/usr/bin/python3.12",
        "/usr/bin/nodejs",
        "/usr/bin/pypy3",
        "/usr/bin/pypy",
        "/usr/bin/pythonw",
        "/usr/bin/ipython",
        "/usr/bin/python3m",
        "/usr/bin/perl-5.36",
        "/usr/bin/python-config",
        "/bin/BASH",
        "/bin/Python3",
    ] {
        let (_d, cfg) = etc(
            &format!("version = 2\n[secrets.k]\nrun_allow = [\"{bad}\"]\n"),
            &[],
        );
        assert!(
            matches!(
                load_system(&cfg),
                Err(PolicyError::RunAllowInterpreter { .. })
            ),
            "{bad}"
        );
    }
    let (_d, cfg) = etc("version = 2\n[secrets.k]\nrun_allow = [\"curl\"]\n", &[]);
    let e = load_system(&cfg).unwrap_err();
    assert!(e.for_person().contains("absolute"), "{e}");
}

#[test]
fn non_loopback_tcp_is_config_error_at_load() {
    let (_d, cfg) = etc(
        "version = 2\nlocked = true\n[gateway]\ntcp = \"0.0.0.0:7431\"\n",
        &[],
    );
    let e = load_system(&cfg).unwrap_err().for_person();
    assert!(e.contains("loopback"), "{e}");
    let (_d, cfg) = etc(
        "version = 2\nlocked = true\n[gateway]\ntcp = \"127.0.0.1:0\"\n",
        &[],
    );
    let p = load_system(&cfg).unwrap();
    assert_eq!(p.config.gateway.tcp_addr().unwrap().unwrap().port(), 0);
}

#[test]
fn workspace_origins_default_and_parse() {
    let (_d, cfg) = etc("version = 2\nlocked = true\n", &[]);
    let p = load_system(&cfg).unwrap();
    assert_eq!(p.config.workspace.origins, ["http://localhost:47810"]);
    let ok = |o: &str| {
        let (_d, cfg) = etc(
            &format!("version = 2\nlocked = true\n[workspace]\norigins = [{o}]\n"),
            &[],
        );
        load_system(&cfg)
    };
    let p = ok(
        "\"http://localhost:9000\", \"https://app.saiife.com\", \"https://app.saiife.com:8443\"",
    )
    .unwrap();
    assert_eq!(p.config.workspace.origins.len(), 3);
    for bad in [
        "\"http://evil.test\"",
        "\"http://localhost:9000/\"",
        "\"http://localhost\"",
        "\"http://localhost:0\"",
        "\"http://localhost:65536\"",
        "\"javascript:x\"",
        "\"https://App.saiife.com\"",
        "\"https://app.saiife.com/x\"",
        "\"https://app.saiife.com?q=1\"",
        "\"https://app.saiife.com:\"",
        "\"https://\"",
        "\"https://a b.test\"",
        "\"https://-a.test\"",
        "\"https://a..test\"",
        "\"https://a.test:0\"",
        "\"https://user@a.test\"",
        "\"\"",
    ] {
        let e = ok(bad).unwrap_err().for_person();
        assert!(e.contains("[workspace] origins"), "{bad}: {e}");
    }
}

/// `[workspace] push` (content-free hub wake-ups): off by default and left
/// out of the serialised form (so the policy hash) while off.
#[test]
fn workspace_push_is_off_by_default() {
    let (_d, cfg) = etc("version = 2\nlocked = true\n", &[]);
    let p = load_system(&cfg).unwrap();
    assert!(!p.config.workspace.push);
    assert!(p.config.workspace.is_default());
    let (_d, cfg) = etc(
        "version = 2\nlocked = true\n[workspace]\npush = true\n",
        &[],
    );
    let p = load_system(&cfg).unwrap();
    assert!(p.config.workspace.push);
    assert!(!p.config.workspace.is_default());
    assert_eq!(p.config.workspace.origins, ["http://localhost:47810"]);
    let (_d, cfg) = etc(
        "version = 2\nlocked = true\n[workspace]\npush = \"yes\"\n",
        &[],
    );
    assert!(load_system(&cfg).is_err());
}

#[test]
fn workspace_unknown_key_is_refused() {
    let (_d, cfg) = etc(
        "version = 2\nlocked = true\n[workspace]\norigin = [\"http://localhost:1\"]\n",
        &[],
    );
    assert!(load_system(&cfg).is_err());
}

#[test]
fn approvers_are_validated() {
    let (_d, cfg) = etc(
        "version = 2\n[approval]\napprovers = [\"alice\", \"group:ops\"]\n",
        &[],
    );
    let p = load_system(&cfg).unwrap();
    assert_eq!(p.config.approval.approvers, vec!["alice", "group:ops"]);
    assert!(p.warnings.is_empty(), "{:?}", p.warnings);

    for bad in ["\"group:\"", "\"a b\"", "\"-x\"", "\"\""] {
        let (_d, cfg) = etc(
            &format!("version = 2\n[approval]\napprovers = [{bad}]\n"),
            &[],
        );
        match load_system(&cfg) {
            Err(PolicyError::Invalid { detail, .. }) => {
                assert!(detail.contains("approvers"), "{bad}: {detail}")
            }
            other => panic!("{bad}: expected Invalid, got {other:?}"),
        }
    }
}

#[test]
fn empty_approvers_with_ask_warns() {
    // No ask rules: nothing to approve, no warning.
    let (_d, cfg) = etc("version = 2\n", &[]);
    assert!(load_system(&cfg).unwrap().warnings.is_empty());
    let (_d, cfg) = etc(
        "version = 2\n[guard]\nask = [\"core.git/force-push\"]\n[approval]\napprovers = []\n",
        &[],
    );
    let p = load_system(&cfg).unwrap();
    assert!(p.config.approval.approvers.is_empty());
    assert_eq!(p.warnings.len(), 1, "{:?}", p.warnings);
    assert!(
        p.warnings[0].contains("approvers is empty: nobody can approve"),
        "{:?}",
        p.warnings
    );
}

#[test]
fn guard_ask_entries_are_pack_slash_rule() {
    for bad in [
        "\"core.git\"",
        "\"/force-push\"",
        "\"core.git/\"",
        "\"a/b/c\"",
    ] {
        let (_d, cfg) = etc(&format!("version = 2\n[guard]\nask = [{bad}]\n"), &[]);
        match load_system(&cfg) {
            Err(PolicyError::Invalid { detail, .. }) => {
                assert!(detail.contains("[guard] ask entry"), "{bad}: {detail}")
            }
            other => panic!("{bad}: expected Invalid, got {other:?}"),
        }
    }
}

#[test]
fn unknown_guard_ask_rule_is_config_error() {
    use saiife_policy::{check_guard_ask, PackInfo};
    let pack = |id: &str, default_on, rules: &[&str]| PackInfo {
        id: id.into(),
        version: 1,
        default_on,
        rules: rules.iter().map(|r| r.to_string()).collect(),
        sha256: None,
    };
    let catalog = [
        pack("core.git", true, &["force-push", "reset-hard"]),
        pack("db.postgres", false, &["drop-database"]),
    ];
    let cfg_with = |extra: &str| {
        let (_d, cfg) = etc(&format!("version = 2\n[guard]\n{extra}\n"), &[]);
        load_system(&cfg).unwrap().config
    };
    let ok = cfg_with("ask = [\"core.git/force-push\"]");
    assert_eq!(check_guard_ask(&ok, &catalog), Ok(()));
    let e = check_guard_ask(&cfg_with("ask = [\"core.git/no-such\"]"), &catalog).unwrap_err();
    assert!(
        e.for_person().contains("core.git/no-such") && e.for_person().contains("no rule"),
        "{e}"
    );
    // A pack that exists but is not active.
    let e =
        check_guard_ask(&cfg_with("ask = [\"db.postgres/drop-database\"]"), &catalog).unwrap_err();
    assert!(e.for_person().contains("not active"), "{e}");
    let on = cfg_with("packs = [\"db.postgres\"]\nask = [\"db.postgres/drop-database\"]");
    assert_eq!(check_guard_ask(&on, &catalog), Ok(()));
    // No ask: nothing to check.
    assert_eq!(check_guard_ask(&cfg_with(""), &[]), Ok(()));
}

#[test]
fn http_forward_target_is_invalid() {
    let (_d, cfg) = etc(
        "version = 2\n[audit.forward.a]\ntype = \"https\"\nurl = \"http://h.test/\"\n",
        &[],
    );
    match load_system(&cfg) {
        Err(PolicyError::Invalid { detail, .. }) => {
            assert!(detail.contains("audit.forward.a"), "{detail}")
        }
        other => panic!("expected Invalid, got {other:?}"),
    }
}

// ---- plan 15: cloud mode and [services.*.cloud] ----

const ROLE: &str = "arn:aws:iam::123456789012:role/saiife-run";

fn svc_cfg(extra: &str) -> Result<saiife_policy::LoadedPolicy, PolicyError> {
    let (_d, cfg) = etc(
        &format!("version = 2\n[services.s3]\nconnector = \"aws-s3\"\n{extra}"),
        &[],
    );
    load_system(&cfg)
}

fn refused(extra: &str) -> String {
    svc_cfg(extra).unwrap_err().for_person()
}

#[test]
fn mode_defaults_to_sign() {
    let p = svc_cfg("").unwrap();
    let s = &p.config.services["s3"];
    assert_eq!(s.mode, saiife_policy::CloudMode::Sign);
    assert_eq!(s.cloud, saiife_policy::CloudCfg::default());
    assert!(toml::from_str::<SystemConfig>(
        "version = 2\n[services.a]\nconnector = \"x\"\nmode = \"Sts\"\n"
    )
    .is_err());
}

// The locked-mode config with POSIX paths: `/usr/bin/x` is not absolute to a Windows
// host. Windows reads no locked config until plan 19b, which brings its own fixtures.
#[cfg(unix)]
#[test]
fn sts_needs_role_arn_and_run_allow() {
    assert!(refused("mode = \"sts\"\n").contains("role_arn"));
    let only_role = format!("mode = \"sts\"\n[services.s3.cloud]\nrole_arn = \"{ROLE}\"\n");
    assert!(refused(&only_role).contains("run_allow"));
    let only_run = "mode = \"sts\"\n[services.s3.cloud]\nrun_allow = [\"/usr/bin/aws\"]\n";
    assert!(refused(only_run).contains("role_arn"));
    let ok = format!(
        "mode = \"sts\"\n[services.s3.cloud]\nrole_arn = \"{ROLE}\"\nrun_allow = [\"/usr/bin/aws\"]\n"
    );
    let p = svc_cfg(&ok).unwrap();
    assert_eq!(p.config.services["s3"].mode, saiife_policy::CloudMode::Sts);
}

#[test]
fn bad_role_arn_refused() {
    for bad in [
        "arn:aws:iam::12345:role/x",
        "arn:aws:iam::123456789012:user/x",
        "arn:aws:iam::123456789012:role/",
        "arn:aws:s3:::123456789012:role/x",
        "arn:aws-x:iam::123456789012:role/x",
        "arn:aws:iam::123456789012:role/a b",
        "arn:aws:iam::123456789012:role/a\n",
    ] {
        let e = refused(&format!("[services.s3.cloud]\nrole_arn = {bad:?}\n"));
        assert!(e.contains("role_arn"), "{bad}: {e}");
    }
    for good in [
        ROLE,
        "arn:aws-cn:iam::123456789012:role/path/x_y+z=1,2.@-",
        "arn:aws-us-gov:iam::123456789012:role/x",
    ] {
        svc_cfg(&format!("[services.s3.cloud]\nrole_arn = {good:?}\n")).unwrap();
    }
    let long = format!("arn:aws:iam::123456789012:role/{}", "a".repeat(513));
    assert!(refused(&format!("[services.s3.cloud]\nrole_arn = {long:?}\n")).contains("role_arn"));
    for bad in ["a", "has space", "semi;colon"] {
        let e = refused(&format!("[services.s3.cloud]\nexternal_id = {bad:?}\n"));
        assert!(e.contains("external_id"), "{bad}: {e}");
    }
    svc_cfg("[services.s3.cloud]\nexternal_id = \"ab:c/d@e\"\n").unwrap();
}

// The locked-mode config with POSIX paths: `/usr/bin/x` is not absolute to a Windows
// host. Windows reads no locked config until plan 19b, which brings its own fixtures.
#[cfg(unix)]
#[test]
fn run_allow_interpreter_refused_in_cloud() {
    let e = refused("[services.s3.cloud]\nrun_allow = [\"/usr/bin/aws\", \"/bin/bash\"]\n");
    assert!(e.contains("interpreter") && e.contains("bash"), "{e}");
    let e = refused("[services.s3.cloud]\nrun_allow = [\"aws\"]\n");
    assert!(e.contains("absolute"), "{e}");
}

#[test]
fn authority_host_allowlist() {
    for ok in [
        "login.microsoftonline.com",
        "login.microsoftonline.us",
        "login.chinacloudapi.cn",
    ] {
        svc_cfg(&format!("[services.s3.cloud]\nauthority_host = {ok:?}\n")).unwrap();
    }
    for bad in ["evil.example", "login.microsoftonline.com.evil.test", ""] {
        let e = refused(&format!("[services.s3.cloud]\nauthority_host = {bad:?}\n"));
        assert!(e.contains("authority_host"), "{bad}: {e}");
    }
}

#[test]
fn cloud_unknown_key_refused() {
    assert!(toml::from_str::<SystemConfig>(
        "version = 2\n[services.a]\nconnector = \"x\"\n[services.a.cloud]\ntoken_uri = \"x\"\n"
    )
    .is_err());
    let (_d, cfg) = etc(
        "version = 2\n[services.a]\nconnector = \"x\"\n[services.a.cloud]\nroles = 1\n",
        &[],
    );
    assert!(load_system(&cfg).is_err());
}

#[test]
fn environment_cannot_set_mode_or_cloud() {
    for (key, val) in [("mode", "\"sts\""), ("cloud", "{ role_arn = \"x\" }")] {
        let (_d, cfg) = etc(
            &format!(
                "version = 2\n[services.a]\nconnector = \"x\"\n[environments.e]\nservices.a.{key} = {val}\n"
            ),
            &[],
        );
        let e = load_system(&cfg).unwrap_err().for_person();
        assert!(e.contains(key), "{key}: {e}");
    }
}

#[test]
fn policy_hash_changes_with_mode() {
    use saiife_policy::{active_packs, effective_policy, policy_hash};
    let h = |extra: &str| {
        let p = svc_cfg(extra).unwrap();
        let (packs, _) = active_packs(&p.config, &[], None);
        policy_hash(&effective_policy(&p.config, &packs, None, None))
    };
    // Absolute on this host; the hash does not care which program it is.
    let aws = if cfg!(windows) {
        r"C:\\tools\\aws.exe"
    } else {
        "/usr/bin/aws"
    };
    let body = format!("[services.s3.cloud]\nrole_arn = \"{ROLE}\"\nrun_allow = [\"{aws}\"]\n");
    let sts = format!("mode = \"sts\"\n{body}");
    assert_ne!(h(""), h(&sts));
    assert_ne!(h(&sts), h(&body));
    assert_ne!(h(""), h(&body));
}

const OLD_CFG: &str =
    "version = 2\n[services.s3]\nconnector = \"aws-s3\"\nallow = [\"objects:read\"]\n";

#[test]
fn cloud_keys_keep_old_hashes() {
    use saiife_policy::{active_packs, effective_policy, policy_hash};
    let (_d, cfg) = etc(OLD_CFG, &[]);
    let p = load_system(&cfg).unwrap();
    let (packs, _) = active_packs(&p.config, &[], None);
    let h = policy_hash(&effective_policy(&p.config, &packs, None, None));
    // Computed on the tree before the cloud keys existed. The effective
    // policy holds the daemon defaults, which differ on macOS (`_saiife`,
    // `/var/db/saiife-run`): that value is the one a macOS runner computed.
    // Windows has its own too, with its audit dir as well: a Windows runner's value.
    let want = if cfg!(windows) {
        WINDOWS_OLD_CFG_HASH
    } else if cfg!(target_os = "macos") {
        "sha256:5dcdac28a18de32ec594190ff9746a5f89005357a932690b78d671c3b8de2a34"
    } else {
        "sha256:79401deacbde1d240dbe27a75fd2545ddf4ee4b513a5af949c7265ada1be2b9b"
    };
    assert_eq!(h, want);
}

/// What a `windows-latest` runner computed for `OLD_CFG` (CI run 41998930399).
const WINDOWS_OLD_CFG_HASH: &str =
    "sha256:99b157b392138465ca8a299fc9dc9c19c5bae87f96fbd63ce2340df0435dabbe";

/// The Windows pin, off Windows: its defaults on this OS's config give that very hash.
/// So that value moved for the platform defaults and nothing else.
#[test]
fn windows_hash_differs_by_the_platform_defaults_alone() {
    use saiife_policy::{active_packs, effective_policy, policy_hash, DaemonCfg};
    let (_d, cfg) = etc(OLD_CFG, &[]);
    let mut c = load_system(&cfg).unwrap().config;
    c.daemon = DaemonCfg::windows_default();
    c.audit.dir = PathBuf::from(saiife_policy::system::WINDOWS_AUDIT_DIR);
    let (packs, _) = active_packs(&c, &[], None);
    let h = policy_hash(&effective_policy(&c, &packs, None, None));
    assert_eq!(h, WINDOWS_OLD_CFG_HASH);
}

// The locked-mode config with POSIX paths: `/usr/bin/x` is not absolute to a Windows
// host. Windows reads no locked config until plan 19b, which brings its own fixtures.
#[cfg(unix)]
#[test]
fn run_allow_without_file_name_refused() {
    for bad in ["/", "/usr/bin/.."] {
        let e = refused(&format!("[services.s3.cloud]\nrun_allow = [{bad:?}]\n"));
        assert!(e.contains("no file name"), "{bad}: {e}");
        let (_d, cfg) = etc(
            &format!("version = 2\n[secrets.k]\nrun_allow = [{bad:?}]\n"),
            &[],
        );
        let e = load_system(&cfg).unwrap_err().for_person();
        assert!(e.contains("no file name"), "{bad}: {e}");
    }
}

/// `load_system_with` reads the drop-ins from the dir it is given, never
/// from the config's own `policy.d`.
#[test]
fn load_system_with_uses_the_given_dropin_dir() {
    let (_a, cfg) = etc(
        "version = 2\nlocked = true\n",
        &[("50-bad.toml", "this is = not toml [\n")],
    );
    assert!(load_system(&cfg).is_err());
    let other = tempfile::tempdir().unwrap();
    let missing = other.path().join("policy.d");
    let l = saiife_policy::load_system_with(&cfg, &missing).unwrap();
    assert_eq!(l.files.len(), 1, "{:?}", l.files);
    fs::create_dir(&missing).unwrap();
    fs::write(missing.join("60-bad.toml"), "nope = [\n").unwrap();
    match saiife_policy::load_system_with(&cfg, &missing) {
        Err(PolicyError::Parse { path, .. }) => assert!(path.ends_with("60-bad.toml"), "{path:?}"),
        other => panic!("{other:?}"),
    }
}

// ---- user packs (plan 32, task 4) ----

const USER_A: &str = "[pack]\nid = \"user.a\"\nversion = 2\n\n\
    [[deny]]\nid = \"l1-1\"\nask = true\nmatch = \"x\"\nreason = \"r\"\n\n\
    [[deny]]\nid = \"l1-2\"\nmatch = \"y\"\nreason = \"r\"\n";

/// A temp /etc/saiife with `policy.d/packs/<name>` for each pack.
fn etc_packs(packs: &[(&str, &str)]) -> (tempfile::TempDir, PathBuf) {
    let (dir, cfg) = etc("version = 2\n", &[]);
    let packs_dir = dir.path().join("policy.d/packs");
    fs::create_dir_all(&packs_dir).unwrap();
    for (name, text) in packs {
        fs::write(packs_dir.join(name), text).unwrap();
    }
    (dir, cfg)
}

fn invalid_text(r: Result<saiife_policy::LoadedPolicy, PolicyError>) -> String {
    match r {
        Err(PolicyError::Invalid { path, detail }) => format!("{} {detail}", path.display()),
        Err(other) => panic!("expected Invalid, got {other:?}"),
        Ok(_) => panic!("expected Invalid, got Ok"),
    }
}

#[test]
fn reads_user_packs_below_policy_d() {
    let (d, cfg) = etc_packs(&[("user.a.toml", USER_A)]);
    let p = load_system(&cfg).unwrap();
    assert_eq!(p.config.user_packs.len(), 1);
    let u = &p.config.user_packs[0];
    assert_eq!(u.id, "user.a");
    assert_eq!(u.version, 2);
    assert_eq!(u.rules, vec!["l1-1", "l1-2"]);
    assert_eq!(u.ask, vec!["l1-1"]);
    assert_eq!(u.text, USER_A);
    let path = d.path().join("policy.d").join("packs").join("user.a.toml");
    assert_eq!(u.path, path.display().to_string());
    assert!(p.files.contains(&(u.path.clone(), u.sha256.clone())));
    assert_eq!(u.sha256.len(), 64);
    assert!(p.config.guard.ask.contains(&"user.a/l1-1".to_string()));
    assert!(!p.config.guard.ask.contains(&"user.a/l1-2".to_string()));
}

#[test]
fn a_pack_in_policy_d_itself_is_still_a_drop_in_error() {
    let (_d, cfg) = etc("version = 2\n", &[("user.a.toml", USER_A)]);
    assert!(matches!(load_system(&cfg), Err(PolicyError::Parse { .. })));
}

#[cfg(unix)]
#[test]
fn symlinked_pack_file_is_refused() {
    let (d, cfg) = etc_packs(&[]);
    let target = d.path().join("real.toml");
    fs::write(&target, USER_A).unwrap();
    std::os::unix::fs::symlink(&target, d.path().join("policy.d/packs/user.a.toml")).unwrap();
    let t = invalid_text(load_system(&cfg));
    assert!(t.contains("user.a.toml"), "{t}");
}

#[cfg(unix)]
#[test]
fn symlinked_packs_dir_is_refused() {
    let (d, cfg) = etc("version = 2\n", &[]);
    fs::create_dir(d.path().join("policy.d")).unwrap();
    let real = d.path().join("real-packs");
    fs::create_dir(&real).unwrap();
    std::os::unix::fs::symlink(&real, d.path().join("policy.d/packs")).unwrap();
    let t = invalid_text(load_system(&cfg));
    assert!(t.contains("packs"), "{t}");
}

#[test]
fn pack_text_cap() {
    let many: Vec<(String, String)> = (0..33)
        .map(|i| {
            (
                format!("user.p{i:02}.toml"),
                format!("[pack]\nid = \"user.p{i:02}\"\n"),
            )
        })
        .collect();
    let refs: Vec<(&str, &str)> = many.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
    let (_d, cfg) = etc_packs(&refs);
    assert!(invalid_text(load_system(&cfg)).contains("packs"));

    // 257 KiB in total, in files each below the 1 MiB file cap.
    let pad = format!("# {}\n", "x".repeat(130 * 1024));
    let a = format!("[pack]\nid = \"user.a\"\n{pad}");
    let b = format!("[pack]\nid = \"user.b\"\n{pad}");
    let (_d, cfg) = etc_packs(&[("user.a.toml", &a), ("user.b.toml", &b)]);
    assert!(invalid_text(load_system(&cfg)).contains("packs"));
}

#[test]
fn user_pack_header_rules() {
    let head = |id: &str| format!("[pack]\nid = \"{id}\"\n");
    for bad in [
        "core.git", "user.", "user.-x", "user.A", "user.a_b", "user.a.b",
    ] {
        let (_d, cfg) = etc_packs(&[("a.toml", &head(bad))]);
        let t = invalid_text(load_system(&cfg));
        assert!(t.contains("a.toml"), "{bad}: {t}");
    }
    let long = format!("user.{}", "a".repeat(49));
    let (_d, cfg) = etc_packs(&[("a.toml", &head(&long))]);
    invalid_text(load_system(&cfg));
    let ok = format!("user.{}", "a".repeat(48));
    let (_d, cfg) = etc_packs(&[("a.toml", &head(&ok))]);
    load_system(&cfg).unwrap();
    let (_d, cfg) = etc_packs(&[("a.toml", &head("user.-"))]);
    invalid_text(load_system(&cfg));
    // No [pack] id, or not a string.
    let (_d, cfg) = etc_packs(&[("a.toml", "[pack]\nid = 3\n")]);
    invalid_text(load_system(&cfg));
    let (_d, cfg) = etc_packs(&[("a.toml", "version = 1\n")]);
    invalid_text(load_system(&cfg));
    // Duplicate id.
    let (_d, cfg) = etc_packs(&[("a.toml", &head("user.x")), ("b.toml", &head("user.x"))]);
    let t = invalid_text(load_system(&cfg));
    assert!(t.contains("b.toml") && t.contains("user.x"), "{t}");
    // ask without an id.
    let ask_no_id =
        "[pack]\nid = \"user.x\"\n[[deny]]\nask = true\nmatch = \"x\"\nreason = \"r\"\n";
    let (_d, cfg) = etc_packs(&[("a.toml", ask_no_id)]);
    invalid_text(load_system(&cfg));
    // version must be an integer >= 1.
    for v in ["0", "\"2\"", "-1"] {
        let t = format!("[pack]\nid = \"user.x\"\nversion = {v}\n");
        let (_d, cfg) = etc_packs(&[("a.toml", &t)]);
        invalid_text(load_system(&cfg));
    }
}

#[test]
fn user_packs_key_in_config_is_unknown() {
    let (_d, cfg) = etc("version = 2\nuser_packs = []\n", &[]);
    assert!(matches!(load_system(&cfg), Err(PolicyError::Parse { .. })));
}

// ---- [blind] (plan 43 task 2) ----

const BLIND_CRM: &str =
    "[[blind.dataset]]\nname = \"crm\"\nsource = { kind = \"csv\", file_name = \"crm.csv\" }\n";

fn blind_err(config: &str, dropins: &[(&str, &str)]) -> String {
    let (_d, cfg) = etc(config, dropins);
    match load_system(&cfg) {
        Err(e) => e.for_person(),
        Ok(_) => panic!("expected an error"),
    }
}

fn blind_hash(config: &str) -> String {
    use saiife_policy::{active_packs, effective_policy, policy_hash};
    let (_d, cfg) = etc(config, &[]);
    let p = load_system(&cfg).unwrap();
    let (packs, _) = active_packs(&p.config, &[], None);
    policy_hash(&effective_policy(&p.config, &packs, None, None))
}

#[test]
fn blind_absent_keeps_hash() {
    use saiife_policy::effective_policy;
    let (_d, cfg) = etc("version = 2\n", &[]);
    let p = load_system(&cfg).unwrap();
    assert!(p.config.blind.is_default());
    let v = effective_policy(&p.config, &[], None, None);
    assert!(v["system"].get("blind").is_none());
}

#[test]
fn blind_changes_hash() {
    let a = blind_hash("version = 2\n");
    let b = blind_hash(&format!("version = 2\n{BLIND_CRM}"));
    assert_ne!(a, b);
}

#[test]
fn blind_dataset_in_dropin() {
    let (_d, cfg) = etc("version = 2\n", &[("blind-crm.toml", BLIND_CRM)]);
    let p = load_system(&cfg).unwrap();
    assert_eq!(p.config.blind.dataset.len(), 1);
    assert_eq!(p.config.blind.dataset[0].mode, "exact");
    assert_eq!(p.config.blind.k_for(&p.config.blind.dataset[0]), 10);
    let e = blind_err(
        "version = 2\n",
        &[("blind-a.toml", BLIND_CRM), ("blind-b.toml", BLIND_CRM)],
    );
    assert!(
        e.contains("blind-a.toml") && e.contains("blind-b.toml"),
        "{e}"
    );
}

#[test]
fn blind_global_once() {
    let h = "a".repeat(64);
    let ner = format!(
        "[blind.ner]\nmodel_url = \"https://x.example/m\"\nmodel_sha256 = \"{h}\"\nvocab_url = \"https://x.example/v\"\nvocab_sha256 = \"{h}\"\nlabels_url = \"https://x.example/l\"\nlabels_sha256 = \"{h}\"\n"
    );
    let (_d, cfg) = etc("version = 2\n", &[("b1.toml", &ner)]);
    assert!(load_system(&cfg).unwrap().config.blind.ner.is_some());
    let e = blind_err("version = 2\n", &[("b1.toml", &ner), ("b2.toml", &ner)]);
    assert!(
        e.contains("blind.ner is already set") && e.contains("b1.toml"),
        "{e}"
    );
    let e = blind_err(&format!("version = 2\n{ner}"), &[("b2.toml", &ner)]);
    assert!(e.contains("blind.ner is already set"), "{e}");
    let e = blind_err(
        "version = 2\n[blind]\nk = 5\n",
        &[("b2.toml", "[blind]\nk = 6\n")],
    );
    assert!(e.contains("blind.k is already set"), "{e}");
}

#[test]
fn blind_judgment_refused() {
    let e = blind_err(
        &format!("version = 2\n{BLIND_CRM}mode = \"judgment\"\n"),
        &[],
    );
    assert!(e.contains("judgment mode is a later stage"), "{e}");
}

#[test]
fn blind_remote_postgres_refused() {
    let pg = |host: &str| {
        format!(
            "version = 2\n[[blind.dataset]]\nname = \"pg\"\nsource = {{ kind = \"postgres\", host = \"{host}\", dbname = \"d\", user = \"u\", password_secret = \"s\", tables = [\"t\"] }}\n"
        )
    };
    for ok in ["/run/postgresql", "localhost", "127.0.0.1", "::1"] {
        let (_d, cfg) = etc(&pg(ok), &[]);
        load_system(&cfg).unwrap();
    }
    let e = blind_err(&pg("db.example.com"), &[]);
    assert!(
        e.contains("remote Postgres needs TLS, which is a later stage"),
        "{e}"
    );
}

#[test]
fn blind_bad_class_refused() {
    let e = blind_err(
        &format!("version = 2\n{BLIND_CRM}[blind.dataset.columns.\"t.c\"]\nclass = \"secret\"\n"),
        &[],
    );
    assert!(
        e.contains("class must be one of identifier, quasi, sensitive, free_text, public"),
        "{e}"
    );
    let e = blind_err(
        &format!("version = 2\n{BLIND_CRM}[blind.dataset.columns.nodot]\nclass = \"public\"\n"),
        &[],
    );
    assert!(e.contains("table.column"), "{e}");
    let e = blind_err("version = 2\n[blind]\nk = 1\n", &[]);
    assert!(e.contains("k must be at least 2"), "{e}");
    let e = blind_err(
        &format!("version = 2\n{BLIND_CRM}approvers = [\"-x\"]\n"),
        &[],
    );
    assert!(e.contains("approvers"), "{e}");
}

#[test]
fn blind_ranges() {
    let ok = |c: &str| {
        let (_d, cfg) = etc(c, &[]);
        load_system(&cfg).map(|_| ())
    };
    for (key, lo, hi) in [("list_cap", 1u32, 10_000u32), ("session_minutes", 5, 480)] {
        for v in [lo, hi] {
            ok(&format!("version = 2\n[blind]\n{key} = {v}\n")).unwrap();
        }
        for v in [lo - 1, hi + 1] {
            let e = blind_err(&format!("version = 2\n[blind]\n{key} = {v}\n"), &[]);
            assert!(
                e.contains(&format!("[blind] {key} must be {lo}..={hi}")),
                "{e}"
            );
        }
    }
    // Per-dataset list_cap.
    for v in [1u32, 10_000] {
        ok(&format!("version = 2\n{BLIND_CRM}list_cap = {v}\n")).unwrap();
    }
    for v in [0u32, 10_001] {
        let e = blind_err(&format!("version = 2\n{BLIND_CRM}list_cap = {v}\n"), &[]);
        assert!(e.contains("crm: list_cap must be 1..=10000"), "{e}");
    }
    let e = blind_err("version = 2\n[blind]\noutbox_days = 0\n", &[]);
    assert!(e.contains("outbox_days must be at least 1"), "{e}");
    ok("version = 2\n[blind]\noutbox_days = 100000\n").unwrap();
}

#[test]
fn blind_k_below_two_refused() {
    for k in [0, 1] {
        let e = blind_err(&format!("version = 2\n[blind]\nk = {k}\n"), &[]);
        assert!(e.contains("[blind] k must be at least 2"), "{e}");
        let e = blind_err(&format!("version = 2\n{BLIND_CRM}k = {k}\n"), &[]);
        assert!(e.contains("crm: k must be at least 2"), "{e}");
    }
}

#[test]
fn blind_more_refusals() {
    let long = "a".repeat(33);
    for bad in ["Crm", long.as_str(), "1crm", "c_rm", ""] {
        let e = blind_err(
            &format!(
                "version = 2\n[[blind.dataset]]\nname = \"{bad}\"\nsource = {{ kind = \"csv\", file_name = \"a.csv\" }}\n"
            ),
            &[],
        );
        assert!(
            e.contains("name must match ^[a-z][a-z0-9-]{0,31}$"),
            "{bad}: {e}"
        );
    }
    let h = "a".repeat(64);
    let ner = |m: &str, url: &str| {
        format!(
            "version = 2\n[blind.ner]\nmodel_url = \"{url}\"\nmodel_sha256 = \"{m}\"\nvocab_url = \"https://x.example/v\"\nvocab_sha256 = \"{h}\"\nlabels_url = \"https://x.example/l\"\nlabels_sha256 = \"{h}\"\n"
        )
    };
    for bad in ["A".repeat(64), "a".repeat(63), "g".repeat(64)] {
        let e = blind_err(&ner(&bad, "https://x.example/m"), &[]);
        assert!(
            e.contains("model_sha256 must be 64 lowercase hex digits"),
            "{e}"
        );
    }
    let e = blind_err(&ner(&h, "http://x.example/m"), &[]);
    assert!(e.contains("model_url must start with https://"), "{e}");
    let e = blind_err("version = 2\n[blind.cloud]\nsecret = \"\"\n", &[]);
    assert!(e.contains("[blind.cloud] secret is empty"), "{e}");
    let e = blind_err(&format!("version = 2\n{BLIND_CRM}users = [\"a b\"]\n"), &[]);
    assert!(
        e.contains("crm: users has an entry that is not a user name or group:<name>"),
        "{e}"
    );
    let e = blind_err(
        &format!("version = 2\n{BLIND_CRM}users = [\"group:\"]\n"),
        &[],
    );
    assert!(e.contains("users has an entry"), "{e}");
}

/// M7: an entity needs a table, a key and name columns; words, when set,
/// are not empty; one entity per table.
#[test]
fn blind_entity_validated() {
    let ent = |body: &str| format!("version = 2\n{BLIND_CRM}[[blind.dataset.entity]]\n{body}");
    let ok = "table = \"customers\"\nkey = \"id\"\nnames = [\"first_name\"]\n";
    let (_d, cfg) = etc(&ent(ok), &[]);
    load_system(&cfg).unwrap();
    let cases = [
        (
            "table = \"\"\nkey = \"id\"\nnames = [\"n\"]\n",
            "crm: entity table is empty",
        ),
        (
            "table = \"customers\"\nkey = \"\"\nnames = [\"n\"]\n",
            "crm: entity customers: key is empty",
        ),
        (
            "table = \"customers\"\nkey = \"id\"\nnames = []\n",
            "crm: entity customers: names is empty",
        ),
        (
            "table = \"customers\"\nkey = \"id\"\nnames = [\"\"]\n",
            "crm: entity customers: names has an empty entry",
        ),
        (
            "table = \"customers\"\nkey = \"id\"\nnames = [\"n\"]\nword = \"\"\n",
            "crm: entity customers: word is empty",
        ),
        (
            "table = \"customers\"\nkey = \"id\"\nnames = [\"n\"]\nword_da = \"\"\n",
            "crm: entity customers: word_da is empty",
        ),
        (
            &format!("{ok}[[blind.dataset.entity]]\n{ok}"),
            "crm: entity customers is given twice",
        ),
    ];
    for (body, want) in cases {
        let e = blind_err(&ent(body), &[]);
        assert!(e.contains(want), "{want}: {e}");
    }
}

/// Plan 49 T5 (R49-5): `number_locale` is `"da"` or `"en"`; absent, it is
/// left out of the serialised policy, so the hash does not move.
#[test]
fn policy_number_locale() {
    use saiife_policy::effective_policy;
    for loc in ["da", "en"] {
        let (_d, cfg) = etc(
            &format!("version = 2\n{BLIND_CRM}number_locale = \"{loc}\"\n"),
            &[],
        );
        let p = load_system(&cfg).unwrap();
        assert_eq!(
            p.config.blind.dataset[0].number_locale.as_deref(),
            Some(loc)
        );
    }
    for bad in ["fr", "DA", ""] {
        let e = blind_err(
            &format!("version = 2\n{BLIND_CRM}number_locale = \"{bad}\"\n"),
            &[],
        );
        assert!(e.contains("number_locale"), "{e}");
    }
    let (_d, cfg) = etc(&format!("version = 2\n{BLIND_CRM}"), &[]);
    let p = load_system(&cfg).unwrap();
    assert_eq!(p.config.blind.dataset[0].number_locale, None);
    let v = effective_policy(&p.config, &[], None, None);
    let ds = serde_json::to_string(&v["system"]["blind"]).unwrap();
    assert!(!ds.contains("number_locale"), "{ds}");
    assert_ne!(
        blind_hash(&format!("version = 2\n{BLIND_CRM}")),
        blind_hash(&format!("version = 2\n{BLIND_CRM}number_locale = \"da\"\n"))
    );
}

/// Plan 51 T1 (R51-1): `keys = [{ table, column }]` declares row keys; an
/// empty field is refused, an unknown field fails to parse, and absent keys
/// leave the hash where it was.
#[test]
fn blind_keys_parse() {
    let with =
        format!("version = 2\n{BLIND_CRM}keys = [{{ table = \"invoices\", column = \"id\" }}]\n");
    let (_d, cfg) = etc(&with, &[]);
    let p = load_system(&cfg).unwrap();
    let k = &p.config.blind.dataset[0].keys;
    assert_eq!(k.len(), 1);
    assert_eq!(
        (k[0].table.as_str(), k[0].column.as_str()),
        ("invoices", "id")
    );
    for bad in [
        "keys = [{ table = \"\", column = \"id\" }]",
        "keys = [{ table = \"invoices\", column = \"\" }]",
    ] {
        let e = blind_err(&format!("version = 2\n{BLIND_CRM}{bad}\n"), &[]);
        assert!(e.contains("a key needs table and column"), "{e}");
    }
    let e = blind_err(
        &format!(
            "version = 2\n{BLIND_CRM}keys = [{{ table = \"invoices\", column = \"id\", x = 1 }}]\n"
        ),
        &[],
    );
    assert!(e.contains("unknown field"), "{e}");
    // Absent: out of the serialised form, so the hash is the old one.
    let (_d, cfg) = etc(&format!("version = 2\n{BLIND_CRM}"), &[]);
    let p = load_system(&cfg).unwrap();
    assert!(p.config.blind.dataset[0].keys.is_empty());
    let v = saiife_policy::effective_policy(&p.config, &[], None, None);
    let ds = serde_json::to_string(&v["system"]["blind"]).unwrap();
    assert!(!ds.contains("keys"), "{ds}");
    assert_ne!(
        blind_hash(&format!("version = 2\n{BLIND_CRM}")),
        blind_hash(&with)
    );
}

/// Plan 53 T1: `[blind.calc]` defaults, ranges and hash stability.
#[test]
fn calc_defaults() {
    use saiife_policy::blind::{CalcCfg, CalcMode};
    let c = CalcCfg::default();
    assert_eq!(c.mode(), CalcMode::Auto);
    assert_eq!(c.vcpus(), 2);
    assert_eq!(c.mem_mib(), 2048);
    assert_eq!(c.idle(), Duration::from_secs(15 * 60));
    assert_eq!(c.max_boxes(), 4);
    assert!(c.keys().is_empty());
    let (_d, cfg) = etc(
        "version = 2\n[blind.calc]\nmode = \"box\"\nimage_keys = [\"0a0b0c0d0e0f0a0b0c0d0e0f0a0b0c0d0e0f0a0b0c0d0e0f0a0b0c0d0e0f0a0b\"]\n",
        &[],
    );
    let c = load_system(&cfg).unwrap().config.blind.calc.unwrap();
    assert_eq!(c.mode(), CalcMode::Box);
    assert_eq!(c.keys()[0][..3], [0x0a, 0x0b, 0x0c]);
    assert_eq!(c.keys()[0].len(), 32);
}

#[test]
fn calc_ranges() {
    let ok = |c: &str| {
        let (_d, cfg) = etc(c, &[]);
        load_system(&cfg).map(|_| ())
    };
    let h = "ab".repeat(32);
    for (key, lo, hi) in [
        ("vcpus", 1u32, 2u32),
        ("mem_mib", 1024, 4096),
        ("idle_minutes", 1, 240),
        ("max_boxes", 1, 16),
    ] {
        for v in [lo, hi] {
            ok(&format!("version = 2\n[blind.calc]\n{key} = {v}\n")).unwrap();
        }
        for v in [lo - 1, hi + 1] {
            let e = blind_err(&format!("version = 2\n[blind.calc]\n{key} = {v}\n"), &[]);
            assert!(
                e.contains(&format!("[blind.calc] {key} must be {lo}..={hi}")),
                "{e}"
            );
        }
    }
    ok(&format!(
        "version = 2\n[blind.calc]\nimage = \"base-{h}\"\n"
    ))
    .unwrap();
    for (line, key) in [
        ("mode = \"fast\"", "mode"),
        ("image = \"base-xyz-secret\"", "image"),
        (&format!("image = \"base-{}\"", "A".repeat(64)), "image"),
        ("image_keys = [\"nothex-secret\"]", "image_keys"),
        (
            &format!("image_keys = [\"{h}\", \"{}\"]", "g".repeat(64)),
            "image_keys",
        ),
    ] {
        let e = blind_err(&format!("version = 2\n[blind.calc]\n{line}\n"), &[]);
        assert!(e.contains(&format!("[blind.calc] {key}")), "{e}");
        assert!(!e.contains("secret") && !e.contains("fast"), "{e}");
    }
    let e = blind_err("version = 2\n[blind.calc]\nbogus = 1\n", &[]);
    assert!(e.contains("bogus"), "{e}");
}

#[test]
fn calc_absent_keeps_policy_hash() {
    use saiife_policy::effective_policy;
    let (_d, cfg) = etc("version = 2\n", &[]);
    let p = load_system(&cfg).unwrap();
    assert!(p.config.blind.calc.is_none() && p.config.blind.is_default());
    let v = effective_policy(&p.config, &[], None, None);
    assert!(v["system"].get("blind").is_none());
    assert_ne!(
        blind_hash("version = 2\n"),
        blind_hash("version = 2\n[blind.calc]\nmode = \"box\"\n")
    );
}

#[test]
fn calc_in_dropin_merges_once() {
    let (_d, cfg) = etc(
        "version = 2\n",
        &[("c.toml", "[blind.calc]\nmax_boxes = 2\n")],
    );
    let c = load_system(&cfg).unwrap().config.blind.calc.unwrap();
    assert_eq!(c.max_boxes(), 2);
    let e = blind_err(
        "version = 2\n[blind.calc]\nmax_boxes = 3\n",
        &[("c.toml", "[blind.calc]\nmax_boxes = 2\n")],
    );
    assert!(e.contains("blind.calc is already set"), "{e}");
}

/// The shared raw read: only a file that is not there is "no config". What
/// is there and cannot be used is an error of one line, never the defaults.
#[test]
fn raw_config_is_missing_or_usable_or_an_error() {
    let (dir, cfg) = etc("version = 2\n", &[]);
    assert!(read_config_table(&cfg).unwrap().is_some());
    let missing = dir.path().join("no-such-dir/config.toml");
    assert_eq!(read_config_table(&missing), Ok(None));
    assert_eq!(read_config_table(&dir.path().join("none.toml")), Ok(None));
    // What the full loader judges is no error here.
    fs::write(&cfg, "version = 3\nnew_key = 1\n[guard]\npacks = 3\n").unwrap();
    assert!(read_config_table(&cfg).unwrap().is_some());

    for (bytes, reason) in [
        (&b""[..], "no settings"),
        (b" \n# version = 2\n", "no settings"),
        (b"version = 2\n\n[guard\n", "line 3"),
        (b"version = 2\nversion = 2\n", "line 2"),
        (b"version = 2 # \xff\n", "not valid UTF-8"),
        (b"\0\0\0\0", "not valid TOML"),
        (b"v\0e\0r\0s\0", "not valid TOML"),
        (b"locked = \"yes\"\n", "locked is of type string"),
    ] {
        fs::write(&cfg, bytes).unwrap();
        let e = read_config_table(&cfg).unwrap_err();
        let e = e.for_person();
        assert!(e.contains(reason), "{reason}: {e}");
        assert_eq!(e.lines().count(), 1, "{e}");
        assert!(load_system(&cfg).is_err(), "{reason}");
    }
    let mut big = b"version = 2\n#".to_vec();
    big.resize(1024 * 1024 + 1, b'x');
    fs::write(&cfg, &big).unwrap();
    assert!(read_config_table(&cfg)
        .unwrap_err()
        .for_person()
        .contains("1 MiB"));
    // At the limit it is read.
    fs::write(&cfg, &big[..1024 * 1024]).unwrap();
    assert!(read_config_table(&cfg).unwrap().is_some());
    fs::remove_file(&cfg).unwrap();
    fs::create_dir(&cfg).unwrap();
    assert!(read_config_table(&cfg)
        .unwrap_err()
        .for_person()
        .contains("regular"));
}

#[cfg(unix)]
#[test]
fn raw_config_behind_a_link_is_an_error() {
    use std::os::unix::fs::symlink;
    let (dir, cfg) = etc("version = 2\n", &[]);
    let link = dir.path().join("link.toml");
    symlink(&cfg, &link).unwrap();
    assert!(read_config_table(&link)
        .unwrap_err()
        .for_person()
        .contains("symlinks"));
    symlink("nowhere", dir.path().join("dangling.toml")).unwrap();
    assert!(read_config_table(&dir.path().join("dangling.toml")).is_err());
    // A folder that is a link works, and is out of reach when it dangles.
    symlink(dir.path(), dir.path().join("etc")).unwrap();
    assert!(read_config_table(&dir.path().join("etc/config.toml"))
        .unwrap()
        .is_some());
    symlink("nowhere", dir.path().join("gone")).unwrap();
    assert!(read_config_table(&dir.path().join("gone/config.toml")).is_err());
    // A file in place of the folder.
    assert!(read_config_table(&cfg.join("config.toml")).is_err());
}
