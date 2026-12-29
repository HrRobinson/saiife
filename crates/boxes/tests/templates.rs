#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::path::Path;

use saiife_boxes::template::{
    builtin, load_dir, parse, AgentKind, EgressRule, ImageRef, Login, ModelCred, Provider, Size,
    Trust, GEMINI_KEY_NOTICE,
};
use saiife_touch::TouchClass;

const FULL: &str = r#"
name = "rust"
description = "Rust box"
[agent]
kind = "claude-code"
command = ["claude", "--x"]
login = "subscription"
credential = "anthropic-sub"
credential_in_box = true
[image]
base = "base-0000000000000000000000000000000000000000000000000000000000000000"
[size]
vcpus = 4
mem_mib = 2048
disk_gib = 50
[egress]
allow = ["registry.npmjs.org", "*.crates.io:8443"]
[secrets]
names = []
[rules]
profile = "default"
[touch]
classes = ["push_protected", "land"]
[idle]
stop_after_mins = 30
"#;

const MIN: &str = "name = \"m\"\ndescription = \"d\"\n[agent]\nkind = \"claude-code\"\ncommand = [\"claude\"]\nlogin = \"api-key\"\ncredential = \"anthropic\"\n";

fn with(extra: &str) -> String {
    format!("{MIN}{extra}")
}

#[test]
fn builtin_claude_code() {
    let b = builtin();
    assert_eq!(b.len(), 3);
    let t = &b[0];
    assert_eq!(t.name, "claude-code");
    assert_eq!(t.agent, AgentKind::ClaudeCode);
    assert_eq!(t.login, Login::ApiKey);
    assert_eq!(t.credential, "anthropic");
    assert!(!t.credential_in_box);
    assert_eq!(t.size, Size::default());
    assert!(t.egress.is_empty() && t.secrets.is_empty());
    assert_eq!(t.touch, vec![TouchClass::Land, TouchClass::PushProtected]);
    let w = t.wire();
    assert!(!w.has_secrets && !w.has_egress);
}

#[test]
fn full_file_roundtrip() {
    let t = parse("rust", FULL).unwrap();
    assert_eq!(t.command, vec!["claude", "--x"]);
    assert_eq!(t.login, Login::Subscription);
    assert!(matches!(t.image, ImageRef::Pinned(_)));
    assert_eq!(
        t.size,
        Size {
            vcpus: 4,
            mem_mib: 2048,
            mem_max_mib: 2048,
            disk_gib: 50
        }
    );
    assert_eq!(
        t.egress,
        vec![
            EgressRule {
                host: "registry.npmjs.org".into(),
                port: 443
            },
            EgressRule {
                host: "*.crates.io".into(),
                port: 8443
            }
        ]
    );
    assert!(t.secrets.is_empty());
    assert_eq!(t.rules_profile, "default");
    assert_eq!(t.touch, vec![TouchClass::PushProtected, TouchClass::Land]);
    assert_eq!(t.idle_stop_mins, 30);
    let w = t.wire();
    assert!(!w.has_secrets && w.has_egress);
}

/// A key that changes nothing yet is refused: nobody may think it does.
#[test]
fn keys_without_effect_are_refused() {
    for (text, key) in [
        ("[secrets]\nnames = [\"npm-token\"]\n", "[secrets] names"),
        ("[rules]\nprofile = \"strict\"\n", "[rules] profile"),
        ("[touch]\nclasses = [\"land\"]\n", "[touch] classes"),
        ("[touch]\nclasses = []\n", "[touch] classes"),
        (
            "[touch]\nclasses = [\"land\", \"push_protected\", \"deploy\"]\n",
            "[touch] classes",
        ),
        ("[size]\nmem_max_mib = 8192\n", "[size] mem_max_mib"),
    ] {
        let e = parse("m", &with(text)).unwrap_err();
        assert!(
            e.contains(key) && e.contains("does nothing yet") && e.contains("leave it out"),
            "{text}: {e}"
        );
    }
}

#[test]
fn defaults_apply() {
    let t = parse("m", MIN).unwrap();
    assert_eq!(t.image, ImageRef::Default);
    assert_eq!(t.size, Size::default());
    assert!(t.egress.is_empty() && t.secrets.is_empty());
    assert_eq!(t.rules_profile, "default");
    assert_eq!(t.touch, vec![TouchClass::Land, TouchClass::PushProtected]);
    assert_eq!(t.idle_stop_mins, 120);
}

#[test]
fn credential_in_box_defaults_false() {
    assert!(!parse("m", MIN).unwrap().credential_in_box);
}

#[test]
fn credential_in_box_parses() {
    let text = MIN.replace(
        "credential = \"anthropic\"",
        "credential = \"anthropic\"\ncredential_in_box = true",
    );
    assert!(parse("m", &text).unwrap().credential_in_box);
}

#[test]
fn unknown_key_is_refused() {
    assert!(parse("m", &with("bogus = 1\n")).is_err());
    assert!(parse("m", &with("[size]\nbogus = 1\n")).is_err());
}

#[test]
fn stem_must_match_name() {
    assert!(parse("other", MIN).is_err());
}

#[test]
fn size_bounds() {
    let s = |body: &str| parse("m", &with(&format!("[size]\n{body}")));
    assert!(s("vcpus = 0").is_err());
    assert!(s("disk_gib = 2048").is_err());
    assert!(s("disk_gib = 9").is_err());
    assert!(s("disk_gib = 10").is_ok());
    // the largest size tier (xxl: 16 vCPUs, 32 GiB) bounds a template
    assert!(s("vcpus = 17").is_err());
    assert!(s("vcpus = 16").is_ok());
    assert!(s("mem_mib = 511").is_err());
    assert!(s("mem_mib = 512").is_ok());
    assert!(s("mem_mib = 32768").is_ok());
    assert!(s("mem_mib = 32769").is_err());
}

/// A box gets the smallest tier holding both its vCPUs and its memory.
#[test]
fn tier_mapping_rounds_up() {
    use saiife_boxes::template::{tier_for, tier_named, MAX_MEM_MIB, MAX_VCPUS, TIERS};
    let t = |v, m| tier_for(v, m).map(|t| t.name);
    assert_eq!(t(1, 512), Some("s"));
    assert_eq!(t(1, 2048), Some("s"));
    assert_eq!(t(1, 2049), Some("m"));
    assert_eq!(t(2, 4096), Some("m"));
    assert_eq!(t(2, 4097), Some("l"));
    assert_eq!(t(3, 1024), Some("l"));
    assert_eq!(t(8, 4096), Some("xl"));
    assert_eq!(t(16, 32_768), Some("xxl"));
    assert_eq!(t(17, 1024), None);
    assert_eq!(t(1, 32_769), None);
    // every template size has a tier: the bounds are the largest tier's
    assert_eq!(t(MAX_VCPUS, MAX_MEM_MIB), Some("xxl"));
    // tiers grow in both dimensions and their names are unique
    for w in TIERS.windows(2) {
        assert!(w[0].vcpus <= w[1].vcpus && w[0].mem_mib < w[1].mem_mib);
    }
    for tier in TIERS {
        assert_eq!(tier_named(tier.name), Some(tier));
    }
    assert_eq!(tier_named("xxxl"), None);
}

#[test]
fn idle_stop_bounds() {
    let s = |body: &str| parse("m", &with(&format!("[idle]\n{body}")));
    assert!(s("stop_after_mins = 0").is_err());
    assert_eq!(s("stop_after_mins = 1").unwrap().idle_stop_mins, 1);
    assert_eq!(s("stop_after_mins = 10080").unwrap().idle_stop_mins, 10080);
    assert!(s("stop_after_mins = 10081").is_err());
    assert!(s("stop_after_mins = 4294967295").is_err());
}

#[test]
fn name_rule() {
    let n = |name: &str| parse(name, &MIN.replace("\"m\"", &format!("\"{name}\"")));
    assert!(n("a_b").is_err());
    assert!(n(&"a".repeat(40)).is_ok());
    assert!(n(&"a".repeat(41)).is_err());
    assert!(n("-a").is_err());
}

#[test]
fn egress_rules() {
    let e = |h: &str| parse("m", &with(&format!("[egress]\nallow = [\"{h}\"]\n")));
    let ok = e("registry.npmjs.org").unwrap();
    assert_eq!(ok.egress[0].port, 443);
    assert!(e("*.crates.io:443").is_ok());
    for bad in [
        "*",
        "https://x.org",
        "x.org/path",
        "X.org",
        "a..b",
        "x.org:0",
        "x.org:99999",
        "",
    ] {
        assert!(e(bad).is_err(), "{bad}");
    }
}

#[test]
fn unknown_touch_class_is_refused() {
    assert!(parse("m", &with("[touch]\nclasses = [\"nope\"]\n")).is_err());
}

#[test]
fn pinned_image_must_be_hex() {
    let img = |b: &str| parse("m", &with(&format!("[image]\nbase = \"{b}\"\n")));
    assert!(img(&format!("base-{}", "a".repeat(63))).is_err());
    assert!(img(&format!("base-{}", "A".repeat(64))).is_err());
    assert!(img(&format!("base-{}", "a".repeat(64))).is_ok());
}

#[cfg(unix)]
fn own_uid(dir: &Path) -> u32 {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(dir).unwrap().uid()
}

#[cfg(unix)]
#[test]
fn bad_files_are_skipped_others_load() {
    let d = tempfile::tempdir().unwrap();
    let good = MIN.replace("\"m\"", "\"good\"");
    fs::write(d.path().join("good.toml"), good).unwrap();
    fs::write(
        d.path().join("bad1.toml"),
        with("bogus = 1\n").replace("\"m\"", "\"bad1\""),
    )
    .unwrap();
    fs::write(d.path().join("bad2.toml"), vec![b'#'; 1_000_000]).unwrap();
    fs::write(d.path().join("notes.txt"), "hi").unwrap();
    let (ts, ws) = load_dir(d.path(), Trust::OwnedBy(own_uid(d.path())));
    let names: Vec<_> = ts.iter().map(|t| t.name.as_str()).collect();
    assert_eq!(names, ["claude-code", "codex", "gemini", "good"]);
    assert_eq!(ws.len(), 2);
    assert!(ws.iter().any(|w| w.file.ends_with("bad1.toml")));
    assert!(ws.iter().any(|w| w.file.ends_with("bad2.toml")));
}

#[cfg(unix)]
#[test]
fn file_replaces_builtin() {
    let d = tempfile::tempdir().unwrap();
    let text = MIN
        .replace("\"m\"", "\"claude-code\"")
        .replace("\"d\"", "\"mine\"");
    fs::write(d.path().join("claude-code.toml"), text).unwrap();
    let (ts, ws) = load_dir(d.path(), Trust::OwnedBy(own_uid(d.path())));
    assert!(ws.is_empty(), "{ws:?}");
    assert_eq!(ts.len(), 3);
    let cc = ts.iter().find(|t| t.name == "claude-code").unwrap();
    assert_eq!(cc.description, "mine");
}

/// A file that is refused, whatever the reason, takes its name out of use:
/// the built-in it was meant to replace may allow more. Others stay.
#[cfg(unix)]
#[test]
fn a_refused_file_takes_its_name_out_of_use() {
    use std::os::unix::fs::PermissionsExt;
    let named = |extra: &str| with(extra).replace("\"m\"", "\"claude-code\"");
    let load = |set_up: &dyn Fn(&Path)| {
        let d = tempfile::tempdir().unwrap();
        fs::write(d.path().join("good.toml"), MIN.replace("\"m\"", "\"good\"")).unwrap();
        set_up(&d.path().join("claude-code.toml"));
        let (ts, ws) = load_dir(d.path(), Trust::OwnedBy(own_uid(d.path())));
        let names: Vec<String> = ts.into_iter().map(|t| t.name).collect();
        assert_eq!(ws.len(), 1, "{ws:?}");
        assert!(ws[0].file.ends_with("claude-code.toml"), "{ws:?}");
        assert!(!ws[0].reason.contains('\n'), "{ws:?}");
        names
    };
    let refused: [&dyn Fn(&Path); 7] = [
        &|f| fs::write(f, "not toml = [").unwrap(),
        &|f| fs::write(f, "").unwrap(),
        &|f| fs::write(f, [0xff, 0xfe]).unwrap(),
        &|f| fs::write(f, named("[secrets]\nnames = [\"a\"]\n")).unwrap(),
        &|f| fs::create_dir(f).unwrap(),
        &|f| std::os::unix::fs::symlink("good.toml", f).unwrap(),
        &|f| {
            fs::write(f, named("")).unwrap();
            fs::set_permissions(f, fs::Permissions::from_mode(0o666)).unwrap();
        },
    ];
    for (i, set_up) in refused.iter().enumerate() {
        assert_eq!(load(*set_up), ["codex", "gemini", "good"], "case {i}");
    }
}

/// A file under another name than the one in it is refused, and both names
/// go out of use, unless the name in it has a good file of its own.
#[cfg(unix)]
#[test]
fn a_misnamed_file_takes_both_names_out_of_use() {
    let d = tempfile::tempdir().unwrap();
    let text = MIN.replace("\"m\"", "\"claude-code\"");
    fs::write(d.path().join("codex.toml"), &text).unwrap();
    let trust = Trust::OwnedBy(own_uid(d.path()));
    let names = || -> Vec<String> {
        let (ts, ws) = load_dir(d.path(), trust);
        assert_eq!(ws.len(), 1, "{ws:?}");
        ts.into_iter().map(|t| t.name).collect()
    };
    assert_eq!(names(), ["gemini"]);
    fs::write(d.path().join("claude-code.toml"), &text).unwrap();
    assert_eq!(names(), ["claude-code", "gemini"]);
}

/// A folder that is there and cannot be read may hold a file for any name:
/// no template is in use, the built-ins neither.
#[cfg(unix)]
#[test]
fn an_unreadable_folder_is_not_builtins_only() {
    use std::os::unix::fs::PermissionsExt;
    let t = tempfile::tempdir().unwrap();
    let d = t.path().join("templates.d");
    let none = |what: &str| {
        let (ts, ws) = load_dir(&d, Trust::RootOwned);
        assert!(ts.is_empty(), "{what}: {ts:?}");
        assert_eq!(ws.len(), 1, "{what}: {ws:?}");
        assert_eq!(ws[0].file, d, "{what}");
    };
    fs::write(&d, "").unwrap();
    none("a file");
    fs::remove_file(&d).unwrap();
    std::os::unix::fs::symlink("nowhere", &d).unwrap();
    none("a dead link");
    fs::remove_file(&d).unwrap();
    // Root reads it whatever its mode.
    if own_uid(t.path()) != 0 {
        fs::create_dir(&d).unwrap();
        fs::set_permissions(&d, fs::Permissions::from_mode(0o000)).unwrap();
        none("no permission");
        fs::set_permissions(&d, fs::Permissions::from_mode(0o700)).unwrap();
    }
}

#[test]
fn missing_dir_is_builtins() {
    let d = tempfile::tempdir().unwrap();
    let (ts, ws) = load_dir(&d.path().join("nope"), Trust::RootOwned);
    assert_eq!(ts, builtin());
    assert!(ws.is_empty());
}

#[cfg(unix)]
#[test]
fn locked_mode_trusts_only_root_owned_files() {
    use std::os::unix::fs::PermissionsExt;
    let d = tempfile::tempdir().unwrap();
    let uid = own_uid(d.path());
    let f = d.path().join("m.toml");
    fs::write(&f, MIN).unwrap();
    let reason = |t: Trust| {
        let (_, ws) = load_dir(d.path(), t);
        ws.into_iter().next().map(|w| w.reason)
    };
    if uid != 0 {
        assert!(reason(Trust::RootOwned)
            .unwrap()
            .contains("not owned by root"));
    }
    assert_eq!(reason(Trust::OwnedBy(uid)), None);
    fs::set_permissions(&f, fs::Permissions::from_mode(0o664)).unwrap();
    assert!(reason(Trust::OwnedBy(uid))
        .unwrap()
        .contains("group- or world-writable"));
    fs::remove_file(&f).unwrap();
    fs::write(d.path().join("target"), MIN).unwrap();
    std::os::unix::fs::symlink(d.path().join("target"), &f).unwrap();
    let (_, ws) = load_dir(d.path(), Trust::OwnedBy(uid));
    assert!(ws
        .iter()
        .any(|w| w.file.ends_with("m.toml") && w.reason.contains("symlink")));
}

#[cfg(unix)]
#[test]
fn non_regular_entries_are_skipped_before_opening() {
    let d = tempfile::tempdir().unwrap();
    fs::create_dir(d.path().join("d.toml")).unwrap();
    let (ts, ws) = load_dir(d.path(), Trust::OwnedBy(own_uid(d.path())));
    assert_eq!(ts, builtin());
    assert_eq!(ws.len(), 1);
    assert!(ws[0].reason.contains("not a regular file"), "{ws:?}");
}

/// The plan 38 guest smoke's template is a valid template (bash as the
/// agent, the smoke's egress hosts).
#[test]
fn guest_smoke_template_parses() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../scripts/box-smoke.d/templates/bash.toml"
    );
    let text = std::fs::read_to_string(path).unwrap();
    let t = parse("bash", &text).unwrap();
    assert_eq!(t.command, vec!["bash".to_string()]);
    let hosts: Vec<&str> = t.egress.iter().map(|e| e.host.as_str()).collect();
    assert!(hosts.contains(&"registry.npmjs.org"), "{hosts:?}");
    assert!(hosts.contains(&"localtest.me"), "{hosts:?}");
    assert!(t.egress.iter().all(|e| e.port == 443));
}

#[test]
fn builtins_are_three() {
    let b = builtin();
    let names: Vec<_> = b.iter().map(|t| t.name.as_str()).collect();
    assert_eq!(names, ["claude-code", "codex", "gemini"]);
    assert!(!b[0].agent.beta() && b[1].agent.beta() && b[2].agent.beta());
}

#[test]
fn codex_builtin_is_pinned() {
    let t = &builtin()[1];
    assert_eq!(t.agent, AgentKind::Codex);
    assert_eq!(t.agent.provider(), Provider::OpenAi);
    assert_eq!(t.command, vec!["codex"]);
    assert_eq!(t.login, Login::ApiKey);
    assert_eq!(t.credential, "openai");
    assert!(t.egress.is_empty() && t.secrets.is_empty());
    assert_eq!(t.model_cred(), ModelCred::OpenAiApiKey);
}

#[test]
fn gemini_builtin_is_pinned() {
    let t = &builtin()[2];
    assert_eq!(t.agent, AgentKind::Gemini);
    assert_eq!(t.agent.provider(), Provider::Google);
    assert_eq!(t.command, vec!["gemini", "--include-directories", "/work"]);
    assert_eq!(t.login, Login::ApiKey);
    assert_eq!(t.credential, "gemini");
    assert!(t.egress.is_empty() && t.secrets.is_empty());
    assert_eq!(t.model_cred(), ModelCred::GoogleApiKey);
}

#[test]
fn claude_model_cred_follows_login() {
    assert_eq!(builtin()[0].model_cred(), ModelCred::AnthropicApiKey);
    assert_eq!(
        parse("rust", FULL).unwrap().model_cred(),
        ModelCred::AnthropicSubscription
    );
}

#[test]
fn subscription_refused_for_codex_and_gemini() {
    for kind in ["codex", "gemini"] {
        let text = MIN
            .replace("claude-code", kind)
            .replace("api-key", "subscription");
        assert_eq!(
            parse("m", &text).unwrap_err(),
            format!("login = \"subscription\" is not available for {kind}: only \"api-key\" (the gateway cannot hold its OAuth login yet; plan 42 D2)")
        );
    }
}

#[test]
fn unknown_kind_still_refused() {
    let text = MIN.replace("claude-code", "cursor");
    assert!(parse("m", &text)
        .unwrap_err()
        .contains("unknown agent kind"));
}

#[test]
fn wire_carries_agent_beta_credential() {
    let w = builtin()[1].wire();
    assert_eq!(w.agent, "codex");
    assert!(w.beta);
    assert_eq!(w.credential, "gateway");
    assert_eq!(w.notice, "");
    let c = builtin()[0].wire();
    assert_eq!((c.agent.as_str(), c.beta), ("claude-code", false));
}

#[test]
fn notice_is_gemini_only() {
    assert_eq!(AgentKind::ClaudeCode.notice(), None);
    assert_eq!(AgentKind::Codex.notice(), None);
    assert_eq!(AgentKind::Gemini.notice(), Some(GEMINI_KEY_NOTICE));
    assert_eq!(builtin()[2].wire().notice, GEMINI_KEY_NOTICE);
}

#[test]
fn old_wire_template_parses() {
    let t: saiife_wire::source::Template = serde_json::from_str(
        r#"{"name":"n","description":"d","has_secrets":false,"has_egress":false}"#,
    )
    .unwrap();
    assert_eq!(t.agent, "");
    assert!(!t.beta);
    assert_eq!(t.credential, "");
    assert_eq!(t.notice, "");
}

#[test]
fn codex_builtin_has_no_hook_trust_bypass() {
    for t in builtin() {
        assert!(
            !t.command
                .iter()
                .any(|c| c == "--dangerously-bypass-hook-trust"),
            "{}",
            t.name
        );
    }
}
