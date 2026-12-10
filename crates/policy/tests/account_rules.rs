//! `[account_rules]` and the account layer read from
//! `<config dir>/account-rules/current.json` (account rules R2, AR-3, AR-4, AR-7).

use saiife_policy::account::{bundle_sha256, canonical_bytes, parse_bundle_value};
use saiife_policy::{
    active_packs, check_guard_ask, current_text, effective_policy, load_system, load_system_full,
    read_current, AccountApplied, AccountSrc, LoadedPolicy, Loosen, PackInfo, PolicyError,
    ACCOUNT_RULES_DIR, CURRENT_FILE,
};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

const ACCT_PACK: &str = "[pack]\nid = \"acct.no-prod\"\n\n\
    [[deny]]\nid = \"r1\"\nask = true\nmatch = \"x\"\nreason = \"r\"\n";

fn chain() -> String {
    format!("sha256:{}", "a".repeat(64))
}

fn head() -> String {
    format!("sha256:{}", "b".repeat(64))
}

fn section() -> String {
    format!(
        "[account_rules]\nchain = \"{}\"\nhead = \"{}\"\n",
        chain(),
        head()
    )
}

/// The canonical bytes of a bundle turning on `packs`, asking for `ask`,
/// with the approval values set and one acct pack.
fn bundle_with(packs: &[&str], ask: &[&str]) -> Vec<u8> {
    let v = serde_json::json!({
        "version": 1,
        "min_saiife": "0.1.0",
        "guard": {"packs": packs, "ask": ask},
        "approval": {"timeout": 60, "grant_ttl": 30, "same_user": "deny"},
        "pack": [{"id": "acct.no-prod", "text": ACCT_PACK}],
    });
    canonical_bytes(&parse_bundle_value(&v).unwrap())
}

fn bundle() -> Vec<u8> {
    bundle_with(&["core.git"], &["core.git/force-push", "db.mysql/drop"])
}

/// A temp config dir: `config.toml` = `config`, and when `current` is given,
/// `account-rules/current.json` holding it (dir 0700, file 0600).
fn etc(config: &str, current: Option<&[u8]>) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("config.toml");
    fs::write(&cfg, config).unwrap();
    if let Some(bytes) = current {
        let acct = dir.path().join(ACCOUNT_RULES_DIR);
        fs::create_dir(&acct).unwrap();
        let file = acct.join(CURRENT_FILE);
        fs::write(&file, bytes).unwrap();
        set_mode(&acct, 0o700);
        set_mode(&file, 0o600);
    }
    (dir, cfg)
}

#[cfg(unix)]
fn set_mode(p: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(p, fs::Permissions::from_mode(mode)).unwrap();
}

#[cfg(not(unix))]
fn set_mode(_: &Path, _: u32) {}

fn dropins(cfg: &Path) -> PathBuf {
    cfg.parent().unwrap().join("policy.d")
}

fn invalid_text(r: Result<LoadedPolicy, PolicyError>) -> String {
    match r {
        Err(PolicyError::Invalid { path, detail }) => format!("{} {detail}", path.display()),
        Err(other) => panic!("expected Invalid, got {other:?}"),
        Ok(_) => panic!("expected Invalid, got Ok"),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn account_rules_is_config_only() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("config.toml");
    fs::write(&cfg, "version = 2\n").unwrap();
    fs::create_dir(dir.path().join("policy.d")).unwrap();
    fs::write(dir.path().join("policy.d/a.toml"), section()).unwrap();
    let e = invalid_text(load_system(&cfg));
    assert!(
        e.contains("a.toml") && e.contains("account_rules may only be set in config.toml"),
        "{e}"
    );
}

#[test]
fn account_rules_values_are_checked() {
    for bad in [
        "chain = \"sha256:abc\"\nhead = \"{h}\"\n".replace("{h}", &head()),
        format!(
            "chain = \"{}\"\nhead = \"{}\"\n",
            chain().to_uppercase(),
            head()
        ),
        format!("chain = \"{}\"\nhead = \"x\"\n", chain()),
    ] {
        let (_d, cfg) = etc(&format!("version = 2\n[account_rules]\n{bad}"), None);
        let e = invalid_text(load_system(&cfg));
        assert!(e.contains("[account_rules]"), "{bad}: {e}");
    }
    // Unknown keys and a bad loosen mode are parse errors.
    for bad in ["extra = 1\n", "loosen = \"sometimes\"\n"] {
        let (_d, cfg) = etc(&format!("version = 2\n{}{bad}", section()), None);
        assert!(
            matches!(load_system(&cfg), Err(PolicyError::Parse { .. })),
            "{bad}"
        );
    }
}

#[test]
fn loosen_default_depends_on_locked() {
    let (_d, cfg) = etc(&format!("version = 2\n{}", section()), None);
    let c = load_system(&cfg).unwrap().config;
    assert_eq!(c.account_rules.unwrap().loosen, Loosen::Signed);
    let (_d, cfg) = etc(&format!("version = 2\nlocked = true\n{}", section()), None);
    let c = load_system(&cfg).unwrap().config;
    assert_eq!(c.account_rules.unwrap().loosen, Loosen::Local);
    for (text, want) in [
        ("signed", Loosen::Signed),
        ("local", Loosen::Local),
        ("never", Loosen::Never),
    ] {
        let (_d, cfg) = etc(
            &format!(
                "version = 2\nlocked = true\n{}loosen = \"{text}\"\n",
                section()
            ),
            None,
        );
        let c = load_system(&cfg).unwrap().config;
        assert_eq!(c.account_rules.unwrap().loosen, want, "{text}");
    }
}

#[test]
fn loader_reads_current_json() {
    let b = bundle();
    let file = current_text(&chain(), 7, &b);
    let (d, cfg) = etc(&format!("version = 2\n{}", section()), Some(&file));
    let p = load_system(&cfg).unwrap();
    let c = &p.config;
    assert_eq!(c.guard.packs, vec!["core.git"]);
    assert!(c.guard.ask.contains(&"core.git/force-push".to_string()));
    assert!(c.guard.ask.contains(&"acct.no-prod/r1".to_string()));
    assert!(!c.guard.ask.iter().any(|e| e.starts_with("db.mysql")));
    assert!(
        p.warnings.iter().any(|w| w.contains("db.mysql/drop")),
        "{:?}",
        p.warnings
    );
    assert_eq!(c.approval.timeout, Duration::from_secs(60));
    assert_eq!(c.approval.grant_ttl, Duration::from_secs(30));
    assert_eq!(c.user_packs.len(), 1);
    assert_eq!(c.user_packs[0].id, "acct.no-prod");
    assert_eq!(
        c.account,
        Some(AccountApplied {
            chain: chain(),
            seq: 7,
            sha256: bundle_sha256(&b),
            ask: vec!["core.git/force-push".to_string()],
        })
    );
    let current = d.path().join(ACCOUNT_RULES_DIR).join(CURRENT_FILE);
    assert!(
        p.files
            .iter()
            .any(|(n, h)| *n == current.display().to_string() && *h == hex(&Sha256::digest(&file))),
        "{:?}",
        p.files
    );
    let catalog = [PackInfo {
        id: "core.git".into(),
        version: 1,
        default_on: false,
        rules: vec!["force-push".into()],
        sha256: None,
    }];
    let (packs, _) = active_packs(c, &catalog, None);
    assert!(packs.iter().any(|p| p.id == "core.git"));
    assert!(packs.iter().any(|p| p.id == "acct.no-prod"));
    let v = effective_policy(c, &packs, None, None);
    assert_eq!(
        v["account"],
        serde_json::json!({"chain": chain(), "seq": 7, "sha256": bundle_sha256(&b)})
    );
    assert_eq!(check_guard_ask(c, &catalog), Ok(()));
}

#[test]
fn missing_current_is_empty_layer() {
    let text = format!("version = 2\n{}", section());
    // No account-rules dir at all ...
    let (_d, cfg) = etc(&text, None);
    let p = load_system(&cfg).unwrap();
    assert!(p.config.account_rules.is_some());
    assert!(p.config.account.is_none());
    assert!(p.config.guard.packs.is_empty());
    assert_eq!(p.files.len(), 1);
    // ... or the dir without the file.
    let (d, cfg) = etc(&text, Some(b"x"));
    fs::remove_file(d.path().join(ACCOUNT_RULES_DIR).join(CURRENT_FILE)).unwrap();
    let p = load_system(&cfg).unwrap();
    assert!(p.config.account.is_none());
}

#[test]
fn no_section_reads_nothing() {
    // A current.json without [account_rules] is not read, even a broken one.
    let (_d, cfg) = etc("version = 2\n", Some(b"not json"));
    let p = load_system(&cfg).unwrap();
    assert!(p.config.account_rules.is_none());
    assert!(p.config.account.is_none());
    assert_eq!(p.files.len(), 1);
}

#[test]
fn current_chain_mismatch_is_error() {
    let other = format!("sha256:{}", "c".repeat(64));
    let file = current_text(&other, 7, &bundle());
    let (_d, cfg) = etc(&format!("version = 2\n{}", section()), Some(&file));
    let e = invalid_text(load_system(&cfg));
    assert!(e.contains("current.json") && e.contains("chain"), "{e}");
    let dir = cfg.parent().unwrap().join(ACCOUNT_RULES_DIR);
    assert!(read_current(&dir, &chain()).is_err());
    assert_eq!(read_current(&dir, &other).unwrap().unwrap(), (7, bundle()));
}

#[test]
fn current_not_canonical_is_error() {
    let b = bundle();
    let good = String::from_utf8(current_text(&chain(), 7, &b)).unwrap();
    let pretty =
        serde_json::to_string_pretty(&serde_json::from_str::<serde_json::Value>(&good).unwrap())
            .unwrap();
    // A bundle that is valid JSON but not canonical inside a wrapper.
    let unsorted = good.replacen("{\"approval\"", "{\"version\":1,\"approval\"", 1);
    // A canonical-looking wrapper around a bundle that is not valid.
    let bad_bundle = String::from_utf8(b)
        .unwrap()
        .replace("\"version\":1", "\"version\":2");
    let bad_bundle = String::from_utf8(current_text(&chain(), 7, bad_bundle.as_bytes())).unwrap();
    for bad in [
        format!("{good}\n"),
        format!(" {good}"),
        pretty,
        unsorted,
        good.replace(",\"seq\":7}", ",\"seq\":7,\"x\":1}"),
        good.replace(",\"seq\":7}", ",\"seq\":\"7\"}"),
        good.replace(",\"seq\":7}", ",\"seq\":-7}"),
        good.replace(",\"seq\":7}", "}"),
        bad_bundle,
        "[]".to_string(),
        "not json".to_string(),
    ] {
        let (_d, cfg) = etc(&format!("version = 2\n{}", section()), Some(bad.as_bytes()));
        let e = invalid_text(load_system(&cfg));
        assert!(e.contains("current.json"), "{bad}: {e}");
    }
}

#[test]
fn bad_acct_pack_is_error() {
    let v = serde_json::json!({
        "version": 1, "min_saiife": "0.1.0", "guard": {"packs": [], "ask": []},
        "approval": {},
        "pack": [{"id": "acct.no-prod", "text": "[pack]\nid = \"acct.other\"\n"}],
    });
    let b = canonical_bytes(&parse_bundle_value(&v).unwrap());
    let (_d, cfg) = etc(
        &format!("version = 2\n{}", section()),
        Some(&current_text(&chain(), 1, &b)),
    );
    let e = invalid_text(load_system(&cfg));
    assert!(e.contains("acct.other"), "{e}");
}

#[cfg(unix)]
#[test]
fn current_symlink_refused() {
    let file = current_text(&chain(), 7, &bundle());
    let (d, cfg) = etc(&format!("version = 2\n{}", section()), Some(&file));
    let acct = d.path().join(ACCOUNT_RULES_DIR);
    let real = acct.join("real.json");
    fs::rename(acct.join(CURRENT_FILE), &real).unwrap();
    std::os::unix::fs::symlink(&real, acct.join(CURRENT_FILE)).unwrap();
    let e = invalid_text(load_system(&cfg));
    assert!(e.contains("current.json") && e.contains("regular"), "{e}");

    // A symlinked account-rules dir is refused too.
    let (d, cfg) = etc(&format!("version = 2\n{}", section()), Some(&file));
    let acct = d.path().join(ACCOUNT_RULES_DIR);
    let moved = d.path().join("elsewhere");
    fs::rename(&acct, &moved).unwrap();
    std::os::unix::fs::symlink(&moved, &acct).unwrap();
    let e = invalid_text(load_system(&cfg));
    assert!(
        e.contains(ACCOUNT_RULES_DIR) && e.contains("symlink"),
        "{e}"
    );
}

#[cfg(unix)]
#[test]
fn group_writable_dir_refused() {
    let file = current_text(&chain(), 7, &bundle());
    let text = format!("version = 2\n{}", section());
    for (what, mode) in [
        ("dir", 0o770),
        ("dir", 0o702),
        ("file", 0o620),
        ("file", 0o602),
    ] {
        let (d, cfg) = etc(&text, Some(&file));
        let acct = d.path().join(ACCOUNT_RULES_DIR);
        let target = if what == "dir" {
            acct.clone()
        } else {
            acct.join(CURRENT_FILE)
        };
        set_mode(&target, mode);
        let e = invalid_text(load_system(&cfg));
        assert!(e.contains("writable"), "{what} {mode:o}: {e}");
        set_mode(&acct, 0o700);
    }
    // The config dir holding account-rules/ must not be group/world-writable.
    let (d, cfg) = etc(&text, Some(&file));
    set_mode(d.path(), 0o777);
    let e = invalid_text(load_system(&cfg));
    assert!(e.contains("writable"), "{e}");
    set_mode(d.path(), 0o700);
    // A regular, owner-only layout loads.
    let (_d, cfg) = etc(&text, Some(&file));
    assert!(load_system(&cfg).unwrap().config.account.is_some());
}

/// Needs root to hand the file to another uid; as a normal user it only
/// checks that the owner of a fresh file is accepted.
#[cfg(unix)]
#[test]
fn file_owned_by_other_uid_refused() {
    use std::os::unix::fs::MetadataExt;
    let file = current_text(&chain(), 7, &bundle());
    let (d, cfg) = etc(&format!("version = 2\n{}", section()), Some(&file));
    let path = d.path().join(ACCOUNT_RULES_DIR).join(CURRENT_FILE);
    if fs::metadata(&path).unwrap().uid() != 0 {
        eprintln!("not root: cannot chown, ownership refusal not exercised");
        assert!(load_system(&cfg).is_ok());
        return;
    }
    std::os::unix::fs::chown(&path, Some(54_321), None).unwrap();
    let e = invalid_text(load_system(&cfg));
    assert!(e.contains("owned"), "{e}");
}

#[test]
fn given_source_overrides_disk() {
    let disk = bundle();
    let (_d, cfg) = etc(
        &format!("version = 2\n{}", section()),
        Some(&current_text(&chain(), 7, &disk)),
    );
    let given = bundle_with(&["db.postgres"], &[]);
    let p = load_system_full(
        &cfg,
        &dropins(&cfg),
        AccountSrc::Given {
            seq: 9,
            bundle: &given,
        },
    )
    .unwrap();
    let a = p.config.account.clone().unwrap();
    assert_eq!((a.seq, a.sha256), (9, bundle_sha256(&given)));
    assert_eq!(p.config.guard.packs, vec!["db.postgres"]);
    // Given ignores a broken file on disk.
    let (_d, cfg) = etc(&format!("version = 2\n{}", section()), Some(b"broken"));
    assert!(load_system_full(
        &cfg,
        &dropins(&cfg),
        AccountSrc::Given {
            seq: 1,
            bundle: &given
        }
    )
    .is_ok());
    // A given bundle that is not canonical is refused.
    let mut bad = given.clone();
    bad.push(b'\n');
    assert!(load_system_full(
        &cfg,
        &dropins(&cfg),
        AccountSrc::Given {
            seq: 1,
            bundle: &bad
        }
    )
    .is_err());
    // Without [account_rules] a given layer is an error.
    let (_d, cfg) = etc("version = 2\n", None);
    let e = invalid_text(load_system_full(
        &cfg,
        &dropins(&cfg),
        AccountSrc::Given {
            seq: 1,
            bundle: &given,
        },
    ));
    assert!(e.contains("[account_rules]"), "{e}");
}

#[test]
fn off_source_ignores_layer() {
    let (_d, cfg) = etc(
        &format!("version = 2\n{}", section()),
        Some(b"broken, never read"),
    );
    let p = load_system_full(&cfg, &dropins(&cfg), AccountSrc::Off).unwrap();
    assert!(p.config.account_rules.is_some());
    assert!(p.config.account.is_none());
    assert!(p.config.guard.packs.is_empty());
    assert_eq!(p.files.len(), 1);
}

#[test]
fn check_guard_ask_skips_account_entries() {
    // The account asks for a rule core.git does not have: warned at apply
    // time by the daemon, never a policy error here (AR-4).
    let b = bundle_with(&["core.git"], &["core.git/nope"]);
    let (_d, cfg) = etc(
        &format!("version = 2\n{}", section()),
        Some(&current_text(&chain(), 2, &b)),
    );
    let c = load_system(&cfg).unwrap().config;
    assert_eq!(c.account.as_ref().unwrap().ask, vec!["core.git/nope"]);
    let catalog = [PackInfo {
        id: "core.git".into(),
        version: 1,
        default_on: false,
        rules: vec!["force-push".into()],
        sha256: None,
    }];
    assert_eq!(check_guard_ask(&c, &catalog), Ok(()));
    // The same entry from the local config still fails.
    let (_d, cfg) = etc(
        &format!(
            "version = 2\n[guard]\npacks = [\"core.git\"]\nask = [\"core.git/nope\"]\n{}",
            section()
        ),
        Some(&current_text(&chain(), 2, &b)),
    );
    let c = load_system(&cfg).unwrap().config;
    assert!(c.account.as_ref().unwrap().ask.is_empty());
    assert!(check_guard_ask(&c, &catalog).is_err());
}

#[test]
fn local_pack_file_with_acct_id_refused() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("config.toml");
    fs::write(&cfg, "version = 2\n").unwrap();
    let packs = dir.path().join("policy.d/packs");
    fs::create_dir_all(&packs).unwrap();
    fs::write(packs.join("acct.no-prod.toml"), ACCT_PACK).unwrap();
    let e = invalid_text(load_system(&cfg));
    assert!(e.contains("acct.no-prod") && e.contains("user."), "{e}");
}
