//! The effective policy and its hash (spec §8.1, last paragraph).

use crate::project::Merged;
use crate::system::SystemConfig;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackInfo {
    pub id: String,
    pub version: u32,
    pub default_on: bool,
    /// The ids of its `[[deny]]` rules that have one (for `[guard] ask`);
    /// empty where nobody checks them (the hook).
    pub rules: Vec<String>,
    /// The SHA-256 of a user pack's file; part of the hash. `None` for built-ins.
    pub sha256: Option<String>,
}

/// The pack locked mode always turns on.
pub const LOCK_PACK: &str = "core.lock";

/// Default-on packs, plus `core.lock` when `locked = true` (and the catalog
/// has it), plus `[guard] packs`, plus project packs, sorted by id.
/// Unknown ids produce a warning each and are skipped.
pub fn active_packs(
    cfg: &SystemConfig,
    catalog: &[PackInfo],
    project: Option<&Merged>,
) -> (Vec<PackInfo>, Vec<String>) {
    let mut ids: BTreeSet<&str> = catalog
        .iter()
        .filter(|p| p.default_on)
        .map(|p| p.id.as_str())
        .collect();
    // Locked mode protects saiife's own install (spec §6.17).
    if cfg.locked && catalog.iter().any(|p| p.id == LOCK_PACK) {
        ids.insert(LOCK_PACK);
    }
    let mut warnings = Vec::new();
    let requested = cfg
        .guard
        .packs
        .iter()
        .chain(project.into_iter().flat_map(|m| m.packs.iter()));
    for id in requested {
        if catalog.iter().any(|p| &p.id == id) {
            ids.insert(id.as_str());
        } else if cfg.user_packs.iter().any(|u| &u.id == id) {
            // A user or account pack: always active, added below.
        } else {
            let w = format!("unknown pack {id} skipped");
            if !warnings.contains(&w) {
                warnings.push(w);
            }
        }
    }
    let mut packs: Vec<PackInfo> = ids
        .into_iter()
        .filter_map(|id| catalog.iter().find(|p| p.id == id).cloned())
        .collect();
    // User packs are always active, after the built-ins, in id order (their
    // `user.` prefix keeps them out of the catalog).
    let mut user = crate::userpacks::pack_infos(cfg);
    user.sort_by(|a, b| a.id.cmp(&b.id));
    packs.extend(user);
    (packs, warnings)
}

/// `{"saiife_policy":1,"system":…,"packs":[{"id","version"}],"project":…|null,"env":…|null}`,
/// plus `"account":{"chain","seq","sha256"}` when an account layer is applied.
/// Durations in `system` are whole seconds; `project` leaves out the notes.
/// With an environment, `cfg` is the config it was applied to
/// ([`crate::environment::apply`]) and `env` names it, so each environment
/// has its own hash.
pub fn effective_policy(
    cfg: &SystemConfig,
    packs: &[PackInfo],
    project: Option<&Merged>,
    env: Option<&str>,
) -> Value {
    // Plain data with string keys: serialization cannot fail.
    let system = serde_json::to_value(cfg).unwrap_or(Value::Null);
    let project = project
        .map(|m| serde_json::to_value(m).unwrap_or(Value::Null))
        .unwrap_or(Value::Null);
    let packs: Vec<Value> = packs
        .iter()
        .map(|p| match &p.sha256 {
            Some(sha) => json!({"id": p.id, "version": p.version, "sha256": sha}),
            None => json!({"id": p.id, "version": p.version}),
        })
        .collect();
    let mut v = json!({
        "saiife_policy": 1,
        "system": system,
        "packs": packs,
        "project": project,
        "env": env,
    });
    // Only with an applied account layer: without one the hash is as before.
    if let (Some(a), Some(obj)) = (&cfg.account, v.as_object_mut()) {
        obj.insert(
            "account".into(),
            json!({"chain": a.chain, "seq": a.seq, "sha256": a.sha256}),
        );
    }
    v
}

/// Compact JSON with object keys sorted recursively by byte order. Sorting is
/// explicit: `serde_json` is built with `preserve_order` in this workspace.
pub fn canonical_json(v: &Value) -> String {
    let mut out = String::new();
    write_canonical(v, &mut out);
    out
}

fn write_canonical(v: &Value, out: &mut String) {
    match v {
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
            out.push('{');
            for (i, (k, val)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(k, out);
                out.push(':');
                write_canonical(val, out);
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        Value::String(s) => write_string(s, out),
        // null, bools and numbers have one compact form.
        other => out.push_str(&other.to_string()),
    }
}

fn write_string(s: &str, out: &mut String) {
    // serde_json's string escaping; a &str always serializes.
    out.push_str(&serde_json::to_string(s).unwrap_or_default());
}

/// `"sha256:" + hex(sha256(canonical_json(v)))`.
pub fn policy_hash(v: &Value) -> String {
    let digest = Sha256::digest(canonical_json(v).as_bytes());
    let mut out = String::from("sha256:");
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::project::{merge_project, parse_project, Mode};

    fn catalog() -> Vec<PackInfo> {
        let p = |id: &str, version, default_on| PackInfo {
            id: id.into(),
            version,
            default_on,
            rules: Vec::new(),
            sha256: None,
        };
        vec![
            p("core.git", 1, true),
            p("core.filesystem", 1, true),
            p("db.postgres", 2, false),
            p("db.mysql", 1, false),
        ]
    }

    const CFG_A: &str = "version = 2\nlocked = true\n\
        [guard]\npacks = [\"db.postgres\"]\n\
        [audit]\ncheckpoint_interval = \"15m\"\n[audit.forward.siem]\ntype = \"syslog\"\naddress = \"unix:/dev/log\"\n\
        [[scope]]\nname = \"s\"\nusers = [\"u\"]\nenv = \"prod\"\n\
        [services.shopify]\nconnector = \"shopify\"\nallow = [\"a:read\"]\n";
    const CFG_B: &str = "[services.shopify]\nallow = [\"a:read\"]\nconnector = \"shopify\"\n\
        [[scope]]\nenv = \"prod\"\nusers = [\"u\"]\nname = \"s\"\n\
        [audit.forward.siem]\naddress = \"unix:/dev/log\"\ntype = \"syslog\"\n\
        [guard]\npacks = [\"db.postgres\"]\n\
        [audit]\ncheckpoint_interval = \"15m\"\n";

    fn cfg(text: &str) -> SystemConfig {
        toml::from_str(text).unwrap()
    }

    fn hash_of(c: &SystemConfig, cat: &[PackInfo], m: Option<&Merged>) -> String {
        let (packs, _) = active_packs(c, cat, m);
        policy_hash(&effective_policy(c, &packs, m, None))
    }

    #[test]
    fn canonical_json_is_exact() {
        let v: Value = serde_json::from_str(r#"{"b":{"d":1,"c":[{"z":0,"y":1}]},"a":""}"#).unwrap();
        assert_eq!(
            canonical_json(&v),
            r#"{"a":"","b":{"c":[{"y":1,"z":0}],"d":1}}"#
        );
    }

    #[test]
    fn canonical_json_escapes_and_sorts_by_bytes() {
        let v: Value =
            serde_json::from_str(r#"{"é":1,"Z":"a\"b\n","a":[true,null,-1.5]}"#).unwrap();
        assert_eq!(
            canonical_json(&v),
            "{\"Z\":\"a\\\"b\\n\",\"a\":[true,null,-1.5],\"é\":1}"
        );
    }

    #[test]
    fn policy_hash_format() {
        let h = policy_hash(&Value::Null);
        // sha256("null")
        assert_eq!(
            h,
            "sha256:74234e98afe7498fb5daf1f36ac2d78acc339464f950703b8c019892f982b90b"
        );
    }

    #[test]
    fn effective_policy_shape() {
        let c = cfg("version = 2\n");
        let (packs, w) = active_packs(&c, &catalog(), None);
        assert!(w.is_empty());
        let v = effective_policy(&c, &packs, None, None);
        assert_eq!(v["saiife_policy"], 1);
        assert_eq!(v["project"], Value::Null);
        assert_eq!(v["system"]["audit"]["checkpoint_interval"], 900);
        assert_eq!(v["system"]["approval"]["timeout"], 1800);
        assert_eq!(v["system"]["guard"]["fail"], "closed");
        assert_eq!(
            v["packs"],
            serde_json::json!([{"id":"core.filesystem","version":1},{"id":"core.git","version":1}])
        );
    }

    #[test]
    fn active_packs_union_sorted() {
        let c = cfg("version = 2\n[guard]\npacks = [\"db.postgres\", \"core.git\"]\n");
        let p = parse_project(b"version = 2\npacks = [\"db.mysql\"]\n").unwrap();
        let m = merge_project(&c.guard.packs, &p, Mode::Locked);
        let (packs, w) = active_packs(&c, &catalog(), Some(&m));
        let ids: Vec<_> = packs.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(
            ids,
            vec!["core.filesystem", "core.git", "db.mysql", "db.postgres"]
        );
        assert!(w.is_empty());
    }

    #[test]
    fn hash_ignores_toml_order() {
        let a = cfg(CFG_A);
        let b = cfg(&format!("locked = true\nversion = 2\n{CFG_B}"));
        assert_eq!(a, b);
        assert_eq!(hash_of(&a, &catalog(), None), hash_of(&b, &catalog(), None));
    }

    #[test]
    fn hash_changes_with_pack_version() {
        let c = cfg(CFG_A);
        let mut cat = catalog();
        let before = hash_of(&c, &cat, None);
        cat.iter_mut()
            .find(|p| p.id == "db.postgres")
            .unwrap()
            .version = 3;
        assert_ne!(before, hash_of(&c, &cat, None));
    }

    #[test]
    fn hash_changes_with_project_deny() {
        let c = cfg(CFG_A);
        let p1 = parse_project(b"version = 2\n[services.shopify]\ndeny = [\"a\"]\n").unwrap();
        let p2 =
            parse_project(b"version = 2\n[services.shopify]\ndeny = [\"a\", \"b\"]\n").unwrap();
        let m1 = merge_project(&c.guard.packs, &p1, Mode::Locked);
        let m2 = merge_project(&c.guard.packs, &p2, Mode::Locked);
        assert_ne!(
            hash_of(&c, &catalog(), Some(&m1)),
            hash_of(&c, &catalog(), Some(&m2))
        );
        assert_ne!(
            hash_of(&c, &catalog(), None),
            hash_of(&c, &catalog(), Some(&m1))
        );
    }

    #[test]
    fn policy_hash_changes_with_service() {
        let a = cfg(CFG_A);
        let b = cfg(&CFG_A.replace("allow = [\"a:read\"]", "allow = [\"b:read\"]"));
        assert_ne!(a, b);
        assert_ne!(hash_of(&a, &catalog(), None), hash_of(&b, &catalog(), None));
        // Secrets and limits are part of the hash too.
        let c = cfg(&format!(
            "{CFG_A}[secrets.k]\nrun_allow = [\"/usr/bin/curl\"]\n"
        ));
        assert_ne!(hash_of(&a, &catalog(), None), hash_of(&c, &catalog(), None));
        let d = cfg(&format!(
            "{CFG_A}[services.shopify.limits]\nrequests_per_minute = 1\n"
        ));
        assert_ne!(hash_of(&a, &catalog(), None), hash_of(&d, &catalog(), None));
    }

    /// A queued connector or gateway call is stopped by this hash moving
    /// (`Ctx::snapshot_in_force`): it must move for what can revoke a call.
    #[test]
    fn hash_changes_with_scope_and_mcp_server() {
        const CFG: &str = "version = 2\n\
            [[scope]]\nname = \"s\"\nusers = [\"u\"]\nprojects = [\"/p\"]\nservices = [\"mcp:m\", \"erp\"]\n\
            [mcp.m]\ncommand = \"/usr/bin/env\"\nallow = [\"a\"]\nask = [\"b\"]\ndeny = [\"c\"]\n";
        let base = hash_of(&cfg(CFG), &catalog(), None);
        for (from, to) in [
            // `[[scope]]`
            ("services = [\"mcp:m\", \"erp\"]", "services = [\"erp\"]"),
            ("services = [\"mcp:m\", \"erp\"]", "services = [\"mcp:m\"]"),
            ("users = [\"u\"]", "users = [\"v\"]"),
            ("projects = [\"/p\"]", "projects = [\"/q\"]"),
            // `[mcp.*]`
            ("allow = [\"a\"]", "allow = []"),
            ("ask = [\"b\"]", "ask = []"),
            ("deny = [\"c\"]", "deny = [\"c\", \"d\"]"),
            ("command = \"/usr/bin/env\"", "command = \"/usr/bin/true\""),
        ] {
            assert!(CFG.contains(from), "{from}");
            let moved = hash_of(&cfg(&CFG.replace(from, to)), &catalog(), None);
            assert_ne!(base, moved, "{from} -> {to}");
        }
        // The whole server and the whole scope gone.
        let (head, _) = CFG.split_once("[mcp.m]").unwrap();
        assert_ne!(base, hash_of(&cfg(head), &catalog(), None));
        let (first, _) = CFG.split_once("[[scope]]").unwrap();
        let (_, server) = CFG.split_once("[mcp.m]").unwrap();
        assert_ne!(
            base,
            hash_of(&cfg(&format!("{first}[mcp.m]{server}")), &catalog(), None)
        );
    }

    #[test]
    fn notes_do_not_change_hash() {
        let c = cfg(CFG_A);
        let p = parse_project(b"version = 2\n[services.shopify]\ndeny = [\"a\"]\n").unwrap();
        let m1 = merge_project(&c.guard.packs, &p, Mode::Locked);
        let mut m2 = m1.clone();
        m2.notes.push("something".into());
        assert_eq!(
            hash_of(&c, &catalog(), Some(&m1)),
            hash_of(&c, &catalog(), Some(&m2))
        );
    }

    #[test]
    fn unknown_pack_is_warning() {
        let c = cfg("version = 2\n[guard]\npacks = [\"db.oracle\"]\n");
        let (packs, w) = active_packs(&c, &catalog(), None);
        assert_eq!(packs.len(), 2);
        assert_eq!(w.len(), 1);
        assert!(w[0].contains("db.oracle"), "{w:?}");
    }

    /// A user (or account) pack named in `[guard] packs` is active anyway:
    /// no warning, which would make the policy invalid.
    #[test]
    fn a_user_pack_in_guard_packs_is_known() {
        let mut c = cfg("version = 2\n[guard]\npacks = [\"user.mine\"]\n");
        let (_, w) = active_packs(&c, &catalog(), None);
        assert_eq!(w.len(), 1, "{w:?}");
        c.user_packs.push(crate::userpacks::UserPackFile {
            path: "/etc/saiife/packs/mine.toml".into(),
            sha256: String::new(),
            text: String::new(),
            id: "user.mine".into(),
            version: 1,
            rules: Vec::new(),
            ask: Vec::new(),
        });
        let (packs, w) = active_packs(&c, &catalog(), None);
        assert!(w.is_empty(), "{w:?}");
        assert!(packs.iter().any(|p| p.id == "user.mine"));
        assert_eq!(crate::load::check_guard_packs(&c, &catalog()), Ok(()));
    }

    #[test]
    fn locked_adds_core_lock() {
        let mut cat = catalog();
        cat.push(PackInfo {
            id: "core.lock".into(),
            version: 1,
            default_on: false,
            rules: Vec::new(),
            sha256: None,
        });
        let ids = |text: &str, cat: &[PackInfo]| -> Vec<String> {
            let (packs, w) = active_packs(&cfg(text), cat, None);
            assert!(w.is_empty(), "{w:?}");
            packs.into_iter().map(|p| p.id).collect()
        };
        assert!(ids("version = 2\nlocked = true\n", &cat).contains(&"core.lock".to_string()));
        assert!(!ids("version = 2\nlocked = false\n", &cat).contains(&"core.lock".to_string()));
        assert!(!ids("version = 2\n", &cat).contains(&"core.lock".to_string()));
        // A catalog without it: nothing is added, and no warning.
        assert!(!ids("version = 2\nlocked = true\n", &catalog()).contains(&"core.lock".to_string()));
    }

    /// Taken from the pre-change code (HEAD 321a784, before user packs
    /// existed): a host with no user packs hashes byte-identically.
    #[test]
    #[cfg_attr(
        not(target_os = "linux"),
        ignore = "the golden hash is of a Linux host's policy"
    )]
    fn hash_unchanged_without_user_packs() {
        assert_eq!(
            hash_of(&cfg(CFG_A), &catalog(), None),
            "sha256:d99cd4f512bde96e024c8aa1b3692fcbcd6bd0215cabf6481e823f2a3e070631"
        );
        assert_eq!(
            hash_of(&cfg("version = 2\n"), &catalog(), None),
            "sha256:d66a7aa520da98b434365e024fe87635ee9dd59f791cf19b629da2b08dc22371"
        );
    }

    /// Account rules: without `[account_rules]` and without an applied
    /// layer the hash is the pinned one above (taken before account rules
    /// existed); the section and the applied layer each change it.
    #[test]
    #[cfg_attr(
        not(target_os = "linux"),
        ignore = "the golden hash is of a Linux host's policy"
    )]
    fn policy_hash_unchanged_without_account_rules() {
        let c = cfg(CFG_A);
        assert!(c.account_rules.is_none() && c.account.is_none());
        assert_eq!(
            hash_of(&c, &catalog(), None),
            "sha256:d99cd4f512bde96e024c8aa1b3692fcbcd6bd0215cabf6481e823f2a3e070631"
        );
        let (packs, _) = active_packs(&c, &catalog(), None);
        let v = effective_policy(&c, &packs, None, None);
        assert!(v.get("account").is_none());
        assert!(v["system"].get("account_rules").is_none());

        let chain = format!("sha256:{}", "a".repeat(64));
        let with = cfg(&format!(
            "{CFG_A}[account_rules]\nchain = \"{chain}\"\nhead = \"{chain}\"\n"
        ));
        let h_with = hash_of(&with, &catalog(), None);
        assert_ne!(h_with, hash_of(&c, &catalog(), None));
        let mut applied = with.clone();
        applied.account = Some(crate::system::AccountApplied {
            chain: chain.clone(),
            seq: 3,
            sha256: format!("sha256:{}", "c".repeat(64)),
            ask: vec!["core.git/x".into()],
        });
        let v = effective_policy(&applied, &packs, None, None);
        assert_eq!(
            v["account"],
            json!({"chain": chain, "seq": 3, "sha256": format!("sha256:{}", "c".repeat(64))})
        );
        assert_ne!(hash_of(&applied, &catalog(), None), h_with);
    }

    fn user_pack(id: &str, text: &str, ask: &[&str]) -> crate::userpacks::UserPackFile {
        use sha2::{Digest, Sha256};
        crate::userpacks::UserPackFile {
            path: format!("/etc/saiife/policy.d/packs/{id}.toml"),
            sha256: Sha256::digest(text.as_bytes())
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect(),
            text: text.into(),
            id: id.into(),
            version: 1,
            rules: vec!["r1".into()],
            ask: ask.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn hash_changes_with_user_pack_bytes() {
        let base = cfg(CFG_A);
        let mut one = base.clone();
        one.user_packs = vec![user_pack("user.a", "[pack]\nid = \"user.a\"\n", &[])];
        let mut two = base.clone();
        two.user_packs = vec![user_pack("user.a", "[pack]\nid = \"user.a\"\n#", &[])];
        let (h0, h1, h2) = (
            hash_of(&base, &catalog(), None),
            hash_of(&one, &catalog(), None),
            hash_of(&two, &catalog(), None),
        );
        assert_ne!(h0, h1);
        assert_ne!(h1, h2);
        assert_ne!(h0, h2);
        let (packs, _) = active_packs(&one, &catalog(), None);
        let v = effective_policy(&one, &packs, None, None);
        let last = v["packs"].as_array().unwrap().last().unwrap().clone();
        assert_eq!(last["id"], "user.a");
        assert_eq!(last["sha256"], one.user_packs[0].sha256.as_str());
    }

    #[test]
    fn user_packs_are_active_and_askable() {
        let mut c = cfg("version = 2\n");
        c.user_packs = vec![user_pack("user.a", "[pack]\nid = \"user.a\"\n", &["r1"])];
        c.guard.ask.push("user.a/r1".into());
        assert_eq!(crate::load::check_guard_ask(&c, &catalog()), Ok(()));
        let (packs, w) = active_packs(&c, &catalog(), None);
        assert!(w.is_empty());
        assert!(packs.iter().any(|p| p.id == "user.a" && p.default_on));
        c.guard.ask.push("user.a/nope".into());
        assert!(crate::load::check_guard_ask(&c, &catalog()).is_err());
    }
}
