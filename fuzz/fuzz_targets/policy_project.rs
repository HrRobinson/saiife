#![no_main]
use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use saiife_policy::capability::{glob, glob_with, matches_with, validate_pattern, VERBS};
use saiife_policy::{
    check_guard_ask, effective_policy, merge_project, parse_duration, parse_project,
    policy_hash, split_ask, Capability, Mode, SystemConfig,
};

// Byte 0 selects the mode (mod 3); the rest is the input:
// 0: a project `.saiife/config.toml` (`parse_project`, then `merge_project`
//    in both modes against the packs of the fixture system config);
// 1: a system `config.toml` (`toml::from_str::<SystemConfig>` and every pub
//    check a loaded config goes through);
// 2: lines, each through `parse_duration`, `Capability::parse`, `split_ask`
//    and `validate_pattern`; neighbouring lines as (pattern, text) globs.

const FIXTURE: &str = include_str!("../../crates/policy/tests/fixtures/etc/config.toml");

/// The fixture's config, and its packs with a duplicate, as a system would
/// hand them to the merge.
static SYSTEM: LazyLock<(SystemConfig, Vec<String>)> = LazyLock::new(|| {
    let cfg: SystemConfig = toml::from_str(FIXTURE).unwrap();
    let mut packs = vec!["core.git".to_string(), "core.lock".to_string()];
    packs.extend(cfg.guard.packs.iter().cloned());
    packs.push("core.git".to_string());
    (cfg, packs)
});

fn dedup(v: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for x in v {
        if !out.contains(x) {
            out.push(x.clone());
        }
    }
    out
}

fn project(data: &[u8]) {
    let Ok(p) = parse_project(data) else {
        return;
    };
    assert!(matches!(p.version, 1 | 2));
    let (cfg, sys) = &*SYSTEM;
    let locked = merge_project(sys, &p, Mode::Locked);
    let dev = merge_project(sys, &p, Mode::Developer);

    // Packs: the system packs first, then the project's; first occurrence
    // kept, no duplicate; the same in both modes.
    let mut all = sys.clone();
    all.extend(p.packs.iter().cloned());
    let want = dedup(&all);
    assert_eq!(locked.packs, want);
    assert_eq!(dev.packs, want);
    assert!(locked.packs.starts_with(&dedup(sys)));

    // One service out per service in; deny and ask deduplicated as given;
    // allow only in developer mode.
    assert!(locked.services.keys().eq(p.services.keys()));
    assert!(dev.services.keys().eq(p.services.keys()));
    for (name, s) in &p.services {
        let (l, d) = (&locked.services[name], &dev.services[name]);
        assert!(l.allow.is_empty());
        assert_eq!(d.allow, dedup(&s.allow));
        for m in [l, d] {
            assert_eq!(m.ask, dedup(&s.ask));
            assert_eq!(m.deny, dedup(&s.deny));
        }
    }

    // Notes: one per dropped allow list, env and locked; none in developer mode.
    let dropped = p.services.values().filter(|s| !s.allow.is_empty()).count()
        + usize::from(p.env.is_some())
        + usize::from(p.locked.is_some());
    assert_eq!(locked.notes.len(), dropped);
    assert!(dev.notes.is_empty());

    // The effective policy over the merge hashes deterministically.
    let v = effective_policy(cfg, &[], Some(&locked), None);
    let h = policy_hash(&v);
    assert_eq!(h, policy_hash(&effective_policy(cfg, &[], Some(&locked), None)));
    assert!(h.starts_with("sha256:") && h.len() == 71);
}

fn system(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(cfg) = toml::from_str::<SystemConfig>(text) else {
        return;
    };
    // Each check only answers; none may panic.
    let _ = cfg.gateway.tcp_addr();
    let _ = cfg.workspace.validate();
    let _ = cfg.notify.validate();
    let _ = cfg.audit.validate();
    let _ = cfg.blind.validate();
    let _ = cfg.approval.check_approvers();
    for (name, m) in cfg.mcp.iter().take(16) {
        let _ = m.validate(name);
    }
    let _ = check_guard_ask(&cfg, &[]);
    for e in &cfg.guard.ask {
        let _ = split_ask(e);
    }
    for env in cfg.environments.keys().take(8) {
        if let Ok(applied) = saiife_policy::environment::apply(&cfg, env) {
            // Packs are base ∪ env: the base packs are all still there.
            assert!(cfg.guard.packs.iter().all(|p| applied.guard.packs.contains(p)));
        }
    }
    let v = effective_policy(&cfg, &[], None, None);
    assert_eq!(policy_hash(&v), policy_hash(&effective_policy(&cfg, &[], None, None)));
}

fn check_duration(s: &str) {
    let Ok(d) = parse_duration(s) else {
        return;
    };
    let (digits, mult) = match s.as_bytes().last() {
        Some(b's') => (&s[..s.len() - 1], 1),
        Some(b'm') => (&s[..s.len() - 1], 60),
        Some(b'h') => (&s[..s.len() - 1], 3600),
        _ => panic!("{s:?} parsed without a unit"),
    };
    let n: u64 = digits.parse().unwrap();
    assert!(n >= 1 && digits.bytes().all(|b| b.is_ascii_digit()));
    assert_eq!(d.as_secs(), n * mult);
    assert_eq!(d.subsec_nanos(), 0);
}

fn check_capability(s: &str) {
    let Ok(c) = Capability::parse(s) else {
        return;
    };
    assert!(!c.resource.is_empty() && !c.resource.contains('*') && !c.resource.contains(':'));
    assert!(VERBS.contains(&c.verb.as_str()));
    assert_ne!(c.qualifier.as_deref(), Some(""));
    let back = match &c.qualifier {
        Some(q) => format!("{}:{}:{q}", c.resource, c.verb),
        None => format!("{}:{}", c.resource, c.verb),
    };
    assert_eq!(back, s);
    // A concrete capability, read as a pattern, matches itself.
    assert!(matches_with(s, &c, false) && matches_with(s, &c, true));
}

fn check_ask(s: &str) {
    if let Some((pack, rule)) = split_ask(s) {
        assert!(!pack.is_empty() && !rule.is_empty() && !rule.contains('/'));
        assert_eq!(format!("{pack}/{rule}"), s);
    }
}

/// Glob patterns are matched in O(pattern × text): keep both short.
const GLOB_MAX: usize = 256;

fn check_glob(pattern: &str, text: &str) {
    if pattern.len() > GLOB_MAX || text.len() > GLOB_MAX {
        return;
    }
    let narrow = glob(pattern, text);
    assert_eq!(narrow, glob_with(pattern, text, false));
    // The broad (deny/ask) stage errs towards matching.
    if narrow {
        assert!(glob_with(pattern, text, true));
    }
    if !pattern.contains('*') {
        assert_eq!(narrow, pattern == text);
    }
    assert!(glob(pattern, pattern));
    if let Ok(cap) = Capability::parse(text) {
        if matches_with(pattern, &cap, false) {
            assert!(matches_with(pattern, &cap, true));
        }
    }
}

fn lines(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let ls: Vec<&str> = text.split('\n').take(64).collect();
    for l in &ls {
        check_duration(l);
        check_capability(l);
        check_ask(l);
        let _ = validate_pattern(l);
    }
    for w in ls.windows(2) {
        check_glob(w[0], w[1]);
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    match mode % 3 {
        0 => project(rest),
        1 => system(rest),
        _ => lines(rest),
    }
});
