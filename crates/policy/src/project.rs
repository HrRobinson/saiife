//! Project config `.saiife/config.toml` (spec §8.2) and its add-only merge.

use crate::load::PolicyError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
pub struct ServiceOverlay {
    pub allow: Vec<String>,
    pub ask: Vec<String>,
    pub deny: Vec<String>,
}

/// A parsed project config. Unknown keys are ignored, as in v1: the project
/// config holds no authority in locked mode.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ProjectOverlay {
    /// 1 when absent, as in developer mode.
    #[serde(default = "version_1")]
    pub version: i64,
    #[serde(default)]
    pub packs: Vec<String>,
    #[serde(default)]
    pub env: Option<String>,
    /// Kept only so the locked merge can say it was ignored.
    #[serde(default)]
    pub locked: Option<bool>,
    #[serde(default)]
    pub services: BTreeMap<String, ServiceOverlay>,
}

fn version_1() -> i64 {
    1
}

/// The keys of a project config ([`ProjectOverlay`]) and of a
/// `[services.<name>]` in it ([`ServiceOverlay`]).
const KEYS: [&str; 5] = ["version", "packs", "env", "locked", "services"];
const SERVICE_KEYS: [&str; 3] = ["allow", "ask", "deny"];

/// A key of a project config that saiife does not know, so that does nothing.
/// `service` and `key` are as the file has them: not safe to print.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownKey {
    /// The `[services.<name>]` it is in; `None` at the top.
    pub service: Option<String>,
    pub key: String,
    /// The key it was probably meant to be.
    pub near: Option<&'static str>,
}

/// The unknown keys of a project config. They are no error: an older saiife
/// reads a newer project's file. None for a file that is no TOML, which
/// [`parse_project`] refuses.
pub fn unknown_keys(bytes: &[u8]) -> Vec<UnknownKey> {
    let Some(table) = std::str::from_utf8(bytes)
        .ok()
        .and_then(|t| t.parse::<toml::Table>().ok())
    else {
        return Vec::new();
    };
    let unknown = |t: &toml::Table, known: &'static [&'static str], service: Option<&str>| {
        t.keys()
            .filter(|k| !known.contains(&k.as_str()))
            .map(|k| UnknownKey {
                service: service.map(str::to_string),
                key: k.clone(),
                near: near(k, known),
            })
            .collect::<Vec<_>>()
    };
    let mut out = unknown(&table, &KEYS, None);
    if let Some(services) = table.get("services").and_then(toml::Value::as_table) {
        for (name, s) in services {
            if let Some(s) = s.as_table() {
                out.extend(unknown(s, &SERVICE_KEYS, Some(name)));
            }
        }
    }
    out
}

/// The key of `known` that `key` is a slip of: another case, or one letter
/// wrong (two in a key of four letters or more).
fn near(key: &str, known: &[&'static str]) -> Option<&'static str> {
    if key.len() > 16 {
        return None;
    }
    let key = key.to_lowercase();
    known
        .iter()
        .map(|k| (distance(&key, k), *k))
        .filter(|(d, k)| *d <= if k.len() < 4 { 1 } else { 2 })
        .min_by_key(|(d, _)| *d)
        .map(|(_, k)| k)
}

/// How many letters to add, drop, change or swap with the next one to get
/// from `a` to `b`.
fn distance(a: &str, b: &str) -> usize {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    let mut d = vec![vec![0; b.len() + 1]; a.len() + 1];
    for i in 0..=a.len() {
        for j in 0..=b.len() {
            d[i][j] = if i == 0 || j == 0 {
                i + j
            } else {
                let change = d[i - 1][j - 1] + usize::from(a[i - 1] != b[j - 1]);
                let mut n = change.min(d[i - 1][j] + 1).min(d[i][j - 1] + 1);
                if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                    n = n.min(d[i - 2][j - 2] + 1);
                }
                n
            };
        }
    }
    d[a.len()][b.len()]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Developer,
    Locked,
}

/// The project's contribution after the merge. `notes` say what was dropped
/// and are not part of the effective policy.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Merged {
    pub packs: Vec<String>,
    pub services: BTreeMap<String, ServiceOverlay>,
    #[serde(skip)]
    pub notes: Vec<String>,
}

/// Parses a project config; versions 1 and 2 are accepted.
pub fn parse_project(bytes: &[u8]) -> Result<ProjectOverlay, PolicyError> {
    let path = PathBuf::from(PROJECT_CONFIG);
    let text = std::str::from_utf8(bytes).map_err(|_| PolicyError::not_utf8(&path))?;
    let p: ProjectOverlay = toml::from_str(text).map_err(|e| PolicyError::toml(&path, text, &e))?;
    if !matches!(p.version, 1 | 2) {
        return Err(PolicyError::Invalid {
            path,
            detail: format!("version must be 1 or 2, found {}", p.version),
        });
    }
    Ok(p)
}

/// The path errors from [`parse_project`] name (relative to the project).
const PROJECT_CONFIG: &str = ".saiife/config.toml";

/// Appends the items of `add` not yet in `into`, keeping order.
fn extend_unique(into: &mut Vec<String>, add: &[String]) {
    for x in add {
        if !into.contains(x) {
            into.push(x.clone());
        }
    }
}

fn dedup(v: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    extend_unique(&mut out, v);
    out
}

/// System packs plus project packs (a project never removes one). In
/// `Locked` mode the project's `allow` lists, `env` and `locked` are dropped,
/// each with a note. Every list is deduplicated, first occurrence kept.
pub fn merge_project(system_packs: &[String], p: &ProjectOverlay, mode: Mode) -> Merged {
    let locked = mode == Mode::Locked;
    let mut notes = Vec::new();
    let mut packs = dedup(system_packs);
    extend_unique(&mut packs, &p.packs);

    let mut services = BTreeMap::new();
    for (name, s) in &p.services {
        let allow = if locked {
            if !s.allow.is_empty() {
                let name: String = name.chars().take(64).collect();
                notes.push(format!("allow for {name} ignored in locked mode"));
            }
            Vec::new()
        } else {
            dedup(&s.allow)
        };
        services.insert(
            name.clone(),
            ServiceOverlay {
                allow,
                ask: dedup(&s.ask),
                deny: dedup(&s.deny),
            },
        );
    }
    if locked {
        if p.env.is_some() {
            notes.push("env ignored in locked mode".to_string());
        }
        if p.locked.is_some() {
            notes.push("locked ignored in locked mode: only /etc decides".to_string());
        }
    }
    Merged {
        packs,
        services,
        notes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    const PROJECT: &str = "version = 2\npacks = []\nenv = \"dev\"\n\
        [services.shopify]\nallow = [\"x:read\"]\ndeny = [\"products:write\"]\nask = [\"y:write\"]\n";

    #[test]
    fn locked_merge_is_add_only() {
        let p = parse_project(PROJECT.as_bytes()).unwrap();
        let m = merge_project(&s(&["core.git", "db.postgres"]), &p, Mode::Locked);
        assert_eq!(m.packs, s(&["core.git", "db.postgres"]));
        let sh = &m.services["shopify"];
        assert!(sh.allow.is_empty());
        assert_eq!(sh.deny, s(&["products:write"]));
        assert_eq!(sh.ask, s(&["y:write"]));
        assert_eq!(m.notes.len(), 2, "{:?}", m.notes);
        assert!(
            m.notes
                .iter()
                .any(|n| n == "allow for shopify ignored in locked mode"),
            "{:?}",
            m.notes
        );
        assert!(m.notes.iter().any(|n| n.contains("env")), "{:?}", m.notes);
    }

    #[test]
    fn locked_merge_adds_packs_and_dedups() {
        let p = parse_project(
            b"version = 2\npacks = [\"db.postgres\", \"x\", \"x\"]\nlocked = false\n\
              [services.a]\ndeny = [\"d\", \"d\", \"e\"]\n",
        )
        .unwrap();
        let m = merge_project(
            &s(&["core.git", "db.postgres", "core.git"]),
            &p,
            Mode::Locked,
        );
        assert_eq!(m.packs, s(&["core.git", "db.postgres", "x"]));
        assert_eq!(m.services["a"].deny, s(&["d", "e"]));
        assert_eq!(m.notes.len(), 1, "{:?}", m.notes);
        assert!(m.notes[0].contains("locked"));
    }

    #[test]
    fn developer_merge_keeps_allow() {
        let p = parse_project(PROJECT.as_bytes()).unwrap();
        let m = merge_project(&s(&["core.git"]), &p, Mode::Developer);
        assert_eq!(m.services["shopify"].allow, s(&["x:read"]));
        assert!(m.notes.is_empty(), "{:?}", m.notes);
    }

    #[test]
    fn v1_file_parses() {
        let p = parse_project(b"version = 1\npacks = [\"db.postgres\"]\nlocked = false\n").unwrap();
        assert_eq!(p.version, 1);
        assert_eq!(p.packs, s(&["db.postgres"]));
        assert_eq!(p.locked, Some(false));
    }

    /// No `version` means 1, as in developer mode (I3): the packs count in
    /// the locked merge.
    #[test]
    fn missing_version_defaults_to_1() {
        let p = parse_project(b"packs = [\"db.postgres\"]\n").unwrap();
        assert_eq!(p.version, 1);
        let m = merge_project(&s(&["core.git"]), &p, Mode::Locked);
        assert_eq!(m.packs, s(&["core.git", "db.postgres"]));
    }

    /// The key lists are the fields: a new field does not compile here until
    /// it is on its list.
    #[test]
    fn known_keys_are_the_fields() {
        let ProjectOverlay {
            version: _,
            packs: _,
            env: _,
            locked: _,
            services: _,
        } = parse_project(b"").unwrap();
        let ServiceOverlay {
            allow: _,
            ask: _,
            deny: _,
        } = ServiceOverlay::default();
        assert_eq!(KEYS, ["version", "packs", "env", "locked", "services"]);
        assert_eq!(SERVICE_KEYS, ["allow", "ask", "deny"]);
        let all = "version = 2\npacks = []\nenv = \"e\"\nlocked = false\n\
                   [services.s]\nallow = []\nask = []\ndeny = []\n";
        assert_eq!(unknown_keys(all.as_bytes()), []);
    }

    #[test]
    fn unknown_keys_are_named_with_the_near_one() {
        let mut got = unknown_keys(
            b"version = 2\npack = []\nEnv = \"x\"\nwhatever = 1\n\
              [services.gh]\ndney = [\"a\"]\nalow = []\nsecret = \"k\"\n[guard]\nx = 1\n",
        );
        let k = |service: Option<&str>, key: &str, near| UnknownKey {
            service: service.map(str::to_string),
            key: key.into(),
            near,
        };
        got.sort_by_key(|u| (u.service.clone(), u.key.clone()));
        assert_eq!(
            got,
            [
                k(None, "Env", Some("env")),
                k(None, "guard", None),
                k(None, "pack", Some("packs")),
                k(None, "whatever", None),
                k(Some("gh"), "alow", Some("allow")),
                k(Some("gh"), "dney", Some("deny")),
                k(Some("gh"), "secret", None),
            ]
        );
        // Another reader names a file that is no TOML.
        assert_eq!(unknown_keys(b"packs = ["), []);
        assert_eq!(unknown_keys(&[0xff]), []);
        // A long key is never compared.
        let long = format!("{} = 1\n", "p".repeat(60_000));
        assert_eq!(unknown_keys(long.as_bytes())[0].near, None);
    }

    #[test]
    fn unknown_keys_ignored_bad_version_rejected() {
        let p = parse_project(
            b"version = 2\nwhatever = 1\n[guard]\nx = 1\n[services.s]\nsecret = \"k\"\n",
        )
        .unwrap();
        assert_eq!(p.services["s"], ServiceOverlay::default());
        assert!(matches!(
            parse_project(b"version = 3\n"),
            Err(PolicyError::Invalid { .. })
        ));
        assert!(matches!(
            parse_project(b"version = [\n"),
            Err(PolicyError::Parse { .. })
        ));
        assert!(matches!(
            parse_project(b"\xff\xfe"),
            Err(PolicyError::Parse { .. })
        ));
    }
}
