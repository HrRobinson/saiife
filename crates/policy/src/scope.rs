//! One scope per uid (builder's call 6, spec §8.1).

use crate::load::{load_system, LoadedPolicy, PolicyError};
use crate::system::{Scope, SystemConfig};
use crate::users::{names_account, Directory};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

const GROUP_PREFIX: &str = "group:";

/// Load-time check: no uid may be listed in two scopes, directly or through a
/// `group:` entry's member list. Unknown users and groups are skipped.
/// Members whose only link to a group is their primary gid cannot be listed
/// here; [`scope_for`] catches them per request.
pub fn check_scopes(cfg: &SystemConfig, dir: &dyn Directory) -> Result<(), PolicyError> {
    check_uid_collisions(cfg, dir)?;
    let mut by_uid: BTreeMap<u32, (String, BTreeSet<String>)> = BTreeMap::new();
    for scope in &cfg.scope {
        for entry in &scope.users {
            let names = match entry.strip_prefix(GROUP_PREFIX) {
                Some(g) => dir.group(g).map(|g| g.members).unwrap_or_default(),
                None => vec![entry.clone()],
            };
            for name in names {
                if let Some(u) = dir.user(&name) {
                    by_uid
                        .entry(u.uid)
                        .or_insert_with(|| (name.clone(), BTreeSet::new()))
                        .1
                        .insert(scope.name.clone());
                }
            }
        }
    }
    for (uid, (name, scopes)) in by_uid {
        if scopes.len() > 1 {
            return Err(PolicyError::ScopeConflict {
                user: dir.name_of(uid).unwrap_or(name),
                scopes: scopes.into_iter().collect(),
            });
        }
    }
    Ok(())
}

/// W12: two configured principals with one uid label and two SIDs are a load error, as
/// the policy keys its principals by uid. Only a directory that knows SIDs can say so
/// (Windows): on Linux and macOS two names with one uid are one identity, as ever.
fn check_uid_collisions(cfg: &SystemConfig, dir: &dyn Directory) -> Result<(), PolicyError> {
    let mut names: BTreeSet<String> = BTreeSet::new();
    names.insert(cfg.daemon.user.clone());
    let entries = cfg
        .scope
        .iter()
        .flat_map(|s| s.users.iter())
        .chain(cfg.approval.approvers.iter());
    for entry in entries {
        match entry.strip_prefix(GROUP_PREFIX) {
            Some(g) => {
                if dir.sid_of(g).is_some() {
                    names.extend(dir.group(g).map(|g| g.members).unwrap_or_default());
                }
            }
            None => {
                names.insert(entry.clone());
            }
        }
    }
    let mut seen: BTreeMap<u32, (String, String)> = BTreeMap::new();
    for name in names {
        let (Some(sid), Some(user)) = (dir.sid_of(&name), dir.user(&name)) else {
            continue;
        };
        match seen.get(&user.uid) {
            Some((first, known)) if *known != sid => {
                return Err(PolicyError::UidCollision {
                    a: first.clone(),
                    b: name,
                })
            }
            Some(_) => {}
            None => {
                seen.insert(user.uid, (name, sid));
            }
        }
    }
    Ok(())
}

/// The per-request check: the scope `user` belongs to with its current
/// groups (primary group included), or `ScopeConflict` if more than one.
pub fn scope_for<'a>(
    cfg: &'a SystemConfig,
    dir: &dyn Directory,
    user: &str,
) -> Result<Option<&'a Scope>, PolicyError> {
    scope_in(cfg, dir, user, &dir.groups_of(user))
}

/// [`scope_for`] that fails when the group lookup does, but only when a
/// `group:` entry is there to need it (`Err` is the lookup's message).
pub fn try_scope_for<'a>(
    cfg: &'a SystemConfig,
    dir: &dyn Directory,
    user: &str,
) -> Result<Result<Option<&'a Scope>, PolicyError>, String> {
    let needs = cfg
        .scope
        .iter()
        .any(|s| s.users.iter().any(|e| e.starts_with(GROUP_PREFIX)));
    let groups = if needs {
        dir.try_groups_of(user)?
    } else {
        Vec::new()
    };
    Ok(scope_in(cfg, dir, user, &groups))
}

/// A user entry names `user` as [`names_account`] says: as written on Linux and macOS,
/// and on Windows also when both resolve to one SID (`agent` is the `HOST\agent` the
/// daemon names a peer). Text alone would leave a Windows user in no scope.
fn scope_in<'a>(
    cfg: &'a SystemConfig,
    dir: &dyn Directory,
    user: &str,
    groups: &[String],
) -> Result<Option<&'a Scope>, PolicyError> {
    let matches: Vec<&Scope> = cfg
        .scope
        .iter()
        .filter(|s| {
            s.users.iter().any(|e| match e.strip_prefix(GROUP_PREFIX) {
                Some(g) => groups.iter().any(|x| x == g),
                None => names_account(dir, e, user),
            })
        })
        .collect();
    match matches.as_slice() {
        [] => Ok(None),
        [one] => Ok(Some(one)),
        many => {
            let mut scopes: Vec<String> = many.iter().map(|s| s.name.clone()).collect();
            scopes.sort();
            scopes.dedup();
            Err(PolicyError::ScopeConflict {
                user: user.to_string(),
                scopes,
            })
        }
    }
}

/// [`load_system`] followed by [`check_scopes`].
pub fn load_and_check(
    config_file: &Path,
    dir: &dyn Directory,
) -> Result<LoadedPolicy, PolicyError> {
    let loaded = load_system(config_file)?;
    check_scopes(&loaded.config, dir)?;
    Ok(loaded)
}

/// [`load_and_check`] with the drop-ins from `dropin_dir` (see
/// [`crate::load::load_system_with`]).
pub fn load_and_check_with(
    config_file: &Path,
    dropin_dir: &Path,
    dir: &dyn Directory,
) -> Result<LoadedPolicy, PolicyError> {
    let loaded = crate::load::load_system_with(config_file, dropin_dir)?;
    check_scopes(&loaded.config, dir)?;
    Ok(loaded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::users::FixedDirectory;

    const PASSWD: &str = "alice:x:1000:1000::/home/alice:/bin/sh\n\
        bob:x:1001:2000::/home/bob:/bin/sh\n\
        carol:x:1002:1002::/home/carol:/bin/sh\n";

    fn cfg(scopes: &str) -> SystemConfig {
        toml::from_str(&format!("version = 2\n{scopes}")).unwrap()
    }

    fn conflict(r: Result<(), PolicyError>) -> (String, Vec<String>) {
        match r {
            Err(PolicyError::ScopeConflict { user, scopes }) => (user, scopes),
            other => panic!("expected ScopeConflict, got {other:?}"),
        }
    }

    /// A directory that knows SIDs, as Windows' does, with labels that collide.
    struct SidDirectory(Vec<(&'static str, u32, &'static str)>);

    impl Directory for SidDirectory {
        fn user(&self, name: &str) -> Option<crate::users::UserEntry> {
            let e = self.0.iter().find(|e| e.0 == name)?;
            Some(crate::users::UserEntry { uid: e.1, gid: 0 })
        }
        fn name_of(&self, _: u32) -> Option<String> {
            None
        }
        fn group(&self, _: &str) -> Option<crate::users::GroupEntry> {
            None
        }
        fn groups_of(&self, _: &str) -> Vec<String> {
            Vec::new()
        }
        fn sid_of(&self, name: &str) -> Option<String> {
            Some(self.0.iter().find(|e| e.0 == name)?.2.to_string())
        }
    }

    #[test]
    fn uid_collision_is_load_error() {
        let c = cfg("[[scope]]\nname = \"a\"\nusers = [\"alice\", \"bob\"]\n");
        let dir = SidDirectory(vec![
            ("alice", 0x4000_0001, "S-1-5-21-1-2-3-1001"),
            ("bob", 0x4000_0001, "S-1-5-21-1-2-3-1002"),
        ]);
        let e = check_scopes(&c, &dir).unwrap_err();
        assert_eq!(
            e.for_person(),
            "uid collision between alice and bob; rename one or tell the saiife maintainers"
        );
    }

    /// Two spellings of one account are one principal.
    #[test]
    fn two_names_of_one_sid_do_not_collide() {
        let c = cfg("[[scope]]\nname = \"a\"\nusers = [\"alice\", \"PC\\\\alice\"]\n");
        let dir = SidDirectory(vec![
            ("alice", 0x4000_0001, "S-1-5-21-1-2-3-1001"),
            ("PC\\alice", 0x4000_0001, "S-1-5-21-1-2-3-1001"),
        ]);
        check_scopes(&c, &dir).unwrap();
    }

    /// Unix: two names with one uid (`root`, `toor`) stay allowed.
    #[test]
    fn unix_aliases_of_one_uid_are_no_collision() {
        let c = cfg("[[scope]]\nname = \"a\"\nusers = [\"alice\", \"alias\"]\n");
        let dir = FixedDirectory::from_text(
            "alice:x:1000:1000::/h:/bin/sh\nalias:x:1000:1000::/h:/bin/sh\n",
            "",
        );
        check_scopes(&c, &dir).unwrap();
    }

    #[test]
    fn scope_conflict_direct() {
        let d = FixedDirectory::from_text(PASSWD, "");
        let c = cfg("[[scope]]\nname = \"b\"\nusers = [\"alice\"]\n[[scope]]\nname = \"a\"\nusers = [\"alice\"]\n");
        assert_eq!(
            conflict(check_scopes(&c, &d)),
            ("alice".to_string(), vec!["a".to_string(), "b".to_string()])
        );
    }

    #[test]
    fn scope_conflict_through_group() {
        let d = FixedDirectory::from_text(PASSWD, "devs:x:2000:alice\n");
        let c = cfg("[[scope]]\nname = \"a\"\nusers = [\"alice\"]\n[[scope]]\nname = \"b\"\nusers = [\"group:devs\"]\n");
        assert_eq!(
            conflict(check_scopes(&c, &d)),
            ("alice".to_string(), vec!["a".to_string(), "b".to_string()])
        );
    }

    #[test]
    fn disjoint_scopes_ok() {
        let d = FixedDirectory::from_text(PASSWD, "devs:x:2000:bob\n");
        let c = cfg(
            "[[scope]]\nname = \"a\"\nusers = [\"alice\", \"alice\", \"ghost\", \"group:nogroup\"]\n\
             [[scope]]\nname = \"b\"\nusers = [\"group:devs\", \"carol\"]\n",
        );
        check_scopes(&c, &d).unwrap();
    }

    /// Windows' accounts as the locked-windows CI has them: `agent` is `HOST\agent`.
    struct CiAccounts;

    impl crate::users::WinAccounts for CiAccounts {
        fn lookup_name(&self, name: &str) -> Result<(String, String), String> {
            let bare = name.rsplit('\\').next().unwrap_or(name);
            match bare.to_ascii_lowercase().as_str() {
                "agent" => Ok(("S-1-5-21-1-2-3-1003".into(), r"HOST\agent".into())),
                "approver" => Ok(("S-1-5-21-1-2-3-1004".into(), r"HOST\approver".into())),
                _ => Err(format!("no account {name}")),
            }
        }
        fn lookup_sid(&self, sid: &str) -> Result<String, String> {
            Err(format!("no SID {sid}"))
        }
        fn local_groups_of(&self, _: &str) -> Result<Vec<String>, String> {
            Ok(vec!["Users".into()])
        }
        fn local_group_members(&self, group: &str) -> Result<Vec<String>, String> {
            Err(format!("no group {group}"))
        }
    }

    /// The daemon names a Windows peer `HOST\agent`, a policy says `agent`: the scope
    /// is that account's (by SID), and not another account's. As text it was nobody's.
    #[test]
    fn a_bare_scope_name_matches_its_windows_account() {
        let c = cfg(
            "[[scope]]\nname = \"shop\"\nusers = [\"agent\"]\nenv = \"prod\"\n\
             [environments.prod]\n",
        );
        let d = crate::users::WinDirectory::new(CiAccounts);
        let name = |u: &str| scope_for(&c, &d, u).unwrap().map(|s| s.name.clone());
        assert_eq!(name(r"HOST\agent").as_deref(), Some("shop"));
        assert_eq!(name(r"host\AGENT").as_deref(), Some("shop"));
        assert_eq!(name(r"HOST\approver"), None);
        assert_eq!(name(r"HOST\nobody"), None);
        let tried = try_scope_for(&c, &d, r"HOST\agent").unwrap().unwrap();
        assert_eq!(tried.map(|s| s.name.as_str()), Some("shop"));
        assert!(try_scope_for(&c, &d, r"HOST\approver")
            .unwrap()
            .unwrap()
            .is_none());
        // The environment and the view go through the same match.
        assert_eq!(
            crate::environment::env_for(&c, &d, r"HOST\agent").unwrap(),
            Some("prod")
        );
        assert_eq!(
            crate::environment::env_for(&c, &d, r"HOST\approver").unwrap(),
            None
        );
        let (_, env) = crate::environment::applied_for(&c, &d, r"HOST\agent").unwrap();
        assert_eq!(env.as_deref(), Some("prod"));
        let v = crate::view::user_view(&c, &d, r"HOST\agent");
        assert_eq!(v["scope"]["name"], "shop", "{v}");
        let v = crate::view::user_view(&c, &d, r"HOST\approver");
        assert!(v["scope"].is_null(), "{v}");
    }

    /// Linux and macOS: names compare as written, as before.
    #[test]
    fn unix_scope_names_compare_as_written() {
        let c = cfg("[[scope]]\nname = \"a\"\nusers = [\"alice\"]\n");
        let d = FixedDirectory::from_text(PASSWD, "");
        assert!(scope_for(&c, &d, "alice").unwrap().is_some());
        assert!(scope_for(&c, &d, "ALICE").unwrap().is_none());
        assert!(scope_for(&c, &d, "bob").unwrap().is_none());
    }

    #[test]
    fn scope_for_sees_primary_group() {
        // bob's primary group is devs; the group line lists no members.
        let d = FixedDirectory::from_text(PASSWD, "devs:x:2000:\n");
        let c = cfg("[[scope]]\nname = \"a\"\nusers = [\"alice\"]\n[[scope]]\nname = \"b\"\nusers = [\"group:devs\"]\n");
        check_scopes(&c, &d).unwrap();
        assert_eq!(
            scope_for(&c, &d, "bob").unwrap().map(|s| s.name.as_str()),
            Some("b")
        );
        assert_eq!(
            scope_for(&c, &d, "alice").unwrap().map(|s| s.name.as_str()),
            Some("a")
        );
        assert!(scope_for(&c, &d, "carol").unwrap().is_none());

        // Listed directly in a second scope: load time misses it, the request check does not.
        let c = cfg("[[scope]]\nname = \"z\"\nusers = [\"bob\"]\n[[scope]]\nname = \"b\"\nusers = [\"group:devs\"]\n");
        check_scopes(&c, &d).unwrap();
        match scope_for(&c, &d, "bob") {
            Err(PolicyError::ScopeConflict { user, scopes }) => {
                assert_eq!(user, "bob");
                assert_eq!(scopes, vec!["b", "z"]);
            }
            other => panic!("expected ScopeConflict, got {other:?}"),
        }
    }

    #[test]
    fn load_and_check_reports_conflict() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("config.toml");
        std::fs::write(
            &file,
            "version = 2\n[[scope]]\nname = \"a\"\nusers = [\"alice\"]\n[[scope]]\nname = \"b\"\nusers = [\"alice\"]\n",
        )
        .unwrap();
        let d = FixedDirectory::from_text(PASSWD, "");
        assert!(matches!(
            load_and_check(&file, &d),
            Err(PolicyError::ScopeConflict { .. })
        ));
        std::fs::write(
            &file,
            "version = 2\n[[scope]]\nname = \"a\"\nusers = [\"alice\"]\n",
        )
        .unwrap();
        assert_eq!(load_and_check(&file, &d).unwrap().config.scope.len(), 1);
    }
}
