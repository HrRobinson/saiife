//! `saiife packs`: every pack, whether it is on by default and here, its
//! rule count and what it guards. `saiife packs <id>`: one pack's command
//! rules and path rules, each with its reason.

use std::process::ExitCode;

use saiifeguard::canon::PathVars;
use saiifeguard::pathrule::{glob_variable, PathRule};
use saiifeguard::Pack;

use crate::project::ProjectPacks;

/// `project` is what the caller read from `.saiife/config.toml` (and already
/// warned about), the same read `test` and `explain` judge with.
pub fn run(
    builtin: &[Pack],
    user: &[Pack],
    project: &ProjectPacks,
    cli_packs: &[String],
    vars: &PathVars,
    id: Option<&str>,
) -> ExitCode {
    if let Some(id) = id {
        if let Some(pack) = user.iter().find(|p| p.id == id) {
            out!("{}", render_user_pack(pack, Some(vars)));
            return ExitCode::SUCCESS;
        }
        let Some(pack) = builtin.iter().find(|p| p.id == id) else {
            eprintln!("saiife: unknown pack {id:?} (`saiife packs` lists them)");
            return ExitCode::from(2);
        };
        let here =
            pack.default_on || project.enabled.contains(&pack.id) || cli_packs.contains(&pack.id);
        out!("{}", render_pack_with(pack, here, Some(vars)));
        return ExitCode::SUCCESS;
    }
    match &project.root {
        Some(r) => outln!("Project: {}", r.display()),
        None => outln!("No .saiife/config.toml here or above; showing the defaults."),
    }
    out!("{}", render(builtin, &project.enabled, cli_packs));
    out!("{}", render_user_rows(user));
    ExitCode::SUCCESS
}

/// `saiife packs --json`: the built-in catalog only (no user packs), sorted
/// by id; `rules` are the ids of the rules that have one.
pub fn run_json(builtin: &[Pack]) -> ExitCode {
    out!("{}", render_json(builtin));
    ExitCode::SUCCESS
}

pub fn render_json(builtin: &[Pack]) -> String {
    let mut packs: Vec<&Pack> = builtin.iter().collect();
    packs.sort_by(|a, b| a.id.cmp(&b.id));
    let items: Vec<serde_json::Value> = packs
        .iter()
        .map(|p| {
            let rules: Vec<&str> = p
                .allow
                .iter()
                .chain(&p.deny)
                .filter_map(|r| r.id.as_deref())
                .collect();
            serde_json::json!({
                "id": p.id,
                "default_on": p.default_on,
                "rules": rules,
                "summary": p.description,
            })
        })
        .collect();
    format!("{}\n", serde_json::json!({ "packs": items }))
}

pub fn render(builtin: &[Pack], project: &[String], cli_packs: &[String]) -> String {
    let row = |id: &str, def: &str, here: &str, rules: &str, summary: &str| {
        format!("{id:<18} {def:<7} {here:<4} {rules:>5}  {summary}\n")
    };
    let mut out = row("ID", "DEFAULT", "HERE", "RULES", "SUMMARY");
    for p in builtin {
        let here = p.default_on || project.contains(&p.id) || cli_packs.contains(&p.id);
        out.push_str(&row(
            &p.id,
            if p.default_on { "on" } else { "off" },
            if here { "on" } else { "off" },
            &p.rule_count().to_string(),
            &p.description,
        ));
    }
    out
}

/// The user packs as rows of the table `render` prints: DEFAULT says `user`
/// (a user pack is always on), so they are told apart from the built-ins.
pub fn render_user_rows(user: &[Pack]) -> String {
    user.iter()
        .map(|p| {
            format!(
                "{:<18} {:<7} {:<4} {:>5}  {}\n",
                p.id,
                "user",
                "on",
                p.rule_count(),
                p.description
            )
        })
        .collect()
}

/// A user pack in full: the same rules as a built-in, under a header that
/// says where it comes from.
pub fn render_user_pack(p: &Pack, vars: Option<&PathVars>) -> String {
    let full = render_pack_with(p, true, vars);
    let rules = full.split_once("on by default: yes   on here: yes\n");
    format!(
        "{} — {}\n{}\nuser pack: always on\n{}",
        p.id,
        p.name,
        p.description,
        rules.map_or("", |(_, r)| r)
    )
}

/// The variable a rule needs that has no value on this machine.
fn unbound_var(r: &PathRule, vars: &PathVars) -> Option<&'static str> {
    glob_variable(&r.glob).filter(|v| vars.values(v).is_empty())
}

/// One line per unbound variable naming the active packs whose path rules
/// are skipped for it; empty when every rule applies.
pub fn inactive_summary(active: &[Pack], vars: &PathVars) -> String {
    let mut by_var: Vec<(String, Vec<&str>)> = Vec::new();
    for p in active {
        for r in p.allow_path.iter().chain(&p.deny_path) {
            let Some(v) = unbound_var(r, vars) else {
                continue;
            };
            match by_var.iter_mut().find(|(n, _)| n == v) {
                Some((_, ids)) => {
                    if !ids.contains(&p.id.as_str()) {
                        ids.push(&p.id);
                    }
                }
                None => by_var.push((v.to_string(), vec![&p.id])),
            }
        }
    }
    by_var
        .iter()
        .map(|(v, ids)| format!("inactive here: ${v} is not set: {}\n", ids.join(", ")))
        .collect()
}

/// One pack in full: what it is, then each rule with its reason.
#[cfg(test)]
fn render_pack(p: &Pack, here: bool) -> String {
    render_pack_with(p, here, None)
}

/// One pack in full; with `vars`, a path rule whose variable has no
/// value on this machine is marked as inactive instead of looking live.
pub fn render_pack_with(p: &Pack, here: bool, vars: Option<&PathVars>) -> String {
    let yes = |b: bool| if b { "yes" } else { "no" };
    let mut out = format!(
        "{} — {}\n{}\non by default: {}   on here: {}\n",
        p.id,
        p.name,
        p.description,
        yes(p.default_on),
        yes(here)
    );
    if !p.allow.is_empty() || !p.deny.is_empty() {
        out.push_str("\nCommand rules (matched against the command line):\n");
        for (kind, rules) in [("allow", &p.allow), ("deny", &p.deny)] {
            for r in rules {
                out.push_str(&format!(
                    "  {kind:<6} {}\n         {}\n",
                    r.pattern, r.reason
                ));
            }
        }
    }
    if !p.allow_path.is_empty() || !p.deny_path.is_empty() {
        out.push_str("\nPath rules (files read or written by file tools and shell commands):\n");
        for (kind, rules) in [("allow", &p.allow_path), ("deny", &p.deny_path)] {
            for r in rules {
                let note = vars
                    .and_then(|v| unbound_var(r, v))
                    .map(|v| format!("  (inactive here: ${v} is not set)"))
                    .unwrap_or_default();
                out.push_str(&format!(
                    "  {kind:<6} {:<6} {}{note}\n         {}\n",
                    r.access.label(),
                    r.glob,
                    r.reason
                ));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use saiifeguard::builtins::builtin_packs;

    #[test]
    fn a_path_rule_with_an_unbound_variable_is_marked_inactive() {
        let (packs, _) = builtin_packs();
        let core_self = packs.iter().find(|p| p.id == "core.self").unwrap();
        let vars = PathVars::new().with_var("HOME", "/home/u");
        let text = render_pack_with(core_self, true, Some(&vars));
        assert!(
            text.contains(
                "  deny   write  $SAIIFE_AUDIT_DIR/**  (inactive here: $SAIIFE_AUDIT_DIR is not set)\n"
            ),
            "{text}"
        );
        let summary = inactive_summary(std::slice::from_ref(core_self), &vars);
        assert!(
            summary.contains("inactive here: $SAIIFE_AUDIT_DIR is not set: core.self\n"),
            "{summary}"
        );
    }

    #[test]
    fn lists_every_pack_with_default_and_here() {
        let (packs, _) = builtin_packs();
        let out = render(&packs, &["db.postgres".to_string()], &[]);
        let lines: Vec<&str> = out.lines().collect();
        assert!(lines[0].starts_with("ID"));
        assert_eq!(lines.len(), packs.len() + 1);
        let git = lines.iter().find(|l| l.starts_with("core.git ")).unwrap();
        assert!(git.contains(" on      on "), "{git}");
        let pg = lines
            .iter()
            .find(|l| l.starts_with("db.postgres "))
            .unwrap();
        assert!(pg.contains(" off     on "), "{pg}");
        let my = lines.iter().find(|l| l.starts_with("db.mysql ")).unwrap();
        assert!(my.contains(" off     off "), "{my}");
        assert!(my.contains("MySQL"), "{my}");
    }

    #[test]
    fn one_pack_lists_command_and_path_rules() {
        let (packs, _) = builtin_packs();
        let secrets = packs.iter().find(|p| p.id == "core.secrets").unwrap();
        let out = render_pack(secrets, true);
        assert!(out.starts_with("core.secrets — Core: secrets\n"), "{out}");
        assert!(out.contains("on by default: yes   on here: yes"), "{out}");
        assert!(out.contains("  deny   ^printenv"), "{out}");
        assert!(out.contains("  deny   read   **/.env\n"), "{out}");
        assert!(out.contains("  allow  read   **/.env.example\n"), "{out}");
        let git = packs.iter().find(|p| p.id == "core.git").unwrap();
        assert!(!render_pack(git, true).contains("Path rules"));
    }
}
