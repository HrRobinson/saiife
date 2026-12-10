//! Setup step `packs`. Starter policy: opt-in packs for tools found on PATH.
//!
//! Show before write: the step prints what it will append to
//! `.saiife/config.toml` first. Appending a pack id never overwrites what
//! the user wrote (`config::ensure` edits the TOML in place), so each pack
//! defaults to yes.

use saiife_agents::config::{self, CONFIG_REL};
use saiife_agents::detect::which;

use super::{Asker, Ctx, StepResult, StepStatus};
use crate::init_cmd;
use crate::project::project_root;
use crate::text::sanitize;

/// Tool on PATH -> the opt-in pack that guards it.
pub const TOOL_PACKS: &[(&str, &str)] = &[
    ("aws", "cloud.aws"),
    ("az", "cloud.azure"),
    ("gcloud", "cloud.gcloud"),
    ("docker", "container.docker"),
    ("podman", "container.docker"),
    ("kubectl", "container.k8s"),
    ("mongosh", "db.mongo"),
    ("mysql", "db.mysql"),
    ("psql", "db.postgres"),
    ("terraform", "iac.terraform"),
    ("tofu", "iac.terraform"),
];

/// The packs for the tools `on_path` finds, in table order, once each,
/// leaving out the ids already `active`.
pub fn suggested(on_path: impl Fn(&str) -> bool, active: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for (tool, pack) in TOOL_PACKS {
        if on_path(tool) && !active.iter().any(|a| a == pack) && !out.iter().any(|o| o == pack) {
            out.push((*pack).to_string());
        }
    }
    out
}

/// `will add to .saiife/config.toml: packs += ["a", "b"]`.
fn will_add(ids: &[String]) -> String {
    let list: Vec<String> = ids.iter().map(|i| format!("{i:?}")).collect();
    format!("will add to {CONFIG_REL}: packs += [{}]", list.join(", "))
}

fn step_result(status: StepStatus, line: String) -> StepResult {
    StepResult {
        id: "packs",
        status,
        line,
    }
}

pub fn step(ctx: &Ctx, ask: &mut dyn Asker) -> StepResult {
    step_with(ctx, ask, which_tool)
}

/// `which` finds `<tool>.exe` through PATHEXT on Windows.
fn which_tool(tool: &str) -> bool {
    which(tool).is_some()
}

fn step_with(ctx: &Ctx, ask: &mut dyn Asker, on_path: impl Fn(&str) -> bool) -> StepResult {
    let root = project_root(&ctx.cwd);
    let mut active: Vec<String> = ctx
        .builtin
        .iter()
        .filter(|p| p.default_on)
        .map(|p| p.id.clone())
        .collect();
    if let Ok(cfg) = config::load(&root) {
        active.extend(cfg.packs);
    }
    // Only ids `saiife packs` lists.
    let ids: Vec<String> = suggested(on_path, &active)
        .into_iter()
        .filter(|id| ctx.builtin.iter().any(|p| &p.id == id))
        .collect();
    if ids.is_empty() {
        return step_result(
            StepStatus::Skipped,
            "no extra packs match the tools on PATH".into(),
        );
    }

    let preview = will_add(&ids);
    let summary = |id: &str| -> String {
        let d = ctx
            .builtin
            .iter()
            .find(|p| p.id == id)
            .map(|p| {
                p.description
                    .lines()
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_string()
            })
            .unwrap_or_default();
        format!("{id}: {d}")
    };
    if !ctx.json {
        outln!("      {}", sanitize(&preview));
        for id in &ids {
            outln!("      {}", sanitize(&summary(id)));
        }
    }

    let chosen: Vec<String> = ids
        .iter()
        .filter(|id| ask.yes_no(&sanitize(&format!("Add pack {id}?")), true))
        .cloned()
        .collect();
    if chosen.is_empty() {
        let cmds: Vec<String> = ids
            .iter()
            .map(|i| format!("saiife init --pack {i}"))
            .collect();
        return step_result(
            StepStatus::Skipped,
            format!("not added; add later with `{}`", cmds.join("`, `")),
        );
    }

    let opts = init_cmd::RunOpts {
        allow_no_agent: true,
        detect: false,
        quiet_hints: true,
    };
    let mut discard = |_: &str| {};
    let outcome = init_cmd::run_with(
        &ctx.builtin,
        &ctx.agents,
        &chosen,
        ctx.system_root.clone(),
        opts,
        &mut discard,
    );
    if outcome.code != 0 {
        return step_result(
            StepStatus::Failed,
            format!(
                "could not add packs (see the error above); run `saiife init --pack {}`",
                chosen.join(" --pack ")
            ),
        );
    }
    let mut line = format!("added {}", chosen.join(", "));
    let declined: Vec<String> = ids
        .iter()
        .filter(|i| !chosen.contains(i))
        .map(|i| format!("`saiife init --pack {i}`"))
        .collect();
    if !declined.is_empty() {
        line = format!("{line}; not added, add later with {}", declined.join(", "));
    }
    if ctx.json {
        line = format!("{preview}; {line}");
    }
    step_result(StepStatus::Done, line)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_ids_are_builtin_packs() {
        let (packs, _) = saiifeguard::builtins::builtin_packs();
        for (tool, id) in TOOL_PACKS {
            assert!(
                packs.iter().any(|p| p.id == *id && !p.default_on),
                "{tool} -> {id} is not an opt-in built-in pack"
            );
        }
    }

    #[test]
    fn suggested_skips_active_and_dedups() {
        let on = |t: &str| matches!(t, "docker" | "podman" | "psql" | "aws");
        let active = vec!["cloud.aws".to_string()];
        assert_eq!(suggested(on, &active), ["container.docker", "db.postgres"]);
        assert!(suggested(|_| false, &[]).is_empty());
    }

    #[test]
    fn will_add_lists_ids() {
        assert_eq!(
            will_add(&["a.b".into(), "c.d".into()]),
            "will add to .saiife/config.toml: packs += [\"a.b\", \"c.d\"]"
        );
    }
}
