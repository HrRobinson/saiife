//! Setup step `rules`. Never-rules: offer `saiife rules import`.
//!
//! `rules import` shows each proposed rule with its pack path and confirms
//! each one: that is the show-before-write for the rules. This step only
//! prints the files it found, then hands the terminal over.

use std::path::{Path, PathBuf};

use super::{Asker, Ctx, StepResult, StepStatus};
use crate::project::project_root;
use crate::rules_cmd::{source_path, store, DEFAULT_FILES};

fn result(status: StepStatus, line: String) -> StepResult {
    StepResult {
        id: "rules",
        status,
        line,
    }
}

/// The default rules files that exist in `root` (a symlink is not read by
/// `rules import`, so it is not offered).
fn found_files(root: &Path) -> Vec<PathBuf> {
    DEFAULT_FILES
        .iter()
        .map(|n| root.join(n))
        .filter(|p| {
            std::fs::symlink_metadata(p)
                .map(|m| !m.file_type().is_symlink())
                .unwrap_or(false)
        })
        .collect()
}

/// Whether `rules import` already wrote the pack of `file`: a re-import
/// would replace it. The pack id and directory come from `rules import`.
fn already_imported(dir: &Path, file: &Path) -> bool {
    // The path `rules import` knows the file by: its own function.
    let Ok(abs) = source_path(file) else {
        return false;
    };
    match store::pack_id(&abs, None) {
        Ok(id) => std::fs::symlink_metadata(dir.join(format!("{id}.toml"))).is_ok(),
        Err(_) => false,
    }
}

pub fn step(ctx: &Ctx, ask: &mut dyn Asker) -> StepResult {
    // The project root, as the packs and guard steps use it (and as `rules
    // import`, run from `ctx.cwd` below, finds it by its config).
    let files = found_files(&project_root(&ctx.cwd));
    if files.is_empty() {
        return result(
            StepStatus::Skipped,
            format!(
                "no {}, {} or {} here; write \"never …\" lines there, then run: saiife rules import",
                DEFAULT_FILES[0], DEFAULT_FILES[1], DEFAULT_FILES[2]
            ),
        );
    }
    if !ctx.interactive {
        return result(
            StepStatus::Skipped,
            "run in your terminal: saiife rules import".into(),
        );
    }
    let names: Vec<String> = files
        .iter()
        .filter_map(|p| p.file_name())
        .map(|n| crate::text::sanitize(&n.to_string_lossy()))
        .collect();
    let list = names.join(", ");
    outln!("      found {list}");
    let dir = crate::broker::resolve_here(None)
        .ok()
        .map(|t| store::packs_dir(&t));
    let exists = dir
        .as_deref()
        .is_some_and(|d| files.iter().any(|f| already_imported(d, f)));
    if exists {
        outln!("      a pack from one of them exists; importing again would replace it");
    }
    if !ask.yes_no(&format!("Import never-rules from {list}?"), !exists) {
        return result(
            StepStatus::Skipped,
            "skipped; run later: saiife rules import".into(),
        );
    }
    let status = std::process::Command::new(&ctx.exe)
        .args(["rules", "import"])
        .current_dir(&ctx.cwd)
        .stdin(std::process::Stdio::inherit())
        .stdout(std::process::Stdio::inherit())
        .stderr(std::process::Stdio::inherit())
        .status();
    match status {
        Ok(s) if s.success() => result(StepStatus::Done, format!("imported from {list}")),
        // Exit 1: `rules import` stopped or the person refused a rule.
        Ok(s) if s.code() == Some(1) => result(
            StepStatus::Skipped,
            "no never-rules imported; run later: saiife rules import".into(),
        ),
        Ok(_) => result(
            StepStatus::Failed,
            "saiife rules import did not finish; run it again: saiife rules import".into(),
        ),
        Err(e) => result(
            StepStatus::Failed,
            format!(
                "cannot run saiife rules import: {}",
                crate::text::sanitize(&e.to_string())
            ),
        ),
    }
}
