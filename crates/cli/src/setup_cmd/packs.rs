//! Setup step `packs`. Starter policy: opt-in packs for tools found on PATH (Task 3).

use super::{Asker, Ctx, StepResult, StepStatus};

pub fn step(_ctx: &Ctx, _ask: &mut dyn Asker) -> StepResult {
    StepResult {
        id: "packs",
        status: StepStatus::Skipped,
        line: "not yet".into(),
    }
}
