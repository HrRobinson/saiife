//! Setup step `rules`. Never-rules: offer `saiife rules import` (Task 4).

use super::{Asker, Ctx, StepResult, StepStatus};

pub fn step(_ctx: &Ctx, _ask: &mut dyn Asker) -> StepResult {
    StepResult {
        id: "rules",
        status: StepStatus::Skipped,
        line: "not yet".into(),
    }
}
