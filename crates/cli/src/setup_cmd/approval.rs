//! Setup step `approval`. Approval step (Task 6).

use super::{Asker, Ctx, StepResult, StepStatus};

pub fn step(_ctx: &Ctx, _ask: &mut dyn Asker) -> StepResult {
    StepResult {
        id: "approval",
        status: StepStatus::Skipped,
        line: "not yet".into(),
    }
}
