//! Setup step `demo`. Demo: one real block (Task 5).

use super::{Asker, Ctx, StepResult, StepStatus};

pub fn step(_ctx: &Ctx, _ask: &mut dyn Asker) -> StepResult {
    StepResult {
        id: "demo",
        status: StepStatus::Skipped,
        line: "not yet".into(),
    }
}
