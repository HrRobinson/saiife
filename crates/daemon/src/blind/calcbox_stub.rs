//! The calculator box manager of a build without the `calc-box` feature
//! (plan 53): the same API as `calcbox.rs`; every start answers
//! [`NOT_BUILT_TEXT`], so mode `"box"` refuses and `"auto"` uses the
//! stage-1 process calculator.

use super::calc::HeldSnapshot;
use crate::ops::Ctx;
use saiife_shield::calc_proto::CalcJob;
use saiife_shield::schema::DatasetName;

include!("calcbox_api.rs");

/// No boxes in this build.
#[derive(Debug, Default)]
pub struct CalcBoxes;

impl CalcBoxes {
    pub fn new() -> CalcBoxes {
        CalcBoxes
    }

    pub async fn run(
        &self,
        _ctx: &Ctx,
        _dataset: &DatasetName,
        _held: &HeldSnapshot,
        _job: CalcJob,
    ) -> Result<BoxRun, BoxError> {
        Err(BoxError::Unavailable(NOT_BUILT_TEXT))
    }

    pub async fn prewarm(&self, _ctx: &Ctx, _dataset: &DatasetName, _held: &HeldSnapshot) {}

    pub fn usable(&self, _ctx: &Ctx) -> Result<(String, String), &'static str> {
        Err(NOT_BUILT_TEXT)
    }

    pub async fn forget(&self, _ctx: &Ctx, _dataset: &DatasetName) {}

    pub async fn stop_all(&self) {}

    pub fn status(&self) -> Vec<BoxStatus> {
        Vec::new()
    }

    pub fn sweep(&self, _ctx: &Ctx) {}
}
