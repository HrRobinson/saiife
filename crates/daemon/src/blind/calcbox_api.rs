// The calculator box manager's shared surface (plan 53): the fixed texts,
// labels and answer types. `include!`d by `calcbox.rs` (the `calc-box`
// build) and by `calcbox_stub.rs` (any other build), so both answer with
// the same values.

/// Mode `"box"` with no box that can run: the run is refused, no method
/// runs (R53-1).
pub const BOX_UNAVAILABLE_TEXT: &str =
    "the calculator box is not available: saiife blind status says why";
/// The image's guest speaks another job version or saiife (R53-4).
pub const IMAGE_STALE_TEXT: &str =
    "the calculator image is older than this saiife: build or pull a new shield image";
/// This saiife has no `calc-box` feature.
pub const NOT_BUILT_TEXT: &str = "this saiife was built without calculator boxes";
/// Locked mode: the image does not verify against `[blind.calc] image_keys`
/// (R53-5). Also a bad signature of a trusted key, in both modes.
pub const UNSIGNED_LOCKED_TEXT: &str =
    "the calculator image is not signed by a key in [blind.calc] image_keys";
/// [`CalcBoxes::usable`]'s reason when the store has no calculator image
/// (none with `shield-calc`, or `[blind.calc] image` is not one).
pub const NO_IMAGE_TEXT: &str = "no Data Shield calculator image is in the image store";
/// [`CalcBoxes::usable`]'s reason when the host has no `/dev/kvm`.
pub const NO_KVM_TEXT: &str = "this host has no /dev/kvm for calculator boxes";

/// The label of an answer from a box on a verified (or personal-mode
/// signed) image.
pub const BOX_LABEL: &str = "calculator box";
/// The label of an answer from a box on an unsigned or unknown-key image
/// (personal mode only, R53-5).
pub const BOX_UNSIGNED_LABEL: &str = "calculator box (unsigned image)";

/// At most this many boxes per dataset (R53-2).
pub const MAX_BOXES_PER_DATASET: usize = 2;

/// Debug builds only: the `saiife-fake-ch` to launch directly instead of
/// the VMM helper (tests).
pub const CH_SEAM: &str = "SAIIFE_TEST_CALCBOX_CH";
/// Debug builds only: `1` makes the host look like it has no `/dev/kvm`.
pub const NO_KVM_SEAM: &str = "SAIIFE_TEST_CALCBOX_NO_KVM";
/// Debug builds only: the idle stop after this many ms, not
/// `[blind.calc] idle_minutes`.
pub const IDLE_SEAM: &str = "SAIIFE_TEST_CALCBOX_IDLE_MS";
/// Debug builds only: a start over the box limits waits this many ms, not
/// 30 s.
pub const WAIT_SEAM: &str = "SAIIFE_TEST_CALCBOX_WAIT_MS";

/// A method's answer from a box, and which box: the image id and whether
/// it verified ([`BOX_LABEL`] or [`BOX_UNSIGNED_LABEL`]). `Debug` prints
/// no value (an answer holds real aggregates).
pub struct BoxRun {
    pub answer: saiife_shield::calc_proto::CalcAnswer,
    pub image: String,
    pub signed: bool,
}

impl BoxRun {
    /// The label of the calculator this answer came from.
    pub fn label(&self) -> &'static str {
        if self.signed {
            BOX_LABEL
        } else {
            BOX_UNSIGNED_LABEL
        }
    }
}

impl std::fmt::Debug for BoxRun {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BoxRun")
            .field("answer", &super::calc::outcome(&self.answer))
            .field("image", &self.image)
            .field("signed", &self.signed)
            .finish()
    }
}

/// Why no answer came from a box. Each is a fixed text or class: never a
/// VMM log line or a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoxError {
    /// No box could run; the fixed reason.
    Unavailable(&'static str),
    /// The image's guest does not speak this saiife's job version
    /// ([`IMAGE_STALE_TEXT`]); the box was stopped.
    Stale,
    /// The job ran past its wall cap plus the slacks, or waited that long
    /// for a job slot (`time_cap`).
    TimeCap,
}

/// One calculator box as `blind status` shows it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct BoxStatus {
    pub dataset: String,
    /// `starting`, `running` or `stopping`.
    pub state: &'static str,
    pub image: String,
    pub signed: bool,
    /// Seconds since its last job ended (0 while one runs).
    pub idle_s: u64,
    /// The size of its data image.
    pub data_bytes: u64,
}
