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
/// [`CalcBoxes::usable`]'s reason when the store has no calculator image
/// (none with `shield-calc`, or `[blind.calc] image` is not one).
pub const NO_IMAGE_TEXT: &str = "no Data Shield calculator image is in the image store";
/// [`CalcBoxes::usable`]'s reason when the host has no `/dev/kvm`.
pub const NO_KVM_TEXT: &str = "this host has no /dev/kvm for calculator boxes";

/// The label of an answer from a box. A box runs only an image signed by
/// a key in `[blind.calc] image_keys`, in every mode (security review M2);
/// an image that does not verify is refused with the box layer's
/// `UNTRUSTED_CALC_IMAGE`.
pub const BOX_LABEL: &str = "calculator box";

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

/// A method's answer from a box, and which box: the image id and the id
/// of the `[blind.calc] image_keys` key its signature verified against.
/// `Debug` prints no value (an answer holds real aggregates).
pub struct BoxRun {
    pub answer: saiife_shield::calc_proto::CalcAnswer,
    pub image: String,
    pub key: String,
}

impl BoxRun {
    /// The label of the calculator this answer came from: [`BOX_LABEL`].
    pub fn label(&self) -> &'static str {
        BOX_LABEL
    }
}

impl std::fmt::Debug for BoxRun {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BoxRun")
            .field("answer", &super::calc::outcome(&self.answer))
            .field("image", &self.image)
            .field("key", &self.key)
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
    /// The id of the key the image verified against (`blind status`:
    /// "signed by <key>").
    pub key: String,
    /// Seconds since its last job ended (0 while one runs).
    pub idle_s: u64,
    /// The size of its data image.
    pub data_bytes: u64,
}
