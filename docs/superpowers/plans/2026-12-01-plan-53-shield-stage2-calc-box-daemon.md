# Plan 53: Data Shield stage 2, the daemon runs methods in the calculator box: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Every checked method runs in a calculator box (plan 52) instead of the stage-1 sandboxed process when policy and the host allow it, so `status`, every answer footer and every `blind_run` record lose the "calculator not in a box (weaker)" label. A box is started by the daemon itself, one per live snapshot, never listed by `saiife box ls`, stopped when idle, superseded or removed, and its data image is deleted with the dataset.

**Architecture:** A new daemon module `crates/daemon/src/blind/calcbox.rs` owns `CalcBoxes`: a map from (dataset, snapshot sha256) to a running box with a job semaphore. It builds the data image from the ask's `HeldSnapshot` (plan 48 C2), boots the VM through `ChVmm` with `Layout::calc_*` (plan 52 T6) and waits for the guest's `PING`. `blind::calc::run` gets one dispatch point: box, process, or refuse, by the `[blind.calc] mode` policy, and its result says which calculator ran. Everything else in the ask flow is unchanged: the job, the frames, the caps and the answer classes are plan 45's.

**Tech Stack:** Rust 2021, tokio (daemon only), `saiife-boxhost` (`ChVmm`, `vsock::connect`, `data_image`, `image::sign`), `saiife-fake-ch` for tests. No new crates.

**Spec:** `docs/superpowers/specs/2026-11-17-saiife-data-shield-design.md` §2.1.1 (refresh, atomic swap), §2.3.3 (stage 2 calculator), §5.2 (`status`), §5.4 (lifecycle, caps), §6.2, §8 (stage 2), §9 anti-goals ("a weaker mode that isn't labelled", "any silent fallback"). Plan 52 (this stage's box layer), plan 47 Task 5 (`crates/daemon/src/blind/calc.rs`), plan 48 C2 (`HeldSnapshot`).

**Base and branches:** off `data-shield-next` once plan 52 is merged into it. Integration branch `shield-p53`; task worktrees `.worktrees/p53-tN`. Tasks 3–5 edit files that plans 49 and 51 also edit, so each waits for the named merge (see "Order").

## Plan 52 contract notes

- Order: plan 53 creates `<state>/calc-run` (0700, personal) and the `c<n>` box dir (0700 personal, 2770 locked) before `data_image::build`.
- No chmod or chown of `data.img` after `ChVmm::create`: its ctime and uid are part of the boot identity. Any chown happens before `create`. Then `create`, then boot directly.
- The host keeps its write side of the vsock connection open until the answer arrives. A half-close counts as a hangup: the guest kills the child and answers `time_cap`.
- Signature checks use `image::sign::verify` (pure). Which keys are trusted is plan 53 policy (D52-1).

## Plan rulings (each with its safety argument)

- **R53-1 Three modes, chosen by policy, never by a failure alone.** `[blind.calc] mode`:
  - `"process"`: the stage-1 calculator, labelled weaker, as today.
  - `"box"`: the box only. When no box can run (no image, an unsigned image on a locked host, no `/dev/kvm`, a boot that fails, an image whose `calc_job_version` differs), the run is refused with `CLASS_BOX_UNAVAILABLE` and its fixed reason; no method runs.
  - `"auto"` (default): the box when the host has a usable image and `/dev/kvm`; otherwise the process, labelled weaker in the answer footer, the `blind_run` record and `status`. Inside one ask the choice is made once, at the first run, and kept for its retries and self-checks.
  *Safety:* every answer names the calculator it came from; an admin who wants no weaker answers sets `"box"` and gets refusals instead (spec §9: "every fallback is either a refusal or a touch" holds for `"box"`; `"auto"` is the labelled weaker mode the spec allows in §2.3.3).
- **R53-2 One box per live snapshot, built from the ask's held file.** The key is (dataset, `snapshot_sha256`). The data image is made from the ask's `HeldSnapshot` file (plan 52 T2 puts a COPY of the held snapshot in the data image: `copy_file_range` from the held fd, a fresh inode), so a refresh during an ask never changes what that ask's box reads. A refresh makes the next ask start a new box; the superseded box stops when no ask holds its snapshot (its `Arc` count) and its jobs are done. At most `MAX_BOXES_PER_DATASET = 2` boxes per dataset and `[blind.calc] max_boxes` (default 4) in all; a start over the limit waits up to 30 s for a superseded box to stop, then refuses (`box` mode) or falls back (`auto`).
- **R53-3 The data image is real data and is treated as the snapshot.** It lives in the calc box dir (0700 personal; the locked calc dir `/var/lib/saiife-box/calc` is <daemon user>:saiife-calc 3770, each calc box dir saiife:saiife-calc 2770 and `data.img` 0640, with only its own dir in each unit's namespace, plan 52 R52-8; the calc VMM user is `saiife-calc`, which holds only `saiife-calc`, `saiife-images` and `kvm`, never `saiife-box`; `images/` is <daemon>:saiife-images 2750). `data rm` stops the dataset's boxes and deletes their dirs before it answers; a crash leftover is removed at daemon start (a calc box dir whose dataset is not live is removed). `status` reports the disk the images use.
- **R53-4 The box must speak this saiife's job version.** After boot, `PING` must answer `proto == "saiife-calc/1"`, `calc_job_version == CALC_JOB_VERSION`, `saiife ==` this daemon's version (plans 50 and 51 change the validator without bumping `CALC_JOB_VERSION`, and an older calculator would refuse their methods), `snapshot: true` and `landlock: true`, within `BOOT_TIMEOUT = 30 s`. A mismatch stops the box: `"box"` refuses with `IMAGE_STALE_TEXT`; `"auto"` falls back, labelled. *Safety:* an old image can never run a job its calculator would read differently (plan 49 T6 bumps the version).
- **R53-5 The image is verified at every start.** The image comes from `[blind.calc] image` (an image id in the store) or, when unset, the newest store image with `shield-calc`. Locked mode: `image::sign::verify` against `[blind.calc] image_keys` must pass, else refused (both modes treat it as "no usable image"). Personal mode: an unsigned or unknown-key image runs, and the label says `calculator box (unsigned image)`. The image's own sha256 is checked by the store as today.
- **R53-6 Caps.** Per job: the job's `caps.wall_ms` + 5 s guest slack + 2 s vsock slack on the daemon's timer; a timeout drops the connection (the guest kills the child, plan 52 R52-5) and answers `time_cap`. Then a `PING` with a 2 s deadline; no answer stops the box (the next run starts a fresh one). Per box: `[blind.calc] vcpus` (default 2, 1..=2) and `mem_mib` (default 2048, 1024..=4096). Plan 52 caps calc VMs at tier `m` in locked mode (vcpus <= 2, mem_mib <= 4096): the box layer refuses a bigger one before any VMM starts, because the `saiife-calc@` unit's cgroup would kill it mid-job. Jobs per box: a semaphore of `vcpus` permits; a job waits at most its wall cap for a permit, then `time_cap`.
- **R53-7 Idle and lifecycle.** A box with no job for `[blind.calc] idle_minutes` (default 15, 1..=240) is stopped. **Every stop (idle, superseded, failed ping, `forget`, shutdown) deletes the box dir** (`data.img`, the qcow2 overlay, `serial.log`, `ch.log`) once the VMM has exited, so no copy of real data and no overlay outlives its box (spec §5.4: the scratch overlay is discarded on stop); the next start is a fresh `create`. `ch.log` and `serial.log` tails are never put into a status reason, a record or a refusal (fixed texts only). The daemon stops every calc box at shutdown. Calc boxes are not in the box store: `box ls`, `box gc`, templates and the Workspace box views never see them; only `blind status` does.
- **R53-8 Records.** `blind_run.calculator` is `"calculator box"`, `"calculator box (unsigned image)"` or plan 47's `CALC_LABEL`; the record gains `image: Option<String>` (the image id). A new `blind_calc_box {dataset, action: "start"|"stop"|"refused", image, data_sha256, reason?}` record (`reason` a fixed text) on each start, stop and refused start. None of them holds a value, a path under the dataset dir, or a method.

## Global Constraints

- The calculator box code is Linux-only and behind a new daemon feature `calc-box` (`crates/daemon/Cargo.toml`, forwarded by `crates/cli/Cargo.toml` as `calc-box = ["saiife-daemon/calc-box"]`). Without it, mode `"box"` refuses with `NOT_BUILT_TEXT` and `"auto"` uses the process. The Linux release workflow enables it after owner decision D53-1; until then CI runs it.
- No new dependency. `saiife-shield`, `saiife-boxhost` stay tokio-free.
- Fail closed: any error before the job reaches the guest is either a refusal or, in `"auto"`, the labelled process; never an unlabelled answer.
- Tests offline with `saiife-fake-ch` and the debug `--stdio` guest of plan 52 T3; the real KVM path is owner smoke (Task 5).
- Logs and records hold no value, no question, no method text, no dataset-dir path.
- **Every task** (worktree `.worktrees/p53-tN`):
  ```bash
  export TMPDIR="$(mktemp -d -p /home/jonas/projects/personal/saiife p53-tN-XXXXXX)"
  export SAIIFE_TEST_TMP="$TMPDIR" CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0
  cargo build -p saiife-boxhost --features fake --bin saiife-fake-ch
  cargo test -p <crates touched> -j 4 -- --test-threads=4
  cargo test -p saiife-daemon --features calc-box --test blind_calcbox -j 4
  cargo fmt --all && cargo clippy --workspace --all-targets -j 4 -- -D warnings
  cargo clippy -p saiife-daemon --features calc-box --all-targets -j 4 -- -D warnings
  bash scripts/check-windows.sh -p <crates touched>
  ```
  Remove `$TMPDIR` by its literal path. Stage explicit paths. Commit trailer `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. No push, no merge.

### Fixed values

| Name | Value |
|---|---|
| policy | `[blind.calc]`: `mode` (`"auto"` default, `"box"`, `"process"`), `image` (optional id `base-<64 hex>` of a store image that carries `shield-calc`), `image_keys` (list of 64-hex ed25519 public keys), `vcpus` (2, 1..=2), `mem_mib` (2048, 1024..=4096), `idle_minutes` (15, 1..=240), `max_boxes` (4, 1..=16) |
| class | `CLASS_BOX_UNAVAILABLE = "box_unavailable"` (never sent to the planner: a run-time class, R45-8) |
| texts | `BOX_UNAVAILABLE_TEXT = "the calculator box is not available: saiife blind status says why"`; `IMAGE_STALE_TEXT = "the calculator image is older than this saiife: build or pull a new shield image"`; `NOT_BUILT_TEXT = "this saiife was built without calculator boxes"`; `UNSIGNED_LOCKED_TEXT = "the calculator image is not signed by a key in [blind.calc] image_keys"` |
| labels | `BOX_LABEL = "calculator box"`; `BOX_UNSIGNED_LABEL = "calculator box (unsigned image)"`; plan 47's `CALC_LABEL` unchanged |
| timers | `BOOT_TIMEOUT` 30 s; ping every 250 ms during boot; `VSOCK_SLACK_MS` 2 000; post-timeout ping 2 s |
| limits | `MAX_BOXES_PER_DATASET = 2` |
| test seams (debug builds only) | `SAIIFE_TEST_CALCBOX_CH` (path of `saiife-fake-ch`), `SAIIFE_TEST_CALCBOX_RAW_DATA=1` (plan 52 T2), `SAIIFE_TEST_CALCBOX_NO_KVM=1` |

## Review Focus

1. **A refresh during an ask**: the ask's run must use the box of its held snapshot, never the new one, and the old box must stop after the ask ends (Task 2: `refresh_mid_ask_keeps_old_box`, `superseded_box_stops_when_released`).
2. **`data rm` while a box runs**: the box stops and its dir, with `data.img`, is gone before `rm` answers (Task 4: `rm_deletes_data_images`).
3. **`"auto"` on a host without KVM, or with a stale image**: an answer comes from the process and every surface says weaker; nothing says "calculator box" (Task 3: `auto_without_kvm_is_labelled`, `stale_image_falls_back_labelled`).
4. **`"box"` with an unsigned image on a locked host**: refused before any boot, record `blind_calc_box {action: refused}` with the fixed reason (Task 2: `locked_unsigned_refused`).
5. **A guest that never answers** (hangs after `JOB`): `time_cap` on the daemon timer, the box is stopped after the failed ping, and the next run starts a new one (Task 2: `hung_guest_restarts`).

---

### Task 1: the `[blind.calc]` policy (size S)

Waits for: plan 49 T5 and plan 51 T1 merged (same file, `crates/policy/src/blind.rs`). Stage 2's own edits of that file run in this order: plan 53 T1 → plan 55 T1 → plan 54 T2, each rebased on the one before.

**Files:**
- Modify: `crates/policy/src/blind.rs` (`BlindCfg.calc: Option<CalcCfg>`, `#[serde(default, skip_serializing_if = "Option::is_none")]`; `CalcCfg` with the Fixed values fields, each optional with the defaults as `pub const`; validation in the existing `validate`)
- Test: the policy crate's blind tests

**Interfaces:**
- Produces:
```rust
#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CalcCfg {
    #[serde(default, skip_serializing_if = "Option::is_none")] pub mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub image: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")] pub image_keys: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub vcpus: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub mem_mib: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub idle_minutes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub max_boxes: Option<u32>,
}
pub enum CalcMode { Auto, Box, Process }
impl CalcCfg { pub fn mode(&self) -> CalcMode; pub fn vcpus(&self) -> u32; pub fn mem_mib(&self) -> u32;
               pub fn idle(&self) -> Duration; pub fn max_boxes(&self) -> u32; pub fn keys(&self) -> Vec<[u8; 32]> }
```

- [ ] **Step 1: Write the failing tests:** `calc_defaults` (absent → `Auto`, 2, 2048, 15 min, 4); `calc_ranges` (`vcpus = 3`, `mem_mib = 512` or `4097`, `idle_minutes = 0`, `max_boxes = 17`, `mode = "fast"`, an `image` that is not `base-<64 hex>`, a key that is not 64 hex → each `Invalid` naming the key, never the value); `calc_absent_keeps_policy_hash` (a policy without `[blind.calc]` hashes as before).
- [ ] **Step 2: Run** `cargo test -p saiife-policy blind` → FAIL. **Step 3: Implement** the struct, the accessors with the Fixed values defaults, and the range checks in `BlindCfg`'s existing validation (errors name the key). **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** `feat(policy): [blind.calc] for the Data Shield calculator box (plan 53 T1)`.

### Task 2: the calc box manager (size L)

Needs: plan 52 (all), Task 1.

**Files:**
- Create: `crates/daemon/src/blind/calcbox.rs` (`#[cfg(all(target_os = "linux", feature = "calc-box"))] pub mod calcbox;` in `crates/daemon/src/blind/mod.rs`, and `Blind.calcboxes: calcbox::CalcBoxes` beside `touches`; a stub with the same API that answers `NOT_BUILT_TEXT` otherwise)
- Modify: `crates/daemon/Cargo.toml` and `crates/cli/Cargo.toml` (feature `calc-box`), `crates/daemon/src/lib.rs` (`box_vmm` under `any(feature = "boxes", feature = "calc-box")`), `crates/daemon/src/box_ops.rs` (`image_paths` and the `box.image.*` ops under the same `any(...)`, so a `calc-box`-only build can import and list shield images while every agent box op still answers "boxes are not enabled in this build"), `crates/daemon/src/start.rs` (sweep leftover calc dirs at start; `stop_all` at shutdown, beside the forwarder's), `crates/boxhost/src/bin/fake_ch.rs` (with `FAKE_CH_CALC_GUEST=<exe>`: binds the `--vsock` socket, answers `CONNECT 1100\n` with `OK 1\n` and runs `<exe> __calc-guest --stdio --data <the readonly --disk path>` on that connection; any other port is refused)
- Test: `crates/daemon/tests/blind_calcbox.rs` (Create), helpers in `crates/daemon/tests/common/`

**Interfaces:**
- Consumes: plan 52's `VmSpec.data`/`DataDisk`, `data_image::{build, Imager}`, `vsock::connect`, `boxproto::calc::{CALC_PORT, Pong, PROTO_CALC}`, `image::sign::verify`, `Layout::calc_personal(state_dir, data_home)` (two arguments; the personal calc dir is `<state>/calc-run`) and `Layout::calc_locked`, `UnitLauncher::calc`; plan 47's `HeldSnapshot`; Task 1's `CalcCfg`.
- Produces:
```rust
pub struct CalcBoxes { /* Mutex<BTreeMap<(String, String), Arc<CalcBox>>>, the ChVmm, the reaper handle */ }
pub struct BoxRun { pub answer: CalcAnswer, pub image: String, pub signed: bool }
pub enum BoxError { Unavailable(&'static str /* fixed text */), Stale, TimeCap }
impl CalcBoxes {
    pub async fn run(&self, ctx: &Ctx, dataset: &DatasetName, held: &HeldSnapshot, job: CalcJob) -> Result<BoxRun, BoxError>;
    pub fn usable(&self, ctx: &Ctx) -> Result<(String /* image id */, bool /* signed */), &'static str>;
    pub async fn forget(&self, ctx: &Ctx, dataset: &DatasetName);   // stop, wait, remove dirs
    pub async fn stop_all(&self);
    pub fn status(&self) -> Vec<BoxStatus>;                         // dataset, state, image, signed, idle_s, data_bytes
}
```

Steps 1–4 run twice: first the lifecycle tests (`first_run_boots_and_answers` to `idle_box_stops`, `max_boxes_respected`, `stop_deletes_box_dir`, `leftover_dirs_swept_at_start`), then the verification tests (signatures, stale image, hung guest, data disk, build features, records); commit after each round.

- [ ] **Step 1: Write the failing tests** (`blind_calcbox.rs`, personal mode, `saiife-fake-ch` with `FAKE_CH_CALC_GUEST` = the built `saiife`, `SAIIFE_TEST_CALCBOX_RAW_DATA=1`, a fixture dataset from `tests/common/blind.rs`, a test image manifest with `shield-calc` signed by seed `[7u8; 32]`):
  - `first_run_boots_and_answers` (a count job → the same `CalcAnswer` as stage 1's process on the same fixture; one `blind_calc_box {action: start}`; `box ls` empty).
  - `second_run_reuses_box` (no second start record).
  - `refresh_mid_ask_keeps_old_box` (hold build A, refresh to B, run on A → box keyed by A's sha; run on B → a second box).
  - `superseded_box_stops_when_released` (drop A's holders → A's box stops within one reaper tick, `stop` record).
  - `idle_box_stops` (`idle_minutes` seam of 1 s in debug builds via `SAIIFE_TEST_CALCBOX_IDLE_MS`).
  - `locked_unsigned_refused` (locked layout under a temp root, image unsigned → `Unavailable(UNSIGNED_LOCKED_TEXT)` before any VMM start, `refused` record).
  - `unknown_key_refused_locked`, `unsigned_runs_personal_labelled` (`signed == false`).
  - `stale_image_refused` (the fake guest answers a `Pong` with `calc_job_version + 1` via a debug env knob → `Stale`, box stopped).
  - `hung_guest_restarts` (fake guest knob: never answer `JOB` → `TimeCap` after wall + 7 s; next run boots a new VMM).
  - `max_boxes_respected` (`max_boxes = 1`, two datasets → the second waits, then `Unavailable` after the 30 s seam `SAIIFE_TEST_CALCBOX_WAIT_MS`).
  - `data_disk_checked_each_boot` (rewrite `data.img` between stop and a new boot of the same key → rebuilt from the held file, never booted with the changed one).
  - `leftover_dirs_swept_at_start`.
  - `stop_deletes_box_dir` (idle, superseded and failed-ping stops each leave no `data.img`, overlay or logs).
  - `calc_box_only_build_imports_images` (built with `calc-box` and without `boxes`: `box image import` of a shield image works; `box ls`/`box spawn` answer "not enabled").
  - `status_reason_has_no_ch_log` (a boot that fails with a `ch.log` holding a marker string → the marker is in no record, refusal or status).
  - `records_hold_no_paths_or_values` (every `blind_calc_box` record: no dataset-dir path, no fixture name).
- [ ] **Step 2: Run** `cargo test -p saiife-daemon --features calc-box --test blind_calcbox` → FAIL.
- [ ] **Step 3: Implement.** Box ids `c<n>` from a daemon counter persisted under `<state>/blind/calc-ids` (never reused within a state dir). `ChVmm` built once, lazily, like `box_vmm::real_vmm` (personal `ChildLauncher::helper_calc`, locked `UnitLauncher::calc`; `__box-vmm` without `--calc` refuses `spec.data == true`, and `--calc` requires a `c<digits>` id and data), with no `VmHooks`. Blocking box-layer calls run in `spawn_blocking`. The job's `snapshot` is set to `GUEST_SNAPSHOT` and `snapshot_sha256` to the held sha; `params[*].display` cleared, as `calc::run` does.
- [ ] **Step 4: Run** → PASS; `cargo test -p saiife-daemon --test blind_calc` unchanged.
- [ ] **Step 5: Commit** `feat(daemon): calculator boxes per live snapshot, verified image and data disk, idle and superseded stops (plan 53 T2)`.

### Task 3: the dispatch, the labels and the records (size M)

Waits for: plan 49 T8, T9 and T10 merged (they change the ask flow around `ask_run.rs`, `ask.rs` and `audit.rs`).

**Files:**
- Modify: `crates/daemon/src/blind/calc.rs` (`run` picks by R53-1 and returns `Ran { answer, calculator: Calculator }`), `crates/daemon/src/blind/ask_run.rs` (the run record and the footer take the label from `Calculator`; the ask keeps its first choice in its state for later runs), `crates/daemon/src/blind/audit.rs` (`Run.calculator` stays `&'static str`, gains `image: Option<String>`; new `CalcBox` variant, R53-8), `crates/daemon/src/blind/ask.rs` only if the ask state needs the kept choice (one field; else in `ask_run.rs`)
- Test: `crates/daemon/tests/blind_calc.rs`, `crates/daemon/tests/blind_ask.rs`, `crates/daemon/tests/blind_audit.rs`

**Interfaces:**
- Consumes: Task 2's `CalcBoxes::run`, `usable`.
- Produces:
```rust
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Calculator { Box { image: String, signed: bool }, Process }
impl Calculator { pub fn label(&self) -> &'static str }   // BOX_LABEL | BOX_UNSIGNED_LABEL | CALC_LABEL
pub struct Ran { pub answer: CalcAnswer, pub calculator: Calculator }
pub async fn run(ctx: &Ctx, dataset: &DatasetName, snap: &impl AsRef<HeldSnapshot>, job: CalcJob, kept: Option<&Calculator>) -> Result<Ran, String>;
pub const CLASS_BOX_UNAVAILABLE: &str = "box_unavailable";
```

- [ ] **Step 1: Write the failing tests:** `box_mode_answers_from_box` (footer and `blind_run.calculator == "calculator box"`, `image` set, no "weaker" anywhere in the answer); `auto_without_kvm_is_labelled` (`SAIIFE_TEST_CALCBOX_NO_KVM=1` → process; footer and record say `CALC_LABEL`); `stale_image_falls_back_labelled` (`auto`); `box_mode_refuses_without_box` (`"box"`, no image → step `Refused { code: "box_unavailable" }`, nothing ran, the planner never sees the class); `process_mode_unchanged` (all stage-1 `blind_calc` tests pass with `mode = "process"`); `choice_kept_within_ask` (a box failure on the second run of one ask in `auto` → refused with `box_unavailable`, not a silent switch to the process); `not_built_refuses_box_mode` (built without `calc-box`: `"box"` refuses with `NOT_BUILT_TEXT`, `"auto"` uses the process).
- [ ] **Step 2: Run** `cargo test -p saiife-daemon --features calc-box --test blind_calc --test blind_ask --test blind_audit` → FAIL.
- [ ] **Step 3: Implement**: `run` reads the ask's kept `Calculator` (R53-1: decided at the first run, stored in the ask state), else decides from `CalcCfg::mode()` and `CalcBoxes::usable()`; `CLASS_BOX_UNAVAILABLE` is a run-time class that `ask_run.rs` maps to a refused step and never to a planner retry.
- [ ] **Step 4: Run** → PASS, and the same without `--features calc-box`.
- [ ] **Step 5: Commit** `feat(daemon): methods run in the calculator box; every answer names its calculator (plan 53 T3)`.

### Task 4: `data rm` and refresh reach the boxes (size S)

Waits for: plan 51 T1 merged (`crates/daemon/src/blind/data.rs`).

**Files:**
- Modify: `crates/daemon/src/blind/data.rs` (`rm_as`: `ctx.blind.calcboxes.forget(ctx, &name).await` after the keys are shredded and before it answers; refresh: after the swap, start a box for the new snapshot when the dataset had a running box, so the first ask after a refresh does not wait the boot)
- Test: `crates/daemon/tests/blind_calcbox.rs`

- [ ] **Step 1: Write the failing tests:** `rm_deletes_data_images` (a running box; `data rm` with the touch → the calc dir is gone and the VMM exited before the op answers); `refresh_prewarms` (a running box on A; refresh to B → a box for B is starting when the refresh answers; A's stops once released); `refresh_without_box_starts_none`.
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement**: `forget` is awaited inside `rm_as` after the shred and before the answer; the refresh prewarm is a `tokio::spawn` of `CalcBoxes::run`'s start path for the new held snapshot, never awaited by the refresh. **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** `feat(daemon): data rm removes the calculator's data images; refresh prewarms the box (plan 53 T4)`.

### Task 5: status, docs, smoke and CI (size M)

Waits for: plan 49 T9 merged (`crates/daemon/src/blind/ops.rs`).

**Files:**
- Modify: `crates/daemon/src/blind/ops.rs` (`status`: the calculator line becomes `{"mode", "label", "image", "signed", "boxes": [BoxStatus]}`; `landlock` and `gap` stay for the process), `crates/cli/src/blind_cmd/admin.rs` (prints it: `calculator: box (image shield-ab12…, signed by 1f2e…) · 1 running, 2.1 GB of data images` or the weaker line with its reason)
- Modify: `docs/data-shield.md` ("Calculator box": what it is, `[blind.calc]`, image build/import/sign, the disk cost, the labels, the fallback rules), `docs/superpowers/specs/2026-11-17-saiife-data-shield-design.md` §2.3.3 (stage 2: point at `[blind.calc] mode` and R53-1; this edit waits for plans 50 T6 and 51 T6, which edit the same section)
- Create: `scripts/blind-smoke.d/35-calcbox.sh` (owner-run: needs KVM, a built and imported shield image; runs a count question with `mode = "box"`, checks the footer, refreshes during an ask, `data rm`, checks the calc dir is empty)
- Modify: `.github/workflows/ci.yml` (the Linux job builds `saiife-fake-ch` and runs `cargo test -p saiife-daemon --features calc-box --test blind_calcbox`)
- Test: `crates/daemon/tests/blind_status.rs`, `crates/cli/tests/blind_cli.rs`

- [ ] **Step 1: Write the failing tests:** `status_box_line` (a running box → the JSON above, no path); `status_weaker_line_names_reason` (`auto` without KVM → label `CALC_LABEL` and `reason: "no /dev/kvm"`); `cli_status_prints_box_line`.
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement** the status JSON from `CalcBoxes::status()` and the weaker reason from `usable()`'s fixed text; the CLI line as shown; `bash -n scripts/blind-smoke.d/35-calcbox.sh`. **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** `feat(blind): the calculator box in status, docs and the owner smoke (plan 53 T5)`.

## Order and dependencies

```
plan 52 ──► T1 (after plan 51 T1) ──► T2 ──┬─► T3 (after plan 49 T9 + T10)
                                           ├─► T4 (after plan 51 T1)
                                           └─► T5 (after plan 49 T9)
```
T3, T4 and T5 touch different files and can run in parallel once their waits are met. T2's only edit to a shared file is one field and one `mod` line in `blind/mod.rs` and two lines in `start.rs`; plans 53 T2, 54 T2 and 55 T2 each add one line there and merge in that order.

## Owner decisions (see the stage 2 summary in plan 54 for the full list)

- **D53-1 Release builds.** The Linux release has no VMM driver today (the `boxes` feature is off). Recommendation: a separate `calc-box` feature, on in the Linux release, so the calculator box ships without turning on agent boxes.
- **D53-2 The default mode.** Recommendation: `"auto"` (the box when it can run, the labelled process otherwise), and `saiife blind init` on a locked host suggests `"box"` once an image is imported.
- **D53-3 The data image copy.** Each live snapshot is copied once more into an ext4 image (and twice for a moment during a refresh). Recommendation: accept it; virtio-fs would avoid the copy but adds a `virtiofsd` process with its own attack surface.
- **D53-4 Box size and idle time.** Recommendation: 2 vCPU, 2 GiB, stop after 15 idle minutes, at most 4 boxes.

## Errata (security review M2, 2026-12-03)

Coordinator ruling after security review M2 (plan 52 commits 50b93933 and 26f4e708: the image store verifies a `shield-calc` image against pinned keys on every resolve, and a locked calculator VM refuses a `data.img` that is not the daemon's own or is group- or world-writable). Fail closed in every mode. These points supersede R53-5's personal-mode clause ("an unsigned or unknown-key image runs, and the label says `calculator box (unsigned image)`"), the `BOX_UNSIGNED_LABEL` row of the fixed values, `UNSIGNED_LOCKED_TEXT`, and the test `unsigned_runs_personal_labelled`.

1. **Signed images only, in every mode.** Personal mode no longer runs an unsigned or unknown-key calculator image. `"box"` refuses it with `saiife_boxhost::vmm::UNTRUSTED_CALC_IMAGE` (`"the calculator image is not signed by a trusted key"`) and a `blind_calc_box {action: "refused"}` record, before any id, dir or VMM is taken; `"auto"` treats it as no usable image and answers from the labelled process. `BOX_UNSIGNED_LABEL` and `UNSIGNED_LOCKED_TEXT` are removed. A box can only be signed, so the `signed` flag is gone: `Calculator::Box { image }`; `BoxRun.key`, `BoxStatus.key` and `CalcBoxes::usable() -> (image, key)` carry the id of the verifying key (`ResolvedImage.calc_key`), which Task 5's status prints ("signed by 1f2e…"; its JSON field is `key`, not `signed`). Tests: `personal_unsigned_refused`, `personal_unknown_key_refused`, `no_image_keys_refuses_signed`, `locked_unsigned_refused`, `unknown_key_refused_locked` (blind_calcbox), `box_mode_refuses_untrusted_image_personal`, `auto_untrusted_image_is_labelled_personal` (blind_ask).
2. **Keys from `[blind.calc] image_keys`.** The calculator box's image store is opened with `Store::with_calc_keys(CalcCfg::keys())`; the store's resolver checks the signature at every `create` and `boot`. The daemon never sets `ResolvedImage.calc_key` itself. `CalcBoxes::usable` keeps a pure pre-check with `image::sign::verify` and the same keys and text, so a refusal comes before any id or dir; the box layer is rebuilt when `image_keys` change (test `image_keys_change_takes_effect`).
3. **`data.img`.** It is built in the box runtime dir, which is 3770 in locked mode (sticky: the VMM group cannot rename or unlink it), and is never chmod-ed or chown-ed by the daemon (`data_image::build` leaves it the daemon's, 0640). A `data.img` not owned by the daemon or group/world-writable is refused by the box layer at `create` and `boot`; the daemon maps every such failure to a fixed text (`BOX_UNAVAILABLE_TEXT`, or `UNTRUSTED_CALC_IMAGE` for an untrusted image), never a `ch.log` tail.

R53-8's `blind_run.calculator` values become `"calculator box"` or plan 47's `CALC_LABEL`.
