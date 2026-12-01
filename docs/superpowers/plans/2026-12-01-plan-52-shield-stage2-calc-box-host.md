# Plan 52: Data Shield stage 2, the calculator box (VM layer, guest, image): Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give the box layer what a Data Shield calculator box needs (spec §5.4): a read-only data disk checked by sha256, no host listeners, a guest program that runs one checked method per connection with the stage-1 calculator, a separate signed `shield` image, and the locked-mode unit that runs its VMM. Plan 53 then makes the daemon start these boxes and route `calc::run` into them.

**Architecture:** The calculator box is a normal Cloud Hypervisor VM driven by the existing `ChVmm` (`crates/boxhost/src/vmm.rs`), with three differences, all keyed on one new `VmSpec.data` field: a third disk `data.img` attached `readonly=on`, an image that must carry the `shield-calc` capability (and has no agent, so agent boxes already refuse it through `ResolvedImage.agents`), and no host-side vsock listeners (the daemon only dials the guest). The data disk is an ext4 image built by `mke2fs -d` from a one-file staging dir that copies the held snapshot. In the guest, socat bridges vsock port 1100 to a Unix socket where `saiife __calc-guest` serves `PING` and `JOB` connections; each job runs in a fresh `saiife __blind-calc` child (plan 45, unchanged: it still confines itself with Landlock and seccomp inside the guest). The image is baked by a separate, much smaller script and recipe, and its manifest is signed with ed25519.

**Tech Stack:** Rust 2021. No new crates: `ed25519-dalek 2.2` (already in `crates/audit`), `ring` (sha256), `serde_json`. Guest: Ubuntu cloud image, `socat`, systemd. Host tools through `saiife_boxhost::tools::Tools` (`mke2fs`, `qemu-img`, `cloud-hypervisor`).

**Spec:** `docs/superpowers/specs/2026-11-17-saiife-data-shield-design.md` §2.3.3 ("Stage 2: a dedicated calculator box"), §5.4 (box-layer additions), §6.2, §8 (stage 2 row), §9 constraints (fakes, owner smoke). v3 boxes: `docs/superpowers/specs/2026-11-10-saiife-v3-design.md` §7.1–§7.4. Plans 35–38 (VMM, image, disks, guest channel) and plan 45 (`crates/cli/src/blind_calc.rs`, `crates/shield/src/calc_proto.rs`).

**Base and branches:** off `main` (5f32311f, stage 1). No file here is touched by plans 49, 50 or 51 (they live in `crates/shield`, `crates/daemon/src/blind`, `crates/policy/src/blind.rs` and `crates/cli/src/blind_cmd*`), so plan 52 can run in parallel with them. Integration branch `shield-p52`; task worktrees `.worktrees/p52-tN`, branches `shield-p52-tN` off `shield-p52`.

## Stage 2 at a glance (plans 52–55)

Spec §8, stage 2: "calculator box and the box-layer additions (§5.4), signed shield image (owner release step), Workspace Ask screen (§5.3) …, touches and the preview in the Workspace, shared approved methods and policy across uids".

| Plan | What | Waits for |
|---|---|---|
| 52 (this) | box layer: data disk, guest calculator server, shield image, signatures, `saiife-calc@` unit | nothing (parallel with plans 49–51) |
| 53 | daemon: calc boxes per live snapshot, dispatch, labels, records, `data rm`, status | 52; plan 49 T5 and plan 51 T1 (T1), plan 49 T8–T10 (T3, T5) |
| 54 | Workspace Ask: actions, polled jobs, passkey touches, the screen | plan 49 T5, T9, T10; plan 51 T1; plan 53 T1 and plan 55 T1 (policy file order) |
| 55 | remote Postgres over verified TLS (the stage-1 ruling "TLS comes in stage 2") | plan 49 T5, plan 51 T1, plan 53 T1 |

- **Shared approved methods and policy across uids** are already stage 1's: one `methods.json` and one policy entry per dataset, used by every listed user. Stage 2 adds no store; plan 54 Task 2 proves the sharing from the Workspace (`approved_method_shared_across_uids`).
- **Not in stage 2** (other stages or later): judgment mode, `blind:release`, k-guard (stage 4); the composer (stage 3); native macOS and Windows calculators (stage 6); the touch-gated identifier reveal (plan 49 T10; plan 54 only carries it to the Workspace); a laptop CLI over mTLS and live Postgres from the calculator (spec §8 "Later").
- The owner decisions of all four plans are listed once, at the end of plan 54.

## Plan rulings (each with its safety argument)

- **R52-1 One field turns a VM into a calculator box.** `VmSpec.data: Option<DataDisk>`. `Some` means: the image must carry `shield-calc` (else refused with `NOT_SHIELD_IMAGE`), the repo handover must be `Nothing`, `data.img` is attached `image_type=raw,readonly=on`, and the boot hooks bind no listener. `None` is today's agent box, and an agent box on a `shield-calc` image is refused (`SHIELD_IMAGE_FOR_AGENT`), on top of the existing missing-agent refusal. *Safety:* the calculator never gets the gateway, egress, model or PTY routes, and a coding agent can never boot on the calculator's image.
- **R52-2 The data disk is checked on every boot.** `ChVmm::boot` hashes `data.img` (sha256, read through an `O_NOFOLLOW` fd, plain file only) and refuses the boot when it differs from `DataDisk.sha256`. The spec is rebuilt from the daemon's record each boot, never read back from `vm.json` (as today). *Safety:* a VMM-writable runtime dir cannot swap the data the calculator reads; the calculator also re-hashes the snapshot file itself per job (plan 45), so a wrong disk is refused twice.
- **R52-3 The data image holds one file.** `/snapshot.sqlite`, 0444, in an ext4 image with no journal, made from a fresh `O_EXCL` 0700 staging dir holding only a **copy** of the held snapshot, read through `HeldSnapshot::file()` with `copy_file_range` (never a hard link: a link would share the live snapshot's inode, so a `chmod` would change it, and a link fails across filesystems). The staging dir is never the dataset dir, which holds keys and the index. The guest mounts it `ro,nodev,nosuid,noexec` at `/data`. *Safety:* nothing but the real-data snapshot the calculator already reads in stage 1 enters the box, and the live snapshot is never touched.
- **R52-4 The guest protocol is host-initiated only.** Port `CALC_PORT = 1100`, host to guest. A connection starts with one ASCII line, `PING\n` or `JOB\n`. `PING` → one calc_proto frame `{"proto":"saiife-calc/1","calc_job_version":<n>,"saiife":"<version>","snapshot":true|false,"landlock":true|false}`. `JOB` → one `CalcJob` frame in (at most `MAX_JOB_BYTES`), one `CalcAnswer` frame out, then the guest closes. Anything else closes the connection with nothing written. The guest refuses a job whose `snapshot` is not `GUEST_SNAPSHOT` with a `runtime_error` answer and runs nothing.
- **R52-5 One job per child, in the guest too.** Each job is a fresh `/usr/local/bin/saiife __blind-calc` child (empty env, cwd `/`, as the daemon starts it in stage 1), run as the unprivileged guest user `calc`. The guest kills the child when the host hangs up or when `caps.wall_ms + 5000` ms pass, and answers `time_cap` for the latter. At most `MAX_GUEST_JOBS = 4` children at once; a fifth connection waits for a slot, bounded by the job's own wall cap. A calculator that cannot confine itself in the guest still answers `sandbox_unavailable` (fail closed).
- **R52-6 The shield image is small and separate.** No docker, no Claude Code, no toolchains, no ssh server, no network configuration (the VM has no NIC at all), root locked, no getty on the console. Its manifest carries `capabilities: ["shield-calc"]`, `claude: {version: "none", sha256: "none"}`, `agents` empty. The guest kernel must enforce Landlock (the in-guest calculator refuses to run without it, plan 45): the image boots its kernel directly with `lsm=landlock,lockdown,yama,integrity,apparmor` on the command line, and the owner smoke checks `/sys/kernel/security/lsm` in the guest through a `PING`-time flag (`Pong.snapshot` is joined by `landlock: bool`; a box without it is "not usable", plan 53). Building, signing and hosting it is an owner release step (spec §5.4); builders write the recipe and test it with fakes.
- **R52-7 Signed manifests.** A detached ed25519 signature over the canonical JSON of the manifest with `signature: null` (keys sorted, no whitespace: `serde_json::to_vec` of a `BTreeMap`-ordered value), stored as `signature: "ed25519:<key id 16 hex>:<base64 sig>"`. Key id = first 8 bytes of sha256(public key), hex. Verification is a pure function; which keys are trusted is policy (plan 53). *Safety:* a locked server boots the calculator only from an image a release key signed.
- **R52-8 Locked mode runs the calculator VMM in its own unit template and as its own user.** `saiife-calc@c<digits>.service`, user and group `saiife-calc` (a new system user; never `saiife-box`, so an escaped agent VMM shares no uid with a calculator VMM), `ProtectProc=invisible`, an empty read-only tmpfs over `/var/lib/saiife-box` with only its own calc dir bound writable and the images read-only, `MemoryMax=`, `MemorySwapMax=0`, `CPUQuota=`; state under `/var/lib/saiife-box/calc/` (root:saiife-calc 0750; each box dir saiife:saiife-calc 2770; `data.img` saiife:saiife-calc 0640, written by the daemon, read by the VMM). The images dir gains group read for `saiife-calc` through a supplementary group on the unit (`SupplementaryGroups=saiife-box kvm`). The polkit rule lets the daemon start and stop exactly `saiife-calc@c<digits>.service`. *Safety:* an agent box's VMM can neither see a calculator's data disk in its mount namespace nor reach it through `/proc` under a shared uid.

## Global Constraints

- Tokio-free: `saiife-boxes`, `saiife-boxhost`, `saiife-boxproto`, `saiife-guest` stay tokio-free (`ci.yml:220` gate).
- No new dependency. `ed25519-dalek` is added to `saiife-boxhost` with the exact version and features `crates/audit/Cargo.toml:21` uses.
- `cargo tree -e normal -p saiife | grep -c tract` stays 0.
- Tests run offline with fakes (`saiife-fake-ch`, `SAIIFE_TOOL_*` seams). A real bake, a real KVM boot and real `mke2fs` images inside a VM are owner smoke only (`scripts/blind-smoke.d/35-calcbox.sh`, plan 53 Task 5). Unit tests that run the host's `mke2fs`/`debugfs` skip with a printed note when the tool is absent.
- Fixtures are synthetic (Danish names with æ, ø, å). No real data, no token-shaped strings.
- Linux only for everything that boots; every new module compiles on macOS and Windows (`bash scripts/check-windows.sh`), with the Linux-only parts behind `cfg(target_os = "linux")` as `blind_calc.rs` does.
- **Every task** (worktree `.worktrees/p52-tN`):
  ```bash
  export TMPDIR="$(mktemp -d -p /home/jonas/projects/personal/saiife p52-tN-XXXXXX)"
  export SAIIFE_TEST_TMP="$TMPDIR" CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0
  cargo test -p <crates touched> -j 4 -- --test-threads=4
  cargo fmt --all && cargo clippy --workspace --all-targets -j 4 -- -D warnings
  cargo clippy -p saiife-daemon --features boxes,fake-vmm --all-targets -j 4 -- -D warnings
  bash scripts/check-windows.sh -p <crates touched>
  ```
  Remove `$TMPDIR` by its literal path. Stage explicit paths. Commit trailer `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. No push, no merge.

### Fixed values

| Name | Value |
|---|---|
| capability | `SHIELD_CALC = "shield-calc"` (`crates/boxhost/src/image.rs`) |
| data disk file | `DATA_DISK = "data.img"` (`crates/boxhost/src/paths.rs`) |
| guest port / socket | `CALC_PORT = 1100`; `GUEST_CALC_SOCK = "/run/saiife-calc/calc.sock"` |
| guest data | `GUEST_DATA_DIR = "/data"`, `GUEST_SNAPSHOT = "/data/snapshot.sqlite"`, ext4 label `shield-data` |
| protocol | `PROTO_CALC = "saiife-calc/1"`; request lines `PING\n`, `JOB\n` (at most 8 bytes read before the newline) |
| guest limits | `MAX_GUEST_JOBS = 4`; wall slack 5 000 ms |
| image size | `ceil((snapshot_bytes * 11 / 10 + 64 MiB) / 4 KiB)` blocks of 4 KiB |
| calc box id | `c<1..9 digits>`; unit `saiife-calc@<id>.service`; user/group `saiife-calc`; locked dir `/var/lib/saiife-box/calc` (root:saiife-calc 0750) |
| image id | shield images keep the store's `base-<64 hex>` id form (`image_id`, `parse_image_id` unchanged); they are told apart by the `shield-calc` capability only |
| refusal texts | `NOT_SHIELD_IMAGE = "this image is not a Data Shield calculator image (it lacks shield-calc)"`; `SHIELD_IMAGE_FOR_AGENT = "a Data Shield calculator image cannot run a coding agent"`; `DATA_DISK_CHANGED = "the calculator's data disk is not the one this box was made with"` |

## Review Focus

1. **A data image whose staging dir is not empty or is a symlink** (a planted name in the calc box dir). Expected: the build makes a fresh `O_EXCL` 0700 dir, links exactly one file, and refuses anything else it finds (Task 2: `stage_dir_holds_one_file`, `stage_refuses_planted_link`).
2. **`data.img` swapped between create and boot.** Expected: `DATA_DISK_CHANGED`, no VMM started (Task 1: `boot_refuses_changed_data_disk`).
3. **A job naming another path** (`/etc/shadow`, `/data/../x`, a relative path). Expected: `runtime_error`, no child started (Task 3: `guest_refuses_other_snapshot_paths`).
4. **The host hangs up mid-job, or the job outlives its cap.** Expected: the child is killed, no zombie, the slot is free again (Task 3: `hangup_kills_child`, `wall_cap_answers_time_cap`).
5. **An image signed by an unknown key, or a manifest changed after signing** (one field, or `capabilities` reordered). Expected: refused with the key id named (Task 5: `tampered_manifest_refused`, `unknown_key_refused`).

---

### Task 1: the calculator VM in the box layer (size M)

**Files:**
- Modify: `crates/boxes/src/vmm.rs` (`VmSpec.data`, `DataDisk`), `crates/boxes/src/manager.rs` (every `VmSpec { … }` gets `data: None`), `crates/boxes/src/vmm/fake.rs` (records `data`)
- Modify: `crates/boxhost/src/paths.rs` (`DATA_DISK`, `BoxPaths::data_disk()`), `crates/boxhost/src/image.rs` (`SHIELD_CALC`, `Manifest::is_shield_calc()`; `MANIFEST_CAPABILITIES` becomes `[CLAUDE_MANAGED_SETTINGS, SHIELD_CALC]`; `Manifest::parse` accepts `claude: {version: "none", sha256: "none"}` only when the capabilities hold `SHIELD_CALC`, and refuses `SHIELD_CALC` together with `CLAUDE_MANAGED_SETTINGS` or any agent; the agent images' parse is unchanged), `crates/boxhost/src/vmm.rs` (`ResolvedImage.shield_calc`, R52-1/R52-2 in `create` and `boot_inner`; `VmHooks::before_boot` is not called for a data VM), `crates/boxhost/src/launch.rs` (`LaunchSpec.data: bool` with `#[serde(default)]`, `check_spec` allows only `paths.data_disk()`, `argv` adds the read-only disk), `crates/boxhost/src/bin/fake_ch.rs` (accepts the third `--disk` value)
- Test: `crates/boxhost/src/launch.rs` (unit tests), `crates/boxhost/tests/vmm.rs` (or the existing ChVmm test file), `crates/boxes/tests/manager.rs`

**Interfaces:**
- Produces:
```rust
// crates/boxes/src/vmm.rs
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataDisk { pub path: PathBuf, pub sha256: String /* 64 lowercase hex */ }
// VmSpec gains: pub data: Option<DataDisk>,
// crates/boxhost/src/paths.rs
pub const DATA_DISK: &str = "data.img";
impl BoxPaths { pub fn data_disk(&self) -> PathBuf }
// crates/boxhost/src/image.rs
pub const SHIELD_CALC: &str = "shield-calc";
impl Manifest { pub fn is_shield_calc(&self) -> bool }
// crates/boxhost/src/vmm.rs
pub const NOT_SHIELD_IMAGE: &str; pub const SHIELD_IMAGE_FOR_AGENT: &str; pub const DATA_DISK_CHANGED: &str;
// ResolvedImage gains: pub shield_calc: bool,
```

- [ ] **Step 1: Write the failing tests:** `argv_attaches_data_read_only` (a spec with `data: true` → argv holds `path=<dir>/data.img,image_type=raw,readonly=on` once, after the root disk, and no repo disk); `old_vm_json_parses` (a `vm.json` without `data` reads as `data: false`); `check_spec_refuses_foreign_data_path` (a hand-edited spec cannot name another path: the field is a bool, the path is always `paths.data_disk()`); `create_refuses_agent_image_for_data_vm` (`VmSpec.data = Some`, image without `shield-calc` → `VmmError::Failed(NOT_SHIELD_IMAGE)`); `create_refuses_shield_image_for_agent` (`data: None`, `shield-calc` image → `SHIELD_IMAGE_FOR_AGENT`); `boot_refuses_changed_data_disk` (create with sha A, rewrite `data.img`, boot → `DATA_DISK_CHANGED`, fake-ch never started); `boot_refuses_data_disk_symlink`; `data_vm_skips_agent_check` (a `shield-calc` image with no agents and `data: Some` → created); `data_vm_binds_no_listener` (a recording `VmHooks` sees no `before_boot` for a data VM, and `vsock.sock_<port>` is never created); `manager_specs_have_no_data` (the box manager's `VmSpec`s all have `data: None`); `shield_manifest_parses` (`capabilities: ["shield-calc"]`, claude `none`/`none` → ok; `none` without the capability, and `shield-calc` with `claude_managed_settings` → refused; a stored agent manifest parses byte-for-byte as before).
- [ ] **Step 2: Run** `cargo test -p saiife-boxhost -p saiife-boxes --features saiife-boxhost/fake,saiife-boxes/fake` → FAIL (`data` not a field).
- [ ] **Step 3: Implement.** `ResolvedImage.shield_calc` comes from the manifest's capabilities in the store's resolver. Add `pins::sha256_fd(&File)`; the data disk is hashed through an `O_NOFOLLOW` open (refuse non-regular). Hash it in `create` (where the daemon's spec names the expected sha) and record `(dev, ino, size, mtime)` in the handle; `boot` compares those and refuses on any difference, so `boot` keeps the `Vmm` trait's "about a second" contract. Plan 53 deletes the box dir on every stop, so every start is a fresh `create`: the full sha256 check runs on every box start (spec §5.4). The order is: plan 53 makes the runtime dir and `data.img` (Task 2), then calls `create`, whose runtime-dir step must accept an existing dir holding only `data.img`. For a data VM the `VmSpec.agent` value is ignored: `create` skips the missing-agent check (`vmm.rs:921-927`) when `data.is_some()` and applies R52-1's capability check instead. The handle data kept in the daemon-only record gains `"data_sha256"` so `boot` rebuilds the check from the record.
- [ ] **Step 4: Run** the same command → PASS; plus `cargo test -p saiife-daemon --features boxes,fake-vmm --test boxes` (agent boxes unchanged).
- [ ] **Step 5: Commit** `feat(boxhost): a calculator VM: a read-only data disk checked every boot, a shield-calc image, no listeners (plan 52 T1)`.

### Task 2: the data image (size M)

**Files:**
- Create: `crates/boxhost/src/data_image.rs` (`pub mod data_image;` in `lib.rs`)
- Test: same file (unit tests), `crates/boxhost/tests/data_image.rs`

**Interfaces:**
- Consumes: `Tools`/`Tool::Mke2fs` (`crates/boxhost/src/tools.rs`); a new `pins::sha256_fd(f: &std::fs::File) -> io::Result<String>` (Task 1 adds it beside the path-based `sha256_file`).
- Produces:
```rust
pub enum Imager { Mke2fs, /* debug builds only: data.img is a verbatim copy of the snapshot */ RawCopy }
pub struct DataImage { pub path: PathBuf, pub sha256: String, pub bytes: u64 }
/// Builds `<box_dir>/data.img` from the snapshot open as `snap` (its inode is linked, never its path re-opened).
pub fn build(tools: &Tools, imager: Imager, snap: &std::fs::File, snap_bytes: u64, box_dir: &Path) -> Result<DataImage, String>;
pub fn image_blocks(snap_bytes: u64) -> u64;       // the Fixed values formula, 4 KiB blocks
pub const RAW_SEAM: &str = "SAIIFE_TEST_CALCBOX_RAW_DATA"; // debug builds: `1` selects RawCopy
```

- [ ] **Step 1: Write the failing tests:** `image_blocks_formula` (0 → 16 384; 1 GiB → 304 743); `stage_dir_holds_one_file` (the staging dir passed to the fake `mke2fs` (`SAIIFE_TOOL_MKE2FS` = a script that lists its `-d` dir) holds exactly `snapshot.sqlite`, mode 0444, a different inode from `snap` with equal bytes); `live_snapshot_mode_unchanged` (the held file's mode and inode are the same after `build`); `mke2fs_argv` (`-q -t ext4 -O ^has_journal -E root_owner=0:0 -L shield-data -b 4096 -d <stage> <box_dir>/.data.img.part <blocks>`, then renamed to `data.img`); `stage_refuses_planted_link` (a symlink at the staging name → refused, nothing followed); `stage_dir_removed_on_success_and_failure`; `sha256_matches_written_image`; `raw_copy_is_verbatim` (`RawCopy`: `data.img` bytes equal the snapshot; release builds ignore `RAW_SEAM`); `real_mke2fs_holds_the_snapshot` (when `mke2fs` and `debugfs` exist: `debugfs -R 'cat /snapshot.sqlite'` equals the fixture bytes; else print `skipped: no mke2fs` and pass).
- [ ] **Step 2: Run** `cargo test -p saiife-boxhost data_image` → FAIL.
- [ ] **Step 3: Implement** `build`: fresh `O_EXCL` 0700 dir `<box_dir>/.stage-<16 hex>/`, a fresh `O_EXCL|O_NOFOLLOW` file `snapshot.sqlite` in it filled from `snap` with `copy_file_range` (fallback `std::io::copy`), `fchmod` 0444 on that copy, run the imager, `fsync`, rename, hash, remove the stage dir.
- [ ] **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** `feat(boxhost): the calculator's data image, one snapshot file in a journal-less ext4 (plan 52 T2)`.

### Task 3: the guest calculator server (size M)

**Files:**
- Create: `crates/boxproto/src/calc.rs` (`pub mod calc;` in `lib.rs`): the Fixed values constants and `pub enum CalcRequest { Ping, Job }` with `pub fn read_request(r: &mut impl Read) -> io::Result<CalcRequest>`
- Create: `crates/cli/src/calc_guest.rs` (`saiife __calc-guest`, hidden; dispatched from `crates/cli/src/main.rs` next to `__blind-calc`)
- Test: `crates/cli/tests/calc_guest.rs`, unit tests in `crates/boxproto/src/calc.rs`

**Interfaces:**
- Consumes: `saiife_shield::calc_proto::{read_frame, write_frame, CalcJob, CalcAnswer, CALC_JOB_VERSION, MAX_JOB_BYTES, MAX_ANSWER_BYTES}` (unchanged), the stage-1 calculator `saiife __blind-calc`.
- Produces:
```rust
// crates/boxproto/src/calc.rs
pub const PROTO_CALC: &str = "saiife-calc/1";
pub const CALC_PORT: u32 = 1100;
pub const GUEST_CALC_SOCK: &str = "/run/saiife-calc/calc.sock";
pub const GUEST_DATA_DIR: &str = "/data";
pub const GUEST_SNAPSHOT: &str = "/data/snapshot.sqlite";
pub const MAX_GUEST_JOBS: usize = 4;
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pong { pub proto: String, pub calc_job_version: u32, pub saiife: String, pub snapshot: bool, pub landlock: bool }
// crates/cli/src/calc_guest.rs
// `saiife __calc-guest` (listens on GUEST_CALC_SOCK, 0600, owner calc)
// `saiife __calc-guest --stdio --data <file>` (debug builds only: one connection on stdin/stdout,
//   GUEST_SNAPSHOT mapped to <file>; used by saiife-fake-ch in plan 53)
```

- [ ] **Step 1: Write the failing tests** (they run the guest server in `--stdio` mode against a fixture snapshot from `crates/cli/tests/common/blind.rs`): `ping_answers_pong` (`calc_job_version == CALC_JOB_VERSION`, `snapshot: true`; with a missing data file `snapshot: false`); `job_runs_in_a_child` (a valid count job → the same `CalcAnswer` the stage-1 `__blind-calc` gives for it); `guest_refuses_other_snapshot_paths` (`/etc/shadow`, `/data/../data/snapshot.sqlite`, `data/snapshot.sqlite` → `runtime_error`, the `SAIIFE_TEST_BLIND_CALC` stand-in records no start); `unknown_request_closes` (`HELLO\n`, a 9-byte line, no newline before EOF → nothing written); `oversized_job_refused` (`MAX_JOB_BYTES + 1` → `runtime_error`, no child); `hangup_kills_child` (a stand-in calculator that sleeps; the test closes stdin+stdout → the child is gone within 1 s); `wall_cap_answers_time_cap` (`caps.wall_ms = 200`, sleeping stand-in → `time_cap` after ≤ 5.5 s); `job_slots_are_bounded` (unit test of the slot counter: the fifth waits, a finished job frees one); `boxproto` unit tests `read_request_lines`.
- [ ] **Step 2: Run** `cargo test -p saiife --test calc_guest` and `cargo test -p saiife-boxproto calc` → FAIL.
- [ ] **Step 3: Implement.** Threads, not tokio. The child: `Command::new("/proc/self/exe")` in `--stdio` debug mode (so tests use the built binary), `/usr/local/bin/saiife` otherwise; `env_clear`, cwd `/`, stdin/stdout piped, stderr to the journal capped at 4 KiB as `blind/calc.rs` drains it. The guest rewrites nothing in the job except mapping `GUEST_SNAPSHOT` to `--data` in `--stdio` mode. The `--stdio` and `--data` flags do not exist in release builds (`cfg(debug_assertions)`), like `SAIIFE_TEST_BLIND_CALC`.
- [ ] **Step 4: Run** → PASS; `cargo test -p saiife --test blind_calc` unchanged.
- [ ] **Step 5: Commit** `feat(saiife): the guest calculator server, one stage-1 calculator child per job (plan 52 T3)`.

### Task 4: the shield image recipe and bake (size L)

**Files:**
- Create: `assets/shield/recipe.toml` (`[ubuntu]` same pin as `assets/box/recipe.toml`; `[packages] apt = ["socat", "ca-certificates"]`; `[boot] direct_kernel = true`; the shield bake writes the manifest's kernel `cmdline` with `lsm=landlock,lockdown,yama,integrity,apparmor` appended; no `[claude]`, `[codex]`, `[gemini]`, `[images]`)
- Create: `assets/shield/bake/saiife-shield-bake.sh` (guest side; mount payload, install packages, `useradd -r -s /usr/sbin/nologin calc`, install `saiife` to `/usr/local/bin`, install units, `systemctl mask ssh.service getty@.service serial-getty@.service systemd-networkd.service`, `passwd -l root`, `/etc/systemd/journald.conf.d/volatile.conf` with `Storage=volatile` (child stderr never lands on the overlay disk), `apt-get purge` of `openssh-server` and `snapd` when present, write the manifest data the host reads back)
- Create: `assets/shield/units/saiife-calc-vsock.service` (`socat VSOCK-LISTEN:1100,reuseaddr,fork UNIX-CONNECT:/run/saiife-calc/calc.sock`), `assets/shield/units/saiife-calc.service` (`User=calc`, `RuntimeDirectory=saiife-calc`, `ExecStart=/usr/local/bin/saiife __calc-guest`, `Requires=data.mount`, `NoNewPrivileges=yes`, `PrivateNetwork=yes`, `ProtectSystem=strict`, `ProtectHome=yes`), `assets/shield/units/data.mount` (`What=LABEL=shield-data`, `Where=/data`, `Type=ext4`, `Options=ro,nodev,nosuid,noexec`)
- Modify: `crates/boxhost/src/image.rs` (`pub const SHIELD_RECIPE: &str = include_str!(…)`, `pub enum RecipeKind { Agent, Shield }`, `Recipe::parse_kind(kind, text)`: a shield recipe has no agent sections and fixed `claude` = `none`), `crates/boxhost/src/bake.rs` (`BakeInputs.kind: RecipeKind`; shield kind uses the shield script and units, no claude/agents payload, manifest `capabilities: ["shield-calc"]`)
- Modify: `crates/cli/src/box_image_cmd.rs` (`Build { …, #[arg(long)] shield: bool }`; `--shield` with `--with` is refused; `--recipe` defaults to `SHIELD_RECIPE`; out file `base-<sha256>.raw` like any image; the CLI prints that it is a shield image)
- Test: `crates/boxhost/src/image.rs`, `crates/boxhost/src/bake.rs` (unit tests), `crates/cli/tests/box_image.rs` (or the existing image build test with fake tools)

**Interfaces:**
- Consumes: Task 3's `__calc-guest`, `GUEST_CALC_SOCK`, `CALC_PORT`; Task 1's `SHIELD_CALC`.
- Produces: `RecipeKind`, `SHIELD_RECIPE`, a manifest with `is_shield_calc() == true`, `agents` empty, `claude.version == "none"`.

- [ ] **Step 1: Write the failing tests:** `shield_recipe_parses` (the built-in one; `[claude]` in a shield recipe → refused); `shield_payload_has_no_agent` (the payload dir the fake bake writes holds `saiife`, the three units, `recipe.env`, and none of `claude`, `claude-managed-settings.json`, `codex.tar.gz`, `gemini.zip`); `shield_manifest_capability` (manifest `capabilities == ["shield-calc"]`, `agents` empty, `claude == {none, none}`, and `ResolvedImage.agents` is empty, so an agent box refuses it); `shield_units_text` (each unit file holds the exact `ExecStart`, `User=calc`, `PrivateNetwork=yes`, and `Options=ro,nodev,nosuid,noexec`); `bake_script_parses` (`bash -n` on the new script); `cli_shield_with_agent_refused` (`box image build --shield --with codex` → exit 2); `agent_recipe_unchanged` (the agent recipe's manifest bytes for a fixed input are unchanged: snapshot test against today's output).
- [ ] **Step 2: Run** `cargo test -p saiife-boxhost image bake` and the CLI test → FAIL.
- [ ] **Step 3: Implement.** Keep `assets/box/bake/saiife-bake.sh` untouched; the shield script shares only the payload mount and `recipe.env` parsing, copied (each script stays readable on its own).
- [ ] **Step 4: Run** → PASS; `bash -n assets/shield/bake/saiife-shield-bake.sh`.
- [ ] **Step 5: Commit** `feat(boxhost): the Data Shield calculator image recipe and bake, no agent, no network (plan 52 T4)`.

### Task 5: signed image manifests (size M)

**Files:**
- Create: `crates/boxhost/src/image/sign.rs` (`pub mod sign;` in `image.rs`)
- Modify: `crates/boxhost/Cargo.toml` (`ed25519-dalek`, exact version and features of `crates/audit/Cargo.toml:21`), `crates/cli/src/box_image_cmd.rs` (hidden `Sign { path, #[arg(long)] key: PathBuf }`: reads a 32-byte raw ed25519 seed file, mode 0600 or refused, writes the signature into the manifest beside the image)
- Test: `crates/boxhost/src/image/sign.rs`, `crates/cli/tests/box_image.rs`

**Interfaces:**
- Produces:
```rust
pub fn canonical(m: &Manifest) -> Vec<u8>;                 // `signature: null`; keys sorted by an explicit recursive sort of the `serde_json::Value` (never relying on the map type: `crates/agents` turns on `preserve_order` for the whole binary); no whitespace
pub fn key_id(public: &[u8; 32]) -> String;                // 16 lowercase hex
pub fn sign(m: &mut Manifest, seed: &[u8; 32]);            // sets m.signature
pub fn verify(m: &Manifest, trusted: &[[u8; 32]]) -> Result<String /* key id */, SignError>;
pub enum SignError { Unsigned, Malformed, UnknownKey(String), BadSignature(String) }
```

- [ ] **Step 1: Write the failing tests:** `sign_then_verify` (test seed `[7u8; 32]` → `Ok(key_id)`); `unsigned_refused`; `unknown_key_refused` (`UnknownKey(<id>)`); `tampered_manifest_refused` (change `sha256`, then separately reorder `capabilities` in the JSON text and re-parse: the canonical bytes differ only in the first case; both checked); `malformed_signature_refused` (`ed25519:zz:…`, missing parts, wrong length); `canonical_is_stable` (a fixed manifest's canonical bytes equal a stored expected string, also when the test is built with `serde_json/preserve_order`: run it once as `cargo test -p saiife --test box_image` too, where the feature is unified on); `cli_sign_refuses_open_key_file` (key file mode 0644 → exit 2).
- [ ] **Step 2: Run** `cargo test -p saiife-boxhost sign` → FAIL.
- [ ] **Step 3: Implement** with `ed25519_dalek::{SigningKey, VerifyingKey, Signature}`; `verify` uses `verify_strict`; the key id is the first 8 bytes of sha256 of the public key, hex.
- [ ] **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** `feat(boxhost): ed25519-signed image manifests (plan 52 T5)`.

### Task 6: locked-mode install of the calculator unit (size M)

**Files:**
- Modify: `crates/cli/src/box_vmm_helper.rs` (`--calc`: `prepare` uses `Layout::calc_locked()` / `calc_personal()` instead of the box layouts, so `check_spec` accepts a calc dir; without `--calc` a calc dir is refused, and the reverse); `crates/cli/src/box_vmm_cmd.rs` (the flag); `crates/boxhost/src/launch.rs` (`ChildLauncher::helper_calc` passes `--calc`). Modify: `crates/system/src/boxes_install.rs` (`CALC_USER = "saiife-calc"`, `CALC_DIR = "/var/lib/saiife-box/calc"`, `CALC_UNIT_PATH = "/etc/systemd/system/saiife-calc@.service"`, `pub fn calc_unit() -> String`, install and uninstall steps, and `POLKIT_RULE` gains a second test, `/^saiife-calc@c[0-9]{1,9}\.service$/`, for start and stop only; the calc unit has no `vault/%i.snap` bind: a calculator box is never snapshotted), `crates/system/src/doctor/host.rs` (calc dir owner/mode, unit present), `crates/boxhost/src/launch.rs` (`pub fn calc_unit_name(id: &BoxId) -> Result<String, String>`: `c` + 1..9 digits; `UnitLauncher::calc(bus)` names units with it), `crates/boxhost/src/layout.rs` (`Layout::calc_locked()` and `Layout::calc_personal(state_dir)`: `boxes` = the calc dir, the rest as today)
- Test: `crates/system/src/boxes_install.rs` tests, `crates/system/src/doctor/host.rs` tests, `crates/boxhost/src/launch.rs` tests

**Interfaces:**
- Produces: `calc_unit()`, `calc_unit_name`, `UnitLauncher::calc`, `Layout::calc_locked`, `Layout::calc_personal`.

- [ ] **Step 1: Write the failing tests:** `calc_unit_text` (holds `ExecStart=/opt/saiife/bin/saiife __box-vmm /var/lib/saiife-box/calc/%i --locked --calc`, `User=saiife-calc`, `ProtectProc=invisible`, `TemporaryFileSystem=/var/lib/saiife-box:ro`, `BindPaths=/var/lib/saiife-box/calc/%i`, `BindReadOnlyPaths=/var/lib/saiife-box/images`, `MemorySwapMax=0`, and no `/var/lib/saiife-box/boxes`); `install_makes_calc_user_and_dir` (fake root: user `saiife-calc` made; `calc/` root:saiife-calc 0750); `uninstall_removes_calc_unit`; `polkit_allows_calc_units_only` (`saiife-calc@c12.service` yes, `saiife-calc@b12.service`, `saiife-calc@c12x.service`, `saiife-box-m@c1.service` no); `calc_unit_name_shape`; `helper_calc_flag` (`__box-vmm <calc dir> --calc` passes `check_spec`; the same dir without `--calc`, and a box dir with `--calc`, are refused); `doctor_flags_bad_calc_dir_mode`.
- [ ] **Step 2: Run** `cargo test -p saiife-system boxes_install doctor` and `cargo test -p saiife-boxhost launch` → FAIL.
- [ ] **Step 3: Implement** the unit from the same builder as `box_unit` with the tier `m` limits (plan 53 sizes the VM inside them).
- [ ] **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** `feat(system): the saiife-calc@ unit and its dir for Data Shield calculator boxes (plan 52 T6)`.

## Order and parallel map

```
T1 ─┬─ T4 (needs SHIELD_CALC)
T2 ─┤
T3 ─┘   T5 (independent)   T6 (independent)
```
T1, T2, T3, T5 and T6 can start at once (different files; T2 adds `pub mod data_image;` and T5 `pub mod sign;`, one line each). T4 needs T1 and T3. Plan 53 needs all six.

## Owner release steps (not builder work)

- Build the shield image with `saiife box image build --shield` from the release binary, sign it with the release key (`saiife box image sign`), host it beside the release, and publish the public key (plan 53 pins it in `[blind.calc] image_keys`). The image must be rebuilt for every saiife release that changes `CALC_JOB_VERSION` (plan 53 R53-4 refuses a mismatched image).
- On the server: `saiife system install --boxes` again after upgrading, for the `saiife-calc@` unit and its polkit rule.
