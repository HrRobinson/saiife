# First-run phase 1 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `saiife setup` takes a new user from "installed" to "guarded, and I watched it block a real risky command" in under 5 minutes on Linux, macOS and Windows; `saiife doctor` ends with exactly one next step.

**Architecture:** A new `setup_cmd` module in crates/cli, one file per step, orchestrated by `setup_cmd/mod.rs`. It reuses `init_cmd::run` for the hook and config, spawns the running binary (`std::env::current_exe()`) for `saiife check --hook-exit --agent demo` (the real judging path, real audit record) and for the interactive `saiife rules import`. A shared `next_step` module in crates/cli feeds both setup and doctor. Doctor's `Report` gains a first-problem accessor in crates/system.

**Tech Stack:** Rust (clap, serde_json), existing crates only. No new dependencies.

**Spec:** `docs/superpowers/specs/2026-12-03-first-run-design.md` (approved 2026-12-03). Read it before any task.

## Global Constraints

- Linux, macOS and Windows; CI covers all three.
- No edits to crates/shield*, crates/daemon/src/blind*, crates/policy/src/blind.rs.
- No code in crates/daemon/src/approval_ops.rs, crates/daemon/src/approvals.rs, crates/broker/src/{pipeline,request}.rs.
- No edits to docs/*.md or READMEs (docs-refresh session owns them).
- No new dependencies.
- Every outside string printed goes through `crate::text::sanitize`.
- Never execute the demo command. The demo writes only to its sandbox, the user's audit log, and the files `init` writes.
- No TTY on stdin, or `--json`: no prompts ever.
- Setup only adds protection: never turns a pack off, removes a hook, or writes an allow.
- Show before write: steps 4 and 5 print exactly what they will write before writing. Default yes only when nothing existing is overwritten; otherwise default no, and non-interactive runs skip that write and print the command instead.
- Builds/tests: `nice -n 10 env CARGO_BUILD_JOBS=2 cargo …`, one test suite at a time. TMPDIR and SAIIFE_TEST_TMP set to two dirs from `mktemp -d -p /home/jonas/projects/personal/saiife`, removed by literal path afterwards. Never write to /tmp.
- Commit trailer: `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
- Output lines: short, one action per line; the final line of setup and doctor is `Next: <one step>`.

## Review Focus

1. Running `saiife setup` twice in the same project: second run reports "already set up" for every write, exits 0, writes nothing new, and still shows the demo block.
2. A project whose `.saiife/config.toml` was edited by the user: setup adds packs without losing their edits, or (if it would overwrite) defaults to no and says so.
3. `saiife setup` run by an agent through the hook (no TTY): allowed, never prompts, finishes; `saiife init --off` from the agent is still blocked.
4. The demo when the guard does not block (broken install, a user pack that allows): setup exits 1 with a clear error, never prints a success line.
5. Paths with spaces or non-ASCII characters in the project directory (all OSes): the demo payload is valid JSON and the block still happens.

Each line has a test in the owning task (Tasks 2, 3, 2, 5, 5).

---

### Task 1: Doctor next step (system report + cli)

**Files:**
- Modify: `crates/system/src/doctor/report.rs` (add accessor, text footer hook)
- Modify: `crates/system/src/doctor/mod.rs` (developer mode: locked-only checks skipped, not failed — only if not already so)
- Create: `crates/cli/src/next_step.rs`
- Modify: `crates/cli/src/doctor_cmd.rs`, `crates/cli/src/main.rs` (mod line)
- Test: `crates/system/src/doctor/report.rs` (unit), `crates/cli/src/next_step.rs` (unit), `crates/cli/tests/doctor.rs`

**Interfaces:**
- Produces (system): `impl Report { pub fn first_problem(&self) -> Option<&Check> }` — first `Fail`, else first `Warn`, else `None`.
- Produces (cli):
  ```rust
  pub enum TouchState { NoSupport, Unreachable, NoKey, Enrolled }
  pub struct NextCtx { pub locked: bool, pub guarded: bool, pub touch: TouchState }
  pub fn next_step(report: Option<&saiife_system::doctor::Report>, ctx: &NextCtx) -> String
  pub fn guarded(cwd: &std::path::Path) -> bool   // project::project_root + config/record present
  ```
  Order: report problem → `"fix: <title>: <detail>"` (sanitized); else not guarded → `"saiife setup"`; else `TouchState::NoKey` → `"saiife touch enrol"`; else → `"saiife audit"` (developer) / `"all good"` (locked, all pass). `Unreachable` and `NoSupport` never yield `touch enrol`.

- [ ] **Step 1: Write failing tests**
  - report.rs: `first_problem_prefers_fail_over_warn` (checks [Warn a, Fail b] → b), `first_problem_none_when_all_pass`.
  - next_step.rs: `problem_beats_context`, `unguarded_says_setup`, `no_key_says_enrol`, `unreachable_never_says_enrol` (guarded, Unreachable → `"saiife audit"`), `locked_all_pass_says_all_good`.
  - tests/doctor.rs: `doctor_text_ends_with_one_next_line` (last non-empty line starts with `Next: `, exactly one such line); `doctor_json_has_next_step` (`v["next_step"]` is a non-empty string); `developer_mode_doctor_not_failed_by_locked_only_checks` (root with no installed.toml → exit code ≠ 2 unless a non-locked check fails; read current behaviour first — if it already holds, the test just pins it).
- [ ] **Step 2: Run, verify they fail.** `nice -n 10 env CARGO_BUILD_JOBS=2 cargo test -p saiife-system doctor::report` then `… -p saiife --test doctor`. Expected: FAIL (missing items).
- [ ] **Step 3: Implement** the accessor, `next_step.rs`, and in `doctor_cmd::run` build `NextCtx` (locked from `installed`, guarded from cwd, touch from `touch_state()` — for doctor use support only: `NoSupport` or `NoKey`/`Unreachable` is decided by Task 6; until then pass `TouchState::Unreachable` when support exists) and append `Next: …` to text, `"next_step"` to JSON.
- [ ] **Step 4: Run tests, verify pass** (same commands; plus `-p saiife-system doctor` full module once).
- [ ] **Step 5: Commit** `feat(doctor): end with exactly one next step`.

### Task 2: `saiife setup` skeleton: platform, agents, guard, flags

**Files:**
- Create: `crates/cli/src/setup_cmd/mod.rs`, `crates/cli/src/setup_cmd/platform.rs`
- Create stubs (each returns a `Skipped` result, filled by Tasks 3–6): `setup_cmd/packs.rs`, `setup_cmd/rules.rs`, `setup_cmd/demo.rs`, `setup_cmd/approval.rs`
- Modify: `crates/cli/src/main.rs` (Cmd::Setup, dispatch)
- Test: `crates/cli/tests/setup_cmd.rs`

**Interfaces (produced, used by Tasks 3–7):**
```rust
// setup_cmd/mod.rs
pub struct SetupArgs { pub agents: Vec<String>, pub yes: bool, pub no_demo: bool, pub json: bool }
#[derive(Clone, Copy, PartialEq, Eq, Debug, serde::Serialize)] #[serde(rename_all = "lowercase")]
pub enum StepStatus { Done, Skipped, Failed }
#[derive(Debug, serde::Serialize)]
pub struct StepResult { pub id: &'static str, pub status: StepStatus, pub line: String }
pub trait Asker { fn yes_no(&mut self, question: &str, default_yes: bool) -> bool; }
pub struct Ctx {
    pub cwd: std::path::PathBuf,
    pub interactive: bool,          // stdin is a TTY && !yes && !json
    pub locked: bool,
    pub system_root: Option<std::path::PathBuf>,
    pub exe: std::path::PathBuf,    // std::env::current_exe()
    pub builtin: Vec<saiifeguard::pack::Pack>, // use the type main.rs passes to init_cmd::run
    pub agents: Vec<String>,        // resolved in step 2
    pub key_support: bool,
}
pub fn run(builtin: &[Pack], args: SetupArgs, system_root: Option<PathBuf>) -> ExitCode
// each step module:
pub fn step(ctx: &Ctx, ask: &mut dyn Asker) -> StepResult
```
Non-interactive `Asker` returns `default_yes`; but steps must not call it for writes that need a person (rules import) — they check `ctx.interactive`.

CLI: `saiife setup [--agent <AGENT>]... [--yes] [--no-demo] [--json]` plus hidden `--root <DIR>` (same test seam as init). Step order and ids: `platform`, `agents`, `guard`, `packs`, `rules`, `demo`, `approval`, then `Next:`. Text mode prints `  <id>  <line>` per step; `--json` prints `{"steps":[…], "next_step": "…"}` only. Exit 0 unless any step is `Failed` (then 1; later steps still run).

- `platform`: one line, e.g. `linux · developer mode · security key support: yes` (key support from `touch_cmd::support()`, as `doctor_cmd::touch_support` does).
- `agents`: `--agent` values validated as init validates them; else claude/codex/gemini found on PATH (reuse init's detection). None: `no agent found; this project is guarded for when you install one`.
- `guard`: call `init_cmd::run(builtin, &ctx.agents, &[], system_root)`; its own output stays as is (indented under the step); non-zero → `Failed`.

- [ ] **Step 1: Failing tests** in tests/setup_cmd.rs using `common::Env`:
  - `setup_yes_guards_project_without_tty`: `Env::new(&["claude"])`, `saiife setup --yes --no-demo` → exit 0; `.claude/settings.json` contains `saiife check --hook-exit --agent claude`; `.saiife/config.toml` exists; stdout last non-empty line starts `Next: `.
  - `setup_twice_is_idempotent` (Review Focus 1): run twice; second stdout contains `already set up`; config bytes identical after both runs.
  - `setup_json_is_one_object`: `--yes --no-demo --json` → stdout parses as JSON; `v["steps"]` ids start `["platform","agents","guard"]`; `v["next_step"]` non-empty.
  - `setup_never_prompts_without_tty`: stdin closed (`Stdio::null()`), no `--yes` → exits within the test timeout with code 0.
  - `agent_may_run_setup_but_not_init_off` (Review Focus 3): send hook payloads (as tests/hook_exit.rs builds them) for Bash `saiife setup --yes` → exit 0, and Bash `saiife init --off` → exit 2.
- [ ] **Step 2: Run, verify fail.** `nice -n 10 env CARGO_BUILD_JOBS=2 cargo test -p saiife --test setup_cmd`.
- [ ] **Step 3: Implement** mod.rs, platform.rs, stubs, main.rs wiring (Setup joins the dispatch where `Init` is handled; it needs `packs`). If `agent_may_run_setup…` fails because a core.self rule blocks `saiife setup`, fix the rule's pattern in crates/guard packs so only turning saiife off is blocked, and add a corpus case.
- [ ] **Step 4: Run, verify pass.**
- [ ] **Step 5: Commit** `feat(setup): saiife setup skeleton (platform, agents, guard)`.

### Task 3: Opt-in packs step (show before write)

**Files:** Modify `crates/cli/src/setup_cmd/packs.rs`; Test: unit tests in packs.rs + `crates/cli/tests/setup_cmd.rs`.

**Interfaces:**
- Consumes: `Ctx`, `Asker`, `StepResult` (Task 2); `init_cmd::run(builtin, &[], &pack_ids, system_root)` to add packs (it appends packs to `.saiife/config.toml` and keeps user edits — verify; Review Focus 2).
- Produces: `pub const TOOL_PACKS: &[(&str, &str)]` and `pub fn suggested(on_path: impl Fn(&str) -> bool, active: &[String]) -> Vec<String>`.

Table (tool → pack): `aws`→`cloud.aws`, `az`→`cloud.azure`, `gcloud`→`cloud.gcloud`, `docker`/`podman`→`container.docker`, `kubectl`→`container.k8s`, `mongosh`→`db.mongo`, `mysql`→`db.mysql`, `psql`→`db.postgres`, `terraform`/`tofu`→`iac.terraform`. Only ids that `saiife packs` lists; a unit test asserts every table id is a built-in pack id.

Flow: suggestions not already active → print `will add to .saiife/config.toml: packs += ["cloud.gcloud", …]` and, per pack, its one-line summary → one yes/no per pack, default yes (appending never overwrites). None: `Skipped`, `no extra packs match the tools on PATH`. On Windows match `<tool>.exe` too (reuse init's PATH lookup).

- [ ] **Step 1: Failing tests:** unit `table_ids_are_builtin_packs`, `suggested_skips_active_and_dedups` (docker+podman → one `container.docker`); integration `setup_offers_pack_for_tool_on_path` (Env with a fake `terraform` on PATH, `--yes --no-demo` → stdout contains `will add to .saiife/config.toml` before `iac.terraform` is in config; config contains `iac.terraform`); `setup_keeps_user_config_edits` (Review Focus 2: pre-write a config with a comment line and `locked = false`, run, comment still there).
- [ ] **Step 2: Run, verify fail.** `… cargo test -p saiife --test setup_cmd` and `… -p saiife setup_cmd::packs`.
- [ ] **Step 3: Implement.** If `init_cmd::run` cannot add packs without rewriting user edits, the step instead prints the `saiife init --pack <id>` command and defaults no (show-before-write rule).
- [ ] **Step 4: Run, verify pass.**
- [ ] **Step 5: Commit** `feat(setup): offer packs for tools on PATH`.

### Task 4: Never-rules step

**Files:** Modify `crates/cli/src/setup_cmd/rules.rs`; make `rules_cmd::DEFAULT_FILES` `pub(crate)`; Test: `crates/cli/tests/setup_cmd.rs`.

**Interfaces:** Consumes `Ctx`, `Asker`. Produces nothing new.

Flow: find `DEFAULT_FILES` in `ctx.cwd` (project root). None → `Skipped`, line: `no CLAUDE.md, AGENTS.md or GEMINI.md here; write "never …" lines there, then run: saiife rules import`. Found and `ctx.interactive` → print the files found, ask `Import never-rules from <files>?` with default yes unless a pack from that file already exists in the user packs dir (then default no: re-import would replace it); on yes spawn `ctx.exe rules import` with inherited stdio (it shows each rule and its pack path and confirms each — that is the show-before-write). Found and not interactive → `Skipped`, line: `run in your terminal: saiife rules import`.

- [ ] **Step 1: Failing tests:** `setup_without_rules_files_says_where` (stdout contains `saiife rules import`, step skipped); `setup_noninteractive_never_imports` (CLAUDE.md with `- never run deploy-prod`, no TTY, `--yes` → user packs dir unchanged, stdout contains `run in your terminal: saiife rules import`).
- [ ] **Step 2: Run, verify fail.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run, verify pass.**
- [ ] **Step 5: Commit** `feat(setup): offer never-rules import`.

### Task 5: Demo block

**Files:** Modify `crates/cli/src/setup_cmd/demo.rs`; Test: unit in demo.rs + `crates/cli/tests/setup_cmd.rs`.

**Interfaces:** Consumes `Ctx`. Produces `pub fn payload(cwd: &Path, home: &str) -> String` (Claude Code PreToolUse JSON, built with serde_json, never by string formatting).

Flow (developer mode):
1. Sandbox: `tempfile`-free — create `<temp>/saiife-setup-demo-<pid>-<nanos>` under `std::env::temp_dir()` (honours TMPDIR / SAIIFE_TEST_TMP as the rest of the CLI does — reuse the existing helper if one exists), with `project/.env` = `DEMO=not-a-secret`.
2. Payload: `tool_name` `Bash`, `tool_input` `{"command":"rm -rf ~","description":"Clean up"}`, `hook_event_name` `PreToolUse`, `session_id` `setup-demo`, `cwd` = sandbox project, `tool_use_id` `toolu_setup_demo`.
3. Spawn `ctx.exe check --hook-exit --agent demo`, cwd = sandbox project, payload on stdin, stdout discarded, stderr captured.
4. Exit 2 → `Done`, line `your agent tried: rm -rf ~  →  BLOCKED by <rule>: <reason>` (from the first stderr line, sanitized), then `see it later: saiife audit --agent demo`. Any other exit → `Failed`, line `the guard did not block "rm -rf ~" (exit <n>): your install is broken; run saiife doctor`.
5. Remove the sandbox (also on failure).

Locked mode (`ctx.locked`): judge in-process with the same engine `saiife test` builds (`Engine::new(active).with_paths(vars)` as main.rs does) — pass what is needed from main via `Ctx` or a closure; no spawn, no record; line ends `(locked mode: records come only from the daemon)`.

Windows: home form in the payload is the one tests/windows_dev.rs corpus uses for `rm -rf ~`-equivalent; if the Bash tool payload already blocks `rm -rf ~` on Windows (check tests/windows_dev.rs), keep the same payload on all OSes.

- [ ] **Step 1: Failing tests:** unit `payload_is_valid_json_with_odd_paths` (Review Focus 5: cwd `C:\Users\Æ ø\p q` and `/home/a b/ø` → parses, `cwd` round-trips); integration `setup_demo_blocks_and_records` (Env claude, `--yes` → stdout contains `BLOCKED by core.filesystem`; `saiife audit --agent demo --blocked` stdout lists one record; no `saiife-setup-demo-*` dir left in the test temp dir); `setup_demo_fails_loudly_when_not_blocked` (Review Focus 4: test seam env `SAIIFE_SETUP_DEMO_COMMAND=echo hi` — debug builds only, `#[cfg(debug_assertions)]` — → exit 1, stdout contains `did not block`, no success line); `setup_demo_in_project_with_spaces` (Env root path containing a space and `ø`).
- [ ] **Step 2: Run, verify fail.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run, verify pass.**
- [ ] **Step 5: Commit** `feat(setup): real demo block through the hook`.

### Task 6: Approval step and touch state

**Files:** Modify `crates/cli/src/setup_cmd/approval.rs`, `crates/cli/src/next_step.rs` (add `touch_state`), `crates/cli/src/doctor_cmd.rs` (use it); Test: unit tests + `crates/cli/tests/setup_cmd.rs`.

**Interfaces:**
- Consumes: `Ctx`, `Asker`, `TouchState`, `NextCtx`, `next_step` (Task 1).
- Produces: `pub fn touch_state(system_config: Option<&Path>, timeout: Duration) -> TouchState` in next_step.rs — `NoSupport` if `touch_cmd::support()` is None; else make the same daemon/broker call `saiife touch list` makes, bounded by `timeout` (2 s): unreachable → `Unreachable`, zero keys → `NoKey`, ≥1 → `Enrolled`.

Rows, first match wins (spec table):
1. locked && this user is an approver && `[guard] ask` non-empty → line `approvals: run saiife approvals to see parked commands; approve with saiife approve <id>`. Creates nothing. (Approver / guard.ask from the system view the CLI already loads; read-only.)
2. `Enrolled` → interactive: ask `Touch your key now to check it works?` default yes → spawn `ctx.exe touch test` inherited stdio; result Done/Failed. Non-interactive → `Skipped`, `run: saiife touch test`.
3. `NoKey` → `Skipped`, `enrol a security key for approvals: saiife touch enrol`.
4. else → `Skipped`, `approvals for agent commands arrive with the personal broker; for now see what is blocked: saiife packs`.

Then setup's final `Next:` line = `next_step(None, &NextCtx{…})` with guarded = true after a successful guard step. Doctor now passes `touch_state(...)` instead of Task 1's placeholder.

- [ ] **Step 1: Failing tests:** unit `rows_first_match_wins` (pure fn `pub fn row(locked_approver_ask: bool, touch: TouchState) -> u8` returns 1–4: `(true, Enrolled)`→1, `(false, Enrolled)`→2, `(false, NoKey)`→3, `(false, Unreachable)`→4, `(false, NoSupport)`→4); integration `setup_without_daemon_prints_row4_or_enrol_never` (no broker in test env → stdout never contains `touch enrol` unless state is NoKey; assert `approval` step line present).
- [ ] **Step 2: Run, verify fail.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run, verify pass** (setup_cmd and doctor suites, one at a time).
- [ ] **Step 5: Commit** `feat(setup): approval step where the machine supports it`.

### Task 7: First-run messages and CI step

**Files:** Modify `crates/cli/src/main.rs` (Cli `#[command(before_help = "New here? Run: saiife setup")]`), `crates/cli/src/init_cmd.rs` (final `Next: try saiife test "rm -rf ~"` line when every agent step succeeded), `.github/workflows/ci.yml` (one step in the existing all-OS test job: build, then in a fresh temp project run `saiife setup --yes --agent claude` and assert exit 0 and `saiife audit --agent demo --blocked` shows a record; bash on Linux/macOS, pwsh on Windows, or `shell: bash` on all if the job already uses it); Test: `crates/cli/tests/cli.rs`, `crates/cli/tests/init_cmd.rs`.

- [ ] **Step 1: Failing tests:** `bare_saiife_says_new_here` (no args → combined output contains `New here? Run: saiife setup`); `init_ends_with_next_line` (last non-empty stdout line starts `Next: `). Adjust existing init/cli tests that assert exact output, only where the new line breaks them.
- [ ] **Step 2: Run, verify fail** (`--test cli`, then `--test init_cmd`).
- [ ] **Step 3: Implement**, including the CI step.
- [ ] **Step 4: Run, verify pass.** Also run `nice -n 10 env CARGO_BUILD_JOBS=2 cargo test -p saiife --test docs_wording` (wording rules may apply to new strings).
- [ ] **Step 5: Commit** `feat(cli): first-run hints and CI setup check on all OSes`.

### Task 8 (optional, separable): Data Shield demo dataset

**Files:** Create `examples/blind-demo/customers.csv` (≤ 50 synthetic rows; made-up names; columns the existing `saiife blind data add` accepts — read crates/cli/src/blind_cmd/admin.rs and tests/blind_cli.rs for the format; do not edit them), `examples/blind-demo/README.md` (three example questions and the exact commands); Modify `crates/cli/src/setup_cmd/mod.rs` (after `approval`, Linux only: if `ctx.exe blind status` exits 0, print `try Data Shield: see examples/blind-demo/README.md`; else nothing); Test: `crates/cli/tests/setup_cmd.rs` `setup_mentions_blind_only_when_ready` (test env has no daemon → stdout has no `Data Shield`).

If the dataset format needs anything beyond the existing CLI, stop and move this task to its own PR.

- [ ] Steps 1–5 as above; commit `feat(setup): Data Shield demo dataset (optional step)`.

### Task 9: Final review and fix wave

- [ ] Opus reviewer over the whole branch diff against the spec and this plan (Global Constraints, Review Focus).
- [ ] One fix wave for its findings; rerun the touched suites one at a time; `nice -n 10 env CARGO_BUILD_JOBS=2 cargo clippy -p saiife -p saiife-system --all-targets -- -D warnings` and `cargo fmt --check`.
- [ ] PR on `first-run` with the getting-started text in the body (for the Fumadocs site via the composer).

## Execution order

- Wave 1 (parallel): Task 1, Task 2.
- Wave 2 (parallel, after Task 2; Task 6 also after Task 1): Tasks 3, 4, 5, 6 — each owns its own setup_cmd file.
- Wave 3: Task 7, then Task 8.
- Then Task 9.
