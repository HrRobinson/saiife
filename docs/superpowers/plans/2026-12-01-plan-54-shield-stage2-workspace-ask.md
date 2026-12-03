# Plan 54: Data Shield stage 2, the Workspace Ask screen: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A coworker on any laptop (Windows, macOS or Linux) asks the company's Linux server through the Workspace: an Ask screen that shows the candidate list, "did you mean", the method preview with Run / Stop and the checked answer, with the `blind:name` and `blind:approve` touches done by passkey, all inside the existing end-to-end sealed frames (spec §5.3). The device owner's uid is the asker, so the per-uid rules of stage 1 (dataset users and approvers, sessions, shared approved methods) apply unchanged.

**Architecture:** No new protocol. New Workspace actions in the closed access table (`crates/wire/src/level.rs`), executed by `crates/daemon/src/workspace_link.rs` through a new daemon module `crates/daemon/src/blind/remote.rs`, which runs the stage-1 ask steps (`ask::begin_op`, `ask::answer_op`) as background jobs, because a planner round can outlast the link's 10 s daemon call and the browser's 30 s call. The browser polls a job. Touches use the Workspace's web passkey path (`workspace.touch.begin` → `Proven::Web`), and `crates/daemon/src/blind/touch.rs` is split so the same checks and records run for a local key and a web passkey. The screen is `crates/link/assets/js/views/ask.js` over a pure `asklogic.js`.

**Tech Stack:** Rust 2021 (daemon, wire), plain ES modules with `node --test` (the Workspace UI, run file by file as CI does). No new crates or npm packages.

**Spec:** `docs/superpowers/specs/2026-11-17-saiife-data-shield-design.md` §2 ("Server first", per-uid scopes), §2.1.6, §2.1.7, §2.3.5, §2.3.6 ("In the Workspace it is a Run / Stop card"), §5.3, §6.5, §7 (Team), §8 (stage 2). v3 Workspace: `docs/superpowers/specs/2026-11-10-saiife-v3-design.md` §9 (§9.5 levels, §9.6 no approving URL). Plans 28–31 (Workspace wire, link, UI, touch stream), plan 48 (ask steps and touches), plan 49 T9 (new prompt steps) and T10 (`blind:show`).

**Base and branches:** off `data-shield-next` after plan 49 T9 is merged (the step kinds the screen renders). Task 3 waits for plan 49 T10 (`blind/touch.rs`). Integration branch `shield-p54`; task worktrees `.worktrees/p54-tN`.

## Plan rulings (each with its safety argument)

- **R54-1 What a remote device may do.** Signed: `blind.datasets`, `blind.ask.start`, `blind.ask.reply`, `blind.ask.poll`. Touch: `blind.keep_name` (`blind:name`), `blind.approve` (`blind:approve`, approver role as on the machine), `blind.show` (`blind:show`, only once plan 49 T10 is in). Everything else of Data Shield stays machine-only: `data`, `keys`, `loosen`, `methods rm`, `ner fetch`, `outbox`, `status`, `audit` (spec §5.3: "Policy, classes and keys stay machine-only"). `--yes` does not exist remotely: every remote ask waits at the Run / Stop card. *Safety:* a stolen or misused browser can ask what its owner may already ask on the machine, and nothing more.
- **R54-2 Off until an admin turns it on.** `[blind] remote_ask`: `"off"` (default), `"local"` (only the Workspace that `saiife workspace serve` serves on this machine at 127.0.0.1, `Via::Local`: people at the server itself), `"hub"` (also sealed hub sessions, `Via::Hub`: coworkers on laptops). Coworkers on other machines need `"hub"`, and their page is the copy of `crates/link/assets` that `workspace.saiife.com` serves: that page's JavaScript sees the decrypted questions and answers, so "the hub never sees answers" also rests on the integrity of the hosted page (decision D54-5). Refused with rule `remote_ask_off` and the fixed text `REMOTE_OFF_TEXT`. *Safety:* answers hold real values and now reach another device's screen; that is an admin's decision (spec §2.3.6, §6.1 "curious coworker").
- **R54-3 The asker is the device owner.** The daemon builds the asker as `PeerCred { uid: <owner uid from the directory>, gid: <their primary gid>, pid: 0, sid: None, group_sids: [] }` and calls the stage-1 code with it. An owner that no longer resolves is refused (`unknown_owner`). The device's own state is checked by `Workspace::check` as for every frame. *Safety:* one identity rule for the CLI and the browser; a dataset's `users` and `approvers` decide, and its approved methods are shared across all of them exactly as on the machine.
- **R54-4 Jobs.** `blind.ask.start` and `blind.ask.reply` return `{job}` at once and run the step in a task. `blind.ask.poll {job}` returns `{state: "working"}`, `{state: "done", ask, step}` or `{state: "failed", rule, message}` (a fixed text). A job belongs to the uid that made it; another uid's poll is `not_found`, the same as an unknown job. Limits: `MAX_JOBS_PER_UID = 4` working, `MAX_JOBS = 32` in all (`busy`); a finished job is kept `JOB_TTL = 120 s`, then dropped. A job id is 16 random bytes, hex. The ask's own limits (plan 48: 4 open asks per uid, 10 minutes) still apply.
- **R54-5 Nothing of an ask reaches a log.** The Workspace frame records (`kind = "workspace"`) of these actions hold the action, the device, the level, the touch evidence, and for a refusal the rule and a fixed text; never `args` (question, answers, labels), never a step, never the touch summary (which for `blind:name` holds the kept name). The `touch_begin` detail of a blind touch is reduced to `{class, request_id, expires_at}`. Data Shield's own records are written by the stage-1 code as for a CLI ask. *Safety:* spec §6.5 holds on the remote path too.
- **R54-6 The screen keeps nothing.** The Ask view holds the question, steps and answers in memory only: no `localStorage`, `sessionStorage`, IndexedDB, URL hash or history entry; leaving the screen drops them. All text is set with `textContent` (through `dom.js` `h()`), never as HTML. A step kind the screen does not know is shown as "This step needs the command line: saiife blind ask" with a Stop button (fail closed).
- **R54-7 Touches bind what the daemon holds.** `workspace.touch.begin` for a blind action builds the class, the summary and the fields from the ask the daemon holds for that uid (`ask`, and for `blind.show` the `label`), never from the browser's text, as `bind_inner` does for approvals. The commit re-checks the role and the dataset in policy (R-C12) through the same function the CLI commit uses. *Safety:* the passkey signs exactly the stage-1 action record.

## Global Constraints

- No new dependency, crate or npm package. `saiife-wire` stays tokio-free.
- `MAX_BODY_BYTES` (64 KiB) holds every request: a question is at most 2 000 chars (plan 48), checked with `check_text` at `MAX_QUESTION_BYTES = 8_192`.
- Tests offline: daemon tests with the scripted planner (`SAIIFE_TEST_BLIND_PLANNER`), the fake name detector and the stage-1 calculator; UI tests with `node --test <file>` and the fake machine (`crates/link/assets/tests/fakes/fakemachine.mjs`).
- English UI text in this plan; the ask's own step texts come from the daemon in the question's language.
- **Every task** (worktree `.worktrees/p54-tN`):
  ```bash
  export TMPDIR="$(mktemp -d -p /home/jonas/projects/personal/saiife p54-tN-XXXXXX)"
  export SAIIFE_TEST_TMP="$TMPDIR" CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0
  cargo test -p <crates touched> -j 4 -- --test-threads=4
  for f in crates/link/assets/tests/*.test.mjs; do node --test "$f" || exit 1; done
  cargo fmt --all && cargo clippy --workspace --all-targets -j 4 -- -D warnings
  bash scripts/check-windows.sh -p <crates touched>
  ```
  Remove `$TMPDIR` by its literal path. Stage explicit paths. Commit trailer `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. No push, no merge.

### Fixed values

| Name | Value |
|---|---|
| actions (`saiife_wire::level::actions`) | `BLIND_DATASETS = "blind.datasets"`, `BLIND_ASK_START = "blind.ask.start"`, `BLIND_ASK_REPLY = "blind.ask.reply"`, `BLIND_ASK_POLL = "blind.ask.poll"` (Signed); `BLIND_KEEP_NAME = "blind.keep_name"`, `BLIND_APPROVE = "blind.approve"`, `BLIND_SHOW = "blind.show"` (Touch) |
| start args | `{question, dataset?, lang? ("en"\|"da"), new_session?: bool, show_sent?: bool}`; any other key `invalid` |
| reply args | `{ask, answer}`; `answer` is what plan 48/49's `parse_answer` takes, except `keep_name: true` (`KEEP_NEEDS_TOUCH`, as on the CLI) |
| touch args | `blind.keep_name {ask}`, `blind.approve {ask}`, `blind.show {ask, label}` |
| policy | `[blind] remote_ask = "off" \| "local" \| "hub"`, default `"off"` |
| texts | `REMOTE_OFF_TEXT = "asking this machine's data from the Workspace is turned off ([blind] remote_ask)"`; `NEEDS_CLI_TEXT = "This step needs the command line: saiife blind ask"` |
| limits | `MAX_JOBS_PER_UID = 4`, `MAX_JOBS = 32`, `JOB_TTL = 120 s`; UI poll every 1 000 ms, gives up after 180 s with "No answer yet: try again" |
| route | `#/ask`; overview link "Ask your data" when `blind.datasets` lists one or more |

## Review Focus

1. **The kept name in a touch summary** (`blind:name` for "Jens Hansen", not in the dataset). Expected: the summary is in the sealed answer to `workspace.touch.begin` and in the touch challenge only; the workspace record, the daemon log and the outbox do not hold it (Task 3: `keep_name_summary_never_logged`).
2. **A device whose owner is not a dataset user** (or lost the role between start and poll). Expected: `forbidden` at start; at a later reply the stage-1 R-C12 refusal ends the ask (Task 2: `non_user_device_forbidden`, `role_lost_mid_ask`).
3. **Another uid's job or ask id** (guessed or replayed in a frame from a second device of another owner). Expected: `not_found` for the job, `NOT_YOURS` for the ask, nothing about either revealed (Task 2: `other_uids_job_is_not_found`).
4. **A slow planner** (the scripted planner sleeps 12 s, past the link's 10 s daemon call, `crates/link/src/daemon.rs:27`). Expected: `start` answers within 1 s; polls say `working`; the step arrives; no frame call times out (Task 2: `slow_planner_answers_by_poll`).
5. **Hostile text in a step** (a candidate's display or a refusal reason containing `<img src=x onerror=…>`). Expected: shown as text (Task 4: `step_text_is_never_html`).

---

### Task 1: the Workspace actions in the access table (size S)

**Files:**
- Modify: `crates/wire/src/level.rs` (the seven consts; `REMOTE` gains them, sorted; the `IPC_OPS` comment above the `blind.*` IPC ops says they stay machine-only and that the Workspace has its own actions), `crates/wire/src/source.rs` (`pub const MAX_QUESTION_BYTES: usize = 8_192;`)
- Modify: `crates/daemon/src/workspace_link.rs` (`HANDLED` gains the four Signed actions; `CHANGES` gains `blind.ask.start`, `blind.ask.reply` and the three Touch actions; each answers `unavailable` until Task 2/3 fill them, so the "every handled action is executed" test holds)
- Test: `crates/wire/src/level.rs` tests, `crates/daemon/tests/workspace_link.rs`

- [ ] **Step 1: Write the failing tests:** `blind_actions_levels` (each of the seven at its level; `blind.ask`, `blind.ask.answer`, `blind.touch.begin` still `MachineOnly`); `remote_table_is_sorted_and_unique` (existing) passes; `blind_actions_unavailable_until_filled`.
- [ ] **Step 2: Run** `cargo test -p saiife-wire level` and `cargo test -p saiife-daemon --test workspace_link` → FAIL. **Step 3: Implement** the consts and table rows; each new action's `act` arm answers `unavailable` (rule `unavailable`) for now. **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** `feat(wire): the Data Shield Workspace actions in the access table (plan 54 T1)`.

### Task 2: remote asks as jobs (size L)

Needs: Task 1; plan 49 T9 merged. The `[blind] remote_ask` field waits for plan 49 T5, plan 51 T1, plan 53 T1 and plan 55 T1 (`crates/policy/src/blind.rs`, merged in that order).

**Files:**
- Create: `crates/daemon/src/blind/remote.rs` (`pub mod remote;` and `Blind.remote: Mutex<remote::Jobs>` in `crates/daemon/src/blind/mod.rs`)
- Modify: `crates/policy/src/blind.rs` (`BlindCfg.remote_ask: Option<String>`, values as Fixed values, `Invalid` otherwise, absent keeps the policy hash), `crates/daemon/src/workspace_link.rs` (`act` gets `via`; the four Signed actions call `remote`; R54-5 for their records), `crates/daemon/src/blind/ops.rs` only if a `pub(crate)` accessor is missing (none expected: `role`, `ask::begin_op`, `ask::answer_op` are `pub`), `crates/daemon/src/blind/model.rs` (debug builds only: `FakePlanner` honours an optional `"delay_ms"` in a scripted reply; this one edit waits for plans 50 T6 and 51 T6, which change the prompt in the same file)
- Test: `crates/daemon/tests/workspace_blind.rs` (Create), helpers from `crates/daemon/tests/common/` (the blind fixture and a paired test device)

**Interfaces:**
- Consumes: `ask::begin_op(ctx, peer, args) -> Result<Value, Refusal>`, `ask::answer_op(ctx, peer, args) -> Result<Value, Refusal>`, `ops::role(ctx, peer, ds) -> Roles`, `workspace_link::{uid_of, Refused, Via}`.
- Produces:
```rust
pub struct Jobs { /* by id: owner uid, state, finished_at */ }
pub fn remote_peer(ctx: &Ctx, uid: u32) -> Option<PeerCred>;               // R54-3
pub fn allowed(ctx: &Ctx, via: Via) -> Result<(), Refused>;               // R54-2
pub async fn datasets(ctx: &Arc<Ctx>, peer: &PeerCred) -> Value;          // {datasets: [{name, preview_required, lang?}]}, may_ask only
pub async fn start(ctx: &Arc<Ctx>, peer: &PeerCred, args: &Map<String, Value>) -> Result<Value, Refused>;  // {job}
pub async fn reply(ctx: &Arc<Ctx>, peer: &PeerCred, args: &Map<String, Value>) -> Result<Value, Refused>;  // {job}
pub fn poll(ctx: &Ctx, peer: &PeerCred, job: &str) -> Result<Value, Refused>;
pub fn spawn_job(ctx: &Arc<Ctx>, uid: u32, f: impl Future<Output = Result<Value, Refusal>> + Send + 'static) -> Result<String, Refused>; // Task 3 uses it
```

- [ ] **Step 1: Write the failing tests** (`workspace_blind.rs`; frames signed by a test device of owner `alice`, `Via::Local` unless noted; `[blind] remote_ask = "local"`):
  - `remote_ask_off_by_default` (no `remote_ask` → `remote_ask_off`; `"local"` with a `Via::Hub` frame → `remote_ask_off`).
  - `datasets_lists_only_askable` (alice is a user of `d1`, not of `d2` → only `d1`).
  - `start_poll_answer` (the namesake fixture: start → `{job}`; poll → `working` then `done` with step `pick`; reply `{pick: 1}` → `preview`; reply `{run: true}` → `answer` with `method_line` and footer, the same text the CLI gets for the same scripted plan).
  - `start_refuses_yes_and_unknown_keys` (`yes: true`, `limit`, `judgment` → `invalid`).
  - `keep_name_true_needs_touch` (reply `{keep_name: true}` → `KEEP_NEEDS_TOUCH`).
  - `slow_planner_answers_by_poll` (a scripted reply with `"delay_ms": 12000` → `start` answers within 1 s; the step arrives by poll).
  - `non_user_device_forbidden`, `role_lost_mid_ask` (policy reload drops alice between preview and run → the stage-1 `ROLE_LOST` refusal).
  - `other_uids_job_is_not_found` (bob's device polls alice's job → `not_found`; replies to alice's ask → `NOT_YOURS`).
  - `job_limits` (a fifth working job of alice → `busy`; a finished job is gone after `JOB_TTL` seam).
  - `records_hold_no_question` (the audit files after a full remote ask hold neither the question, the candidate names, the preview text nor the answer; the workspace records hold the action names, `blind_ask`/`blind_preview`/`blind_run` as for the CLI).
  - `approved_method_shared_across_uids` (alice approves on the CLI with the soft key; bob's device asks the same template → `preview.approved` is set and no `blind_send` record for bob's ask).
  - `policy_remote_ask_values` (policy crate: `"off"`, `"local"`, `"hub"` load; `"all"` is `Invalid`; absent keeps the hash).
- [ ] **Step 2: Run** `cargo test -p saiife-daemon --test workspace_blind` and `cargo test -p saiife-policy blind` → FAIL.
- [ ] **Step 3: Implement.** A job is a `tokio::spawn` holding the asker's `PeerCred` and the parsed args; its result is stored as the `{ask, step}` value or a `failed` with the refusal's code and fixed text. `act` maps a `Refusal` to `Refused` with rule = the refusal's `ErrorCode` name.
- [ ] **Step 4: Run** → PASS; `cargo test -p saiife-daemon --test blind_ask` unchanged.
- [ ] **Step 5: Commit** `feat(daemon): Data Shield asks from the Workspace as polled jobs, as the device owner (plan 54 T2)`.

### Task 3: blind touches by passkey (size L)

Needs: Task 2; plan 49 T10 merged (`crates/daemon/src/blind/touch.rs`, `blind:show`).

**Files:**
- Modify: `crates/daemon/src/blind/touch.rs` (split `commit` into `verify_local` (today's assertion check) and `pub(crate) async fn apply(ctx, peer, action: &Action, evidence: &TouchEvidence) -> Result<Value, Refusal>` (the R-C12 recheck, the record, the action); the private `enum Action` (`touch.rs:90-126`, whose `purpose()` names it) becomes `pub(crate)`; add `pub(crate) async fn bind_remote(ctx, peer, wire_action: &str, args: &Map<String, Value>) -> Result<(TouchClass, String, BTreeMap<String, String>), Refusal>` (the same 3-tuple `workspace_touch::bind` returns) and `pub(crate) fn action_of(wire_action: &str, args: &Map<String, Value>) -> Result<Action, Refusal>`, which `touched` uses to rebuild the `Action` for `apply`)
- Modify: `crates/daemon/src/workspace_touch.rs` (`bind_inner`: the three blind actions call `blind::touch::bind_remote`; R54-5 on the `touch_begin` detail; `verify_frame`'s action match (today `BOX_STEER | BOX_REVISE | BOX_RESUME | BOX_SPAWN` only, `workspace_touch.rs:497`) gains an arm for the three blind actions: consume the `IssueKey::Web` entry, re-run `bind_remote` on the frame's args and compare class, summary and fields with the issued record, then answer `Proven::Web`), `crates/daemon/src/workspace_link.rs` (`touched`: `Proven::Web` for a blind action → `blind::touch::apply`; `keep_name` continues the ask through `remote::spawn_job` and answers `{job}`; `approve` answers `{method, version}`; `show` answers `{value}`)
- Test: `crates/daemon/tests/workspace_blind.rs`, `crates/daemon/tests/blind_touch.rs` (unchanged tests must pass)

**Interfaces:**
- Consumes: `workspace_touch::verify_frame` → `Proven::Web(evidence, …)`; Task 2's `remote_peer`, `spawn_job`.
- Produces: `blind::touch::{bind_remote, action_of, apply, Action}` as above.

- [ ] **Step 1: Write the failing tests** (a test passkey on alice's device, as `workspace_link.rs` tests make one):
  - `keep_name_by_passkey` (an unknown outsider name → step `keep_name`; `workspace.touch.begin {action: "blind.keep_name", args: {ask}}` → class `blind:name`, the summary names the name; the touch frame → `{job}`; poll → `preview`; one `blind_name` record with the keyed hash, as the CLI writes).
  - `keep_name_summary_never_logged` (after the flow, no audit or workspace record and no daemon log line holds the outsider name).
  - `approve_by_passkey` (approver alice → method added, `blind_approve {add}` with the touch; non-approver bob → `forbidden` at `touch.begin`, no challenge issued).
  - `show_by_passkey` (a hidden `A` in an answer → `{value}` in the sealed answer only; `blind_reveal` as plan 49 T10 writes it; another uid → `forbidden`).
  - `touch_binds_daemon_state` (a `touch.begin` whose args name another ask, or a label the answer does not have → `invalid`, no challenge issued).
  - `replayed_touch_refused` (the same assertion twice → the second `touch_expired`, as the web touch path rules).
  - `cli_touches_unchanged` (the existing `blind_touch.rs` tests pass).
- [ ] **Step 2: Run** `cargo test -p saiife-daemon --test workspace_blind --test blind_touch` → FAIL.
- [ ] **Step 3: Implement.** No behaviour of the local path changes: `commit` = `verify_local` + `apply`.
- [ ] **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** `feat(daemon): blind:name, blind:approve and blind:show by Workspace passkey (plan 54 T3)`.

### Task 4: the Ask screen (size L)

Needs: Task 2 (the actions' answers), Task 3 for the touch buttons (the screen can land before Task 3 with the buttons answering the `unavailable` refusal).

**Files:**
- Create: `crates/link/assets/js/asklogic.js` (no DOM: `stepModel(step) -> {kind, title, lines[], choices[], buttons[]}`; `answerFor(kind, choice) -> answer JSON` matching plan 48/49's `parse_answer`; `pollPlan(startedAt, now) -> "poll" | "give_up"`), `crates/link/assets/js/views/ask.js` (dataset picker, question box (max 2 000 chars, counter), the step card, Run / Stop, the answer with its method line and footer, "Keep name (touch)", "Approve method (touch)" for approvers when `approvable`, "Show [hidden A] (touch)"; the touch through `touch.js` as `views/inbox.js` uses it)
- Modify: `crates/link/assets/js/actions.js` (the seven actions), `crates/link/assets/js/app.js` (route `#/ask`), `crates/link/assets/js/views/overview.js` (the "Ask your data" link), `crates/link/assets/index.html` (styles for the step card only if needed), `crates/link/src/assets.rs` (serves the two new files; its file list test)
- Modify: `crates/link/assets/tests/fakes/fakemachine.mjs` (scripted answers for the seven actions)
- Create: `crates/link/assets/tests/ask.test.mjs` (logic), `crates/link/assets/tests/ask-view.test.mjs` (view with the fake DOM and fake machine)
- Test: `crates/link/tests/assets.rs`, `crates/link/tests/ui_flows.rs` (one flow: start → pick → preview → run → answer)

- [ ] **Step 1: Write the failing tests:**
  - `ask.test.mjs`: `step_models` (each kind of plan 48 and 49 T9 — `pick`, `did_you_mean` with up to 3 suggestions, `keep_name`, `number_reading`, `period_year`, `preview`, `answer`, `refused`, `refreshing` — maps to its title, lines and buttons; `preview` has exactly Run and Stop; `planner_says` is labelled "The planner says"); `unknown_kind_fails_closed` (`{kind: "judgment_card"}` → `NEEDS_CLI_TEXT` and Stop only); `answers_match_daemon` (`pick` 2 → `{pick: 2}`, none → `{pick: 0}`, Run → `{run: true}`, Stop → `{run: false}`, the 49 T9 answers as plan 49 Produces lists them); `poll_gives_up_after_180_s`.
  - `ask-view.test.mjs`: `full_flow_with_fake_machine`; `step_text_is_never_html` (a pick display `<img src=x onerror=alert(1)>` renders as that text, no `img` element); `nothing_is_stored` (spies on `localStorage`, `sessionStorage`, `indexedDB.open`, `history.pushState`, `location.hash` writes during a full flow → none besides the route itself); `leaving_drops_state` (navigate away and back → empty question, no step); `approve_button_only_when_approvable`; `refused_step_shows_method_line`; `remote_off_message` (`remote_ask_off` → the daemon's text shown, no retry loop).
  - `assets.rs`: the two files are served with their hashes in the asset list.
- [ ] **Step 2: Run** `node --test crates/link/assets/tests/ask.test.mjs` (and the view test, `cargo test -p saiife-link --test assets --test ui_flows`) → FAIL.
- [ ] **Step 3: Implement.** Plain ES modules in the style of `views/inbox.js` and `inboxlogic.js`.
- [ ] **Step 4: Run** every `*.test.mjs` file by file, and the link tests → PASS.
- [ ] **Step 5: Commit** `feat(workspace): the Data Shield Ask screen (plan 54 T4)`.

### Task 5: docs and owner smoke (size S)

**Files:**
- Modify: `docs/data-shield.md` ("Asking from the Workspace": turning on `remote_ask`, who may ask, what the screen shows, what stays on the machine, Team note), `docs/workspace.md` (the Ask screen), `docs/superpowers/specs/2026-11-17-saiife-data-shield-design.md` §5.3 (stage 2 as built: the actions of R54-1, `remote_ask`, the inbox note of D54-3)
- Create: `scripts/blind-smoke.d/70-workspace.sh` (owner-run: pair a browser, `remote_ask = "local"`, ask a namesake question, pick, Run, approve with a passkey, re-ask and see the approved method)
- [ ] **Step 1:** Write the docs and the script; `bash -n scripts/blind-smoke.d/70-workspace.sh`.
- [ ] **Step 2: Commit** `docs(blind): asking from the Workspace (plan 54 T5)`.

## Order and dependencies

```
T1 ─► T2 (after plan 49 T9; plans 49 T5, 51 T1, 53 T1, 55 T1 for the policy field; plans 50 T6 + 51 T6 for the planner delay seam) ─┬─► T3 (after plan 49 T10)
                                                                   └─► T4 ─► T5
```
T1 can start now (wire and two lists only). T4 can be built against the fake machine in parallel with T3.

## Owner release steps (not builder work)

- The hosted Workspace (`workspace.saiife.com`) serves a vendored copy of `crates/link/assets`: after this plan merges, re-vendor it into saiife.com (its `VENDORED.json` pin) so hub users get the Ask screen.
- Team billing for hub use (decision D54-2) is hub work in `saiife-hub`, not here.

---

## Data Shield stage 2: owner decisions (plans 52–55)

- **D52-2 A separate VMM user for calculator boxes.** `saiife-calc` (plan 52 R52-8), so an escaped agent-box VMM shares no uid with a calculator VMM; `system install --boxes` creates it. Recommendation: yes.
- **D52-1 Image signing.** Ed25519 detached signatures over the canonical manifest, trusted keys in `[blind.calc] image_keys`; locked hosts refuse unsigned or unknown-key images, personal hosts run them labelled "unsigned image". The release key is created and kept by the owner. Recommendation: yes.
- **D53-1 Release builds.** A new `calc-box` feature, on in the Linux release, so calculator boxes ship while agent boxes stay off. Recommendation: yes.
- **D53-2 Default calculator mode.** `"auto"`: the box when it can run, the labelled weaker process otherwise; `"box"` for admins who want refusals instead. Recommendation: `"auto"`.
- **D53-3 Data image copy.** Each live snapshot is copied into an ext4 image (more disk, briefly twice during a refresh). Recommendation: accept; no virtio-fs.
- **D53-4 Box size.** 2 vCPU, 2 GiB, 15 idle minutes, at most 4 boxes. Recommendation: yes; revisit after the owner's 3 M-row smoke.
- **D54-1 Remote Ask off by default.** `[blind] remote_ask = "off" | "local" | "hub"`, default `"off"`. Recommendation: yes; answers with real values reach another device only when an admin says so.
- **D54-2 Where Team is enforced.** The spec makes Workspace Ask for coworkers on other machines Team (§7). The CLI cannot verify a subscription, and the hub sees only sealed frames. Recommendation: no gate in the CLI; the hub enforces Team by seats (devices of more than one account paired to one machine), and the local Workspace on the server stays Free (same machine, spec §7). The calculator box is a safety feature and is never gated.
- **D54-3 Workspace inbox for Data Shield touches.** Spec §5.3 (an [owner] section) names `blind:release` and `blind:reveal` in the inbox; those classes come with stage 4. Stage 2's touches are the asker's own, inside the ask. Recommendation: no inbox entries or push for Data Shield in stage 2; the owner confirms deferring this [owner] item to stage 4.
- **D54-5 Data Shield answers in the hosted Workspace page.** Over the hub, the decrypted questions and answers are handled by the JavaScript `workspace.saiife.com` serves (a vendored copy of `crates/link/assets`). Recommendation: allow it under `remote_ask = "hub"`, say so in the docs next to the setting, and later offer a self-hosted origin for companies that want the page served from inside their boundary.
- **D54-4 Which touches go remote.** `blind:name`, `blind:approve`, `blind:show` (R54-1); `blind:keys`, `blind:loosen` and `methods rm` stay machine-only. Recommendation: yes.
- **D55-1 Remote Postgres over TLS in stage 2.** The stage-1 ruling said "TLS comes in stage 2"; the spec's stage table does not list it. Recommendation: build plan 55 in stage 2 (a company server rarely has the database on the same host), CA file only, full verification, channel binding required.
