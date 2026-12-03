# First-run experience: design

Date: 2026-12-03. Handoff 03. Status: approved by the composer (for the owner) 2026-12-03. Branch `first-run` (from main 3fafd9d0).
Decisions marked **(composer)** were made by the composer session saiife-cli-44,
which the owner asked to answer design questions under the standing rule
"accept what is scalable and best practice". Decisions marked **(my call)** are
mine and open to correction.

## Intent

A new user gets a first useful result in under 5 minutes after install.

**First useful result (composer):** within 5 minutes of install, the user
sees saiife block one real risky command from their agent, then approves one
action. That is two visible wins: protection and control.

Today a new user has to know to run `saiife init` and then has nothing to try.
`scripts/demo.sh` shows blocked calls, but only to people with the repo.
`saiife doctor` checks only locked mode, so on a normal laptop it shows rows
that do not matter to a new user and no next step.

## Goals

1. `saiife setup`: one command that takes a new user from "installed" to
   "guarded, and I watched it block something", on Linux, macOS and Windows.
2. The block in the demo is real: the same judging path the agent hook uses,
   with the real built-in packs, and it lands in the user's audit log.
3. `saiife doctor` ends with exactly one next step, in developer mode as well
   as locked mode.
4. First-run messages point to the next step: bare `saiife`, the end of
   `saiife init`, and the end of `saiife setup`.
5. Phase 2 (after PR #53 merges): the approval step is real everywhere, via
   a developer-mode command ask routed through the personal broker.

## Non-goals

- No edits to Data Shield code (crates/shield*, crates/daemon/src/blind*,
  crates/policy/src/blind.rs).
- Phase 1 adds no code to crates/daemon/src/approval_ops.rs,
  crates/daemon/src/approvals.rs or crates/broker/src/{pipeline,request}.rs
  (PR #53 is changing them) **(composer)**.
- No edits to user docs (docs/*.md, READMEs): the docs-refresh session owns
  them. This PR includes the doc text for that session to place (see
  Docs handoff).
- No installer or packaging changes. `saiife system install` stays as is.
- No new dependencies unless unavoidable (then pinned, at least 14 days old).

## Anti-goals (it fails even if it works)

- A fake block or a fake approval: anything on screen that saiife would not
  do for a real agent call.
- The demo touches anything real: no command from the demo payload ever runs,
  and no file outside the demo sandbox is written except the user's own
  audit log and the files `init` normally writes. Reads the real judging
  path does (the user's packs, /etc/saiife/config.toml, installed.toml, the
  project lookup from `cwd`) are expected: they make the block real.
- A wizard that hangs or prompts in CI, in a pipe, or in an agent's shell.
  No TTY means no prompts.
- An agent can use `saiife setup` to loosen the guard. Setup only adds
  protection; it never turns a pack off, removes a hook, or writes an allow.
- Over 5 minutes on a fresh machine with the defaults (target: under 60
  seconds of wall time excluding the user's reading).

## Constraints

- Linux, macOS and Windows; CI covers all three.
- Core crates stay tokio-free (shield, wire, boxhost, touch). Setup lives in
  crates/cli.
- Every string from outside (file names, pack summaries, agent names) goes to
  the terminal through `crate::text::sanitize`, as the rest of the CLI does.
- Machine load: builds and tests run with `nice -n 10`, CARGO_BUILD_JOBS=2,
  one suite at a time.

## Approaches

1. **A Rust subcommand that calls the existing code in-process (picked, my
   call).** `saiife setup` lives in crates/cli and calls the same functions as
   `init`, `rules import`, `check` and `doctor`. It is one binary on every OS,
   it is testable with the existing test harness, and the demo block runs
   the real judging code.
2. A shell or PowerShell script per OS (like `scripts/demo.sh`). Rejected:
   three scripts to keep in sync, not shipped with the binary, and Windows
   would need its own.
3. A web or TUI wizard. Rejected: a new dependency surface for a one-time
   flow, and it fails the "no TTY, no prompt" anti-goal more easily.

For the approval step, the composer picked **A, in two phases**: phase 1
runs an approval only where the machine already supports one and otherwise
prints the one next step; phase 2 adds a real developer-mode command ask
through the personal broker once PR #53 merges. Rejected: a simulated
approval (anti-goal 1).

## Phase 1 design

### `saiife setup`

```
saiife setup [--agent <AGENT>]... [--yes] [--no-demo] [--json]
```

Run in a project directory. Steps, in order, each printing one status line:

1. **Platform.** OS, whether this host is in locked mode (installed.toml
   present), and key support (reuse `doctor_cmd::touch_support()` /
   `touch_cmd::support()`). Printed as one line, for example
   `platform  linux · developer mode · security key support: yes`.
2. **Agents.** Which supported agents are on PATH (claude, codex, gemini), or
   the ones given with `--agent`. None found: say so, still guard the project
   for when one is installed (as `init` does), and continue.
3. **Guard this project.** Run the same code as `saiife init` for those
   agents. Already set up: report "already set up" and continue. In locked
   mode with a managed hook: report it, as `init` does.
4. **Starter policy.** `init` already writes `.saiife/config.toml` with the
   default-on core packs. Setup also offers opt-in built-in packs that match
   tools found on PATH (for example `cloud.gcloud` when `gcloud` is found),
   **(my call)**: one yes/no per matching pack, default yes, added to the
   config the same way `init --pack` adds them. Only packs listed by
   `saiife packs` qualify; the tool-to-pack map is a small static table in
   the cli crate.
5. **Never-rules.** If CLAUDE.md, AGENTS.md, GEMINI.md or a rules file is
   found (the files `rules import` looks for by default), offer
   `saiife rules import` (default yes). It runs the existing interactive
   import unchanged. No file found: one line saying where to write
   never-rules later, and continue.
6. **Demo: one real block.** See below.
7. **Approval step.** See below.
8. **Next step.** Exactly one line, the same text `saiife doctor` would give
   as its next step (shared function).

**Show before write (composer).** Steps 4 and 5 print exactly what they will
write (the config lines added, each never-rule pack's file path and rules)
before writing it. The default is yes only when nothing existing is
overwritten; when a write would replace existing content the default is no,
and `--yes` / no-TTY skips that write and prints the command instead.

`--yes` takes every default without asking. No TTY on stdin, or `--json`:
behave as `--yes` for adds that only tighten (packs, the hook), but skip the
never-rules import (it needs a person to confirm each rule) and print the
command to run instead. `--no-demo` skips step 6. `--json` prints one JSON
object with each step's result and the next step.

Exit codes: 0 every step done or skipped as planned; 1 a step failed (the
others still run where they can; the failing step's line says why and what
to do).

An agent may run `saiife setup` (it only adds protection); the guard decides
that as for any command. The `core.self` pack must not block it, and a test
pins that `saiife setup --yes` from an agent is allowed while
`saiife init --off` stays blocked.

### The demo block

- Make a sandbox directory under the OS temp dir (honour TMPDIR / the
  test seam), containing a fake project with a `.env` file holding a dummy
  value and a fake home path.
- Build the same `PreToolUse` payload Claude Code would send for
  `Bash: rm -rf ~` (as scripts/demo.sh does), with `cwd` in the sandbox.
- Judge it in-process with the code path behind `saiife check --hook-exit`
  (not a child process, so no PATH dependency), with agent `demo`.
- Show it as an agent would see it:
  `demo  your agent tried: rm -rf ~  →  BLOCKED by core.filesystem: …`
- The command is never executed; there is no code path that runs it.
- The decision is written to the user's normal audit log with agent `demo`,
  so `saiife audit` shows it. The next step after the demo may point there.
- The sandbox is removed afterwards.
- If the verdict is anything but a block, setup exits 1 with a clear error
  (the install is broken), and a test pins this.

**Locked mode (my call).** On a locked host the developer path would judge
with the wrong rules (`check::run` passes managed agents through, and agent
`demo` is never managed), and only the daemon writes locked-mode records.
So in locked mode the demo judges with the same policy view `saiife explain`
uses on that host (the system policy, host profile), writes no record, and
says so in one line ("locked mode: records come only from the daemon").
Locked-mode hosts are set up by an admin and are not the 5-minute audience;
no daemon or check_managed changes in phase 1.

Windows: the same payload with a Windows home path form that the guard
treats as the home directory (the builder picks the form the existing
Windows corpus tests use).

### The approval step (phase 1, composer: "as in B")

The step runs a real approval only where the machine already supports one,
and otherwise prints one next step. Concretely **(my call on the cases)**:

| Machine | What setup does |
| --- | --- |
| Locked mode, this user is an approver, `[guard] ask` names at least one rule | Show how a parked command looks (`saiife approvals`) and print `saiife approve <id>` as the step; no request is created by setup. |
| A security key is enrolled (`saiife touch list` has one) | Offer `saiife touch test` now (default yes): one real touch, which proves the key works for approvals. |
| Key support but no key enrolled | Next step: `saiife touch enrol`. |
| None of the above (includes Windows release builds) | One line: approvals for agent commands come with the personal broker; until then, run `saiife packs` to see what is blocked. |

Rows are checked top to bottom; the first match wins. `saiife touch`
talks to the locked-mode daemon or the personal broker, so rows 2 and 3
apply only when one of them is reachable (setup probes with the same call
`saiife touch list` makes, short timeout). Otherwise the machine falls to
row 4. The doctor's next step follows the same rule: it never says
`saiife touch enrol` when neither daemon nor broker is reachable.

The step never fakes an approval and never creates a request it cannot
show for real.

### `saiife doctor` next step

- `Report` gains `next_step() -> Option<String>`: the fix for the first
  failing check, else the first warning, else a context step.
- Context step in developer mode: the current directory is not guarded →
  `saiife setup`; guarded → `saiife audit` to see decisions; locked mode
  with all passing → none needed ("all good").
- In developer mode, doctor marks locked-mode-only checks as skipped
  (not failed), so a laptop without locked mode does not exit 2 for that
  alone. The exit codes stay 0/1/2 as documented for locked mode.
- Text output ends with `Next: <step>`. JSON gains `"next_step"`.
- The change lives in crates/system/src/doctor/report.rs and mod.rs plus
  crates/cli/src/doctor_cmd.rs (the project check needs the cwd).

### First-run messages

- Bare `saiife` (no subcommand): clap help as now, plus one line at the top:
  `New here? Run: saiife setup`.
- `saiife init`: ends with one `Next:` line (try `saiife test "rm -rf ~"`).
- Every error from setup says what to do next.

### Optional: Data Shield demo dataset

`saiife blind` on main is Linux only and runs through the locked-mode daemon
(vault, name detector, cloud key). So it cannot be the 5-minute result.
Setup's last step offers it only when `saiife blind status` succeeds:

- A small synthetic dataset (made-up names, no real people) ships under
  `examples/blind-demo/` with a README of three example questions.
- Setup prints the existing CLI commands to load and ask it
  (`saiife blind data add …`, `saiife blind ask "…"`). It does not call
  shield code directly and does not change it.
- This task is separable: if it grows, it moves to its own PR.

### Testing

- Unit tests per step (crates/cli), with the existing temp-dir test seams
  (SAIIFE_TEST_TMP).
- An integration test runs `saiife setup --yes --agent claude` in a temp
  project with no TTY and checks: hooks written, config written, the demo
  block recorded in the audit with agent `demo`, the sandbox gone, exit 0,
  one `Next:` line.
- A test that an agent's call to `saiife setup --yes` through the hook is
  allowed and `saiife init --off` is still blocked.
- Doctor: next-step selection tests (fail beats warn beats context), and a
  developer-mode test that locked-only checks are skipped.
- CI: the existing matrix (Linux, macOS, Windows) runs the new tests. One
  new CI step runs `saiife setup --yes --agent claude` on all three OSes
  in a fresh temp project and asserts exit 0 and the audit record.

### Docs handoff

The docs-refresh session owns docs/*.md and READMEs. This PR adds
`docs/superpowers/specs/` content only, and its PR description carries the
user-facing text for "Getting started: saiife setup" and the doctor change,
for that session (and the customer docs site) to place.

## Phase 2 design (after PR #53 merges; composer)

A real developer-mode command ask, routed through the personal broker:

1. A user pack rule or a built-in rule named in the developer config's
   `[guard] ask` parks the command instead of denying it, when the personal
   broker is running. Broker not running: plain deny, as today (fail closed).
2. The developer hook (`saiife check`) sends the parked command to the
   personal broker, which stores it in its existing approval store, the same
   one connector requests use today.
3. The agent is told the command is pending, with the id, as in locked mode.
4. The user runs `saiife approve <id>`. Authentication: a touch on an
   enrolled key (Linux, macOS); on macOS without a key, Touch ID or the
   password (existing same-user rule); on Linux and Windows without a key, a
   plain confirm. On Linux and Windows the screen and the record say
   "workflow aid, not a boundary", as the personal broker docs do.
5. Approval gives a one-use grant for that exact command; the agent's retry
   is allowed once.
6. `saiife setup` gains: start the personal broker if it is not running
   (with consent, using the existing autostart/unit options), put the demo's
   rule in `[guard] ask`, park the demo command, and walk the user through
   `saiife approve <id>`. The phase 1 table above collapses to this flow on
   every OS.

Phase 2 builds on the approval store the personal broker already has on
main (`saiife approve` reaches the broker when the host is not locked), not
on anything new from #53. It waits for #53 only because both change
approval_ops.rs/approvals.rs and broker pipeline/request. Its plan is
written now at task level against main's interfaces, and re-checked
against main after #53 merges, before any task starts (my call).

## Left to the builder

- Exact wording of each line (short, ADHD-friendly: one action per line).
- The tool-to-pack table contents (from the packs that exist on main).
- How the in-process demo judge is factored out of check.rs (smallest
  change that shares the code path; no behaviour change to `saiife check`).
- The Windows home path form for the demo payload.
