# First-run phase 2 Implementation Plan (held until PR #53 merges)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

> **Status: HELD.** Start only after PR #53 (daemon-app-approvals) merges and the composer says go. Before Task 1, re-read every file named below on the fresh main and update the interfaces here; #53 changes approval_ops.rs, approvals.rs and broker pipeline/request.

**Goal:** In developer mode, a command whose deny rule is listed in the developer config's `[guard] ask` is parked with the personal broker instead of denied; `saiife approve <id>` grants it once; `saiife setup` walks a new user through one real approval on Linux, macOS and Windows.

**Architecture:** The developer hook (`check.rs`) reuses the locked-mode ask flow from `check_managed.rs` (`approval.create` after a deny whose rule is in `[guard] ask`, `grant.consume` before judging) but sends it to the personal broker socket (`saiife daemon --user`), whose daemon already owns the approval store and the one-use grants (`crates/daemon/src/grants.rs`). Broker not running → plain deny (fail closed). Authentication on approve follows the existing same-user rules plus touch.

**Tech Stack:** Rust, existing crates; no new dependencies.

**Spec:** `docs/superpowers/specs/2026-12-03-first-run-design.md`, section "Phase 2 design".

## Global Constraints

- Same as the phase 1 plan's Global Constraints, except that phase 2 may change approval_ops.rs, approvals.rs and broker pipeline/request (after #53).
- Fail closed: no broker, broker error, timeout, or masked/cut input → plain deny, exactly as today.
- On Linux and Windows without a touch key, the approve screen and the approval record say `workflow aid, not a boundary`.
- A grant is one use, for the exact command (raw_sha256), agent, project and tool, as in locked mode.
- Core crates stay tokio-free.

## Review Focus

1. Broker stopped between park and approve: the agent's retry is denied, nothing is allowed without a grant.
2. The agent edits the command by one character after approval: denied (grant key mismatch).
3. Two projects, same command: a grant in one never allows the other.
4. Windows broker (named pipe) parity: the same flow and messages as Unix.
5. `[guard] ask` naming a rule that does not exist in developer mode: config error at load, never a silent allow.

## Tasks (outline; expand to full steps after #53 merges)

### Task 1: Developer `[guard] ask` config
- Files: crates/policy (developer config `[guard] ask`, reuse `check_guard_ask`), crates/cli/src/check.rs (read it).
- Tests: load accepts known rule ids, rejects unknown (Review Focus 5).

### Task 2: Park through the personal broker
- Files: crates/cli/src/check.rs (after a deny whose rule is in `ask`: call the broker's `approval.create` as check_managed.rs does; before judging: `grant.consume`), a small shared helper extracted from check_managed.rs if both can use it unchanged.
- Daemon side: confirm personal mode admits `approval.create` / `grant.consume` for a same-uid peer (crates/daemon/src/personal.rs `admits`); add only what is missing.
- Tests: park → pending message with id; approve → retry allowed once, second retry denied; broker down → deny (Review Focus 1, 2, 3).

### Task 3: Approve authentication and labels
- Files: approve path in crates/cli/src/approvals_cmd.rs and the daemon approval ops (post-#53 shape).
- Touch key enrolled → touch required (existing); macOS without key → Touch ID / password (existing same-user rule); Linux/Windows without key → plain confirm with `workflow aid, not a boundary` on screen and in the record.
- Tests per platform cfg; Windows named-pipe test in tests/windows_personal.rs (Review Focus 4).

### Task 4: Setup walks through one approval
- Files: crates/cli/src/setup_cmd/approval.rs, setup_cmd/demo.rs.
- With consent: start the personal broker if not running (existing `daemon --user` autostart / unit options, never a system service), add the demo rule to the developer `[guard] ask` (show before write), park the demo command in the sandbox, print `saiife approve <id>`, wait for the user (interactive only), show the granted retry. Non-interactive: print the steps instead.
- The phase 1 row table collapses to this flow on every OS where the broker runs.
- Tests: setup with a test broker (tests/common/personal.rs) parks and the approve completes.

### Task 5: Final review and fix wave
- Opus review of the branch against spec and plan; one fix wave; PR.
