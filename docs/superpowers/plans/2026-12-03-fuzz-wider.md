# Wider fuzzing Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Fuzz every parser that untrusted input reaches on `main`, with property asserts, seed corpora, and a nightly schedule under ~4 h.

**Architecture:** One cargo-fuzz crate (`fuzz/`, own workspace). One `fuzz_targets/<name>.rs` per parser family, each with a seed dir `fuzz/corpus/<name>/`. A single list `fuzz/targets.txt` (`<name> <group>`) drives both `ci.yml` (30 s smoke per target) and `fuzz-nightly.yml` (20 min per target, group `a` on even days, `b` on odd days; `workflow_dispatch` can pick `a`, `b` or `all`).

**Tech Stack:** Rust nightly-2026-10-01, cargo-fuzz 0.12.0, libfuzzer-sys 0.4.

**Spec:** `/home/jonas/projects/personal/saiife/handoffs/02-fuzz.md` (+ inventory in the ledger `.superpowers/sdd/2026-12-03-fuzz-wider/progress.md`).

## Global Constraints

- Do NOT edit `crates/shield*`, `crates/daemon/src/blind*`, `crates/policy/src/blind.rs`, `docs/*.md`, READMEs. Shield is fuzzed through its pub API only; shield bugs go to the owner report.
- Library crates are not edited on `fuzz-wider`. A real crash is fixed TDD on a separate branch `fuzz-fix-<name>` off `origin/main`.
- New deps: exact pins, ≥ 14 days old; prefer path deps on workspace crates and versions already in the workspace `Cargo.lock`.
- Cargo: `nice -n 10 env CARGO_BUILD_JOBS=2 cargo +nightly-2026-10-01 fuzz ...` with `RUSTFLAGS='--cfg curve25519_dalek_backend="serial"'`. One build at a time per agent.
- TMPDIR/SAIIFE_TEST_TMP: `mktemp -d -p /home/jonas/projects/personal/saiife`; remove by literal path after.
- Targets must be deterministic and filesystem-free (no temp files, no network, no clock: pass fixed `now`).
- An assert in a target states a real invariant of the code. If the assert itself is wrong, fix the target; if the code breaks it, keep the crash input under `fuzz/artifacts/` and report it.

## Deferred (not on main yet)

- `showable_diff` (differential `showable_text`/`showable_summary` vs a reference impl) and `hub_claim` (`hub_claim_msg` injectivity) need PR #53 (`daemon-app-approvals`) and PR #52 (`pairing-claim-after-proof`), both do-not-touch. Follow-up branch after they merge; the reference semantics are recorded in the ledger.
- link WebSocket/hub parsers are private (`crates/link/src/ws.rs`, `hub.rs`); fuzzing them needs a pub seam or an in-crate harness — owner decision.

## Review Focus

1. Oversized inputs (deep JSON, long lines) — targets must not OOM/timeout at libFuzzer's default `-max_len` 4096; assert documented caps.
2. Non-UTF-8 bytes — every `&str` parser gets a `from_utf8` gate, and byte parsers get raw bytes.
3. Replay/state: a stateful parser (Verifier, Channel) must reject after misuse — asserted in T1.
4. Streaming vs whole (masker chunking) must agree — asserted in T4.
5. Fail-open paths (guard budget timeout) — target sets a budget and never asserts on "allowed" for timed-out evaluations.

---

### Task 0: Scaffold (coordinator)

**Files:** Modify `fuzz/Cargo.toml`, `fuzz/Cargo.lock`, `.github/workflows/ci.yml`, `.github/workflows/fuzz-nightly.yml`. Create `fuzz/targets.txt`, `fuzz/run.sh`, stub `fuzz/fuzz_targets/<new>.rs` for every new target.

**Produces:** deps `saiife-wire` (feature `fake`), `saiife-touch`, `saiife-policy`, `saiife-audit`, `saiife-boxproto`, `saiife-mcp`, `saiife-guard`, `saiife-shield`, `serde_json` (workspace pin); a `[[bin]]` per new target; `fuzz/run.sh <group|all> <seconds>` loops `targets.txt`.

- [ ] Stubs build: `cargo fuzz build` succeeds for all bins.
- [ ] `fuzz/run.sh all 5` runs every target 5 s.
- [ ] Commit.

### Task 1: wire targets

**Files:** `fuzz/fuzz_targets/{wire_frame,wire_seal,wire_pair,json_strict}.rs`, corpora.

- `wire_frame`: `saiife_wire::frame::parse_body` — on `Ok(f)`: re-serialize → `parse_body` gives `f`; `v==1`, `0 < expires_at-issued_at <= 300`, action matches `[a-z0-9._]{1,64}`. Also feed bytes as `SignedFrame` JSON → `Verifier::check` with the device from `crates/wire/tests/vectors/frame-v1.json` and a fixed `now`; never `Ok` unless the signature is the vector's; a repeated accepted frame returns `Replayed`. Seeds: frame-v1 body and signed frame.
- `wire_seal`: build a channel pair (`MachineHandshake` + `seal::TestBrowserEnd`, feature `fake`, deterministic rng); fuzz bytes → `Channel::open` never `Ok`; after first `Err` every call `Err`. Second mode (byte 0): split input into messages, seal on one side, open on the other → equal. Also `MachineHandshake::finish` on fuzzed ephemeral/sig/pub never panics.
- `wire_pair`: `pair::parse_fragment` round-trip with `pair::fragment`; `device::DeviceList::parse` round-trip (sorted). Seeds: pair-v1.json.
- `json_strict`: differential `saiife_wire::frame::strict_json` vs `saiife_broker::pipeline::strict_json` vs `saiife_mcp::codec::parse_strict` (mcp may refuse extra depth only); `Some(v)` ⇒ `serde_json::from_slice::<Value>` gives `v`.

### Task 2: touch, policy, audit

**Files:** `fuzz/fuzz_targets/{touch_assertion,policy_project,audit_record}.rs`, corpora.

- `touch_assertion`: byte 0 selects mode. (a) JSON → `saiife_touch::Assertion` → `verify` against the credential/record from `crates/touch/tests/vectors/webauthn-l3-es256.json`, fixed `now`: any input ≠ the vector's assertion is `Err`. (b) `authdata::parse` never panics. (c) `CoseKey::parse`: on `Ok((k,n))`, `k.to_cose()` re-parses to `(k, len)`. (d) `credential_from_attestation` never panics.
- `policy_project`: `parse_project(bytes)` → `merge_project(&system_packs, &overlay, mode)` for both modes; `Mode::Locked` ⇒ every `services[*].allow` empty; packs start with the system packs, deduped. Also `toml::from_str::<SystemConfig>` + pub `validate()`s; `parse_duration`, `Capability::parse`, `split_ask` never panic. Seeds: `crates/policy/tests/fixtures/**.toml`.
- `audit_record`: `serde_json::from_slice::<Record>` round-trip; `mask::mask` idempotent; `mask_cut(x,m).len() <= m`; `text::sanitize` output has no control/invisible chars; `sign::verify_b64` with fuzzed spki/sig never panics and is false for random input. Seeds: `crates/audit/tests/fixtures/v2*/2026-11.jsonl` lines.

### Task 3: guest/agent-facing parsers

**Files:** `fuzz/fuzz_targets/{boxproto_delta,mcp_decode,box_connect}.rs`, corpora.

- `boxproto_delta`: `frame::read_frame` loop over a `Cursor` → `delta::Reader::paths_only(Limits::default(), &mut sink)` `.push`… `.finish`; every accepted path passes `manifest::check_path`, no component folds to `.git`/`git~N`; `read_frame(write_frame(f)) == f`; `BaseManifest::parse` never panics. Seeds from `crates/boxproto/tests/delta_adversarial.rs`.
- `mcp_decode`: `codec::decode_line(data, max)`; `Ok(m)` ⇒ `decode_line(encode(m).trim_end()) == m`, `encode` has exactly one `\n`, at the end; `numbers_exact`, `raw_call_arguments` never panic; `saiife_daemon::mcp_ops::parse_arguments` never panics. Seeds from `crates/mcp/tests/codec.rs` fuzz table.
- `box_connect`: `saiife_daemon::box_gateway::egress::parse_connect`; `Ok((host,_))` ⇒ lowercase, no trailing dot, not an IP literal; `routes::{path_plain, percent_decode, query_has_key, is_id}` never panic.

### Task 4: broker, guard, shield

**Files:** `fuzz/fuzz_targets/{broker_masker,guard_eval,shield_sql}.rs`, corpora.

- `broker_masker`: first line = `;`-separated secrets, rest = body. `Masker::new`; `mask_bytes(body)` contains no secret with len ≥ `MIN_VALUE_LEN`; feeding body in fuzz-chosen chunks through `mask_chunk` with carry yields the same bytes as `mask_bytes`. `oauth2::parse_token` never panics.
- `guard_eval`: `with_fs_view(FsView::Lexical, ..)`, `Engine::new(builtin_packs().0).with_budget(..)`; `evaluate_in` for each dialect never panics; lexers (`split_segments_noted`, pwsh, cmdexe, `canon::expand_braces` bounded) never panic; `payload::classify` and `command_from_hook_json` never panic.
- `shield_sql`: `saiife_shield::sql::validate(sql, &schema, &[], &params)` with the schema copied from `crates/shield/tests/common/mod.rs` into the target; on `Ok(v)`: `v.sql == v.ast.to_string()`, ≤ 32 unique output columns, `entity_filters.len() == entity_params.len()`. Also `plan::parse_reply` never panics.

Each task: write targets + 3–10 seeds per target → `cargo fuzz build <t>` → `cargo fuzz run <t> -- -max_total_time=60` clean → hand back (coordinator commits).

### Task 5: 10-minute runs + crash triage (coordinator)

- [ ] Run each new target 600 s (`fuzz/run.sh` style), at most 2 at a time.
- [ ] Minimize crashes (`cargo fuzz tmin`); classify target bug vs code bug.
- [ ] Code bugs: `fuzz-fix-<name>` branch, systematic-debugging + TDD regression test in the owning crate; shield bugs → owner report only.

### Task 6: Final opus review + one fix wave, then PR `fuzz-wider`.
