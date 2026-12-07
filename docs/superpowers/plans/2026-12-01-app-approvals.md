# App approvals (saiife-mobile app key) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A paired Android phone can enrol its biometric-only touch key ("app key") at pairing and approve a box land or a guard approval with it, under the same level table, nonce/expiry/epoch rules and WYSIWYS text rules the app enforces.

**Architecture:** The app key is enrolled as an ordinary `saiife_touch::Credential` (kind `webauthn`, rp id `app.saiife.local`, single origin `saiife-app:<device_id>`), held and stored by the existing passkey slot of the pairing (no change to `Workspace::finish_pair_with`/`confirm_pair_with` signatures), so revoke (CLI-T6) already removes it. The verifier in `crates/touch` is reused unchanged; the daemon accepts the app origin only for the frame's own verified device id, only for `box.land` and `approval.approve`, and only when the signed action passes the app's showable-text allowlist. Touch requests carry the CLI-T7 preimage (`action`).

**Tech Stack:** Rust (ring, serde_json, unicode-normalization =0.1.25, unicode-properties 0.1.5 already in Cargo.lock; no new crates: the build is offline).

**Spec:** saiife-mobile `docs/superpowers/specs/2026-11-12-saiife-mobile-design.md` §6 and §14 (copy at `.superpowers/mobile-design.md`, not committed). App formats: saiife-mobile branch `android-v1-app`, `android/feature/src/main/kotlin/com/saiife/feature/touch/{SignedAction,Wysiwys,Assertion}.kt`.

## Global Constraints

- Frozen vectors in `crates/wire/tests/vectors/*.json` stay byte-identical. New vectors go in a new file.
- App rp id: `app.saiife.local`. App origin: `saiife-app:<device_id>` where `<device_id>` is the frame's verified device id (`device_id_of(device_pub)`), never anything the phone claims.
- App credential id: the first 16 bytes of `SHA-256(touch_pub[65])` (`Assertion.credentialId`).
- The app's authData is `SHA-256("app.saiife.local") ‖ 0x05 ‖ counter BE4` with counter always 0 (StrongBox/TEE keys do not count). Replay protection is the daemon's single-use nonce, expiry and epoch, never the counter.
- Touch signatures (assertion and app-key `pop_sig`) are DER ECDSA P-256/SHA-256. Device-key and read-key signatures are raw `r‖s` 64 bytes (the app's `Signer.signRaw`).
- Signable charset (coordinator ruling 2026-12-01, the app switches to it; ONE definition in `crates/touch/src/showable.rs`): names (class, field keys) match `^[a-z0-9_.:-]{1,64}$`; texts (summary, field values) are ≤ 512 chars, already NFC, and every char is printable ASCII U+0021–U+007E, or U+0020 only as a single inner space (no leading/trailing space, no run of 2+), or U+00C0–U+00FF except U+00D7 and U+00F7, or U+0100–U+017F. Nothing else (no RTL, other scripts, fullwidth/math alphanumerics, default-ignorables, combining marks, non-ASCII spaces, controls). Empty text is allowed. An action outside it stays approvable on the machine and the web; the daemon marks it `"app_signable": false` in the touch request (begin answer and inbox item) and refuses an app-origin proof for it.
- Overlap: another branch edits `crates/daemon/src/workspace.rs`, `ops.rs`, `crates/cli/src/workspace_cmd.rs`. Do not edit them beyond the one `Device` literal Task 2 must touch. New daemon code goes in a new module `crates/daemon/src/workspace_app.rs`.
- Env for every cargo/node command: `source .superpowers/env.sh`; `-j 4`, `--test-threads=4`. No sudo, docker, git stash, /tmp, network.
- Commits end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## Review Focus

- A proof whose clientDataJSON origin is `saiife-app:<other device>` sent over this device's session: refused (`touch_mismatch`). Test in Task 4.
- The same valid app proof sent twice (counter 0 both times): the second is refused. Test in Task 4 (land and approval).
- An action whose summary or a field value holds a bidi control, ZWJ, combining mark, NBSP, an arrow, a double space or a Cyrillic letter: the app origin is refused (`touch_not_signable`), the browser origin is unchanged. Test in Task 4; table vector in Task 5.
- A pair request with `app_key` whose `device_sig` is by another key, whose `pop_sig` is over another pair id, or whose touch key equals the device key: the whole request is refused and nothing is held. Test in Task 2/3.
- A pair request with both `passkey` and `app_key`: refused (one touch credential per pairing). Test in Task 3.

---

### Task 1: `saiife-touch`: app credential, showable allowlist, signed action

**Files:**
- Create: `crates/touch/src/app.rs` (app constants and credential), `crates/touch/src/showable.rs` (allowlist)
- Modify: `crates/touch/src/action.rs` (SignedAction), `crates/touch/src/lib.rs` (exports), `crates/touch/Cargo.toml` (unicode-normalization `=0.1.25`, already in Cargo.lock; no general-category tables are needed)

**Interfaces (Produces):**
- `pub const APP_RP_ID: &str = "app.saiife.local";`
- `pub const APP_ORIGIN_PREFIX: &str = "saiife-app:";`
- `pub fn app_origin(device_id: &str) -> String`
- `pub fn app_credential_id(touch_pub: &[u8; 65]) -> Vec<u8>` (16 bytes)
- `pub fn app_credential(touch_pub: &[u8; 65], device_id: &str, label: &str, owner_uid: u32, now_ts: &str) -> Result<Credential, TouchError>`: kind `"webauthn"`, rp_id `APP_RP_ID`, origins `[app_origin(device_id)]`, sign_count 0, aaguid 32 zero hex chars, public key `CoseKey::Es256` from the point (refuse a non-point).
- `pub fn showable_name(s: &str) -> bool`, `pub fn showable_text(s: &str) -> bool`
- `impl ActionRecord { pub fn signable(&self) -> bool }`: class name, every field key are showable names; summary and every value showable texts.
- `#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)] pub struct SignedAction { instance_id: String /*hex32*/, request_id: String /*decimal*/, nonce: String /*hex64*/, expires_at: u64, canonical: String }` (field order as listed; `deny_unknown_fields`) and `impl ActionRecord { pub fn signed_action(&self) -> SignedAction }`. Lowercase hex.

- [ ] Tests first (in the new modules): `app_credential_fields` (rp id, origin, id = sha256(pub)[..16], kind), `app_credential_rejects_non_point`; `showable_table`: true for `"Land 12 files into main"`, `"café"`, `"Łódź"`, `"ÀÿĀſ"`, `"a-b_c/d:e"`, `""`; false for `" a"`, `"a "`, `"a  b"`, `"a×b"`, `"a÷b"`, `"main ← feature"`, `"€5"`, `"ƀ"` (U+0180), `"a\u{202E}b"`, `"a\u{200D}b"`, `"e\u{0301}"`, `"a\u{00A0}b"`, `"a\tb"`, `"a\nb"`, `"\u{7F}"`, `"\u{FF21}"` (fullwidth A), `"\u{1D400}"` (math bold A), `"\u{05D0}"` (Hebrew), `"Ж"`, `"\u{FE0F}"`, a 513-char string; `showable_name`: true `secret:sensitive`, `body_sha256`; false `Land`, `""`, 65 chars, `"é"`. `signable_rejects_bad_field`; `signed_action_matches_challenge` (SHA-256 of DOMAIN‖decoded fields‖SHA-256(canonical) equals `challenge(&rec)` for the fixture).
- [ ] Verifier test `app_assertion_counter_zero_verifies_twice` in `crates/touch/src/verify/tests.rs`: an ES256 soft key, an app credential, authData with counter 0 and flags 0x05, clientDataJSON `{"type":"webauthn.get","challenge":<b64u>,"origin":"saiife-app:<id>"}` compact in that order; `verify` accepts it twice (the counter does not protect: the doc comment on `verify_parts` must say replay protection is the caller's single-use nonce). Also `app_assertion_wrong_device_origin` → `Mismatch`.
- [ ] Implement, `cargo test -p saiife-touch`, clippy, commit `feat(touch): the app key credential, the showable allowlist and the signed action (CLI-T1, CLI-T7)`.

### Task 2: `saiife-wire` + link: `app_key` and `read_key` in the pair request

**Files:** Modify `crates/wire/src/pair.rs`, `crates/wire/src/device.rs`, the `Device { .. }` literals (`crates/wire/src/{device,verify,pair}.rs`, `crates/daemon/src/{approval_ops,workspace}.rs` — add `read_key: None` only), `crates/link/src/local.rs:301`, `crates/link/src/hub.rs:984` (optional keys `["passkey", "app_key", "read_key"]`), and their tests.

**Interfaces (Produces):**
- `pub const APP_KEY_POP_DOMAIN: &[u8] = b"saiife-pair-app-key-v1 pop\n"; APP_KEY_SIG_DOMAIN = b"saiife-pair-app-key-v1 sig\n"; READ_KEY_POP_DOMAIN = b"saiife-pair-read-key-v1 pop\n"; READ_KEY_SIG_DOMAIN = b"saiife-pair-read-key-v1 sig\n";`
- `pub fn key_binding_msg(pair_id: &str, device_pub: &[u8; 65], key_pub: &[u8; 65]) -> Vec<u8>` = pair_id ASCII ‖ device_pub ‖ key_pub.
- `#[serde(deny_unknown_fields)] pub struct AppKey { public_key, credential_id, pop_sig, device_sig: String }` (b64u). `pop_sig` = DER by the touch key over `APP_KEY_POP_DOMAIN ‖ msg`; `device_sig` = raw 64 by the device key over `APP_KEY_SIG_DOMAIN ‖ msg`; `credential_id` = b64u(`saiife_touch::app_credential_id(pub)`).
- `#[serde(deny_unknown_fields)] pub struct ReadKey { public_key, pop_sig, device_sig: String }`: both raw 64, domains `READ_KEY_*`.
- `PairRequest { .., #[serde(default)] app_key: Option<AppKey>, #[serde(default)] read_key: Option<ReadKey> }`
- `pub fn verify_app_key(pair_id: &str, device_pub: &[u8; 65], k: &AppKey) -> Result<[u8; 65], WireError>` and `pub fn verify_read_key(..., k: &ReadKey) -> Result<[u8; 65], WireError>`: point check, key differs from the device key (and read differs from touch, checked in `Offers::request`), both signatures, credential id. Errors are `WireError::Malformed` with plain messages.
- `Offers::request` verifies both when present (before marking the offer requested; a bad key refuses the request and keeps the offer open) and sets `device.read_key = Some(b64u(read pub))`.
- `Device { .., #[serde(default, skip_serializing_if = "Option::is_none")] pub read_key: Option<String> }` (CLI-K1 storage only; the read key authorises nothing yet).

- [ ] Tests: `app_key_verifies`, `app_key_wrong_device_sig`, `app_key_pop_for_other_pair`, `app_key_is_device_key`, `app_key_wrong_credential_id`, `read_key_verifies_and_is_stored`, `read_key_same_as_touch_key_refused`, `pair_request_unknown_field_still_refused`, `device_list_without_read_key_parses_and_round_trips` (old `devices.json` unchanged on save), link: local and hub pair accept `app_key`/`read_key`, still refuse an unknown key.
- [ ] Implement, `cargo test -p saiife-wire -p saiife-link`, `cargo test -p saiife-wire --test frame_vectors` (frozen vectors unchanged), clippy, commit `feat(wire): app_key and read_key in the pair request (CLI-T1, CLI-T5, CLI-K1 storage)`.

### Task 3: daemon: enrol the app key at pairing

**Files:** Create `crates/daemon/src/workspace_app.rs` (+ `mod` line in `lib.rs`); modify `crates/daemon/src/workspace_link.rs` (`pair_finish` only); tests next to the existing passkey pairing tests (`crates/daemon/src/workspace_ops.rs` tests module may be read for the harness; new tests go in `workspace_app.rs` or `crates/daemon/tests/`).

**Interfaces:**
- Consumes: Task 1 `app_credential`, Task 2 `verify_app_key`.
- Produces: `pub(crate) async fn app_key_credential(ctx: &Arc<Ctx>, pr: &PairRequest, k: &AppKey, now: u64) -> Result<Credential, Refused>` (owner uid of the offer as `passkey_for` does; label check; device id = `device_id_of(device_pub)`; refusal rule `app_key_refused`).
- `pair_finish`: both `passkey` and `app_key` → `bad_request` "a pairing takes a passkey or an app key, not both"; `app_key` → its credential is passed as the held credential to `finish_pair_with` (same slot as a passkey). Audit `pair_request` gets `extra.app_key: true`.

- [ ] Tests: `pair_with_app_key_then_confirm_stores_credential` (after confirm: device `touch_credentials == [b64u(sha256(pub)[..16])]`, the owner's touch store holds a credential with rp id `app.saiife.local` and origin `saiife-app:<device_id>`), `pair_with_app_key_reject_stores_nothing`, `pair_with_bad_app_key_holds_nothing` (offer stays open), `pair_with_passkey_and_app_key_refused`, `revoke_removes_app_key` (CLI-T6), `whoami_lists_app_credential`.
- [ ] Implement, `cargo test -p saiife-daemon --lib workspace` plus the new tests, clippy, commit `feat(daemon): enrol the app touch key at pairing (CLI-T1, CLI-T4)`.

### Task 4: daemon: accept app-key touches (CLI-T2, T3, T7)

**Files:** Modify `crates/daemon/src/workspace_touch.rs` (`web_assertion`, `verify_frame`, `begin`), `crates/wire/src/source.rs` (`PendingView.action`), `crates/daemon/src/workspace_app.rs` (helpers); tests in `crates/daemon/tests/workspace_land.rs` (features `fake-vmm,boxes`) and the `workspace_touch.rs` tests module / approval tests.

**Interfaces:**
- `web_assertion(p, origins, device_id: &str)`: the clientDataJSON origin is accepted when it is in `origins` or equals `saiife_touch::app_origin(device_id)` with `device_id` the frame's verified device; returns the origin.
- In `verify_frame`, when the origin is an app origin: the action must be `box.land` or `approval.approve` (else `touch_mismatch` "the app key approves lands and requests only"), and the bound `ActionRecord` must be `signable()` (else Forbidden rule `touch_not_signable`, "this action has text the app cannot show; approve it on the machine or in the web Workspace"). Check signable before the challenge is spent for land; for approval after consume is fine.
- The rp id always comes from the stored credential (CLI-T2), never from the origin.
- CLI-T7: `workspace.touch.begin` answer gets `"action": rec.signed_action()`; `PendingView` gets `#[serde(default, skip_serializing_if = "Option::is_none")] pub action: Option<SignedAction>` filled by `view()` (so `box.inbox` items carry it). Both always present, plus `"app_signable": rec.signable()` next to `action` in the begin answer and as `PendingView.app_signable: bool` (`#[serde(default)]`). The daemon refuses an app-origin proof when not signable.

- [ ] Tests: `app_land_touch_lands` (end to end over a device frame with an app proof), `app_land_replay_refused` (same proof twice: second `touch_failed`), `app_approval_touch_approves` and `app_approval_replay_refused`, `app_origin_of_other_device_refused`, `app_proof_on_steer_refused`, `app_land_not_signable_refused` (summary with U+202E) while the browser passkey path still accepts the same record, `begin_answer_carries_signed_action` (`SHA-256(preimage) == challenge`, `canonical == rec.canonical_action()`), `inbox_items_carry_signed_action`, `app_signable_false_for_arrow_summary` (begin and inbox flag false, browser still approves), `expired_app_touch_refused`.
- [ ] Implement, run `cargo test -p saiife-daemon --features fake-vmm,boxes --test workspace_land` and `--lib workspace_touch approval`, `cargo test -p saiife-wire`, clippy, commit `feat(daemon): approvals signed by the app key (CLI-T2, CLI-T3, CLI-T7)`.

### Task 5: vectors and `box.diff {max_bytes}` (CLI-V8, CLI-H4)

**Files:** Create `crates/wire/tests/vectors/app-touch-v1.json`, `crates/wire/tests/app_touch_vectors.rs`; modify `crates/daemon/src/workspace_link.rs` (`a::BOX_DIFF` arm only) and its tests.

- Vector file (fixed P-256 keys given as private scalars + raw publics; signatures generated once and frozen): `enrol` {pair_id, device_pub, touch_pub, read_pub, key_binding_msg hex, app_key object, read_key object}; `touch` {action record fields, canonical, preimage hex, challenge hex, short_code, signed_action object, device_id, origin, auth_data hex (counter 0), client_data_json text, signed_bytes hex, signature DER b64u, credential_id, touch_proof object}; `signable_text` [{text, ok}] and `signable_name` [{name, ok}] covering Task 1's table (accepted and rejected examples, the shared list both sides test against). The test recomputes every deterministic value, verifies every frozen signature, runs `saiife_touch::verify` on the assertion twice (counter 0), and checks the showable table.
- `box.diff {id, max_bytes?}`: `max_bytes` an integer 1..=`MAX_DIFF_BYTES`; `unified` cut at the last line end at or below it, `truncated = true` when cut; out of range or not an integer → `invalid`. `diff_sha256` stays the full diff's.
- [ ] Tests: `app_touch_vectors` (all the above), `box_diff_max_bytes_cuts_at_line_end`, `box_diff_max_bytes_out_of_range`.
- [ ] Commit `test(wire): app touch vectors (CLI-V8); feat(daemon): box.diff max_bytes (CLI-H4)`.

## Deferred (follow-ups)

CLI-T8 (signed diff stats; needs the `risky_paths` vocabulary), CLI-K1 `inbox.summary` and read-key frames, `box.push`/`box.pr` over the link (`LATER`), CLI-S1, the machine name in hello, `agent` on boxes, a failed box state, refusing a land over the remote.
