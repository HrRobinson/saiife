# saiife Team tier: implementation plan (foundation: tracks A and B)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the two foundations of the Team tier in parallel:
- **(A)** `crates/org`, the pure Rust org-statement chain: snapshots, signature rules, grant versus remove, recovery and freshness.
- **(B)** hub org accounts, members, invites, per-seat Team billing, the `team` plan and the `saiife_orgs` claim.

**Architecture:** Track A is a sans-IO, tokio-free library in saiife-cli. It reuses `saiife_touch::verify::verify_parts` for WebAuthn and FIDO2 assertions, and it decides on its own whether a machine may move from one org head to the next. Track B is FastAPI and SQLAlchemy in saiife-hub. It adds org tables, a separate `org_subscriptions` table (Stripe quantity = seats), and a `team` plan row. Neither track depends on the other. They meet in phase T2-integration, which gets its own plan.

**Tech stack:**
- Rust 2021. `ring =0.17.14`, `serde`, `serde_json`, and `saiife-touch` (path; dev feature `soft`).
- Python 3.12. FastAPI, SQLAlchemy async, Alembic, pytest-asyncio, Stripe.

**Spec:** `docs/superpowers/specs/2026-12-03-saiife-team-design.md` (approved by the owner on 2026-12-03). Section numbers below (§) refer to it.

## Phase map: why this plan covers A and B only

| Phase | Plan | Starts when |
|---|---|---|
| **A**: `crates/org` (spec §6.1 to 6.4, §8.2 rules) | **this plan, tasks A1 to A5** | now |
| **B**: hub orgs, seats and the `team` plan (spec §14, T1 hub part) | **this plan, tasks B1 to B5** | now, in parallel with A |
| T2-integration: `saiife org` CLI, daemon roster source, `org_head` link and acks, hub `org_statements` storage, app roster signing, Workspace org pages | `2026-xx-xx-saiife-team-t2.md` | A and B merged |
| T3: M-of-N quorum | `…-t3.md` | T2 merged and PR 53 (app approvals) merged |
| T4: org policy layer | `…-t4.md` | T2 merged |
| T5: org audit | `…-t5.md` | T2 merged |
| T6: SSO | `…-t6.md` | B merged |

**[call]** One plan for all 6 phases would have to guess interfaces that A and B decide. Each later plan is written from the merged code.

## Global constraints

- **Repos and worktrees:**
  - Track A works in saiife-cli worktree `.worktrees/team-org`, branch `team-org` off `origin/main`.
  - Track B works in a saiife-hub worktree at `/home/jonas/projects/personal/saiife/saiife-hub-team`, branch `team-orgs` off `origin/main`.
  - Never check out branches in a main worktree.
- **Do not touch:** `crates/shield*`, `crates/daemon/src/blind*`, `crates/policy/src/blind.rs`, user docs (`docs/*.md`, READMEs), or the branches listed in `handoffs/RULES.md`. `crates/touch` is read-only for this plan (use its public API only). If a change there looks necessary, stop and ask.
- **Machine load:**
  - Rust: `nice -n 10 env CARGO_BUILD_JOBS=2 cargo …`.
  - Run one test suite at a time.
  - `TMPDIR` and `SAIIFE_TEST_TMP` point at short dirs made with `mktemp -d -p /home/jonas/projects/personal/saiife`. Remove them afterwards by literal path.
- **Dependencies:** exact pins, each at least 14 days old. `crates/org` stays tokio-free (no tokio, directly or through a dependency).
- **Lints:** `[lints] workspace = true` (`unsafe_code = "forbid"`).
- **The hub can't grant power (§2, ruling R):**
  - `crates/org` refuses every assertion with rp id `saiife.com`.
  - Grants need rp id `app.saiife.local` or `org.saiife.local`.
  - rp id `workspace.saiife.com` is accepted only for statements that remove power and nothing else.
- **Hub billing:** no price, buy link or upgrade text may reach any mobile-facing API response. Seats are bought on the web only.
- **Commits:** every commit ends with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. Never force-push. The owner merges.
- **End:** an opus final review of each track's branch, then one fix wave.

## Review focus

1. **A one-person quorum through 2 devices.** An owner with 2 credentials signs a `root` change with both while `root_threshold = 2`. Expect refusal (`OrgError::Threshold`). Covered in A3.
2. **A fork or rollback served by the hub:** a statement with the right `seq` but the wrong `prev`, or a lower `seq`. Expect refusal (`OrgError::Chain`). Covered in A3.
3. **A removal disguised as a renewal:** a web-signed (`workspace.saiife.com`) statement that removes one member and quietly adds another, or only extends `valid_until`. Expect refusal (`OrgError::WebGrant`). Covered in A2 and A3.
4. **A recovery statement applied early, or not cancelled.** A machine at `now < valid_from` must keep the old head. An owner-signed statement extending the old head must cancel the pending recovery. Covered in A4.
5. **A Team subscription past grace keeps members on `team`.** `plan_for_user` must fall back to the member's personal plan 7 days after `current_period_end`. Covered in B3.

---

## Track A: `crates/org` (saiife-cli)

### Task A1: crate skeleton, types, canonical bytes and challenge

**Files:**
- Create: `crates/org/Cargo.toml`, `crates/org/src/lib.rs`, `crates/org/src/state.rs`, `crates/org/src/statement.rs`, `crates/org/src/error.rs`
- Test: `crates/org/src/statement.rs` (`#[cfg(test)] mod tests`)

**Interfaces:**
- Consumes: `saiife_touch::store::Credential`, `saiife_touch::verify::Assertion`, `saiife_touch::action::short_code`.
- Produces:
  ```rust
  pub enum Role { Owner, Admin, Approver, Member }            // serde: "owner" | "admin" | "approver" | "member"
  pub struct Member { pub id: String, pub name: String, pub role: Role,
                      pub credentials: Vec<Credential>,          // touch creds; rp id says where they sign (§6.5)
                      pub device_keys: Vec<String> }             // base64url SEC1 P-256 wire device keys
  pub struct OrgState { pub root_threshold: u8, pub policy_threshold: u8,
                        pub members: Vec<Member>,                // sorted by id
                        pub recovery_pub: String,                // base64url SEC1 P-256
                        pub policy_sha256: Option<String>, pub audit_key: Option<String> }
  pub enum Kind { Root, Roster, Policy, AuditKey }             // serde: "root" | "roster" | "policy" | "audit_key"
  pub struct Statement { pub org: String, pub seq: u64, pub prev: String,   // "sha256:<hex>", "" at seq 0
                         pub kind: Kind, pub state: OrgState,
                         pub issued_at: u64, pub valid_from: u64, pub valid_until: u64 }  // Unix seconds
  pub enum OrgSig { Touch { member: String, assertion: Assertion },
                    Recovery { #[serde(with="b64")] signature: Vec<u8> } }   // ASN.1 DER ECDSA P-256 SHA-256
  pub struct SignedStatement { pub statement: Statement, pub sigs: Vec<OrgSig> }
  impl Statement {
      pub fn canonical(&self) -> String;          // compact JSON, sorted keys (serde_json over BTreeMap-ordered structs)
      pub fn hash(&self) -> String;               // "sha256:" + hex(SHA-256(canonical))
      pub fn preimage(&self) -> Vec<u8>;          // b"saiife-org-v1" || org (u16 BE len + utf8) || seq (u64 BE) || SHA-256(canonical)
      pub fn challenge(&self) -> [u8; 32];        // SHA-256(preimage)
      pub fn short_code(&self) -> String;         // saiife_touch::action::short_code(&challenge)
  }
  pub enum OrgError { Chain, Threshold, WebGrant, HubRp, Kind, Expired, NotYetValid, Malformed, Touch(TouchError) }
  impl OrgError { pub fn rule(&self) -> &'static str }   // "org_chain", "org_threshold", "org_web_grant", "org_hub_rp", "org_kind", "org_roster_stale", "org_not_yet_valid", "org_malformed", "org_touch"
  ```

- [ ] **Step 1: Write the failing tests** `canonical_is_pinned`, `preimage_layout`, `short_code_is_six_digits`, `unknown_field_rejected`.
  - Build a fixed `Statement` (org `"org_t"`, seq 1, 1 owner with no credentials, `recovery_pub "AA"`).
  - Assert that `canonical()` equals a literal string you write once and pin.
  - Assert that `preimage()` starts with `b"saiife-org-v1"`, followed by `[0, 5]`, `b"org_t"` and `1u64.to_be_bytes()`, and that its total length is `13 + 2 + 5 + 8 + 32`.
  - Assert that `short_code().len() == 6`.
  - Assert that `serde_json::from_str::<Statement>` with an extra key errors (`deny_unknown_fields` on every struct).
- [ ] **Step 2:** `nice -n 10 env CARGO_BUILD_JOBS=2 cargo test -p saiife-org`. Expected: FAIL to compile (the crate is missing).
- [ ] **Step 3:** Create the crate. Package `saiife-org`, lib `saiife_org`.
  - Deps: `ring = "=0.17.14"`, `serde`, `serde_json`, `saiife-touch = { path = "../touch" }`, `base64 = "=0.23.1"`.
  - Dev-deps: `saiife-touch = { path = "../touch", features = ["soft"] }`.
  - Add `[lints] workspace = true`.
  - Implement the types and methods above. Sort `members` by id before serialising.
- [ ] **Step 4:** Run the same command. Expected: 4 passed. Then run `scripts/check-unsafe.sh` and expect it to exit 0.
- [ ] **Step 5:** Commit `feat(org): org statement types, canonical bytes and challenge`.

### Task A2: diff classification (grant vs. remove, kind check)

**Files:**
- Create: `crates/org/src/diff.rs`
- Test: in-file tests

**Interfaces:**
- Consumes: A1 types.
- Produces:
  ```rust
  pub struct Diff { pub grants: bool,            // anything that adds power (see rules below)
                    pub touches_root: bool,      // owners, root_threshold, recovery_pub, or any role to/from Admin/Owner
                    pub touches_policy: bool,    // policy_sha256 or policy_threshold
                    pub touches_audit: bool,     // audit_key
                    pub self_removal_of: Option<String> }  // Some(member) iff the only change is that member removing own creds/keys or leaving
  pub fn diff(prev: &OrgState, next: &OrgState, prev_until: u64, next_until: u64) -> Diff;
  pub fn kind_matches(kind: Kind, d: &Diff) -> bool;
  ```

**Grant rules.** `grants = true` when any of these holds:
- a new member;
- a new credential or device key;
- a role moves up (Member < Approver < Admin < Owner);
- any change to `policy_sha256`, `audit_key` or `recovery_pub`;
- a threshold is lowered;
- `next_until > prev_until` (renewal; §8.2: app or CLI only).

**Kind rules:**
- `Root` may set `touches_root`.
- `Roster` may not set `touches_root`, `touches_policy` or `touches_audit`.
- `Policy` may set only `touches_policy`.
- `AuditKey` may set only `touches_audit`.

Raising a threshold or removing anything is not a grant.

- [ ] **Step 1: Write the failing tests:**
  - `remove_member_is_not_grant`
  - `remove_and_add_is_grant`
  - `renewal_is_grant`
  - `role_up_is_grant_role_down_is_not`
  - `self_removal_detected`
  - `admin_role_change_touches_root`
  - `roster_kind_refuses_policy_change`
  
  Each builds two `OrgState`s and asserts the named fields.
- [ ] **Step 2:** `cargo test -p saiife-org diff`. Expected: FAIL.
- [ ] **Step 3:** Implement `diff` and `kind_matches` in `diff.rs`.
- [ ] **Step 4:** Run again. Expected: PASS.
- [ ] **Step 5:** Commit `feat(org): classify statement diffs as grant or removal`.

### Task A3: `verify_next`: chain, signatures, thresholds, rp rules

**Files:**
- Create: `crates/org/src/verify.rs`
- Test: `crates/org/tests/verify.rs` (uses `saiife_touch` soft authenticator to make real assertions)

**Interfaces:**
- Consumes: A1 and A2; `saiife_touch::verify::verify_parts(cred, asr, rp_id, expected_challenge, need_uv=true)`.
- Produces:
  ```rust
  pub struct Head { pub org_id: String,       // hash of genesis
                    pub statement: Statement, pub hash: String }
  pub const RP_APP: &str = "app.saiife.local";
  pub const RP_CLI: &str = "org.saiife.local";
  pub const RP_WEB: &str = "workspace.saiife.com";
  pub const RP_HUB: &str = "saiife.com";
  pub const MAX_VALIDITY: u64 = 30 * 86_400;
  pub fn verify_genesis(s: &SignedStatement, now: u64) -> Result<Head, OrgError>;
  pub fn verify_next(head: &Head, s: &SignedStatement, now: u64) -> Result<Head, OrgError>;
  ```

**Check order** (stop at the first failure):
1. **Chain:**
   - `s.org == head.statement.org`, `seq == head.seq + 1`, and `prev == head.hash`. Else `Chain`.
   - `valid_until - issued_at <= MAX_VALIDITY` and `valid_from <= valid_until`. Else `Malformed`.
2. **Diff:** compute `diff(head.state, s.state, …)`. If `kind_matches` fails: `Kind`.
3. **Signatures:** for each `OrgSig::Touch`:
   - find the member in **`head.state`** and the credential by the assertion's credential id;
   - if `cred.rp_id == RP_HUB`, the result is `HubRp`;
   - if `cred.rp_id == RP_WEB && diff.grants`, the result is `WebGrant`;
   - otherwise run `verify_parts(…, &s.statement.challenge(), true)`. Map errors to `Touch(_)`.
   
   Collect the **set of distinct member ids** whose signatures verified.
4. **Required signers:**

   | Case | Required |
   |---|---|
   | `touches_root` | ≥ `head.root_threshold` distinct Owners |
   | `touches_policy` | ≥ `head.policy_threshold` distinct Admin or Owner |
   | `self_removal_of == Some(m)` | m alone is enough |
   | otherwise (`Roster`, `AuditKey`) | ≥ 1 Admin or Owner |

   Else `Threshold`. `OrgSig::Recovery` is handled in A4. Here it returns `Threshold`.
5. **Freshness:** if `now > s.valid_until`, the result is `Expired`.

`verify_genesis`:
- `seq == 0` and `prev == ""`.
- Exactly the Owners in `state` sign, at least `root_threshold` distinct ones.
- The rp ids must be `RP_APP` or `RP_CLI`.
- `org_id = hash`.

- [ ] **Step 1: Write the failing tests.** Each uses a soft authenticator with real assertions.
  - `genesis_ok`
  - `genesis_from_web_rp_refused`
  - `next_ok_admin_adds_member_via_app`
  - `wrong_prev_is_chain` (Review Focus 2)
  - `lower_seq_is_chain` (Review Focus 2)
  - `same_owner_two_creds_counts_once` (`root_threshold = 2`, expect `Threshold`; Review Focus 1)
  - `web_rp_may_remove`
  - `web_rp_remove_plus_add_is_web_grant` (Review Focus 3)
  - `web_rp_renewal_is_web_grant` (Review Focus 3)
  - `hub_rp_always_refused`
  - `self_removal_by_member_ok`
  - `member_cannot_add_member` (`Threshold`)
  - `signer_from_next_state_not_head_is_refused`: a credential added in the same statement can't sign it.
  - `expired_head_refused`
  - `validity_over_30_days_malformed`
- [ ] **Step 2:** `cargo test -p saiife-org --test verify`. Expected: FAIL.
- [ ] **Step 3:** Implement `verify_genesis` and `verify_next` in `verify.rs`.
- [ ] **Step 4:** Run again. Expected: all pass.
- [ ] **Step 5:** Commit `feat(org): verify the next org head (chain, rp rules, thresholds)`.

### Task A4: recovery: raw P-256 path, 72 h window, cancel

**Files:**
- Create: `crates/org/src/recovery.rs`
- Modify: `crates/org/src/verify.rs` (the `Recovery` branch)
- Test: `crates/org/tests/recovery.rs`

**Interfaces:**
- Consumes: A3.
- Produces:
  ```rust
  pub const RECOVERY_DELAY: u64 = 72 * 3600;
  pub struct Chain { pub head: Head, pub pending_recovery: Option<SignedStatement> }
  pub enum Applied { Advanced, PendingRecovery, RecoveryCancelled, RecoveryActivated }
  impl Chain {
      pub fn apply(&mut self, s: SignedStatement, now: u64) -> Result<Applied, OrgError>;
      pub fn tick(&mut self, now: u64) -> Option<Applied>;   // activates a pending recovery once now >= valid_from
  }
  ```

**Rules:**
- A statement whose only signature is `OrgSig::Recovery`:
  - must be `Kind::Root`, with `seq == head.seq + 1` and `prev == head.hash`;
  - must have `valid_from >= issued_at + RECOVERY_DELAY`;
  - is verified as ring `ECDSA_P256_SHA256_ASN1` over `preimage()` with `head.state.recovery_pub`;
  - must give `next.recovery_pub` a different value from `head.recovery_pub` (the used code is retired);
  - is stored as `pending_recovery` (`PendingRecovery`) and does not become the head yet.
- Any statement that passes `verify_next` against the current head while a recovery is pending replaces the pending one: the result is `RecoveryCancelled`, and the head advances.
- `tick` with `now >= valid_from` makes the pending statement the head: `RecoveryActivated`.

- [ ] **Step 1: Write the failing tests:**
  - `recovery_pending_until_delay` (Review Focus 4)
  - `recovery_activates_after_delay`
  - `owner_statement_cancels_recovery` (Review Focus 4)
  - `recovery_delay_too_short_malformed`
  - `recovery_must_rotate_recovery_pub`
  - `recovery_bad_signature_threshold`
  
  Generate the recovery key pair with `ring::signature::EcdsaKeyPair` in the test.
- [ ] **Step 2:** `cargo test -p saiife-org --test recovery`. Expected: FAIL.
- [ ] **Step 3:** Implement `Chain::apply` and `Chain::tick`.
- [ ] **Step 4:** Run again. Expected: PASS.
- [ ] **Step 5:** Commit `feat(org): break-glass recovery with a 72 h cancel window`.

### Task A5: freshness helper, approver lookup, fuzz target

**Files:**
- Create: `crates/org/src/lookup.rs`, `fuzz/fuzz_targets/org_statement.rs`
- Modify: `fuzz/Cargo.toml` (add the target and the `saiife-org` path dependency)
- Test: in-file tests

**Interfaces:**
- Produces:
  ```rust
  pub fn fresh(head: &Head, now: u64, max_age: u64) -> Result<(), OrgError>;   // Expired if now > valid_until or now - issued_at > max_age
  pub fn approver_for(head: &Head, cred_id: &[u8]) -> Option<(&Member, &Credential)>;  // only Approver/Admin/Owner
  pub fn member_for_device_key(head: &Head, key_b64: &str) -> Option<&Member>;
  ```

- [ ] **Step 1: Write the failing tests:**
  - `fresh_within_window`
  - `stale_by_valid_until` (assert the rule is `"org_roster_stale"`)
  - `stale_by_max_age`
  - `member_role_is_not_approver`
  - `device_key_lookup`
- [ ] **Step 2:** `cargo test -p saiife-org lookup`. Expected: FAIL.
- [ ] **Step 3:** Implement the 3 functions. Add the fuzz target: `serde_json::from_slice::<SignedStatement>`, then `verify_next` against a fixed genesis must never panic.
- [ ] **Step 4:**
  - Run `cargo test -p saiife-org`; expect everything to pass.
  - Run `nice -n 10 env CARGO_BUILD_JOBS=2 cargo clippy -p saiife-org -- -D warnings`; expect it to be clean.
  - Run `cargo tree -p saiife-org | grep -c tokio`; expect `0`.
- [ ] **Step 5:** Commit `feat(org): freshness, approver lookup and a fuzz target`.

---

## Track B: hub orgs and Team seats (saiife-hub)

All paths are relative to `backend/`. Run tests with `uv run pytest <path> -q`, one suite at a time. The CI runs on Postgres 16.4, and sqlite tests alone do not prove locking.

### Task B1: models and migration

**Files:**
- Create: `src/app/models/org.py`, `alembic/versions/20261204_1000_orgs.py` (parent: the newest revision on `origin/main` at build time; today that is `20261201_1100_credential_revocation`, so check)
- Modify: `src/app/models/__init__.py`
- Test: `tests/integration/orgs/test_models.py`

**Interfaces:**
- Produces these SQLAlchemy models:
  - `Org(id: uuid PK, name: str(80), created_by: uuid FK users, created_at, deleted_at: nullable)`
  - `OrgMember(org_id FK, user_id FK, role: str CHECK in ('owner','admin','approver','member'), invited_by: uuid nullable, joined_at; PK(org_id,user_id))`
  - `OrgInvite(id uuid PK, org_id FK, email: str(320) lowercased, role, token_hash: str(64) UNIQUE, expires_at, accepted_at nullable)`
  - `OrgSubscription(org_id PK FK, stripe_customer_id UNIQUE, stripe_subscription_id UNIQUE nullable, status: str, seats: int CHECK >= 1, current_period_end nullable)`
- Also add `relay_machines.org_id` (nullable FK `orgs.id`, index).

- [ ] **Step 1: Write the failing tests:**
  - `test_org_member_role_check` (an invalid role raises `IntegrityError`)
  - `test_one_subscription_per_org`
  - `test_invite_token_hash_unique`
- [ ] **Step 2:** Run `uv run pytest tests/integration/orgs/test_models.py -q`. Expected: FAIL.
- [ ] **Step 3:** Write the models and the migration (upgrade and downgrade). Revision ids must be ≤ 32 chars (hub #9 lesson).
- [ ] **Step 4:** Run again. Expected: PASS. Also run `uv run alembic upgrade head && uv run alembic downgrade -1 && uv run alembic upgrade head` against the test DB, with no error.
- [ ] **Step 5:** Commit `feat(orgs): org, member, invite and subscription tables`.

### Task B2: org service and routes

**Files:**
- Create: `src/app/orgs/__init__.py`, `src/app/orgs/service.py`, `src/app/orgs/routes.py`
- Modify: `src/app/main.py` (mount the router at `/api/v1/orgs`), `src/app/account/deletion.py` (last-owner block)
- Test: `tests/integration/orgs/test_routes.py`, `tests/integration/account/test_delete_account.py` (add a case)

**Interfaces:**
- Produces, in `service.py`:
  - `async def create_org(db, user_id, name) -> Org` (the creator becomes `owner`)
  - `async def invite(db, org_id, actor_id, email, role) -> str` (returns the raw token; stores the SHA-256; expires in 7 days)
  - `async def accept_invite(db, user, token) -> OrgMember` (the invite email must equal `user.email`, which must be verified)
  - `async def set_role(db, org_id, actor_id, user_id, role)`
  - `async def remove_member(db, org_id, actor_id, user_id)`
  - `async def org_roles(db, user_id) -> list[tuple[uuid.UUID, str]]`
- Routes, all requiring a live signed-in session (as for the account routes, hub #18):
  - `POST /api/v1/orgs`
  - `GET /api/v1/orgs/{id}`
  - `POST /{id}/invites`
  - `POST /invites/accept`
  - `PATCH /{id}/members/{user_id}`
  - `DELETE /{id}/members/{user_id}`
- **Note:** these hub roles are for **routing, billing and display only**. The machine trusts only the signed roster (spec §5.1). Write a module docstring saying so.

**Permission rules:**
- `admin` and `owner` may invite and remove. Only `owner` may grant or remove `owner`.
- The last owner can't be removed or demoted: `409 last_owner`.
- A member may remove themselves.
- When seats are full, adding a member returns `409 seats_full` with `{seats, members}` (no price, no URL).

**Account deletion:** deleting a user who is the last owner of an org that has other members returns `409 last_owner` (spec §14).

- [ ] **Step 1: Write the failing tests:**
  - `test_create_makes_owner`
  - `test_admin_invites_member_accepts`
  - `test_invite_email_mismatch_403`
  - `test_unverified_email_cannot_accept`
  - `test_last_owner_cannot_leave`
  - `test_admin_cannot_grant_owner`
  - `test_member_self_remove`
  - `test_seats_full_409_has_no_price`
  - `test_delete_account_blocked_last_owner`
- [ ] **Step 2:** Run `uv run pytest tests/integration/orgs/test_routes.py -q`. Expected: FAIL.
- [ ] **Step 3:** Implement the service and routes. Guard concurrent invite accepts for the last seat with `SELECT … FOR UPDATE` on `org_subscriptions`.
- [ ] **Step 4:** Run again, then the deletion test file. Expected: PASS.
- [ ] **Step 5:** Commit `feat(orgs): org, invite and member routes`.

### Task B3: the `team` plan in entitlements

**Files:**
- Modify: `src/app/relay/entitlements.py`
- Test: `tests/integration/relay/test_entitlements_team.py`

**Interfaces:**
- `Plan = Literal["free", "trial", "pro", "team"]`; `LIMITS["team"] = _PRO`.
- `plan_for_user`: if the user is a member of any non-deleted org whose `OrgSubscription` passes `_is_pro` (the same active plus 7-day past-due grace), return `"team"`. Otherwise use today's logic.
- `async def org_is_active(db, org_id, now) -> bool` (used by the relay gate in T2).

- [ ] **Step 1: Write the failing tests:**
  - `test_member_of_active_org_is_team`
  - `test_past_due_within_grace_is_team`
  - `test_past_due_after_grace_falls_back_to_personal_plan` (Review Focus 5; the user also has an active Pro, so expect `"pro"`)
  - `test_deleted_org_not_team`
- [ ] **Step 2:** Run the test file. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run the test file plus `tests/integration/relay`. Expected: PASS, with no regressions.
- [ ] **Step 5:** Commit `feat(orgs): team plan for members of a paid org`.

### Task B4: per-seat Team billing

**Files:**
- Modify: `src/app/core/config.py` (`STRIPE_PRICE_TEAM: str = ""`), `src/app/billing/gateway.py`, `src/app/billing/service.py`, `src/app/billing/routes.py`
- Test: `tests/integration/billing/test_team_billing.py`

**Interfaces:**
- Gateway: `create_checkout_session(…, price_id, quantity: int = 1, metadata)`. Today's callers keep quantity 1.
- Routes:
  - `POST /api/v1/billing/team/checkout-session {org_id, seats}`: owner or admin only; `seats >= current members`. Metadata `{hub_org_id}`. The Stripe customer is created before checkout, as for Pro, and stored in `OrgSubscription`.
  - `POST /api/v1/billing/team/seats {org_id, seats}`: updates the subscription item quantity with `proration_behavior="create_prorations"`. Refused below the current member count (`409 seats_below_members`).
- Service: `apply_team_event(db, event)` handles `checkout.session.completed` and `customer.subscription.updated|deleted` where the price id equals `STRIPE_PRICE_TEAM`. It updates `status`, `seats` (from the item quantity) and `current_period_end`. Route it from `apply_stripe_event` by price id. The webhook dedupe on `stripe_events` is unchanged.
- The Stripe portal (`/portal-session`) accepts `{org_id}` for owners and admins.

- [ ] **Step 1: Write the failing tests:**
  - `test_team_checkout_quantity_is_seats`
  - `test_team_checkout_needs_admin`
  - `test_webhook_sets_seats_and_status`
  - `test_seats_update_prorates`
  - `test_seats_below_members_409`
  - `test_pro_events_unaffected`
  
  Use the existing fake gateway pattern from `test_pro_billing.py`.
- [ ] **Step 2:** Run the test file. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run the file, then `tests/integration/billing`. Expected: PASS.
- [ ] **Step 5:** Commit `feat(billing): per-seat Team subscription`.

### Task B5: OIDC `saiife.org` scope and claims

**Files:**
- Modify: `src/app/oidc/consts.py` (add the scope `saiife.org`), `src/app/oidc/claims.py`, the discovery `scopes_supported`
- Test: `tests/integration/oidc/test_org_claims.py`

**Interfaces:**
- `saiife_plan.plan` may now be `"team"`.
- New userinfo claim `saiife_orgs: [{"id": str, "name": str, "role": str, "active": bool}]`, only under scope `saiife.org`.
- No price or billing URL appears in either claim (the mobile app reads them).

- [ ] **Step 1: Write the failing tests:**
  - `test_saiife_orgs_needs_scope`
  - `test_saiife_orgs_lists_roles`
  - `test_plan_claim_team`
  - `test_discovery_lists_saiife_org`
  - `test_claims_have_no_price_or_url` (assert that no value contains `"€"`, `"http"` or `"price"`)
- [ ] **Step 2:** Run the test file. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run the file, then `tests/integration/oidc`. Expected: PASS.
- [ ] **Step 5:** Commit `feat(oidc): saiife.org scope with org roles`.

---

## Finish

1. **Track A:**
   - Run `cargo fmt --check`, `clippy -D warnings` and `cargo test -p saiife-org` (nice, 2 jobs).
   - Run `cargo deny check` (`saiife-org` adds no new crates).
   - Push `team-org` and open a PR to `main`.
2. **Track B:**
   - Run the full `uv run pytest -q` and `ruff`/`mypy` as the hub CI does.
   - Push `team-orgs` and open a PR to `main`. Postgres CI must be green.
3. Run an opus final review per branch, then one fix wave.
4. Tell the composer (saiife-cli-44) that the PRs are open. The owner merges.
5. After both merge, write `2026-xx-xx-saiife-team-t2.md` from the merged interfaces.
