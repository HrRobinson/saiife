# saiife Team tier: design

- **Date:** 2026-12-03
- **Status:** draft. It waits for the builder check and the owner's approval.
- **Handoff:** 05 (design only, no code)
- **Repos touched by the later build:** saiife-cli, saiife-hub, saiife.com (Workspace and billing pages), saiife-mobile
- **Decisions:** "Composer" marks a ruling by the composer session saiife-cli-44. The owner delegated those rulings live on 2026-12-03 under the standing rule "accept what is scalable and best practice". **[call]** marks a call of this design that the owner can overturn.

## 1. Intent

Team is the paid tier after Pro. It lets a small company run saiife across several people and machines. The company should not have to give up the promise that sets saiife apart: the hub can neither read nor forge anything that controls a machine.

Team in one line: several people, one org, shared rules, risky actions need 2 people, and one log everyone can trust. The hub routes all of it and can read none of it.

Why it pays (from the monetization memo, approved 2026-11-16): Team charges for what only orgs need. That means an org-wide roster, shared policy, a central log, roles, SSO and seats. It never charges for local safety.

## 2. Goals, non-goals and anti-goals

### Goals

1. **Org accounts on the hub,** with seats bought on the web (Stripe, a per-seat price).
2. **Roles:** owner, admin, approver and member (composer ruling).
3. **M-of-N approvals per policy class.** The default is 1 of N for normal touch classes and 2 of N for risky ones (`land`, `push_protected`, `deploy`, `secret:sensitive`). When the daemon merges classes (`combined_class`), the highest quorum wins. Each org's policy can set its own numbers.
4. **Shared machines:** an org machine is reachable by org members according to their role. No member has to pair with each machine one by one.
5. **Shared policy:** one signed org policy layer that every org machine applies.
6. **A shared, append-only org audit log:** stored by the hub, readable only by org members who hold the audit key, and with tamper evidence the hub can check without reading the content.
7. **SSO** for org sign-in (later phase).
8. **Decide the mobile Rust-core question** (section 11).

### Non-goals (for this design)

- Enterprise features: a self-hosted hub, compliance exports, retention beyond the Team default, signed images, an SLA.
- Cloud boxes billing.
- iOS UI work. iOS inherits the protocol later.
- Fine-grained custom roles. There are 4 fixed roles in v1.
- Delegating approvals to people outside the org.

### Anti-goals (a failure even if it works)

- **The hub can grant power.** A hub breach, a hub insider or hub account recovery must never be able to add an approver, approve an action, loosen a policy or read the audit content. **"The hub" includes every web page saiife's servers serve, the hosted Workspace among them** (composer ruling R, 2026-12-03). Trust lives in what the user installed and touches: the CLI, the daemon and the mobile app.
- **Local safety goes behind the paywall.** Several approvers on one machine (OS accounts, touch, `same_user = deny`) stay free. Team adds org-wide coordination only.
- **A buy path appears in a mobile app.** There is no price, purchase or upgrade link in the apps. Seats are bought on the web only.
- **A password fallback.** No path approves anything without a touch signature or local machine access (v3 §8.4).
- **A silent quorum downgrade.** If a 2-of-N class cannot reach 2 approvers, it refuses. It never falls back to 1.

## 3. How it works today

From the recon on 2026-12-03 of origin/main (saiife-cli 3fafd9d0, saiife-hub 3629380):

- **Approvers** are OS accounts on one machine: `[approval] approvers`, `same_user = deny|reauth` (`crates/policy/src/system.rs:390`, `crates/daemon/src/approvers.rs`). A request has exactly one `decided_by` (`crates/daemon/src/approvals.rs:171`). No quorum exists anywhere.
- **Touch** is a FIDO2/WebAuthn assertion over the preimage `"saiife-touch-v1" ‖ instance_id ‖ request_id ‖ nonce ‖ expires_at ‖ SHA-256(canonical_action)` (`crates/touch/src/action.rs:127`). It is verified in `crates/touch/src/verify.rs:277`. Credentials are stored per uid. The first device is enrolled by host access, and each later one needs a touch from an existing device.
- **Phone approvals** (PR 53, `daemon-app-approvals`, not merged yet): the phone's touch key is a WebAuthn-shaped credential (rp `app.saiife.local`). It is enrolled during pairing that the owner confirms at the machine. `showable.rs` decides what is `app_signable`.
- **Access levels** (v3 §9.5): enrolling or removing devices and changing policy are **machine only**.
- **Policy** is TOML in `/etc/saiife`, layered add-only (scope, project, environment, packs), and hashed into each record. Nothing is signed or remote.
- **Audit** is a masked JSONL hash chain with Ed25519-signed checkpoints and forwarders (file, syslog, HTTPS). There is no hub upload.
- **The hub:** every table is keyed to a single user. There is no org model. `pro_subscriptions.user_id` is UNIQUE, and Stripe checkout always sends `quantity: 1`. The relay is end-to-end blind: it sees ids, timing and byte counts, never content. A `d:` session reaches only machines the ticket's user owns. Entitlements are `free|trial|pro` in `relay/entitlements.py`.
- **Mobile:** native Kotlin. On main, `wire` plus `keys` come to about 1.05k code lines. The approve screen renders signed data only.

## 4. Approaches considered

| | Approach | Trade-off |
|---|---|---|
| **A (picked)** | **The machine enforces, the hub stays blind.** The org roster and policy are statements signed by org admins' touch credentials. Each machine pins the org root when it joins, confirmed at the machine. The machine counts the M approvals itself. Audit records are encrypted to an org audit key, and the hub stores the ciphertext plus machine-signed checkpoints. | Keeps "the hub can't read or forge". Scales the way the relay already does. More client cryptography: roster chain, audit encryption. |
| B | The hub is a trusted coordinator: it counts approvals and stores the audit log in plaintext. | About 30 % less work. A hub breach could forge 2-of-3 and read every org's log. Breaks the core promise. |
| C | Hybrid: quorum on the machine, audit in plaintext on the hub through an opt-in forwarder. | A cheaper audit, a weaker promise, and two trust models to explain. |

**Picked: A** (composer ruling, 2026-12-03). The reason: the promise that the hub can't read or forge is core to the product, and B and C both give it up for the most security-sensitive tier.

## 5. Trust model

### 5.1 Who holds power

- **The machine** is the only enforcer. It verifies every org statement and every approval itself.
- **The machine's local root** (host access) is the final authority over that machine. Joining an org is a local act at the machine, and leaving is too.
- **The org root** is a set of owner credentials with a threshold (section 6.2). It signs roster and policy changes.
- **The hub** is a directory, a mailbox and a router: it handles membership for sign-in and billing, routing, push, and ciphertext storage. Every org object it serves is signed by someone else. It can only **withhold**, and withholding is bounded (section 8).

### 5.2 Delegation at join (amends v3 §9.5)

v3 makes enrolling approvers and changing policy machine only. Team keeps that rule by making the **delegation itself** a machine-only act:

`saiife org join <invite>` runs at the machine (root or `[admin] groups`). It shows the org name, the fingerprint of the org root and a short code that the inviting admin also sees in the Workspace. On confirmation it writes `[org]` to `/etc/saiife/policy.d/org.toml`:

```toml
[org]
id = "org_…"
root = "sha256:…"          # org id fingerprint = hash of the genesis statement
head = "sha256:…"          # hash of the head statement confirmed at join (trust starts here)
classes = ["land", "push_protected", "deploy", "secret:sensitive", "egress:external", "steer"]  # which touch classes the org roster may approve
policy = "add-only"        # the org policy layer may only tighten (section 9)
max_roster_age = "7d"      # section 8.2
```

From then on, the machine accepts roster-listed credentials as approvers **for the listed classes only**. The local root can narrow `classes`, run `saiife org leave`, or re-pin the root (section 6.4) at any time. Local OS-account approvers keep working beside the org.

## 6. The org root and the roster

### 6.1 Org statements

A new sans-IO, tokio-free crate, `crates/org` **[call]**, defines a hash-chained log of **org statements**.

**Every statement is a full snapshot** of the org state: owners, thresholds, roster with roles, credentials and device keys, the policy body hash, the audit key and `valid_until`. The policy body is stored by its hash next to the statement. **[call]** So a machine needs only the head, never a replay of the chain. At join (and repin) the machine trusts the head it is shown after the local root confirms the short code with the inviting admin, then verifies forward only (`seq` + 1 with `prev`). The genesis hash stays the org id. Re-signing "unchanged" means a new snapshot with a later `valid_until` and the next `seq`. Each statement is canonical JSON (the same canonical form as `canonical_action`):

```
{ "org": "org_…", "seq": n, "prev": "sha256:<hash of statement n-1>",
  "kind": "roster" | "policy" | "root" | "audit_key",
  "body": { … }, "valid_until": "<RFC 3339>" }
```

The signature preimage is `"saiife-org-v1" ‖ org_id ‖ seq ‖ SHA-256(canonical_statement)`. The WebAuthn challenge is the SHA-256 of that preimage. It mirrors the touch preimage but is not bound to one machine, so every org machine verifies the same bytes. Verification reuses `crates/touch/src/verify.rs`, with a new class `org_statement` that always requires UV.

A statement is valid only if all of these hold:

1. Its `prev` matches the head the machine holds, and `seq` is head + 1. There is no fork or rollback, and a lower `seq` is refused.
2. It carries signatures from **distinct people** with the role the kind requires (6.3), reaching the threshold. One person with 2 devices counts once.
3. Each signature verifies with UV, and its credential is listed in the roster in effect at `seq − 1`.

### 6.2 The org root

- The root is the list of **owner** credentials plus `root_threshold` (default 1 when there is one owner; **[call]** the Workspace strongly recommends ≥ 2 owners with `root_threshold = 2` and shows a warning while there is only 1).
- The genesis statement (`seq` 0) is created by `saiife org create` in the CLI or in the app. The first owner signs it with their touch credential (6.5). Its hash is the **org root fingerprint** that machines pin.
- **Verification paths:** WebAuthn assertions (normal) and one raw P-256 signature path for the recovery key (6.4). Both live in `crates/org`.
- **Rotation:** a `root` statement changes the owner list or the threshold. It must be signed by the **current** threshold of owners. The chain carries trust forward, so machines never need re-pinning for routine rotation.

### 6.3 Who may sign what

| Statement kind | Signed by |
|---|---|
| `root`: owners, threshold | `root_threshold` owners |
| `roster`: add or remove members, change roles, add or remove a member's credentials | 1 admin or owner; changes to admin or owner roles need `root_threshold` owners |
| `policy`: the org policy layer | `policy_threshold` admins/owners (default 1, **[call]** recommend 2) |
| `audit_key`: rotate the org audit key | 1 admin or owner |

A member **removing their own** credential or leaving needs only their own signature. Taking power away is always cheap (the v3 rule "anything that only takes power away is safe").

### 6.4 Recovery when all owners lose their devices

The hub can never restore power (anti-goal). There are 2 ways back:

1. **Recovery code (default, [call]).** At org creation the app or CLI (never the web) generates an offline **recovery key** (P-256), shows it once as a 24-word code, and requires the owner to type back 3 of the words. Its public key sits in the genesis statement as a special owner that is never used day to day. The recovery key **alone** may sign one `root` statement that replaces the owner list, whatever `root_threshold` is. That is the point of break-glass. **[call]** The statement carries `valid_from` = now + 72 h. Every member is alerted at once. Any current owner can cancel it by signing a `root` statement within those 72 h. Machines apply it only after `valid_from`. It appears in the org audit. After use, a new recovery code must be generated.
2. **Re-pin at each machine (always available).** Each machine's local root runs `saiife org repin <invite>` and confirms a new org root fingerprint at the machine, exactly like the first join. It is slow for a big fleet, but it needs nothing from the old root and matches the existing rule that host access is the final authority.

If both the recovery code and host access are lost, the org has to start over. That is the price of a hub that can't grant power, and `saiife org create` says so at creation.

### 6.5 Where statements are signed (answers composer item 3)

Ruling R (composer, 2026-12-03): served web code counts as the hub. So:

| Statement | Drafted in | Signed in |
|---|---|---|
| **Grants power:** add a member or credential, raise a role, add a device key, any `policy` change, any `root` change, an `audit_key` rotation | Workspace, app or CLI | **App or CLI only** |
| **Removes power only:** remove a member or credential, lower a role, self-removal | Workspace, app or CLI | Workspace, app or CLI |
| Recovery (6.4) | — | **CLI only** (`saiife org recover`) |

**The signing step:**

1. A draft is stored on the hub as an unsigned proposal. It is not trusted, and anyone eligible can see it.
2. The signer opens it in an installed binary:
   - **App:** the app renders the **canonical statement bytes it will sign**, not a hub-supplied summary. The rules are the same WYSIWYS and signable-charset rules as approvals (`crates/touch/src/showable.rs`, PR 53): member names, emails and labels must be `app_signable`. A grant that doesn't fit is refused in the app with "Sign this change with the CLI". The app shows a diff against the head it verified itself and the challenge short code.
   - **CLI:** `saiife org sign <proposal>` fetches the proposal and head, verifies the chain, prints the diff and the short code, and asks for a touch.
3. **The touch:** a WebAuthn assertion with user verification required, over the `saiife-org-v1` challenge (6.1).
   - App: the touch key through BiometricPrompt, `AUTH_BIOMETRIC_STRONG`, rp `app.saiife.local`.
   - CLI: the member's enrolled FIDO2 key, rp `org.saiife.local` **[call]**.
   
   The credential must be listed in the roster under that person with the role the kind needs (6.3).
4. **Separate credentials:** org-signing credentials are **never hub sign-in passkeys**. The hub's sign-in rp id is `saiife.com`, so a hub-chosen sign-in challenge can never double as an org signature. `crates/org` refuses any assertion whose rp id is `saiife.com`.
5. **Power-removing statements in the Workspace:** these are signed with a WebAuthn assertion (UV required) from a roster credential registered for the Workspace under rp id `workspace.saiife.com` **[call]**. It is not the sign-in passkey. The worst a breached Workspace can do with that credential is remove power, and that shows up in the audit and the acks.
6. The Workspace's non-extractable browser device key only authenticates the channel. It never counts as an org signature.

**A member's first credential:** the member registers their app touch key (or CLI FIDO2 key) as a roster candidate, which proves possession. An admin then signs the grant in their own app or CLI, and both see the same short code. That replaces per-machine pairing for org machines.

**Creating the org:** the genesis statement is signed in the app or the CLI (`saiife org create`), which also generates the recovery code (6.4).

## 7. M-of-N approvals

### 7.1 Policy

The org policy layer (or a local `[approval]` block on a non-org machine) sets the quorum per touch class:

```toml
[approval.quorum]
default = 1
land = 2
push_protected = 2
deploy = 2
"secret:sensitive" = 2
```

**Two pools, never mixed** **[call]**: for classes listed in `[org] classes`, only roster members count. For the other classes, only local approvers count. So one person can never be counted twice, once as a uid and once as a member.

**Who is the requester:** a member binds their OS account on a machine with `saiife org link-account`. They run it at the machine as that OS user and confirm with a touch from their roster credential, so the daemon records a uid ↔ member binding as a signed audit record. A remote `steer` request takes the steering member's identity from their device key. The requester never counts toward their own quorum, and they are left out of the push fan-out. By default, a request for a class with quorum ≥ 2 from an **unbound** uid on an org machine is refused (`requester_unbound`), so nobody can approve their own agent's `deploy` through an unlinked account. An org policy can relax this for quorum-1 classes only. **[call]** On a free, non-org machine, a quorum > 1 counts distinct local approvers. That keeps it free (section 12).

### 7.2 Flow

1. The agent hits an action whose class needs a touch. The daemon creates the request with `quorum = M` and a SignedAction (PR 53).
2. The daemon sends a content-free `wake` with an `org_approval` hint. The hub fans out its fixed push text ("saiife / Something needs your attention.") to org members whose role includes approve (approver, admin, owner), excluding the requester.
3. Each approver's app (or CLI on another machine, or Workspace) opens a normal end-to-end session to the machine (section 10). It fetches the SignedAction, renders only the signed data, and signs with the touch key and UV. **Following ruling R, for classes with quorum ≥ 2 only signatures made in installed binaries count** (the evidence's `via` must be `app` or `local`). A Workspace approval (`via: web`) counts only toward quorum-1 classes, as in v3 today. **[call]**
4. The daemon verifies each signature (touch verify plus a roster lookup), records `Approval { member_id, cred_id, evidence }`, and shows progress, "1 of 2 approved", to everyone who opens the request.
5. When it reaches M distinct people: `Approved`. **Any one reject by an eligible approver ends it as `Rejected`** **[call]**: a veto is the safe default.
6. On expiry (`timeout`, default 30 min) without a quorum: `Expired`, with the partial approvals kept in the audit.

State machine change: `Pending → Pending{k of M} → Approved | Rejected | Expired`. `decided_by` becomes a list. The audit record lists every approver's evidence.

### 7.3 Roster checks at approval time

Before it counts an approval, the daemon checks that the credential is in the roster at the **current head**, that the head is fresh (8.2), and that the member's role may approve that class. If a member is removed while a request is pending, their earlier approval is dropped from the count.

## 8. Revocation and freshness (answers composer item 2)

### 8.1 Pushing a removal

1. An admin signs a `roster` statement removing the member or credential (6.5).
2. The hub stores it and sends it at once over every org machine's live `/v1/link` (a new link message, `org_head`, carrying statement bytes the hub can't forge).
3. Each machine verifies it, applies it, and returns a **machine-signed ack** `{org, seq, machine_id}`, signed by the machine P-256 key.
4. The Workspace shows each machine: "removal applied" (with the ack time) or "not yet confirmed". The hub cannot fake an ack.
5. The hub's relay also stops issuing the removed user's tickets to org machines immediately. That is defence in depth, not the guarantee.

### 8.2 Offline machines and a withholding hub

- **No remote approval reaches an offline machine at all.** Phone and Workspace approvals arrive only through the relay, and the daemon never listens on the LAN (owner decision 2026-11-20). So a machine that is offline cannot accept a removed member's approval.
- **The reconnect gate:** when a link (re)connects, the daemon fetches the org head **before** it processes any remote session. Until the fetch succeeds, org approvals are refused (`org_roster_stale`), and local approvers still work.
- **Bounded withholding:** every `roster` head has `valid_until` (default 7 days, org setting 1 to 30 days, capped by the machine's `max_roster_age`). Past it, the machine refuses **all** org approvals until it gets a newer head. Renewal is a new snapshot, unchanged except for `valid_until` (1 touch by any admin). It is signed **in the app or CLI only**, because a breached web page could hide a pending removal and get the old roster renewed. When the head is within 48 h of expiry, the hub sends the content-free push and an email nudge. **[call]**
- **The bound in plain words:**
  - With an honest hub, a removal is in force on every online machine within seconds, and on every offline machine before its first remote session after reconnecting.
  - With a compromised hub that colludes with a removed insider, the removal is still in force within `valid_until` (≤ 7 days by default). The missing acks show in the Workspace the whole time.

### 8.3 Lost device

A member who loses a phone removes that credential from their other device (a self-signed removal, 6.3), or an admin removes it. Same path, same bound.

## 9. Org policy

- A `policy` statement carries a TOML body, using the same schema and the same strict compiler as `/etc/saiife` (unknown keys are rejected).
- The daemon applies it as a new layer between the system and scope layers. By default (`policy = "add-only"`), the org layer may only **tighten**: add never-rules, raise quorums, add egress denies, add touch classes. Merging uses the existing add-only machinery from `project.rs` and `environment.rs`.
- A local root may opt a machine into `policy = "authoritative"` at join, so the org layer may also loosen. That is still a machine-only decision. **[call]** Add-only is the default because loosening from afar is exactly what v3 §9.5 forbids.
- The effective policy hash already covers every layer, so each record shows which org policy `seq` it ran under.
- A broken org policy body denies every call (the same fail-closed rule as user packs).

## 10. Shared machines and access

- **Org machine:** a machine that has joined an org. On the hub, `relay_machines` gains `org_id`, and the claim belongs to the org, not to a user.
- **Reaching it:** a member's `d:` ticket reaches org machines when the hub role allows it (hub gate). The machine **also** checks that the device's key is in the roster with a role that allows the requested level (machine gate). The hub gate alone never grants access.
- **Access level per role** (v3 §9.5 levels):

| Role | Signed browser key level (view, stop, lockdown **on**) | + touch: approve | Org statements |
|---|---|---|---|
| member | yes | no | self-removal only |
| approver | yes | yes, in `classes` | self-removal only |
| admin | yes | yes | roster, policy, audit key |
| owner | yes | yes | everything, including root |

- **Machine only** stays machine only: vault, connectors, local config, lockdown **off**, uninstall, and anything outside `classes`.
- **A device key in the roster:** a member's app or Workspace device key (wire P-256) is listed next to their touch credentials. That replaces per-machine pairing for org machines. Personal pairing still works for personal machines.

## 11. Mobile and the Rust-core decision

**Decision: no Rust core yet. The trigger stays** (composer ruling).

What the app gains:

- Org machines on Home (the list comes from the hub; access is checked by each machine).
- Quorum progress on the approve screen ("1 of 2 approved, waiting for 1 more").
- Showing and verifying the org head: the app verifies the statement chain it is shown, so it can display who is an approver. It reuses existing P-256 verification.
- Registering its touch and device keys as roster credentials, plus self-removal.
- **Signing roster grants** (ruling R): adding or removing a member or credential, and changing a role, rendered from the exact canonical bytes under the `showable.rs` rules (6.5). `policy`, `root`, recovery and `audit_key` statements are CLI only in v1. **[call]** Policy bodies are TOML and too large for a phone screen.

Estimate: about 450 to 550 Kotlin code lines (statement rendering included) in `wire` and `keys`, for a total of about 1.5 to 1.6k, just at the trigger. The most security-critical logic (quorum counting, freshness, policy merge) runs in the Rust daemon, not on the phone. That is why a Rust core still isn't worth its cost: about 1 MB per ABI, the NDK, and the iOS build. Keep `wire` sans-IO behind `Signer`. **Revisit when iOS starts.** If the org-statement verification and rendering then has to be duplicated in Swift, a shared Rust `crates/org` through uniffi becomes the better choice.

No in-app purchase, price or upgrade link. When a member's org has no active seats, the app shows neutral text: "Team access isn't active for this org."

## 12. Free vs Team

| Feature | Free | Pro | Team |
|---|---|---|---|
| Several local approvers (OS accounts), touch, `same_user = deny` | ✓ | ✓ | ✓ |
| Quorum > 1 with **local** approvers on one machine | ✓ | ✓ | ✓ |
| Hub relay | 1 machine, no push | unlimited, push | unlimited, push |
| Org accounts, roster, roles, seats | | | ✓ |
| Org approvers across machines (remote M-of-N) | | | ✓ |
| Signed org policy layer | | | ✓ |
| Central org audit log (hub-stored, encrypted) | | | ✓ (1 year retention **[call]**) |
| SSO sign-in | | | ✓ (phase T6) |

Every org member gets Pro relay entitlements on org machines. A member's personal machines follow their personal plan. **[call]**

## 13. The org audit log

- **The org audit key:** a P-256 key pair. HPKE uses DHKEM(P-256), so it matches the existing wire device keys and no second key type is needed. **[call]** Its public key is published in an `audit_key` statement. The private key is wrapped **only to device keys listed in the signed roster** under owners and admins, never to a target chosen by the hub directory. The wrapped copies are stored on the hub as ciphertext.
- **Rotation:** removing an owner or admin **forces** a new audit key for future records. A removed admin keeps whatever they could already read, which is unavoidable. Old keys stay wrapped to the remaining readers, so old records can still be read.
- **A lost device key:** any remaining reader re-wraps the audit key to the new device key once that key is in the roster. If every reader loses every device, past logs can only be read from the machines' local copies.
- **Machine side:** a new forwarder kind, `org`, beside file, syslog and HTTPS. It ships the exact masked JSONL lines, batched and HPKE-sealed to the current org audit public key. Each batch carries the machine's chain range (`seq` from/to and `prev`) and the latest **Ed25519-signed checkpoint** in the clear.
- **Hub side:** an append-only table `org_audit_batches (org_id, machine_id, seq_from, seq_to, checkpoint, ciphertext)`. The hub checks continuity per machine (no gaps, checkpoint signatures valid against the machine's audit public key, which the machine registers at join) **without reading content**. Gaps show as alerts in the Workspace. Rows are never updated. Deletion happens only by retention expiry or org deletion.
- **Reading (ruling R):**
  - **Default: the CLI.** `saiife org audit` (installed binary) unwraps the audit key with the reader's device key, verifies the chain and checkpoints, and filters by machine, member or class.
  - **Opt-in: a Workspace viewer.** An owner turns it on as an org setting (a `policy`-kind setting, so it is signed in the app or CLI), labelled "This trusts saiife's web code with your audit log". It decrypts client-side with the unwrapped audit key, verifies the chain and checkpoints, and filters by machine, member or class. The hub never sees plaintext.
- The audit stays machine-local as well. The `org` forwarder is at-least-once, the same as the existing forwarders.

## 14. Hub and billing changes

New tables (names **[call]**):

- `orgs (id, name, created_by, root_fingerprint, created_at, deleted_at)`
- `org_members (org_id, user_id, role, invited_by, joined_at)`
- `org_invites (org_id, email, role, token_hash, expires_at)`
- `org_statements (org_id, seq, kind, body_bytes, signatures, hash, created_at)`: stored as signed bytes, served as-is.
- `org_machine_acks (org_id, machine_id, seq, sig, at)`
- `org_audit_batches` (section 13)
- `org_subscriptions (org_id UNIQUE, stripe_customer_id, stripe_subscription_id, status, seats, current_period_end)`: a separate table, because `pro_subscriptions.user_id` is UNIQUE and per-user.

Changes:

- `relay_machines.org_id` (nullable). A claim goes to the org when the machine joins one.
- `relay/entitlements.py`: a new plan row `team`, and `plan_for_user` returns `team` for any member of an org with an active subscription.
- The OIDC claim `saiife_plan` gains `team`, plus a new claim `saiife_orgs` (`[{id, role}]`) under a new scope `saiife.org`.
- Billing: a new Stripe price `STRIPE_PRICE_TEAM` (per seat, **monthly**). Checkout sends `quantity = seats`. Adding a member beyond the paid seats prompts the admin, on the web, to raise the quantity (Stripe proration). Seats = all members, whatever their role. **[call]**
- The webhook handles the Team price the same way as Pro: by price id, deduplicated on `stripe_events`.
- Price: the memo's band is €25 to 40 per seat per month. The owner sets the number before launch. The design does not depend on it.
- A past-due subscription gets the same 7-day grace as Pro. After that, the **hub stops issuing relay tickets** to org machines. The CLI holds no billing or entitlement logic. **[call]** **Local approvers and local safety never stop.** A class whose quorum could be met only by org approvers then refuses (no silent downgrade). The Workspace warns admins before grace ends. That stops the hub relay service. It is not a paywall on local safety, because on-machine approval still works.
- Account deletion: deleting the last owner of an org with members is blocked until ownership is transferred or the org is deleted.

saiife.com: the pricing page's Team card changes from "Let's talk / shared findings" to the Team tier above (copy work comes in the plan). The Workspace gains Org pages: members, invites, roles, roster history, policy editor, machines with ack status, audit viewer, and billing (links to the hub's Stripe portal).

## 15. SSO (phase T6)

- Per org, the hub acts as a relying party to the org's IdP (Google Workspace, Microsoft Entra; generic OIDC). Domain verification uses a DNS TXT record.
- SSO only **signs a user in** to the hub and can auto-add them as a `member` with no credentials. It **never adds a roster credential and never raises a role**. Those still need an admin's touch-signed statement (anti-goal: the hub can't grant power).
- SCIM deprovisioning (later) removes hub membership and queues a "remove from roster" proposal that an admin signs with 1 touch.

## 16. Build phases (for the plan)

| Phase | What | Repos |
|---|---|---|
| T1 | Orgs, members, invites, roles, `org_subscriptions`, per-seat Stripe, `team` entitlement, OIDC claims; Workspace org and billing pages | hub, saiife.com |
| T2 | `crates/org` (snapshot statements, verification, both signature paths), `saiife org create/join/leave/repin/sign/recover/link-account`, app signing of roster grants, `org_head` link message plus acks, roster as approver source, org machines on the relay | cli, hub, saiife.com |
| T3 | M-of-N: quorum policy, multi-approval state machine, fan-out, progress; works for local approvers too | cli, mobile, saiife.com |
| T4 | The org policy layer (add-only, optional authoritative) | cli, saiife.com |
| T5 | The org audit: audit key, `org` forwarder, hub batches plus continuity checks, Workspace viewer | cli, hub, saiife.com |
| T6 | SSO (RP federation, domain verification) | hub, saiife.com |

T1 and the hub part of T2 can run in parallel with the `crates/org` work. T3 depends on T2 and on PR 53 (app approvals, `showable.rs`). T4 and T5 depend on T2. Each phase ends with an opus review and a fix wave (RULES.md).

## 17. Left to the builder

- Exact wire encoding of `org_head` and ack messages (versioned as in hub protocol v1).
- HPKE suite choice (RFC 9180, DHKEM X25519 plus AES-256-GCM is the suggested default) and the exact crates, pinned and at least 14 days old. `crates/org` stays tokio-free.
- Batch size and flush interval for the `org` forwarder.
- UI copy and layout of the Workspace org pages and the app statement screen (frontend-design pass).
- Migration naming and order in saiife-hub (after the latest migration on main at build time).

## 18. Open risks

- **The roster renewal chore.** Renewal needs 1 admin touch per `valid_until` window. If the org's admins are away longer than that window, org approvals stop. Mitigation: a 48 h warning, configurable up to 30 days, and local approvers keep working.
- **Admins need an installed binary.** Every grant needs the app (Android today) or the CLI. An admin who only uses a browser can remove power but cannot add members. That is deliberate (ruling R).
- **Synced passkeys.** A synced passkey (iCloud or Google) used as an org credential moves trust to the cloud account behind it. The Workspace marks synced versus device-bound credentials (backup flags in authenticatorData). An org setting can require device-bound credentials for admins and owners. **[call]**
- **PR 53 dependency.** Phone approvals of org actions need PR 53 merged first.
