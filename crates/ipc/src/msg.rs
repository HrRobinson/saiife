//! Request and answer shapes.
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

pub const PROTO: u64 = 1;
pub const SOCKET_NAME: &str = "saiife.sock";
/// The HTTP/1.1 connector gateway (spec §8.8), beside [`SOCKET_NAME`].
pub const GATEWAY_SOCKET_NAME: &str = "gateway.sock";
pub const OP_HELLO: &str = "hello";
pub const OP_AUDIT_APPEND: &str = "audit.append";
pub const OP_STATUS: &str = "status";
pub const OP_AUDIT_ROTATE_KEY: &str = "audit.rotate_key";
/// The caller's own audit records (an auditor: all with `all: true`).
/// `{since?, kind?, service?, agent?, project?, blocked?, all?, limit?
/// (<= 5000), after?, after_seq?}` -> `{records, more, next?, next_seq?}`.
/// `next` is an opaque log position to pass back as `after`; `after_seq`
/// and `next_seq` page by seq and are only exact on a single-chain log.
pub const OP_AUDIT_QUERY: &str = "audit.query";
pub const OP_SECRET_ADD: &str = "secret.add";
pub const OP_SECRET_ROTATE: &str = "secret.rotate";
pub const OP_SECRET_REMOVE: &str = "secret.remove";
pub const OP_SECRET_LIST: &str = "secret.list";
pub const OP_SECRET_LEASE: &str = "secret.lease";
/// STS mode (plan 15): short AWS session credentials for one listed
/// command. `{service, exe}` -> `{env, expires, session}`.
pub const OP_CLOUD_LEASE: &str = "cloud.lease";
pub const OP_API_CALL: &str = "api.call";
pub const OP_API_LIST: &str = "api.list";
pub const OP_API_RESULT: &str = "api.result";
/// A bearer token for the gateway's loopback TCP listener: `{token, expires}`.
pub const OP_API_TOKEN: &str = "api.token";
/// Turn lockdown on or off (admin or approver): `{on, scope?, reason?,
/// auth?}` (`auth` as in [`OP_APPROVAL_DECIDE`]).
pub const OP_LOCKDOWN_SET: &str = "lockdown.set";
/// What a user may see of the policy: `{user?, effective?}` -> the user's
/// scope view, the policy `hash` and, with `effective`, the whole merged
/// policy. Anyone sees their own scope; `user` (another) and `effective`
/// are for root and `[admin] groups`.
pub const OP_POLICY_SHOW: &str = "policy.show";
/// Root and `[admin] groups`: load the policy again, as on SIGHUP.
/// `{}` -> `{result: "loaded"}` or `{result: "rejected", reason}`.
pub const OP_POLICY_RELOAD: &str = "policy.reload";
/// Approval requests: approvers see all, a requester its own.
/// `{states?: ["pending", ...], own?: bool}` -> `{items}`. An item's
/// `touch_class` is the effective class (D8), as `approval.show` gives it.
/// `complete` says whether the item has all of the request; when not,
/// `incomplete` lists why, and `headers` is absent (`headers_partial` has
/// them when only a credential's value is hidden).
pub const OP_APPROVAL_LIST: &str = "approval.list";
/// `{request}` -> `{item}` (the masked request). The id is `request`: a
/// frame's `id` is its own. `touch_class`, when present, is the class a
/// decision needs now: the stronger of the stored one and the current
/// policy's (D8).
pub const OP_APPROVAL_SHOW: &str = "approval.show";
/// `{request, action: "approve"|"reject", note?, ack_truncated?, auth?}` ->
/// `{request, state}`. `auth` (macOS) is the 64 lowercase hex characters
/// of the external form of an empty authorization reference the CLI holds
/// until the answer: the daemon's `security authorize` acquires
/// `com.saiife.approve` on it for a same-user approval. Without it such an
/// approval is refused (`reauth_unavailable`); bad hex is `bad_request`.
/// In this version the macOS daemon refuses every same-user approval
/// (`reauth_unavailable`): its prompt cannot show which request it is.
/// `touch` (an `Assertion` JSON: the device's answer to the `TouchRequest`
/// of `touch.begin {purpose: "approve"}`) is optional. When approving needs
/// a touch (the request's effective class, as `approval.show` gives it),
/// it is checked before who may decide and before any re-authentication
/// prompt: absent or null is refused (`touch_unavailable`, recorded) and
/// not an `Assertion` is `bad_request`; neither spends the challenge. It is
/// verified only after that: then the live challenge of the request is
/// spent whatever the outcome, and only the decider's own devices count
/// (D6). A failed verify is refused (`touch_failed` / `touch_mismatch` /
/// `touch_unavailable`, recorded). The request stays pending on every
/// refusal. A rejection or a withdrawal needs no touch.
pub const OP_APPROVAL_DECIDE: &str = "approval.decide";
/// Starts a touch (plan 26). Every challenge lives 300 s and is single use;
/// a new `touch.begin` for the same purpose and target replaces the live
/// one (per request for `approve`, shared by all approvers; per uid for the
/// others). At most 32 are live, 4 per uid: over that is `busy`.
///
/// A `TouchRequest` is `{rp_id, challenge (hex), allow (base64url
/// credential ids; empty: any device), uv, summary, short_code}`: what the
/// client asks the device for.
///
/// - `{purpose: "approve", request}`: an approver (personal mode: the own
///   user), for a pending request whose effective class needs a touch.
///   Answers a `TouchRequest` (`allow`: the caller's own devices) plus
///   `{expires_at, class}` (`class` is the effective touch class). A
///   request id that is no u64, an unknown or invisible request, one not
///   pending, or one that needs no touch is `bad_request`; no approver is
///   `forbidden`; no device enrolled for the caller is refused
///   (`touch_unavailable`, an `approval`/`refused` record); approvals
///   unavailable is `unavailable`.
/// - `{purpose: "enrol", label}`: answers an `EnrolRequest` `{rp_id,
///   rp_name, user_id (base64url of the uid, 4 bytes big-endian),
///   user_name, challenge (hex), exclude (base64url ids of every device
///   enrolled on this machine)}` plus `{touch, approve_with?, expires_at}`.
///   `touch` is the `TouchRequest` the *new* device answers (its `proof`,
///   `allow` empty, `uv` true); `approve_with`, present only when the
///   caller already has a device, is the `TouchRequest` one of those
///   answers (its `approval`, `allow` its devices). All three carry the
///   same challenge. A label that is no string or fails the label rules
///   is `bad_request`.
/// - `{purpose: "remove", credential}`: `credential` is the base64url id of
///   one of the caller's own devices (else `bad_request`). Answers a
///   `TouchRequest` (`allow`: all the caller's devices; the challenge names
///   `credential`) plus `{expires_at}`; no `class`.
/// - `{purpose: "test"}`: answers a `TouchRequest` (`allow`: the caller's
///   devices) plus `{expires_at}`; no `class`. No device enrolled is
///   refused (`touch_unavailable`, nothing recorded).
///
/// Every purpose but `approve` (and an unknown purpose, then
/// `bad_request`) needs root, an `[admin] groups` member or an approver
/// (personal mode: the own user), else `forbidden`, checked first.
///
/// Error rules of the touch ops: a refusal is `forbidden` with `rule` one
/// of `touch_unavailable` (no device, no assertion sent, or the touch
/// files cannot be written), `touch_failed` (no live challenge, expired,
/// bad signature, no UV where needed, a replayed counter, malformed) or
/// `touch_mismatch` (for another action, uid, device or origin, or a
/// device not enrolled for the caller). A malformed argument is
/// `bad_request` and spends no challenge. `touch.enrol` and
/// `touch.remove` refusals after the argument checks write a `touch`
/// record `{action: "touch_failed", op, rule, reason}`; `touch.check` and
/// `touch.begin {purpose: "test"}` record nothing. Machine local only: a
/// link transport must not route these ops.
pub const OP_TOUCH_BEGIN: &str = "touch.begin";
/// Finishes an enrolment: `{label, auth_data, proof, approval?}`.
/// `auth_data` is the base64url attestation authData of the new device
/// (AT set); `proof` the new device's `Assertion` over the challenge
/// (`touch` of the enrol answer; UV needed); `approval` an `Assertion` of
/// one of the caller's own devices over the same challenge
/// (`approve_with`), needed when the caller already has a device. The
/// caller's live enrol challenge is spent in every case, and must name the
/// same `label`. Answers `{id, label, approved_by}`: `id` the new base64url
/// credential id, `approved_by` the approving device's base64url id or
/// `"host"` (the first device: host access is the proof). A
/// `touch_enrolled` record is written first; if it cannot be, the device
/// is removed again and the answer is `unrecorded`. A missing label, bad
/// base64url, or a `proof` / `approval` that is no `Assertion` is
/// `bad_request`. Refusals (`forbidden` with `rule`, recorded): no live
/// challenge or expired (`touch_failed`), another label (`touch_mismatch`),
/// an unparsable attestation, a failed proof (no UV: `touch_failed`), a
/// device enrolled already (`touch_failed`), no `approval` when one is
/// needed (`touch_unavailable`), an approval by a device not the caller's
/// (`touch_mismatch`), 16 devices already or unwritable files
/// (`touch_failed`).
pub const OP_TOUCH_ENROL: &str = "touch.enrol";
/// Removes an enrolled device: `{credential, assertion?, host?}`.
/// `credential` is a base64url credential id; `host` a boolean; anything
/// else is `bad_request`. Without `host`: `credential` must be one of the
/// caller's own devices (else `bad_request`), and `assertion` is the
/// answer of one of them to `touch.begin {purpose: "remove", credential}`;
/// without it the removal is refused (`touch_unavailable`). The caller's
/// live remove challenge is spent whatever the outcome, and a challenge
/// that names another device is `touch_mismatch`. `host: true` (recovery
/// when every device is lost) is root only (else `forbidden`, nothing
/// recorded) and removes any uid's device without a touch. Answers `{id,
/// label, approved_by}`: the touching device's base64url id, or `"root"`.
/// A `touch_removed` record is written first; if it cannot be, the device
/// is restored and the answer is `unrecorded`.
pub const OP_TOUCH_REMOVE: &str = "touch.remove";
/// Lists enrolled devices: `{all?}` (a boolean, else `bad_request`). The
/// caller's own devices, or with `all: true` (root or an admin only, else
/// `forbidden`) every device on the machine. Answers `{credentials: [{id,
/// label, kind, alg, rp_id, created, sign_count, owner_uid}]}`: `id`
/// base64url, `kind` `"fido2"` or `"webauthn"`, `alg` `"es256"` or
/// `"ed25519"`, `created` a UTC timestamp
/// (`2026-11-11T09:30:00.000Z`). Never the public key. Touch files that
/// cannot be read list nothing.
pub const OP_TOUCH_LIST: &str = "touch.list";
/// Checks a test touch: `{assertion}`, the answer to `touch.begin
/// {purpose: "test"}` (missing or no `Assertion`: `bad_request`). Spends
/// the caller's live test challenge, verifies the assertion against the
/// caller's devices with UV and saves the counter. Answers `{label, uv,
/// sign_count}`; a refusal is `forbidden` with `rule`. Nothing is
/// recorded.
pub const OP_TOUCH_CHECK: &str = "touch.check";
/// The managed hook, for a call a `[guard] ask` rule denied: use up the
/// caller's grant for it. `{rec}` (the guard record it will send; the
/// daemon computes the key from the peer uid and `agent`, `project`,
/// `tool`, `input`) -> `{granted: bool, approval?}`.
pub const OP_GRANT_CONSUME: &str = "grant.consume";
/// The managed hook, when there was no grant: a command request for the
/// call. `{rec}` (with `pack` and `rule_id` naming the `[guard] ask`
/// rule) -> `{request}`.
pub const OP_APPROVAL_CREATE: &str = "approval.create";
/// The MCP gateway's tools for the caller (plan 17, Task 7):
/// `{overlays?: {"mcp:<name>": {allow, ask, deny}}}` ->
/// `{servers: [{name, tools: [{name, title?, description, inputSchema,
/// action}]}], tools_hash}`. Only the servers of the caller's scope that
/// are running, and only their tools whose action is `allow` or `ask`.
/// `tools_hash` is `sha256:<hex>` of the canonical JSON of `servers`.
pub const OP_MCP_LIST: &str = "mcp.list";
/// One `tools/call` of a gateway server, through the whole pipeline:
/// `{server, tool, arguments, project?, overlay?, via?}`. `arguments` is the
/// JSON text of the arguments object (a string: the daemon parses it,
/// refusing duplicate keys, so what the policy and the approver see is
/// what is sent); `overlay` is the project's `{allow, ask, deny}` for
/// `mcp:<server>`; `via` is `cli` or `mcp` (attribution only). Answers as
/// `api.call` does: `{status: null, result, truncated}` (`result` is the
/// masked `CallToolResult`), `{pending}`, or an error with code `denied`
/// (`rule`), `limited` (`limit`) or `upstream_failed` (`reason`).
pub const OP_MCP_CALL: &str = "mcp.call";
/// The MCP tool pins (machine local): `{action: "list", server?}` ->
/// `{pins: [{server, tool, status, hash, pinned_hash?, ...}]}` (the
/// withheld text and `diff` only for someone who may approve);
/// `{action: "begin", op: "approve" | "forget", server, tools?, tool?}` ->
/// a touch request, or `{touch: null}` when the caller has no key;
/// `{action: "approve", server, tools: [{tool, hash}], assertion?, auth?}`;
/// `{action: "forget", server, tool?, assertion?, auth?}`.
pub const OP_MCP_PINS: &str = "mcp.pins";
/// The managed hook, first thing on its connection, before it reads its
/// input (plan 20): `{agent, event}` -> `{}`. The daemon then follows the
/// connection; one that ends without an `audit.append` is recorded as a
/// hook without a verdict.
pub const OP_HOOK_BEGIN: &str = "hook.begin";
/// The managed hook, once it has read its input: the fields of
/// [`crate::hookkey::HookKey`] (`agent`, `session`, `tool_use_id`,
/// `input_sha256`) and an optional `tool` -> `{}`. Names the call the
/// connection's verdict is for. The verdict, `audit.append`, names the
/// same call with its own optional `tool_use_id` and `input_sha256`
/// arguments beside `rec`; the daemon never writes those two.
pub const OP_HOOK_BIND: &str = "hook.bind";

// Workspace (plan 29)
/// The Workspace link's socket, beside [`SOCKET_NAME`]; served by the daemon
/// for the user's `saiife workspace serve` process only.
pub const LINK_SOCKET_NAME: &str = "link.sock";
/// Control socket, machine side (CLI): start a pairing. `{label?}` ->
/// `{pair_id, fragment, machine_id, expires_at}`.
pub const OP_WORKSPACE_PAIR_BEGIN: &str = "workspace.pair.begin";
/// Control socket: where a pairing stands. `{pair_id}` -> the `PairStatus`
/// JSON of saiife-wire.
pub const OP_WORKSPACE_PAIR_STATUS: &str = "workspace.pair.status";
/// Control socket: the machine owner accepts or rejects a pairing.
/// `{pair_id, accept: bool, auth?}` -> `{device_id, state, hub_claim?,
/// warning?}` (`auth` as in [`OP_APPROVAL_DECIDE`]). `hub_claim` only for an
/// accepted hub pairing: `pending` (the user owns the activity once the hub
/// confirms the claim, or owns it already), `sent` (a claim that makes no
/// activity owner) or `not_sent` (with the `warning` that says why).
pub const OP_WORKSPACE_PAIR_CONFIRM: &str = "workspace.pair.confirm";
/// Control socket: the paired devices. `{}` -> `{devices: [Device without
/// public_key]}`.
pub const OP_WORKSPACE_DEVICES: &str = "workspace.devices";
/// Control socket: revoke a device. `{device_id, auth?}` -> `{device_id,
/// state: "revoked"}`.
pub const OP_WORKSPACE_REVOKE: &str = "workspace.revoke";
/// link.sock only: what a device needs to pair and seal. `{}` ->
/// `{machine_id, machine_pub, epoch, frame_version: 1}`.
pub const OP_WORKSPACE_HELLO: &str = "workspace.hello";
/// link.sock only: a device's pairing request (the `PairRequest` fields) ->
/// `{device_id, short_code}`.
pub const OP_WORKSPACE_PAIR_FINISH: &str = "workspace.pair.finish";
/// link.sock only: one signed frame. `{body, sig, touch?, via: "local"|"hub",
/// channel_device?}` -> `{result}`. `channel_device` is the device id the hub
/// seal channel was opened for; required for `via` = `hub`. The daemon reads
/// the action out of `body` and decides by `saiife_wire::level_for`.
pub const OP_WORKSPACE_FRAME: &str = "workspace.frame";
/// link.sock only: the machine key signs for the link. `{purpose: "seal",
/// data: b64u (session_id ‖ machine_eph), device_id | pair_id}` (exactly one;
/// signed as `saiife_wire::seal::machine_hello_msg`) or `{purpose:
/// "hub_hello", data: b64u (nonce ‖ machine_id)}` -> `{sig: b64u,
/// device_pub?: b64u}`. `device_pub` is only given for a `seal` with
/// `device_id`.
pub const OP_WORKSPACE_SIGN: &str = "workspace.sign";
/// link.sock only (hub wake-ups): `{}` -> `{push: bool, seq: u64}`. `seq`
/// counts the Workspace events since the daemon started (a land waiting in
/// the inbox, a new approval request); `push` is `[workspace] push`. The
/// hub link polls it and, while `push` is on, sends the hub a content-free
/// `{"t":"wake"}` when `seq` grows. Never recorded; the same peers as a
/// `hub_hello` sign (an Active device, or a user who may pair).
pub const OP_WORKSPACE_WAKE: &str = "workspace.wake";
/// link.sock only (hub claims and releases, security review 2026-12-01 M1):
/// `{nonce: b64u}` (the hub's challenge of the current link connection,
/// 16..=64 bytes) -> `{claims: [{pair_session, pair_id, device_id, sig}],
/// release: b64u | null, release_id: string | null, events: {id, msg} |
/// null}`. Each claim is a hub pairing the owner accepted (over a session
/// whose device proved the offer's secret), signed as
/// `saiife_wire::seal::hub_claim_msg` (domain `HUB_CLAIM_DOMAIN`); only the
/// claims of offers the peer's user began. `release` is the machine key's
/// signature of `hub_release_msg(nonce, machine_id)` (domain
/// `HUB_RELEASE_DOMAIN`) while a release asked for with
/// [`OP_WORKSPACE_HUB_RELEASE`] waits, given only to a peer with the uid of
/// the admin who asked for it, with `release_id` (fresh per release).
/// `events` (null for a peer that is not the activity owner, the user whose
/// claim the hub confirmed) is the pending activity batch, `{id: u64, msg:
/// string}` with `msg` the whole `events` text to send (signed with
/// `EVENTS_DOMAIN_V2` over `events_msg_v2(nonce, machine_id, items, epoch,
/// n, claim)`), or null; report the hub's answer with
/// [`OP_WORKSPACE_HUB_EVENTS`]. `rules` (absent or empty when there is
/// nothing to send) is a list of `{id: u64, msg: string}`, each `msg` a whole `rules_*`
/// link text (contract 2026-12-09 sections 2.2-2.5) that link sends as is,
/// once per id per connection; only for a peer who owns an active paired
/// device, and the CLI's `rules` requests (drafts, draft, submit, probe)
/// only for an admin's link. The same peers as a `hub_hello` sign. Never
/// recorded.
pub const OP_WORKSPACE_HUB_OUTBOX: &str = "workspace.hub.outbox";
/// link.sock only: the hub confirmed the release (`{"t":"released"}`).
/// `{release: release_id}` -> `{}`. The same peers as
/// [`OP_WORKSPACE_HUB_OUTBOX`]; it counts only from the uid of the admin
/// who asked for the release and only with that release's id.
pub const OP_WORKSPACE_HUB_RELEASED: &str = "workspace.hub.released";
/// link.sock only: the hub answered a claim of the outbox (`claim_ok` or
/// `claim_refused`). `{pair_session, pair_id, device_id, claim}` -> `{}`,
/// with the first three as the outbox gave them and `claim` the claim id of
/// `claim_ok` (32 lowercase hex) or null for `claim_refused`. The same peers
/// as [`OP_WORKSPACE_HUB_OUTBOX`]; it counts once, and only from the peer
/// whose outbox answer had that claim. The answer is `{}` whether or not it
/// counted, or `busy` when too many reports of this user wait (report again).
pub const OP_WORKSPACE_HUB_CLAIM: &str = "workspace.hub.claim";
/// link.sock only: the hub answered the outbox's activity batch (plan
/// T-R1). `{batch, epoch, n}` for `events_ok` (its `epoch`, 16 lowercase
/// hex, and `n`, 1..=2^53-1) or `{batch, after}` for `events_later`; `batch`
/// is the outbox's `events.id`, and `batch`, `n` and `after` are integers.
/// Exactly one of the two key sets -> `{}`. Only from the activity owner's
/// link (else `forbidden`); an answer for another batch than the pending
/// one, or with another `epoch` or `n`, is ignored.
pub const OP_WORKSPACE_HUB_EVENTS: &str = "workspace.hub.events";
/// link.sock only: an account-rules message from the hub (`t` one of `saiife_wire::rules::RULES_TYPES`), passed on by link as
/// is. `{msg: string}` (the whole hub text, at most 768 KiB so the request
/// fits the frame cap: link splits a longer `rules` page into consecutive
/// pages with the same `org`, `chain` and `head`) -> `{}`. Link checks only
/// that `msg` is a JSON object with such a `t`; the daemon parses it
/// strictly and drops what does not fit. Only from a peer who owns an
/// active paired device (else `forbidden`); it answers a waiting CLI
/// request only over an admin's link (the only link that got the
/// request). Never recorded.
pub const OP_WORKSPACE_HUB_RULES: &str = "workspace.hub.rules";
/// Control socket: give up this machine's hub claim (`saiife workspace hub
/// release`). `{}` -> `{released: bool}` once the hub confirmed it (true) or
/// after about 30 s without a confirmation (false; the release stays queued
/// for the hub link for 10 minutes). Root and `[admin] groups` only (the
/// machine may then be claimed by another hub account), and only the hub
/// link running as the same uid sends it; recorded (`hub_release`).
pub const OP_WORKSPACE_HUB_RELEASE: &str = "workspace.hub.release";
// Frame actions, dispatched inside `workspace.frame` (level from
// `saiife_wire::level_for`, names equal `saiife_wire::level::actions`).
pub const OP_BOX_OVERVIEW: &str = "box.overview";
pub const OP_BOX_LIST: &str = "box.list";
pub const OP_BOX_DIFF: &str = "box.diff";
pub const OP_BOX_TERM_READ: &str = "box.term.read";
pub const OP_BOX_STOP: &str = "box.stop";
pub const OP_BOX_PAUSE: &str = "box.pause";
pub const OP_BOX_RESUME: &str = "box.resume";
pub const OP_BOX_DISCARD: &str = "box.discard";
pub const OP_BOX_REORDER: &str = "box.reorder";
pub const OP_BOX_STEER: &str = "box.steer";
pub const OP_BOX_REVISE: &str = "box.revise";
pub const OP_BOX_LAND: &str = "box.land";
pub const OP_BOX_PUSH: &str = "box.push";
pub const OP_BOX_PR: &str = "box.pr";
pub const OP_BOX_SPAWN: &str = "box.spawn";
pub const OP_BOX_TEMPLATES: &str = "box.templates";
pub const OP_BOX_INBOX: &str = "box.inbox";
/// `saiife box done` (control socket, machine local): `{box}` -> `{box: BoxInfo}`.
/// (A per-box op names its box `box`: the frame's own `id` is the request's.)
/// A Running box becomes Done.
pub const OP_BOX_DONE: &str = "box.done";
/// Removes discarded boxes and orphan box dirs (control socket, machine
/// local): `{}` -> `{removed: [id]}`. Root or an admin removes every one;
/// anyone else only their own discarded boxes.
pub const OP_BOX_GC: &str = "box.gc";
// Land and push (plan 39), control socket, machine local. The box is always
// the `box` argument; request ids are decimal strings. `box.land` (a remote
// frame action as well, above) is `{request_id, assertion}` -> `{land}`
// followed by one fd byte carrying `lands/<n>/delta.bin`; `box.push` is
// `{request_id, assertion}` -> `{}`.
/// `{box, files?: [path]}` -> `{request_id, touch, expires_at, review, diff}`.
pub const OP_BOX_LAND_BEGIN: &str = "box.land.begin";
/// `{request_id}` -> `{}`.
pub const OP_BOX_LAND_REJECT: &str = "box.land.reject";
/// `{box, n}` (an approved, unapplied land) -> `{land}` + the delta fd.
pub const OP_BOX_LAND_FETCH: &str = "box.land.fetch";
/// `{box, n, commit}` -> `{}`.
pub const OP_BOX_LAND_APPLIED: &str = "box.land.applied";
/// `{box, remote, commit}` -> `{request_id, touch, expires_at}`.
pub const OP_BOX_PUSH_BEGIN: &str = "box.push.begin";
/// `{request_id, ok, detail}` -> `{}`.
pub const OP_BOX_PUSH_DONE: &str = "box.push.done";
// Data Shield (plan 47): control socket, machine local only. Linux only;
// elsewhere every one answers `unavailable`, "Data Shield runs on Linux in
// this release".
/// `{dataset?}` -> the datasets' states.
pub const OP_BLIND_STATUS: &str = "blind.status";
/// After a `box.fds` of the source file (file sources): stages a dataset.
pub const OP_BLIND_DATA_STAGE: &str = "blind.data.stage";
/// Commits a staged dataset.
pub const OP_BLIND_DATA_COMMIT: &str = "blind.data.commit";
/// Rebuilds a dataset (after a `box.fds` of the source file for file sources).
pub const OP_BLIND_DATA_REFRESH: &str = "blind.data.refresh";
/// Removes a dataset.
pub const OP_BLIND_DATA_RM: &str = "blind.data.rm";
/// Plan 48: `{dataset, column, class}` -> `{revoked}`: withdraws an
/// unspent `blind:loosen` grant (its policy write failed). Tightens only,
/// so no touch.
pub const OP_BLIND_DATA_REVOKE: &str = "blind.data.revoke";
/// Fetches the NER model.
pub const OP_BLIND_NER_FETCH: &str = "blind.ner.fetch";
/// Lists a dataset's saved methods.
pub const OP_BLIND_METHODS_LIST: &str = "blind.methods.list";
/// Plan 48: a question about a dataset.
pub const OP_BLIND_ASK: &str = "blind.ask";
/// Plan 48: the answer to an ask's follow-up.
pub const OP_BLIND_ASK_ANSWER: &str = "blind.ask.answer";
/// Plan 48: starts a touch flow.
pub const OP_BLIND_TOUCH_BEGIN: &str = "blind.touch.begin";
/// Plan 48: finishes a touch flow.
pub const OP_BLIND_TOUCH_COMMIT: &str = "blind.touch.commit";
/// Plan 48: `{sha256}` -> `{entry}`, the outbox entry of that body (what
/// left for the model). Root or a `saiife-audit` member, as `audit.query`
/// with `all`; the personal broker's own user.
pub const OP_BLIND_OUTBOX_SHOW: &str = "blind.outbox.show";
/// Plan 49 T9: `{dataset, number_locale: "da" | "en" | null}` -> `{}`: the
/// asker's own remembered number locale for a dataset they may ask
/// (`null` forgets it).
pub const OP_BLIND_PREFS_SET: &str = "blind.prefs.set";
/// Every `blind.*` op.
pub const BLIND_OPS: &[&str] = &[
    OP_BLIND_STATUS,
    OP_BLIND_DATA_STAGE,
    OP_BLIND_DATA_COMMIT,
    OP_BLIND_DATA_REFRESH,
    OP_BLIND_DATA_RM,
    OP_BLIND_DATA_REVOKE,
    OP_BLIND_NER_FETCH,
    OP_BLIND_METHODS_LIST,
    OP_BLIND_ASK,
    OP_BLIND_ASK_ANSWER,
    OP_BLIND_TOUCH_BEGIN,
    OP_BLIND_TOUCH_COMMIT,
    OP_BLIND_OUTBOX_SHOW,
    OP_BLIND_PREFS_SET,
];
/// The ops whose `ok` answer is followed by one fd byte (`fdpass::FD_BYTE`)
/// carrying exactly one descriptor: read it with
/// `client::Client::call_recv_fds`.
pub const FD_ANSWER_OPS: &[&str] = &[OP_BOX_LAND, OP_BOX_LAND_FETCH];
/// Control socket only, machine local (plan 37): `{n}` -> `{}`. The frame is
/// followed at once by one byte, `fdpass::FD_BYTE`, carrying `n` (1 to
/// `fdpass::MAX_FDS`) descriptors, which the connection keeps for its next
/// request. Only an op in [`FD_OPS`] takes them; any other op closes them.
/// A second `box.fds` while descriptors are kept is `bad_request`.
pub const OP_BOX_FDS: &str = "box.fds";
/// The box base images (plan 36; control socket, machine local). None of
/// them takes or answers an `id` key: the frame's own `id` is the request's.
/// `{}` -> `{images: [Manifest + {default: bool, in_use: [box id]}],
/// warnings: [string]}`. Any local peer.
pub const OP_BOX_IMAGE_LS: &str = "box.image.ls";
/// `{manifest, default?}`, after a `box.fds` of `[raw, kernel?]` ->
/// `{image}`. Root or an `[admin]` member (locked); the daemon's own user
/// (personal).
pub const OP_BOX_IMAGE_IMPORT: &str = "box.image.import";
/// `{image}` -> `{}`: makes an image in the store the default.
pub const OP_BOX_IMAGE_DEFAULT: &str = "box.image.default";
/// `{image}` -> `{}`: removes an image no box names and that is not the
/// default.
pub const OP_BOX_IMAGE_RM: &str = "box.image.rm";
/// The ops that take the descriptors of the `box.fds` just before them.
pub const FD_OPS: &[&str] = &[
    OP_BOX_SPAWN,
    OP_BOX_IMAGE_IMPORT,
    OP_BLIND_DATA_STAGE,
    OP_BLIND_DATA_REFRESH,
];
// Account rules: control socket only, root and `[admin] groups` (the
// personal broker's own user); everyone else gets `forbidden`. The ops that
// wait for the hub answer `unavailable` ("try again") after about 20 s.
/// `{}` -> the hub's answer to `rules_want{chain: null, have: null}` (this
/// machine's owner's chain from its genesis): `{t: "rules", org, chain|null,
/// head|null, statements: [b64u], bundles: [b64u|null], refused:
/// [null|reason], recoveries: [seq]}` (`recoveries`: the seqs of statements
/// signed with the recovery key), or `{t: "rules_refused", op, reason, head}`. The daemon
/// keeps the `rules` answer for [`OP_ACCOUNT_RULES_ENABLE`]. The probe's
/// `recoveries` are read from the hub's answer without verification: only
/// `enable` verifies the chain.
pub const OP_ACCOUNT_RULES_PROBE: &str = "account_rules.probe";
/// `{chain, fingerprint}` -> `{chain, head, applied_seq, outcome, reason,
/// pending_loosen, recoveries}`:
/// pins the chain of the last probe (every statement verified from its
/// genesis, the config's `[account_rules]` naming the same chain and head,
/// the verified head matching the typed `fingerprint`), applies its rules,
/// queues the first ack. A missing or wrong fingerprint is `forbidden`, rule
/// `org_pin_mismatch` (nothing written). Recorded (`account_rules`, action
/// `enable`).
pub const OP_ACCOUNT_RULES_ENABLE: &str = "account_rules.enable";
/// `{}` -> `{removed: n, reload}`: the daemon's account rules files go (the
/// dir and any other file in it stay) and the
/// policy reloads without the account layer. Recorded (action `disable`).
pub const OP_ACCOUNT_RULES_DISABLE: &str = "account_rules.disable";
/// `{}` -> `{enabled, chain, head, applied_seq, outcome, reason, pending:
/// [{kind, key}], loosen, last_rules_at, stale, fingerprint}` (`fingerprint`:
/// the chain fingerprint of this machine's verified head, or null).
pub const OP_ACCOUNT_RULES_STATUS: &str = "account_rules.status";
/// `{}` -> `{touch: TouchRequest, expires_at, class: "rules_loosen", seq,
/// count}`: a local touch accepting every pending loosening item of the
/// current version.
pub const OP_ACCOUNT_RULES_ACCEPT_BEGIN: &str = "account_rules.accept.begin";
/// `{assertion}` -> `{seq, outcome, pending_loosen}`. Recorded (action
/// `accept`).
pub const OP_ACCOUNT_RULES_ACCEPT_COMMIT: &str = "account_rules.accept.commit";
/// `{}` -> the hub's `{t: "rules_drafts", chain, drafts: [{id, base_seq,
/// short_code, created_at, size}]}` or `{t: "rules_refused", ...}`.
pub const OP_ACCOUNT_RULES_DRAFTS: &str = "account_rules.drafts";
/// `{id}` -> `{t: "rules_draft", id, base_seq, short_code, bundle: b64u}` or
/// `{t: "rules_refused", ...}`.
pub const OP_ACCOUNT_RULES_DRAFT: &str = "account_rules.draft";
/// `{statement: b64u, bundle: b64u|null, hash, draft: uuid|null}` -> `{t:
/// "rules_submitted", chain, seq, hash, refused}` or `{t: "rules_refused",
/// ...}`. Nothing is applied: the statement comes back in a `rules` page.
pub const OP_ACCOUNT_RULES_SUBMIT: &str = "account_rules.submit";
/// Every `account_rules.*` op.
pub const ACCOUNT_RULES_OPS: &[&str] = &[
    OP_ACCOUNT_RULES_PROBE,
    OP_ACCOUNT_RULES_ENABLE,
    OP_ACCOUNT_RULES_DISABLE,
    OP_ACCOUNT_RULES_STATUS,
    OP_ACCOUNT_RULES_ACCEPT_BEGIN,
    OP_ACCOUNT_RULES_ACCEPT_COMMIT,
    OP_ACCOUNT_RULES_DRAFTS,
    OP_ACCOUNT_RULES_DRAFT,
    OP_ACCOUNT_RULES_SUBMIT,
];
/// The only ops link.sock answers; every other name is `unknown_op`.
pub const LINK_OPS: &[&str] = &[
    OP_HELLO,
    OP_WORKSPACE_HELLO,
    OP_WORKSPACE_PAIR_FINISH,
    OP_WORKSPACE_FRAME,
    OP_WORKSPACE_SIGN,
    OP_WORKSPACE_WAKE,
    OP_WORKSPACE_HUB_OUTBOX,
    OP_WORKSPACE_HUB_RELEASED,
    OP_WORKSPACE_HUB_CLAIM,
    OP_WORKSPACE_HUB_EVENTS,
    OP_WORKSPACE_HUB_RULES,
];

/// Largest `rec` that `audit.append` takes, as compact JSON
/// (`serde_json::to_vec`). The daemon refuses a larger one with
/// `bad_request`; the managed hook shrinks its record to fit, so a denied
/// call can never escape the audit record. Shared so the two never
/// disagree.
pub const MAX_RECORD_BYTES: usize = 64 * 1024;

#[derive(Clone, PartialEq)]
pub struct Request {
    pub id: u64,
    pub op: String,
    pub args: Map<String, Value>,
}

/// `args` can hold a secret value (`secret.add` fields): Debug shows the
/// keys only.
impl std::fmt::Debug for Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Request")
            .field("id", &self.id)
            .field("op", &self.op)
            .field("args", &self.args.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl Request {
    pub fn to_value(&self) -> Value {
        let mut m = Map::new();
        m.insert("id".into(), Value::from(self.id));
        m.insert("op".into(), Value::from(self.op.clone()));
        for (k, v) in &self.args {
            if k != "id" && k != "op" {
                m.insert(k.clone(), v.clone());
            }
        }
        Value::Object(m)
    }

    pub fn from_map(mut m: Map<String, Value>) -> Result<Request, ErrorCode> {
        let id = m
            .remove("id")
            .and_then(|v| v.as_u64())
            .ok_or(ErrorCode::BadRequest)?;
        let op = match m.remove("op") {
            Some(Value::String(s)) => s,
            _ => return Err(ErrorCode::BadRequest),
        };
        Ok(Request { id, op, args: m })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    BadFrame,
    BadRequest,
    HelloRequired,
    UnknownOp,
    Forbidden,
    Busy,
    LowDisk,
    Unavailable,
    Internal,
    /// The credential vault cannot be read.
    VaultUnavailable,
    /// A policy rule refused the request; the message starts with the rule
    /// (connector calls also carry it in `rule`).
    Denied,
    /// A connector call hit a limit (`limit` names it).
    Limited,
    /// The upstream failed, or its answer was withheld (`rule` or
    /// `reason`).
    UpstreamFailed,
    /// The change was made, but its audit record could not be written.
    Unrecorded,
    /// Lockdown is on: a hook call under scope `all` (its record was
    /// written and the call is denied), or a grant use or an approval
    /// under either scope; `message` says why.
    Lockdown,
}

impl ErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            ErrorCode::BadFrame => "bad_frame",
            ErrorCode::BadRequest => "bad_request",
            ErrorCode::HelloRequired => "hello_required",
            ErrorCode::UnknownOp => "unknown_op",
            ErrorCode::Forbidden => "forbidden",
            ErrorCode::Busy => "busy",
            ErrorCode::LowDisk => "low_disk",
            ErrorCode::Unavailable => "unavailable",
            ErrorCode::Internal => "internal",
            ErrorCode::VaultUnavailable => "vault_unavailable",
            ErrorCode::Denied => "denied",
            ErrorCode::Limited => "limited",
            ErrorCode::UpstreamFailed => "upstream_failed",
            ErrorCode::Unrecorded => "unrecorded",
            ErrorCode::Lockdown => "lockdown",
        }
    }
}

/// `{"id", "ok": true, ...fields}`.
pub fn ok(id: u64, fields: Map<String, Value>) -> Value {
    let mut m = Map::new();
    m.insert("id".into(), Value::from(id));
    m.insert("ok".into(), Value::Bool(true));
    for (k, v) in fields {
        if k != "id" && k != "ok" {
            m.insert(k, v);
        }
    }
    Value::Object(m)
}

/// `{"id", "ok": false, "error", "message"}`.
pub fn err(id: u64, code: ErrorCode, message: &str) -> Value {
    let mut m = Map::new();
    m.insert("id".into(), Value::from(id));
    m.insert("ok".into(), Value::Bool(false));
    m.insert("error".into(), Value::from(code.as_str()));
    m.insert("message".into(), Value::from(message));
    Value::Object(m)
}

/// [`err`] plus `extra` fields (`rule`, `limit`, ...); `extra` cannot
/// replace `id`, `ok`, `error` or `message`.
pub fn err_with(id: u64, code: ErrorCode, message: &str, extra: Map<String, Value>) -> Value {
    let mut v = err(id, code, message);
    if let Value::Object(m) = &mut v {
        for (k, x) in extra {
            if !matches!(k.as_str(), "id" | "ok" | "error" | "message") {
                m.insert(k, x);
            }
        }
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn ops_constants_documented() {
        assert_eq!(OP_TOUCH_BEGIN, "touch.begin");
        assert_eq!(OP_TOUCH_ENROL, "touch.enrol");
        assert_eq!(OP_TOUCH_REMOVE, "touch.remove");
        assert_eq!(OP_TOUCH_LIST, "touch.list");
        assert_eq!(OP_TOUCH_CHECK, "touch.check");
    }

    #[test]
    fn err_with_adds_fields_but_keeps_the_shape() {
        let mut x = serde_json::Map::new();
        x.insert("rule".into(), json!("no_scope"));
        x.insert("error".into(), json!("spoofed"));
        assert_eq!(
            err_with(4, ErrorCode::Denied, "denied (no_scope)", x),
            json!({"id":4,"ok":false,"error":"denied","message":"denied (no_scope)","rule":"no_scope"})
        );
        assert_eq!(ErrorCode::Limited.as_str(), "limited");
        assert_eq!(
            serde_json::to_value(ErrorCode::UpstreamFailed).unwrap(),
            "upstream_failed"
        );
    }

    #[test]
    fn blind_ops_are_named_and_two_take_fds() {
        assert_eq!(BLIND_OPS.len(), 14);
        for op in BLIND_OPS {
            assert!(op.starts_with("blind."), "{op}");
            assert!(!LINK_OPS.contains(op), "{op}");
        }
        let fd: Vec<&&str> = BLIND_OPS.iter().filter(|o| FD_OPS.contains(o)).collect();
        assert_eq!(fd, [&OP_BLIND_DATA_STAGE, &OP_BLIND_DATA_REFRESH]);
    }

    #[test]
    fn link_ops_are_few() {
        assert_eq!(LINK_OPS.len(), 11);
        assert!(!LINK_OPS.contains(&OP_WORKSPACE_HUB_RELEASE));
        for op in LINK_OPS {
            assert!(
                !op.starts_with("workspace.pair.") || *op == OP_WORKSPACE_PAIR_FINISH,
                "{op}"
            );
        }
        assert_eq!(LINK_SOCKET_NAME, "link.sock");
    }

    #[test]
    fn request_without_id_is_bad_request() {
        let m = json!({"op":"status"});
        let r = Request::from_map(m.as_object().unwrap().clone());
        assert_eq!(r.unwrap_err(), ErrorCode::BadRequest);
        let m = json!({"id":-1,"op":"status"});
        assert!(Request::from_map(m.as_object().unwrap().clone()).is_err());
        let m = json!({"id":1});
        assert!(Request::from_map(m.as_object().unwrap().clone()).is_err());
    }

    #[test]
    fn request_debug_shows_arg_keys_only() {
        let m = json!({"id":1,"op":"secret.add","fields":{"token":"hunter2-value"},"name":"n"});
        let r = Request::from_map(m.as_object().unwrap().clone()).unwrap();
        let d = format!("{r:?}");
        assert!(d.contains("fields") && d.contains("secret.add"), "{d}");
        assert!(!d.contains("hunter2-value"), "{d}");
    }

    #[test]
    fn request_round_trip() {
        let m = json!({"id":3,"op":"audit.append","kind":"guard"});
        let r = Request::from_map(m.as_object().unwrap().clone()).unwrap();
        assert_eq!((r.id, r.op.as_str()), (3, OP_AUDIT_APPEND));
        assert_eq!(r.args["kind"], "guard");
        assert_eq!(r.to_value(), m);
    }

    #[test]
    fn error_codes_serialize_snake_case() {
        assert_eq!(
            serde_json::to_value(ErrorCode::HelloRequired).unwrap(),
            "hello_required"
        );
        assert_eq!(
            serde_json::to_value(ErrorCode::LowDisk).unwrap(),
            "low_disk"
        );
        assert_eq!(ErrorCode::LowDisk.as_str(), "low_disk");
        assert_eq!(
            serde_json::to_value(ErrorCode::VaultUnavailable).unwrap(),
            "vault_unavailable"
        );
        assert_eq!(ErrorCode::VaultUnavailable.as_str(), "vault_unavailable");
    }

    #[test]
    fn ok_and_err_shapes() {
        let mut f = serde_json::Map::new();
        f.insert("proto".into(), json!(1));
        assert_eq!(ok(2, f), json!({"id":2,"ok":true,"proto":1}));
        assert_eq!(
            err(2, ErrorCode::Busy, "slow down"),
            json!({"id":2,"ok":false,"error":"busy","message":"slow down"})
        );
    }
}
