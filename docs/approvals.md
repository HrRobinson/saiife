# Approvals

Locked mode (Linux and macOS). An `ask` rule does not allow or deny a call. It parks the
call until a person you named decides. Two kinds of call can wait:

- a connector request, when its capability is in a service's `ask` list;
- a command, when the deny rule that blocked it is in `[guard] ask`.

Both go through the same store and the same records.

## The flow

1. The agent makes the call. The daemon seals the exact request with the vault
   key, stores a masked copy for display, writes an `approval` record with
   `action = "created"` and, if a notification target is set, sends
   `approval_created` (see [notifications](notifications.md)).
2. The caller is told the request is pending. It does not wait for a person
   unless it asks to (`--wait`).
3. An approver runs `saiife approvals` to list, `saiife approvals show <id>` to
   read, then `saiife approve <id>` or `saiife reject <id>`.
4. On approval a connector request is re-checked against the policy and the
   limits as they are now, then sent exactly as stored. A command request
   becomes a one-use grant.
5. Every step is a record of kind `approval`, linked by the request `id`
   (see [the records](#the-records)).

A connector request whose body the masker would change (a vault value, or a
text a masking pattern matches) is never stored for approval: the approver
could not see what would be sent. It is a plain deny with the rule
`masked_content`: "cannot be approved: the request contains masked content".

A binary request body (one that is not UTF-8 text, such as an image uploaded
with a `raw` body) cannot be shown either. It is a plain deny with the rule
`body_not_displayable`: "cannot be approved: the request body is binary and
cannot be shown for approval". Put such uploads under `allow`, with limits.

A request that nobody decides expires after `[approval] timeout` (default
`30m`). Results are kept 24 hours. A request can never be sent after it
expired, was rejected or was sent.

## The records

Each `approval` record has `action`, `id` (also as `approval`), `by_uid` and
`note` when a person decided, and `rule`/`reason` when something was refused
or failed:

| action | when |
|---|---|
| `created` | a request was made |
| `approved` | an approver approved it |
| `rejected` | an approver rejected it, or the requester withdrew it (note `cancelled by requester`) |
| `refused` | a decision was refused (`not_approver`, `same_user`, `reauth_failed`, `reauth_unavailable`, `reauth_error`, `reauth_busy`, `reauth_cooldown`, `truncated_not_acknowledged`), or a command request was not made (`not_ask`, `ask_rule_mismatch`, `raw_mismatch`, `project_mismatch`); nothing changed |
| `expired` | nobody decided in time |
| `sent` | a connector request was sent; for a command, the one-use grant was kept (the command may run once) |
| `grant_used` | the approved command ran: its grant was used up |
| `send_failed` | the send of an approved request did not finish. With most rules nothing was sent; with `interrupted`, and mostly when `reason` starts with `upstream failed`, the request **may have been sent** (see [below](#when-a-send-is-cut-off)). `rule` says why: `policy_changed`, a `limit`, `lockdown`, `body_changed` (the body about to be sent no longer hashes to the one shown), `env_changed` (the request was asked under an environment it would no longer be sent under: a locked scope rebound to another one, or a developer-mode environment no longer defined; a request with no environment is not checked), `vault_unavailable`, `grants_unavailable`, or `interrupted` (the daemon or broker stopped between the approval and the end of the send; it is never sent again by itself, and a command's grant is revoked) |

A result that could not be kept (it could not be sealed or written) is
`result_unavailable`: `saiife api result` says so, and `GET
/v1/requests/{id}` answers 410 with `"error": "result_unavailable"`. Both say
whether the request was sent, or that it may have been.

### When a send is cut off

If the daemon or the personal broker stops while it sends a request, saiife
cannot know whether the service got it. It then says that the request may have
been sent. **Check the service before you repeat it**: a second refund or
message may be the result. saiife never sends it again by itself.

| Where | What you see |
|---|---|
| `saiife api result <id>` (also with `--json` or `--wait`) | exit 1 and `interrupted: ... the request may have been sent ...` on stderr; nothing on stdout |
| `saiife api ...`, when saiife stops during the call or during `--wait` | exit 5 and `... the request may have been sent ...` on stderr |
| `saiife mcp` | an error result with the same text |
| `GET /v1/requests/{id}` | 410 with `"state": "send_failed"`, `"rule": "interrupted"` and a `message` that says so |
| `POST /v1/api/...` or the proxy, when saiife stops during the call | the connection closes without an answer: treat the request as possibly sent |
| the audit log, for a request that was approved | an `approval` record with action `send_failed`, rule `interrupted` and a `reason` that says so. Its `decision` is `deny`, as for every `send_failed`; `saiife audit` shows it as `UNCONFIRMED` |
| the audit log, for a call that needed no approval | nothing, if saiife was killed or crashed: the record is written after the answer comes |

An upstream failure (`upstream failed (...)`, exit 1), such as a timeout, is the
same: the service may have handled the request, and the line says so. It does
not when saiife never got through: no address, no connection or no trusted TLS.
Once a result is gone (after 24 hours), saiife can only say that the send failed
and that the request may have been sent; the audit log still has the reason.

A caller may have at most 20 pending requests. The 21st is denied at once with
`approvals_full` (a command says: "Too many pending approval requests (20); ask
an approver to decide the open ones.").

If anything on the way fails (the store cannot be read, the vault is not
available to seal, the record cannot be written), the call is denied and
nothing is left pending. Approval fails closed.

## Who may approve

```toml
[approval]
approvers = ["boss", "group:ops"]
same_user = "deny"      # or "reauth"
timeout = "30m"
grant_ttl = "15m"
```

- Only a user listed in `approvers` (a name, or `group:<name>`) can decide.
  Being root or in an `[admin]` group is not enough.
- The requester sees its own requests (`saiife approvals`, `saiife api
  result`). Approvers see every request. Anyone else sees nothing, as if the id
  did not exist.
- `same_user = "deny"` (the default): an approver can never decide a request
  made under their own uid. The refusal is recorded as `refused` with rule
  `same_user`. Use a second account for approving.
- `same_user = "reauth"`: an approver may decide their own request after
  re-authenticating through polkit (below). Use this on a Linux machine with
  one person and no second account. On macOS it acts as `"deny"`
  ([macOS](#macos)).
- The requester may always withdraw its own request with `saiife reject`: no
  approver list, no re-authentication. It is recorded as `rejected` with the
  note `cancelled by requester`.

## Re-authentication and the fallback

On Linux, with `same_user = "reauth"`, the daemon runs `pkcheck --action-id
com.saiife.approve` for the approving CLI process, with `--detail request
"#<id> <service> <operation>"` (or `#<id> <pack>/<rule>` for a command, or
`lockdown off`), which the prompt shows. The polkit action is installed by
`saiife system install` in
`/usr/share/polkit-1/actions/com.saiife.approve.policy`, with `auth_self` for
all three kinds of session (never `auth_self_keep`, so every approval asks
again). It names the daemon user (`unix-user:saiife`) as the action's owner:
polkit lets only root or an action owner check another user's process.
`saiife doctor` checks the file byte for byte. The wait is 120 seconds.
Anything but "authorized" refuses the decision with `reauth_failed`; an error
or an unreadable answer is `reauth_error`. The first line of pkcheck's error
output is kept in the refusal's reason.

After a prompt that was denied, dismissed, timed out or failed, the approver's
uid cools down: the next decision that needs a prompt is refused with
`reauth_cooldown` for 30 seconds, then 60, doubling up to 10 minutes; a
success resets it. So an agent cannot flood its user with password prompts.
Before it starts `pkttyagent`, `saiife approve` prints what it approves (id,
type, service and operation or command, amount).

The approving CLI starts `pkttyagent --fallback` for you when it runs in a
terminal-only session (`SSH_TTY` is set, or neither `DISPLAY` nor
`WAYLAND_DISPLAY` is). That is the fallback: a text password prompt where no
desktop agent can show a dialog. The CLI stops its own helper afterwards
(SIGTERM, then SIGKILL after a second). When `/usr/bin/pkttyagent` is missing
it says so.

When polkit or the action file is missing, `same_user = "reauth"` cannot work.
Decisions are refused with `reauth_unavailable`, and `saiife doctor` warns:
`re-authentication unavailable: approvals need a second account`.

Only one re-authentication runs per approver at a time; a second decision
while one is waiting is refused with `reauth_busy`.

The action file decides how strong this check is, and a polkit rule could
answer yes for the action without a password. Both are root-owned, so an agent
user cannot edit them, and `core.lock` also denies write attempts through tool
calls to `/etc/polkit-1`, `/run/polkit-1`, `/usr/local/share/polkit-1` and
`/usr/share/polkit-1`. Reading them is allowed: the files are public. `saiife
doctor` warns when a rule in one of their `rules.d` folders mentions
`com.saiife.approve`.

## macOS

**Same-user approval is off on macOS.** The macOS password or Touch ID
prompt shows the authorization right's fixed text, not the request it
approves. An agent running as you could start an approval of its own
request while you believe you confirm another one, and polkit's detail line
has no macOS counterpart the daemon can set. So on macOS:

- `same_user = "reauth"` acts as `"deny"`. A same-user decision is refused
  with `reauth_unavailable` and the reason
  `re-authentication unavailable: approvals need a second account`. No
  prompt is shown and no cooldown starts.
- Approve from a second account in `approvers`: log in as yourself at the
  Mac, or over SSH (`ssh you@mac`), and run `saiife approve <id>` there. SSH
  means a second account here, never the agent's own one.
- The approver route for lifting `saiife lockdown` needs re-authentication,
  so on macOS only root and `[admin]` users can lift or narrow it.
- `system install` still registers the authorization right
  `com.saiife.approve` (Touch ID or the password each time, `timeout = 0`),
  and `doctor` checks it, so a later version can turn same-user approval
  on once the prompt can carry the request. `doctor` reports
  `same-user approval is off on macOS: approvals need a second account`.

## Windows

**Same-user approval is off on Windows.** The agent runs as you, so it can capture what you
type on your desktop, read the process that holds it, show you a prompt of its own, or put
another `saiife` first on your `PATH`. A prompt for your Windows password would hand it that
password. So on Windows:

- `same_user = "reauth"` acts as `"deny"`. A same-user decision is refused with
  `reauth_unavailable` and the reason `same-user approval is off on Windows: approvals need a
  second account, from a separate session`. No prompt is shown, no cooldown starts, and saiife
  never handles your password.
- You can still withdraw your own request with `saiife reject <id>`.
- Approve from a second account in `approvers`, **in a separate session**:
  - `runas /user:approver` on the agent's desktop does not count: it can be captured.
  - OpenSSH is probably refused, because the control pipe denies network logons.
  - Switching user and RDP should work. **Neither has been verified yet.**
- A name in `approvers` is matched by its account's SID. A `group:<name>` approver
  counts by the groups in the caller's token only. A
  restricted or low-integrity token still holds the user's other groups, so it still
  matches a `group:` approver.
- Windows locked mode is a preview for Codex and Gemini CLI: see
  [Windows](windows.md#locked-mode).
- Only an elevated admin, SYSTEM and `[admin]` users can lift or narrow `saiife lockdown`.

## Command grants

When a command is denied by a rule you listed in `[guard] ask`, the hook creates
a request with the command and exits 2 with:

```
Needs approval: request #<id>. Run the same command again after it is approved.
```

When an approver approves, saiife keeps a grant. A grant is narrow:

- **Exact command only.** The key is a SHA-256 over the user, agent, project,
  tool and the command text, each length-prefixed. A different command, agent,
  user or project does not match.
- **Never for masked, overlong or compound commands.** If the command
  contains anything the audit log would mask, is too long to show whole, or
  another rule denies it as well (`a && git push --force`), there is no request.
  It is a plain deny: "cannot be approved: the command contains masked or
  overlong content". What an approver sees is always exactly what would run.
- **Scope = project, folder, session and agent name.** The grant is for the
  project the command was run in (the directory with `.saiife/config.toml`, or
  the working directory), the exact working directory, which must lie inside the
  project, the agent session, and the agent's name as the hook gives it. The same
  command from another folder or another session asks again.
- **One use.** The first matching run consumes it; the next asks again.
- **15 minutes.** A grant that is not used within `[approval] grant_ttl` lapses.

Asking again for a command that already has a pending request returns the same
request, with no second record or notification.

## Rule ids

Records keep `rule` as the regular expression that matched. They also carry
`rule_id`, a stable name such as `core.git/force-push`, which is what `[guard]
ask` lists. In v2.0 only the `core.git` and `db.postgres` packs and the
Kubernetes delete-namespace rule have ids, so only those can be put in `ask`. A
project config cannot define packs or ids.

The design spec's example guard record (section 8.5) shows `"rule":"force-push"`.
Real records carry `rule` as the matched expression and `rule_id` as the
stable name (`core.git/force-push`); use `rule_id` in `ask`, scripts and
SIEM queries.

## Connector requests

`saiife api <service> <operation> ...` exits with these codes:

| Code | Meaning |
|------|---------|
| 0 | done |
| 1 | the upstream answered 400 or more, or failed; or the send was [cut off](#when-a-send-is-cut-off) and may have gone out |
| 2 | denied (including a rejected or expired request) |
| 3 | pending approval: the id is printed, and how to get the result |
| 4 | a limit was reached |
| 5 | saiife is unavailable; if it went away during the call, the line says that the request may have been sent |

- `saiife api ... --wait 10m` polls every 2 seconds for the decision and the
  result, up to the given time (at most `1h`), and exits as a direct call
  would. Without it, exit 3 comes back at once.
- `saiife api result <id>` fetches the result later (for the requester only,
  for 24 hours).
- Over HTTP the gateway answers `202 {"pending": <id>}`; poll `GET
  /v1/requests/{id}` for the state and the result. A `wait` field in the HTTP
  call is ignored: the answer is always at once.

The amount of money in the call, if the operation moves any, is shown to the
approver and counted against the amount limits when the request is sent, not
when it is made.

## Approver commands

```
saiife approvals [list] [--all | --pending] [--json]
saiife approvals show <id> [--full] [--json]
saiife approve <id> [--note TEXT] [--accept-truncated]
saiife reject  <id> [--note TEXT]
```

- `approvals` lists pending requests by default; `--all` adds the decided ones.
- `show` prints what would be sent, masked: the service, operation, the
  environment it was asked under (it is sent under that one or not at all),
  amount, headers and body (the first 2000 characters, plus the SHA-256 of
  the whole body). `--full` prints the whole masked body. `--json` always has the whole
  masked body (`--full` changes only the text output).
- `approve` of a request whose body is over 1 MiB and was shown cut is refused
  unless you pass `--accept-truncated`: you decide on a body you have not seen
  whole, and the record says so.
- A refused decision exits 2; an unreachable daemon exits 5, and so does a
  decision the daemon made but could not record (`unrecorded`): check
  `saiife approvals show`.

## Limits at send time

At creation the limits are only checked, not used: a request that could never
be sent is denied at once with its `limit`. At send time they are used for real.
If the limit is reached by then, the request ends as `send_failed` with that
`limit`, and the result says so. A policy that now says `deny` ends a request as
`send_failed` with rule `policy_changed`. While lockdown is on, nothing is sent
and nothing new can be asked.

## Touch marks

Three keys mark a call as one that always asks, even when `allow` would let it
through. An approved request is sent; only a new call asks. Marks live in the
system config; an environment cannot set or remove one (its keys are closed,
so `real_system = false` there is a load error).

- `deploy`, on a service: capability patterns, matched like `ask` and checked
  the same way when the config loads (a pattern that can never match, such as
  `deploy:run`, is a load error). A call that matches one has the class
  `deploy`.

  ```toml
  [services.erp]
  connector = "erp"
  allow = ["deploy:*"]
  deploy = ["deploy:*"]
  ```

- `real_system`, on a service: every call to it has the class
  `egress:external`.

  ```toml
  [services.erp]
  connector = "erp"
  real_system = true
  ```

- `sensitive`, on a secret: every call to a service that uses this secret
  (after the environment is applied) has the class `secret:sensitive`.

  ```toml
  [secrets.erp-prod]
  sensitive = true
  ```

When several apply, `deploy` wins, then `secret:sensitive`, then
`egress:external`. A config without marks has the same policy hash as before.

### Approving a marked request

A marked request is approved only with a touch from a device enrolled for the
approver who decides: a FIDO2 security key on the machine, or the passkey of
a browser that approver paired with the [Workspace](workspace.md). The touch
is bound to that one request on this machine and is single use. Other
approvers' devices do not count. Setting up a key, and what a touch proves, is in
[Touch approvals](touch.md).

- **User verification (UV).** `land`, `deploy` and `secret:sensitive` (and
  the Data Shield `blind:*` touches) need the device to verify its user (a
  PIN or a fingerprint), not just a touch; `egress:external` needs a touch
  only.
  Every WebAuthn (browser) assertion needs UV, whatever the class. Enrolling a
  device needs UV too, so a key without a PIN cannot be enrolled.
- **No password fallback.** With no device enrolled, or no touch sent, the
  approval is refused with `touch_unavailable`, and the request stays pending.
  A password or polkit prompt never stands in for the touch. In locked mode a
  same-user approval still needs its re-authentication as well, never instead.
- **The class only gets stronger.** A policy reload that removes a mark does
  not drop the touch of a request that is already pending, and one that adds a
  mark makes a pending request need one. The daemon's `approval.list` and
  `approval.show` answers give the class a decision needs now, as
  `touch_class`.
- **Approving.** `saiife approve <id>` asks for the touch (see
  [touch.md](touch.md)): it prints the class and a short code, asks for the
  key's PIN when the class needs UV, then for the touch. `saiife approvals show
  <id>` has a `touch:` line for a marked request. Rejecting or withdrawing
  needs no touch.
- **From the Workspace.** The inbox shows the requests the browser's owner
  may decide. A marked request has "Approve with touch", which uses the
  browser's passkey. The same rules apply: the owner must be in `approvers`,
  and `same_user` still holds. An unmarked request or a command request
  cannot be approved from the browser: decide it with `saiife approve` on
  the machine. See [Workspace](workspace.md#what-needs-a-touch).
- **Personal mode is a workflow aid**, not a security boundary (see
  [personal-broker.md](personal-broker.md)). The first device is enrolled with
  host access as its only proof, so any process running as you can enrol it,
  and the device list (`credentials.json` in the state dir) is owned by you. If
  every device is lost, deleting that file is the way back.
