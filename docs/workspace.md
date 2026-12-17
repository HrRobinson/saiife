# Workspace

The Workspace is a web page that shows your boxes and lets you steer them from
a browser. It runs on your own machine, at `http://localhost:47810`. The same
page is also served from workspace.saiife.com, and reaches your machine
through the saiife hub (see
[Workspace on workspace.saiife.com](#workspace-on-workspacesaiifecom)).

The Workspace link (`saiife workspace`) runs on Linux and macOS. It is not
available on Windows yet. Boxes run on Linux only and are not in a release
yet. Where the daemon runs no boxes, the page has nothing to show, except on
the demo build (see [Try it before boxes ship](#try-it-before-boxes-ship)).

## Start it

Run the link in one terminal:

```
saiife workspace serve
```

It listens on `127.0.0.1` only, port 47810. Use `--port` to change it.

Pair a browser from another terminal:

```
saiife workspace pair --local
```

This shows a QR code and a link. Open the link in the browser you want to
pair. Use `--port` if you changed the port. `--label` is a note on the offer,
kept in its audit record. The name the device list shows is the one typed in
the page when you pair.

## Pairing

- The page shows a short code. The terminal shows the same code. Check that
  they match, then accept in the terminal.
- The secret is in the part of the link after `#`. The browser never sends that
  part to a server. The page removes it from the address bar at once.
- A pairing offer works once. It expires after 5 minutes.
- The terminal says whether a browser or a phone wants to pair. See
  [When a phone wants to pair](#when-a-phone-wants-to-pair).
- Accepting may ask for your password, as other commands that grant power do.

The browser makes a key that it cannot export (WebCrypto, kept in IndexedDB).
Every action is signed with that key. Clearing the site data in the browser
deletes the key, so the browser is no longer paired. The device stays in the
list until you revoke it.

### When a phone wants to pair

A phone with the saiife app can be allowed to approve commands. The terminal
asks about it in its own way:

```
A PHONE wants to pair. It will be able to approve commands on this machine.
Phone "my phone" shows: 123 456. If you did not expect a phone, press Enter to refuse.
Same code, and you want this phone? Type phone to accept it:
```

Only the word `phone` accepts it. `y`, `yes` and Enter refuse. A browser keeps
the short question, `Same code? [y/N]`. Text that you type before the question
shows is ignored.

- "Phone" comes from the keys that the machine checked, not from the name the
  device gives itself. The name in quotes is the device's own text. Do not
  trust it. A phone that pairs through its web browser counts as a browser and
  cannot approve commands.
- Some phones cannot show that their key is kept in hardware and asks for
  your fingerprint or PIN. The terminal then says that the phone cannot
  approve commands. It may still approve other requests.
- `saiife workspace pair --phone` says that you expect a phone. It skips no
  question. If a browser answers instead, the terminal says so. Without
  `--phone`, the terminal says that a phone was not announced.
- If you use a local security key, you touch it after you type `phone`.

**If you did not expect a phone**, press Enter. Nothing is paired. Then run
`saiife workspace pair` again and open the new link yourself. Do not accept a
phone only because the code matches: anyone who has the pairing link can work
out the code. That includes the page that shows it. If it happens again, stop
pairing over that page.

**To check afterwards**, run `saiife workspace devices`. A phone that has a
touch key has `touch key:` at the end of its line, with what that key may do.
To remove a device you do not know, run `saiife workspace revoke <device id>`.
Then look at what it did while it was paired with `saiife audit`.

After an update, restart the saiife daemon. An older daemon does not say what
wants to pair, so a newer `saiife` pairs nothing with it. An older `saiife`
cannot pair a phone with a newer daemon.

## Devices

```
saiife workspace devices
saiife workspace revoke <device id>
saiife workspace hub release
```

`devices` lists paired browsers and phones with their ids (`d-...`). `revoke` removes
one. Revoking is done on the machine, never from the page. `hub release`
gives up the hub account's claim on this machine (see "Workspace on
workspace.saiife.com" below).

When the daemon no longer knows a browser (for example, it was revoked), the
page forgets its key and shows the pair screen:
"This browser is no longer paired." To pair it again, run
`saiife workspace pair --local` on the machine and open the link it prints.

## What the page does

| Screen | What you can do |
|---|---|
| Overview | See boxes, load and free slots. Reorder queued boxes. "Lockdown on" (`lockdown.on`) asks "Stop every agent on this machine?" first. The page asks again every 3 s while the tab is visible. It does not use push. |
| Review | Read the diff and the test result of a finished box. Approve it with a touch (lands it), send it back with a comment (Revise, a touch), or reject it (discards the box). |
| Spawn | Start a box from a template. A template with secrets or external egress asks for a touch. |
| Inbox | See what waits for you: a box's land (opens its Review screen) and approval requests you may decide. A request with a touch mark has "Approve with touch"; any other request says "Decide this request on the machine." The page asks again every 5 s while the tab is visible. |
| Steer | Pause or stop a box. Sending a message, Revise and Resume need a touch (one touch covers a 10-minute window, see [The steer window](#the-steer-window)). The box's terminal is shown read only, updated at most once a second while the tab is visible. |
| Pair | Pair this browser. |

The diff shows the first 2000 lines. A file cut by that limit says how many of
its lines are not shown. If the daemon cut the diff, the page says so. File
names and text from a box are shown as plain text. Control and direction
characters appear as visible escapes.

The terminal pane is plain text with no buttons, links or inputs. The machine
has already applied the terminal's escapes; anything left that looks like one
(a clipboard write, a link, a drawn "Approve" button) is shown as text and does
nothing. When the box finishes, the pane says "The terminal has ended".

## Who sees what

A paired browser acts as the user who paired it (the device owner). It sees
and changes that user's boxes only. Another user's box is answered as if it
did not exist (`not_found`).

A browser whose owner is an admin (root, or a member of `[admin] groups`) sees
more. It can read every user's boxes: the overview and the list, a box's
diff, its terminal, and the inbox, which then shows other users' land
requests too. That matches the CLI, where an admin's `saiife box` commands
list and read every user's boxes.

It cannot act on them. Every action that changes another user's box from the
browser is refused with `forbidden` (rule `not_owner`) and recorded: land,
steer, revise, resume, pause, stop, discard and reorder. An admin's browser
changes only the admin's own boxes. To act on another user's box, an admin
uses `saiife box` on the machine.

Why: a paired browser is a key in a web page on some other device. If it is
lost or taken over, it should not be able to land, steer or discard every
user's work on the machine. Reading lets an admin see what runs; acting on
another user's box stays on the machine, where the admin is logged in.

## What needs a touch

Anything that only takes power away is safe from a signed browser. Anything
that gives power needs a touch on a paired passkey.

| Level | Actions |
|---|---|
| Signed browser key | `box.overview`, `box.list`, `box.diff`, `box.inbox`, `box.templates`, `box.term.read`, `approval.list`; `box.pause`, `box.stop`, `box.reorder`, `box.discard`, `approval.reject`; `lockdown.on`; `box.spawn` with a template that has no secrets and no egress |
| Needs a touch | `box.land`, `box.steer`, `box.revise`, `box.resume`, `approval.approve`; `box.spawn` with a template that has secrets or egress |
| Not from the browser | `box.push`, `box.pr` (see [Why git push stays on the machine](#why-git-push-stays-on-the-machine)) |
| Machine only | policy, config, vault, connectors, egress; enrolling or removing devices (including pairing and revoking); `lockdown.off`; raising caps; uninstall; anything about the audit |

A touch is a WebAuthn assertion from a passkey enrolled for this device. It
binds the exact action the page showed: the daemon makes the challenge from
the action record (what, which box, expiry), and an assertion for one action
or one box is refused for another (`touch_mismatch`). A challenge works once
and is valid for 5 minutes. A browser can hold at most 4 challenges that are
not yet used or expired, and a user at most 8 across all their browsers and
the machine's own touches (lands, pushes, approvals). One more is refused
with `busy`. The record's reason says which limit it hit: "too many touches
in progress on this device" for the browser's 4, "too many touches in
progress" for the user's 8. The prompt times out after 120 seconds. A
timeout, an error or the wrong passkey all deny: the page says "Not approved"
and sends nothing. There is never a password fallback.

The page shows a 6-digit short code before the passkey dialog opens. The
same code is in the inbox, and in the optional `box_waiting` notification,
so you can check that the prompt is the one you meant to answer. That
notification carries the box and the code and no link. It is sent once per
finished run of a box, when the daemon first offers that run's result in the
inbox. A land request expires after 5 minutes and the inbox offers it again
under a new request id (and a new code); that sends no second notification.
So the notification's code matches only the first offer: after the 5-minute
re-issue, check against the inbox's current code. A mismatch with the
notification then is expected, not a spoof.
When the box is revised and finishes again, the new result sends one more.
See [notifications](notifications.md). If this browser has no passkey, the page
says "Needs a touch on a paired passkey" and shows the machine command
instead.

- **Land.** The touch is for one pending land of one box. Landing is a
  pending action the daemon made; the browser answers it from the box's
  Review screen, next to the diff.
- **Spawn.** A template with secrets asks for the secret-sensitive touch; one
  with external egress asks for the egress touch. A template with neither
  needs no touch.
- **Approvals.** `approval.approve` needs a touch, so the page can approve
  only a request that has a touch class (a [touch mark](approvals.md#touch-marks)
  on a connector call). A command request, or a connector request with no
  mark, is decided on the machine with `saiife approve`. A request whose body
  was shown cut cannot be approved from the browser either.
  `approval.reject` and `approval.list` need only the signed browser key.
  `[approval] same_user` still applies: with `"deny"` (the default) the requester cannot approve
  their own request, from the page either. With `"reauth"` the touch replaces
  the polkit password prompt, because it already proves presence and user
  verification. See [approvals](approvals.md).

## Passkeys

A passkey is made only while you pair. The browser asks for the new passkey
first (Face ID, a fingerprint or a PIN), and the browser's own device key signs
it into the pairing request, so a relay on the way cannot swap in its own. The
machine stores the passkey only when you accept the pairing there. A pairing without a passkey works for the signed actions, but nothing in
the touch row will work for that browser.

User verification is required for every touch: Face ID, a fingerprint or the
key's PIN. A passkey or key that does not verify the user is refused
(`touch_failed`). The page says "Needs Face ID, fingerprint or PIN".

Whether this browser has a passkey is the machine's answer, not the page's:
after you accept the pairing, the page asks the daemon which passkeys it holds
for this browser. If there are none, the page says that touches are not
available on this browser.

A passkey belongs to one origin. A touch made for another origin (a different
host or port) is refused.

## `[workspace] origins`

```toml
[workspace]
origins = ["http://localhost:47810"]
```

The list is in the machine's config, like all config. A touch is accepted
only when the page's origin is in the list. The WebAuthn RP id is the host of
the origin (`localhost` for the default), taken from this list and never from
the browser. The default is the page `saiife workspace serve` shows on port
47810. If you use `serve --port N`, add `http://localhost:N`. To use a phone
over Tailscale, add the https origin the phone opens, for example
`https://box.tail1234.ts.net`. Each entry is `http://localhost:<port>` or
`https://<host>[:port]`; nothing else is accepted. A passkey made at one
origin works only there.

## `[workspace] push`

```toml
[workspace]
push = true
```

Off by default. When it is on and `saiife workspace serve --hub` is connected
to the hub, the link asks the hub to wake your phone when something waits for
you: a box's land in the inbox (the same moment as the `box_waiting`
notification) or a new approval request. The phone shows a fixed alert,
"Something needs your attention.", and you open the Workspace to see what.

The message to the hub is `{"t":"wake"}` and nothing else. It names no box,
no request, no repository and no text, so the hub and the push service learn
only that this machine wanted your attention, and when. The phone gets the
same fixed alert for every event.

- At most one wake every 30 seconds. Events in between become one wake when
  the 30 seconds end, so a burst of boxes is one alert.
- The link checks for new events every 5 seconds while it is connected to
  the hub. Events while it is not connected become one wake once it is back.
  Events from before the link started send none.
- Without a hub link (`serve` without `--hub`, or the hub unreachable)
  nothing is sent. Turning `push` off stops wakes at the next check.
- Devices register for pushes in the hub, not on the machine. The hub sends
  wakes only on a plan with push (Pro or the trial, see [Plans](#plans)), and
  only for a machine that is active on that plan. It also limits wakes: 6 a
  minute per machine, and one push per registered device every 30 seconds.

## The steer window

Steer sends a message to a running box, Revise sends a comment to a finished
one, and Resume carries on a paused one (it sends no text). The touch does not
bind the text; it opens a window. One touch opens a window of 600 seconds (10
minutes) for that browser and that box. Inside the window, further steers,
revises and resumes of the same box need no touch. The window is per browser
and per box: another browser, or another box, asks for its own touch. It
closes at once when you revoke the browser, and it ends after 600 seconds. A
frame covered by a window is recorded with `window: true`. The window opens
once the touch is verified, even if the action itself then fails.

## Why git push stays on the machine

`box.push` and `box.pr` send a box's work to a remote. They are not offered
to the browser at all, because a compromised page or hub must not be able to
send code out. Pushing is done on the machine, with the CLI.

The browser can land a box into the local repository (`box.land`) and nothing
more.

Machine-only actions are not offered in the page at all. A frame that asks for
one is refused.

## The audit

Every change from the page is recorded by the daemon: reorder, stop, pause,
discard, spawn, lockdown on and so on. Each record has the device id and
`via`: `"local"` for the localhost page, `"hub"` for a frame that came over
the hub. A frame that needed a touch also carries a `touch` object: the
credential, `uv`, the challenge and the signature, with `via: "web"` (or
`via: "app"` for a touch signed by the phone app's touch key), so
`saiife audit verify` and an auditor can check it. A frame covered by a
steer window has `window: true` instead. A frame refused after its
signature checked out is recorded with the rule that refused it. A frame from
an unknown or revoked device, or one with a bad signature, is not recorded.
Successful reads (overview, diff, inbox) are not recorded. A read the daemon
refuses is recorded.

## Try it before boxes ship

The daemon has a `fake-boxes` Cargo feature. With it, and with
`SAIIFE_WORKSPACE_FAKE_BOXES=1` in the daemon's environment, the Workspace
shows four demo boxes, including a finished one whose diff holds hostile file
names. It is for trying the page. It is a test build only and is never in a
release.

```
SAIIFE_WORKSPACE_FAKE_BOXES=1 cargo run -p saiife-daemon --features fake-boxes
```

## Workspace on workspace.saiife.com

The same page is also served at `https://workspace.saiife.com`. It reaches
your machine through the saiife hub, so it works away from your desk.

### How it connects

The machine opens one outbound connection to the hub's relay:

```
saiife workspace serve --hub wss://relay.hub.saiife.com
```

Only `wss://` URLs are accepted. The path is `/v1/link`; you can leave it
out. `serve --hub` still serves the localhost page as well. The link signs in
to the relay with the machine's key, which the daemon holds; nothing about
your account is stored on the machine. If the connection drops, the link
connects again by itself.

The relay passes sealed messages between your browser and your machine. The
browser and the machine agree on keys between themselves, and the browser
checks the machine's signature before it sends anything, so the relay can
neither read nor change what you send. It reads only the first handshake
message each way, and checks the machine's signature on it. What the hub
does learn: your account, the machine's id and public key, which paired
browsers connect to it, when, and how many bytes move.

### Sign in

The hosted page needs a saiife account. Accounts live in the saiife hub,
which is also the sign-in (OIDC) provider for saiife.com. When you are signed
out, the page sends you to `https://app.saiife.com/login`, which signs you in
through the hub and brings you back. A pairing link opened while signed out
asks you to sign in first and then open the link again.

### Pair a browser

1. On the machine, run `saiife workspace serve --hub wss://relay.hub.saiife.com`
   and leave it running.
2. In another terminal, run `saiife workspace pair` (without `--local`). It
   shows a QR code and a link that starts with
   `https://workspace.saiife.com/#pair=`.
3. Open the link in the browser you want to pair, signed in to your account.
4. Check that the short code in the page matches the one in the terminal, and
   answer `y`. This is the same check as on localhost. For a phone with the
   saiife app, you type `phone` instead.

The secret is in the part of the link after `#`, so it never reaches the hub
or the web server. The hub sees only the offer's id.

A machine belongs to one saiife account: the account that claimed it. A
browser signed in to another account cannot reach it, and the hub answers as
if the machine were offline. A browser that is paired with the machine but
signed in to an account that does not own it cannot reach it either.

**Claiming.** The first pairing claims the machine for your account, and
only once you accept it in the terminal. The hub claims a machine only when
the machine sends a claim it signed, and the machine signs one only after a
browser proved the pairing secret (from the QR code or link) and you then
confirmed the short code. Someone who only saw the pairing URL's `pair_id`,
or a pairing you refuse, claims nothing. The hub never learns the
pairing secret. Once a browser's request holds a pairing offer, the machine
seals no further pairing session for it.

**Releasing a claim.** If the hub holds the machine for the wrong account
(for example a claim made by an earlier saiife version, or an account you no
longer use), run `saiife workspace hub release` on the machine while `saiife
workspace serve --hub` is connected, as the same user that runs `serve
--hub`: only that user's link gets the release to send, and only its report
of the hub's answer (carrying that release's id) counts. The machine key
signs the release, so only the machine can do it, whichever account holds
the claim. The hub then drops the claim and closes that account's sessions,
and you pair again to claim the machine for your own account. Only root and
`[admin] groups` may run it (an approver could otherwise hand an admin's
machine to another hub account); it is recorded (`hub_release`). It waits up
to 30 seconds for the hub; if the hub does not confirm in time, the release
stays queued for 10 minutes. Claims made before this change stay as they
are: release them this way if one is wrong.

**On the wire** (link protocol v1, additive): the claim is `{"t":"claim",
"pair_session","pair_id","device_id","sig"}`, signed by the machine key
under the domain `saiife-hub-claim-v1` over the hub connection's challenge,
the hub's id of the pairing session the proof came over, the `pair_id` and
the confirmed `device_id`. The release is `{"t":"release","sig"}` under
`saiife-hub-release-v1`, answered `{"t":"released"}`. The byte layout is
pinned in `crates/wire/tests/vectors/hub-claim-v1.json` and described in
`crates/link/src/hub.rs`. A hub that does not know these messages drops
them: it then keeps its older behaviour, and `hub release` stops after 30
seconds without a confirmation.

### Plans

Remote access through the hub depends on your account's plan. The localhost
page is always free and needs no account.

| Plan | Machines reached remotely | Push wakes |
|---|---|---|
| Free | 1 | no |
| Pro | no limit | yes |
| Trial | no limit | yes |

- The trial is full Pro for 14 days, once per account. It starts only when
  you press "Start the 14-day trial". Signing in, pairing or connecting a
  machine never starts it.
- On the free plan, pairing a second machine over the hub is refused, and the
  page says "Free accounts reach 1 machine remotely."
- When Pro or the trial ends, the machine you claimed first stays active. The
  others keep their claim but cannot be reached until you upgrade or remove
  the active machine from your account. Nothing is deleted.
- The hub also caps relay traffic per month (2 GiB on the free plan, 100 GiB
  on Pro and the trial).

### Your account and the Workspace

Account settings are at `https://app.hub.saiife.com`.

- **Sign out everywhere** (Settings, Security) ends every sign-in. A
  password reset does too, and a password change ends every sign-in but the
  one you made it from. Hosted Workspace sessions opened with an ended
  sign-in are closed within 5 minutes; sign in again. The machine and its
  paired browsers are not changed. (A password reset also removes the
  account's sign-in passkeys. The Workspace touch passkeys are kept on the
  machine and are not affected.)
- **Deleting your account** (`https://app.hub.saiife.com/account/delete`)
  releases every machine it claimed. Open sessions close within 5 minutes.
  The machine stays connected to the relay as an unclaimed machine, and can be
  paired again with `saiife workspace pair`. The machine's own list of paired
  browsers is not changed: remove them with `saiife workspace revoke`.

### Touches from the hosted page

Touches from this page need its origin in the machine's config. When it is
missing, `saiife workspace pair` says so before the QR code and prints the
line to add to your `[workspace]` table:

```toml
origins = ["http://localhost:47810", "https://workspace.saiife.com"]
```

Add it, reload the daemon, then run `saiife workspace pair` again. A pairing
made without it has no touches: the touch passkey is checked against the
origins when the pairing finishes. The built-in default stays
`http://localhost:47810`; nothing is added without you. The WebAuthn RP id is
then `workspace.saiife.com`, so touch passkeys made there work only on that
host. If the Workspace moves to another host, pair the touch passkeys again.

### Limits of the hosted page

- It is served by workspace.saiife.com. That is a separate origin from
  app.saiife.com on purpose: the browser's device key and passkeys are kept
  apart from the app's scripts. If workspace.saiife.com is compromised, it can
  still mislead what you see and use the key while the page is open. The
  signature still binds the real action.
- The page sees the pairing secret while you pair. If it is compromised at that
  moment, it can pair a device of its own in place of yours and show you the
  matching code. Only a device that pairs with the phone app's key can approve
  commands, and the terminal calls that device a phone. A device that pairs
  without such a key is called a browser, whatever it really is. It can still
  see your sessions and, with a passkey, approve other requests. The terminal
  cannot tell you whose phone or browser it is. If you are not sure, refuse,
  and check `saiife workspace devices`.
- Forgetting a machine in the page's machine list removes it from this
  browser only. It does not revoke the browser on the machine; run
  `saiife workspace revoke` there.

## Honest limits

- The page is JavaScript served to your browser. If the thing that serves it
  is compromised (on workspace.saiife.com, the hosted page), it can mislead what
  you see. The signature still binds the real action, and the daemon accepts
  only actions it created. A native app or pinned build would close this.
  Neither is available yet. On localhost the page comes from `saiife-link` on your own
  machine.
- A synced passkey means any of your synced devices, not one phone. A touch
  proves presence. Proving who needs user verification (PIN or biometrics).
- Root on the machine can still do anything. The audit makes that visible, not
  impossible.
- Clearing site data unpairs the browser but does not revoke it. Revoke it
  with `saiife workspace revoke`.
