//! The hub client (plan 29, Task 9): one outbound WSS connection to the
//! hub, a machine-signed hello, up to [`MAX_SESSIONS`] sealed browser
//! sessions relayed to the daemon's `link.sock`, keepalive and reconnect
//! backoff.
//!
//! Everything a session carries after its handshake is sealed end to end
//! between the browser and this machine (plan 28 [`Channel`]). The hub sees
//! the machine id, the machine's public key, its challenge signature and
//! ciphertext; it can neither read nor forge a frame. Link holds the
//! session keys but never the machine key: the daemon signs
//! (`workspace.sign`).
//!
//! # Hub protocol v1
//!
//! URL: `wss://host[:port]/v1/link`. Only `wss://` (a `ws://` URL is a
//! configuration error, not a retry); the path must be `/v1/link`, and an
//! empty path (or `/`) means `/v1/link`. TLS with the ring provider and the
//! configured roots (production: the platform's), SNI = the URL's host,
//! ALPN `http/1.1`. Every message is a WebSocket text message holding one
//! JSON object; binary messages are ignored. `b64u` = base64url without
//! padding.
//!
//! Connection (the whole of it bounded by [`CONNECT_TIMEOUT`]):
//! - hub → link `{"t":"challenge","nonce":b64u}` (16..=64 bytes);
//! - link → hub `{"t":"hello","v":1,"machine_id","machine_pub",
//!   "challenge_sig"}`, `challenge_sig` = the machine key's signature
//!   (daemon `workspace.sign {purpose: "hub_hello"}`, domain
//!   `saiife_wire::seal::HUB_HELLO_DOMAIN`) over
//!   `seal::hub_hello_msg(nonce, machine_id)` = nonce ‖ machine_id (ASCII).
//!
//! One hub link per machine (v3.0): the hub routes sessions by
//! `machine_id`, and a second valid hello for the same `machine_id`
//! replaces the older connection (latest wins; the hub closes the old one),
//! so a reconnect after a network drop wins over a half-dead socket.
//!
//! Sessions (`S` is the hub's string id for one browser connection):
//! - hub → link `{"t":"open","session":S}`, `{"t":"msg","session":S,
//!   "data":b64u}`, `{"t":"close","session":S}`;
//! - link → hub `{"t":"msg","session":S,"data":b64u}`,
//!   `{"t":"close","session":S}`.
//!
//! An `open` beyond [`MAX_SESSIONS`] (or for a session that is open), or
//! over the rate ([`RATE_PER_SEC`] a second, bursts of [`RATE_BURST`]), is
//! answered `close`. A `msg` for an unknown session is dropped. A message
//! that is not one of the above, but names a session, closes that session;
//! one that names none is dropped. The link connection stays in every case.
//!
//! Inside `data`, per session (the browser ↔ machine handshake, plaintext
//! JSON, bounded by [`SESSION_HANDSHAKE_TIMEOUT`] from `open` to the
//! channel being ready; a session still in its handshake then is closed):
//! 1. browser → machine `{"t":"seal_hello","browser_eph":b64u,
//!    "device_id"|"pair_id"}`: exactly one of `device_id` (a paired
//!    device) and `pair_id` (an open pairing offer: a pairing-only
//!    session); a `seal_hello` over the rate ([`RATE_PER_SEC`] a second,
//!    bursts of [`RATE_BURST`], counted apart from `open`) closes its
//!    session before the daemon signs anything;
//! 2. machine → browser `{"t":"seal_hello","machine_eph":b64u,
//!    "session_id":b64u,"machine_sig":b64u}`, `machine_sig` = the machine
//!    key over `seal::machine_hello_msg(session_id, machine_eph, binding)`
//!    (domain `MACHINE_HELLO_DOMAIN`): the browser checks it against the
//!    `machine_pub` it paired with and its own device id or pair id;
//! 3. device sessions only: browser → machine `{"t":"seal_auth","sig":b64u}`,
//!    the device key over session_id ‖ machine_eph ‖ browser_eph (domain
//!    `HANDSHAKE_DOMAIN`), checked with the device's paired key.
//!
//! Then every `data` is one sealed message (u64 BE counter ‖ AES-256-GCM
//! ciphertext ‖ tag, plaintext ≤ 1 MiB). Plaintexts browser → machine:
//! - device session: `{"t":"frame","body","sig","touch"?}` (a signed frame,
//!   passed to the daemon as is with `via: "hub"` and the session's device
//!   as `channel_device`; link never reads `body`) and `{"t":"hello"}`;
//! - pairing session: `{"t":"pair","pair_id","device_pub","label","proof"}`
//!   (a `PairRequest`; `pair_id` must be the session's) and nothing else.
//!
//! Each gets one sealed answer, in order: `{"t":"result","ok":true,
//! "result":…}` (a frame's result; `workspace.hello`'s machine_id,
//! machine_pub, epoch, frame_version; a pairing's device_id and
//! short_code), or `{"t":"result","ok":false,"error":string,
//! "rule":string|null,"message":string}` (the daemon's refusal; `error:
//! "unreachable"` and `rule: null` when the daemon does not answer), the
//! shape of the local server's `/api/hello`, `/api/frame` and `/api/pair`.
//!
//! Anything else — a malformed or out-of-order handshake message, a failed
//! signature or seal, a daemon refusal during the handshake, a message
//! that does not open, a plaintext the session may not send — closes that
//! session (link → hub `close`); the link connection and the other
//! sessions go on. A session's messages are handled one at a time, at most
//! [`SESSION_QUEUE`] waiting; a session that floods is closed.
//!
//! Wake-ups (added in v3.1; additive, still protocol v1: a hub that does
//! not know the message drops it, as it names no session):
//! - link → hub `{"t":"wake"}`, exactly these bytes ([`WAKE_MSG`]): asks the
//!   hub to push its fixed, content-free alert to the devices the machine's
//!   owner registered. It carries nothing else: no box, no request, no text,
//!   no event kind; the hub knows the machine only from the hello.
//!
//! Sent only while the daemon's `[workspace] push` is on. The link asks the
//! daemon (`workspace.wake`, every [`WAKE_POLL`] while connected) how many
//! Workspace events it raised (a land waiting in the inbox, a new approval
//! request); when the count grows, one wake goes out, at most one per
//! [`WAKE_INTERVAL`] (kept across reconnects). Events inside the interval
//! are coalesced into one wake when it ends; events while the hub link is
//! down into one wake once it is back. Events from before the link's first
//! poll send none. The hub limits wakes too (6 a minute per machine, one
//! push per device registration per 30 s).
//!
//! Claims and releases (added after the security review of 2026-12-01,
//! finding M1; additive, still protocol v1: a hub that does not know them
//! drops them, as they name no session):
//! - A pairing session's `p:` seal hello claims nothing. The `pair_id` is
//!   not a secret (it is in the pairing URL, the QR code and the audit
//!   log), so the hub must not take a signed `p:` hello as the owner's
//!   consent. The hub only remembers which account opened the session.
//! - link → hub `{"t":"claim","pair_session":S,"pair_id","device_id",
//!   "sig":b64u}`: sent only after (a) a device proved the offer's secret
//!   over pairing session `S` (its `pair` request; link passes `S` to the
//!   daemon as `hub_session`, the device cannot set it) and (b) the owner
//!   then confirmed that pairing at the machine (`saiife workspace pair`,
//!   `y`). `sig` = the machine key (domain `seal::HUB_CLAIM_DOMAIN`) over
//!   `seal::hub_claim_msg(nonce, machine_id, S, pair_id, device_id)`, where
//!   `nonce` is this connection's challenge. The hub claims the machine for
//!   the account that opened `S`, once, if it is unclaimed. A rejected or
//!   expired pairing sends nothing, so it claims nothing. The daemon keeps
//!   the claim until it is answered, at most `HUB_CLAIM_TTL_SECS` (600 s).
//!   While the outbox lists it, link sends it at the start of each
//!   connection (signed over the new nonce) and again on the same one
//!   [`CLAIM_RESEND`] after its last send.
//! - hub → link, the answer (contract 2026-12-09 section 8.1):
//!   `{"t":"claim_ok","pair_session":S,"pair_id","device_id","claim":C}`
//!   (`C` = the claim id, 32 lowercase hex) or `{"t":"claim_refused",
//!   "pair_session":S,"pair_id","device_id"}`, exactly these keys. Any
//!   other text with that `t`, and an answer whose three ids are not those
//!   of a claim sent on this connection, is dropped; the link and its
//!   sessions stay. Link reports it to the daemon (`workspace.hub.claim
//!   {pair_session, pair_id, device_id, claim}`, `claim` null for
//!   `claim_refused`), one at a time in the order they came, never blocking
//!   the connection (at most [`CLAIM_QUEUE`] waiting; more are dropped with
//!   a warning, and the resent claim is answered again). One at a time also
//!   across connections: a report still running when its connection ended
//!   ends before the next connection's first one starts. A report the daemon
//!   did not take is repeated every [`CLAIM_RETRY`] while the connection
//!   lasts, until the outbox does not list its claim any more and at most
//!   [`CLAIM_REPORT_MAX`]; a refused one is not. Only the daemon's outbox
//!   ends a claim: link does not remember which were answered. The claim id
//!   is never logged.
//! - link → hub `{"t":"release","sig":b64u}`: `sig` = the machine key
//!   (domain `seal::HUB_RELEASE_DOMAIN`) over `seal::hub_release_msg(nonce,
//!   machine_id)`. Sent while `saiife workspace hub release` waits (it drops
//!   claims not sent yet), only by a link running as the admin who asked
//!   for it, once per release id per connection; the hub unclaims the
//!   machine whoever holds it and answers hub → link `{"t":"released"}`,
//!   which link reports to the daemon with that release's id
//!   (`workspace.hub.released {release}`; any other id is ignored).
//!
//! The link asks the daemon for both every [`OUTBOX_POLL`] while connected
//! (`workspace.hub.outbox`, with this connection's nonce). Link never holds
//! the machine key and cannot make a claim or a release the daemon did not
//! queue. The hub never learns the pairing secret: it sees `S`, the
//! `pair_id` and the confirmed `device_id`, nothing else.
//!
//! Activity (contract 2026-12-09 sections 1.2 and 8.3; additive, still
//! protocol v1: a hub that does not know the message drops it, as it names
//! no session):
//! - link → hub `{"t":"events","v":2,"claim":C,"epoch":E,"n":N,
//!   "items":[…],"sig":b64u}`: the daemon's pending activity batch, fixed
//!   labels only, number `N` of epoch `E` (16 lowercase hex) for the claim
//!   `C`. The same outbox poll hands it over as `events: {id, msg}`; `msg`
//!   is the whole text, signed by the machine key (domain
//!   `saiife_wire::events::EVENTS_DOMAIN_V2`) over `events_msg_v2(nonce,
//!   machine_id, items, E, N, C)` with this connection's nonce, and link
//!   sends it as is (never re-serialised: the `items` bytes are what was
//!   signed), once per batch id per connection (so a reconnect resends it,
//!   signed over the new nonce). Only the link of the activity owner, the
//!   user whose claim the hub confirmed, is given one.
//! - hub → link `{"t":"events_ok","v":2,"epoch":E,"n":N}` (exactly these
//!   keys, integers as such): the hub is done with the batch. Link reports
//!   it to the daemon (`workspace.hub.events {batch, epoch, n}`, `batch` =
//!   the outbox's `events.id`) only when `E` and `N` are those of the batch
//!   it sent last on this connection; any other is ignored.
//! - hub → link `{"t":"events_later","after":N}` (exactly these keys, `N`
//!   an integer 1..=3600): retry after `N` s; reported as
//!   `workspace.hub.events {batch, after}` for the batch sent last. Any
//!   other shape (a float, a string, a missing or extra key) is dropped like
//!   any message that names no session.
//!
//! Account rules (contract 2026-12-09 sections 2.2 to
//! 2.5; additive, still protocol v1: a hub that does not know them drops
//! them, as they name no session). Link stays dumb: the daemon parses,
//! verifies and signs.
//! - hub → link: a JSON object whose `t` is one of
//!   `saiife_wire::rules::RULES_TYPES` (`rules`, `rules_ack_ok`,
//!   `rules_drafts`, `rules_draft`, `rules_submitted`, `rules_refused`), at
//!   most [`RULES_MAX_BYTES`]: passed to the daemon as is
//!   (`workspace.hub.rules {msg}`), in order, never blocking the
//!   connection (at most [`RULES_QUEUE`] waiting; more are dropped with a
//!   warning; each call bounded by [`RULES_CALL_TIMEOUT`]). Link checks
//!   nothing else; any other `rules_*` type, or a longer text, is dropped
//!   like any message that names no session. A text over
//!   [`RULES_CHUNK_BYTES`] would not fit one daemon request: a `rules` page
//!   is split into several `rules` texts with the same `org`, `chain` and
//!   `head` and consecutive slices of `statements`, `bundles` and
//!   `refused` (their strings copied unchanged); any other type is dropped
//!   with a warning.
//! - link → hub: the outbox poll hands over `rules: [{id, msg}]`; each
//!   `msg` (an object whose `t` starts with `rules_`, e.g. a signed
//!   `rules_ack` or `rules_want`) is sent as is (never re-serialised), once
//!   per id per connection, after the release and claims and before the
//!   activity batch. A malformed entry is skipped.
//!
//! Keepalive: a ping every `ws::PING_INTERVAL`; the connection is dropped
//! as soon as no pong came for `ws::PONG_TIMEOUT` (a deadline, not checked
//! only on the ping tick), on any WebSocket error, or when the hub closes,
//! and made again after [`Backoff`].
//!
//! Logs name what failed, never a session's contents, keys or signatures.

use crate::ws::{Message, WsClient, PING_INTERVAL, PONG_TIMEOUT};
use crate::{Daemon, HubConfig, HubOpts, LinkError, Rate};
use rustls::pki_types::ServerName;
use saiife_ipc::msg::{
    OP_WORKSPACE_FRAME, OP_WORKSPACE_HELLO, OP_WORKSPACE_HUB_CLAIM, OP_WORKSPACE_HUB_EVENTS,
    OP_WORKSPACE_HUB_OUTBOX, OP_WORKSPACE_HUB_RELEASED, OP_WORKSPACE_HUB_RULES,
    OP_WORKSPACE_PAIR_FINISH, OP_WORKSPACE_SIGN, OP_WORKSPACE_WAKE,
};
use saiife_wire::b64;
use saiife_wire::events::{is_claim_id, is_epoch};
use saiife_wire::rules::RULES_TYPES;
use saiife_wire::seal::{hub_hello_msg, Channel, MachineHandshake};
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

/// The hub's path for machines.
pub const HUB_PATH: &str = "/v1/link";
/// Sealed sessions at once on one connection.
pub const MAX_SESSIONS: usize = 8;
/// TCP connect, TLS, the WebSocket handshake, the challenge and the hello.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// From `open` to a sealed channel.
pub const SESSION_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Messages of one session waiting to be handled.
pub const SESSION_QUEUE: usize = 4;
/// Hub `open`s accepted a second, and (counted apart) `seal_hello`s: a
/// hostile hub cannot churn sessions into the daemon faster.
pub const RATE_PER_SEC: f64 = 10.0;
/// The burst the rate allows.
pub const RATE_BURST: f64 = 20.0;
/// The wake-up message, byte for byte: nothing but its type.
pub const WAKE_MSG: &str = r#"{"t":"wake"}"#;
/// How often the daemon is asked for new Workspace events while connected.
pub const WAKE_POLL: Duration = Duration::from_secs(5);
/// At most one wake this often (the hub's push coalescing window; well under
/// its 6 a minute per machine).
pub const WAKE_INTERVAL: Duration = Duration::from_secs(30);
/// How often the daemon is asked for claims and a release to send.
pub const OUTBOX_POLL: Duration = Duration::from_secs(2);
/// The hub's answer to a `release`, byte for byte.
pub const RELEASED_MSG: &str = r#"{"t":"released"}"#;
/// A claim the outbox still lists is sent again on the same connection once
/// its last send is this old (contract 2026-12-09 section 8.1).
pub const CLAIM_RESEND: Duration = Duration::from_secs(60);
/// The hub's claim answers waiting for the daemon.
pub const CLAIM_QUEUE: usize = 16;
/// The pause before a claim answer the daemon did not take is reported
/// again.
pub const CLAIM_RETRY: Duration = Duration::from_secs(2);
/// A claim answer the daemon did not take is given up this long after it
/// came. The daemon keeps no claim longer (`HUB_CLAIM_TTL_SECS`), so a later
/// report would count for nothing.
pub const CLAIM_REPORT_MAX: Duration = Duration::from_secs(600);
/// A claim missing from this many outbox answers in a row is over. One is not
/// enough: a user lookup that failed leaves a live claim out of an answer.
const CLAIM_GONE_POLLS: u8 = 2;
/// The `v` of `events` and `events_ok`.
const EVENTS_VERSION: u64 = 2;
/// A batch's number `n` (an exact JSON integer).
const EVENTS_N: std::ops::RangeInclusive<u64> = 1..=(1 << 53) - 1;
/// `events_later`'s `after`, in seconds (contract 2026-12-09 §1.2).
const EVENTS_LATER_SECS: std::ops::RangeInclusive<u64> = 1..=3600;
/// The longest account-rules text from the hub (contract 2026-12-09
/// section 2.2 page cap).
pub const RULES_MAX_BYTES: usize = 1_048_576;
/// The longest account-rules text link hands the daemon in one call: well
/// under the IPC request cap (`saiife_ipc::frame::MAX_FRAME`, the whole
/// request with the text escaped again inside it). A longer `rules` page is
/// split into several; any other longer text is dropped.
pub const RULES_CHUNK_BYTES: usize = 768 * 1024;
/// Account-rules texts from the hub waiting for the daemon.
pub const RULES_QUEUE: usize = 16;
/// The longest one `workspace.hub.rules` call may take.
pub const RULES_CALL_TIMEOUT: Duration = Duration::from_secs(30);
/// A write to the hub that takes longer drops the connection.
const SEND_TIMEOUT: Duration = Duration::from_secs(30);
/// Answers of all sessions waiting to be written.
const OUT_QUEUE: usize = 64;
/// Accepted challenge nonce sizes (the daemon's `workspace.sign` bound).
const NONCE_LEN: std::ops::RangeInclusive<usize> = 16..=64;

/// Reconnect delays: 1 s doubling to 60 s, ±20 % jitter; back to 1 s after
/// a connection that stayed up 60 s.
#[derive(Debug, Clone)]
pub struct Backoff {
    next: Duration,
}

impl Default for Backoff {
    fn default() -> Backoff {
        Backoff::new()
    }
}

impl Backoff {
    pub const INITIAL: Duration = Duration::from_secs(1);
    pub const MAX: Duration = Duration::from_secs(60);
    pub const RESET_AFTER: Duration = Duration::from_secs(60);
    pub const JITTER: f64 = 0.2;

    pub fn new() -> Backoff {
        Backoff {
            next: Backoff::INITIAL,
        }
    }

    /// The next delay. `rng` gives a number in `[0, 1]`; 0.5 is no jitter,
    /// 0 is −20 %, 1 is +20 %.
    pub fn next(&mut self, rng: &mut dyn FnMut() -> f64) -> Duration {
        let base = self.next;
        self.next = (base * 2).min(Backoff::MAX);
        let r = rng();
        let r = if r.is_finite() {
            r.clamp(0.0, 1.0)
        } else {
            0.5
        };
        base.mul_f64(1.0 + Backoff::JITTER * (2.0 * r - 1.0))
    }

    /// A connection ended after `d`: a long one resets the delay.
    pub fn connected_for(&mut self, d: Duration) {
        if d >= Backoff::RESET_AFTER {
            self.next = Backoff::INITIAL;
        }
    }
}

/// A uniform number in `[0, 1)` from the OS.
fn jitter() -> f64 {
    let mut b = [0u8; 8];
    if getrandom::fill(&mut b).is_err() {
        return 0.5;
    }
    (u64::from_le_bytes(b) >> 11) as f64 / (1u64 << 53) as f64
}

impl Default for HubOpts {
    fn default() -> HubOpts {
        HubOpts {
            ping_interval: PING_INTERVAL,
            pong_timeout: PONG_TIMEOUT,
            handshake_timeout: SESSION_HANDSHAKE_TIMEOUT,
            opens: Rate {
                per_sec: RATE_PER_SEC,
                burst: RATE_BURST,
            },
            seal_hellos: Rate {
                per_sec: RATE_PER_SEC,
                burst: RATE_BURST,
            },
            wake_poll: WAKE_POLL,
            wake_interval: WAKE_INTERVAL,
            outbox_poll: OUTBOX_POLL,
            claim_resend: CLAIM_RESEND,
            claim_retry: CLAIM_RETRY,
            claim_report_max: CLAIM_REPORT_MAX,
            rules_call_timeout: RULES_CALL_TIMEOUT,
        }
    }
}

/// A token bucket: `burst` tokens, refilled at `rate` a second.
#[derive(Debug)]
pub(crate) struct Bucket {
    rate: f64,
    burst: f64,
    tokens: f64,
    last: Instant,
}

impl Bucket {
    pub(crate) fn new(r: Rate, now: Instant) -> Bucket {
        Bucket {
            rate: r.per_sec,
            burst: r.burst,
            tokens: r.burst,
            last: now,
        }
    }

    /// Takes a token at `now`; false when none is left.
    pub(crate) fn take_at(&mut self, now: Instant) -> bool {
        let dt = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = self.last.max(now);
        self.tokens = (self.tokens + dt * self.rate).min(self.burst);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    fn take(&mut self) -> bool {
        self.take_at(Instant::now())
    }
}

/// The rate limits of one link and its turn to report a claim answer, kept
/// across reconnects.
struct Limits {
    opens: Bucket,
    seal_hellos: Arc<Mutex<Bucket>>,
    wakes: Arc<Mutex<Waker>>,
    /// Held by the daemon call that reports a claim answer until it ended, so
    /// a report of an ended connection that is still running cannot land
    /// after one of the next connection.
    claim_turn: Arc<tokio::sync::Mutex<()>>,
}

/// When to send a wake: the daemon's event count seen last, whether a wake
/// is owed, and when the last one went.
#[derive(Debug)]
pub(crate) struct Waker {
    interval: Duration,
    /// `None` until the first poll (its count is the baseline).
    seq: Option<u64>,
    pending: bool,
    last: Option<Instant>,
}

impl Waker {
    pub(crate) fn new(interval: Duration) -> Waker {
        Waker {
            interval,
            seq: None,
            pending: false,
            last: None,
        }
    }

    /// A `workspace.wake` answer at `now`: whether to send a wake now.
    pub(crate) fn on_poll(&mut self, push: bool, seq: u64, now: Instant) -> bool {
        let new = match self.seq {
            None => false,
            Some(s) if seq > s => true,
            // A lower count: the daemon restarted and counted anew.
            Some(s) => seq < s && seq > 0,
        };
        self.seq = Some(seq);
        if !push {
            self.pending = false;
            return false;
        }
        self.pending |= new;
        let due = match self.last {
            None => true,
            Some(t) => now.saturating_duration_since(t) >= self.interval,
        };
        if self.pending && due {
            self.pending = false;
            self.last = Some(now);
            true
        } else {
            false
        }
    }
}

/// Where the hub is, from its URL.
#[derive(Debug, Clone)]
pub struct HubTarget {
    /// For DNS and SNI (an IPv6 literal without brackets).
    pub host: String,
    pub port: u16,
    /// The `Host` header.
    pub host_header: String,
    server_name: ServerName<'static>,
}

/// Parses `wss://host[:port][/v1/link]`. `ws://`, another scheme, user
/// info, a query, a fragment or another path is a configuration error.
pub fn parse_url(url: &str) -> Result<HubTarget, String> {
    let lower = url.get(..6).map(str::to_ascii_lowercase);
    let rest = match lower.as_deref() {
        Some("wss://") => &url[6..],
        _ if url.to_ascii_lowercase().starts_with("ws://") => {
            return Err(format!(
                "the hub URL must use wss:// (got {url:?}; plain ws:// is not allowed)"
            ))
        }
        _ => {
            return Err(format!(
                "the hub URL must be wss://host[:port]{HUB_PATH}, got {url:?}"
            ))
        }
    };
    let (auth, path) = match rest.find(['/', '?', '#']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    if !matches!(path, "" | "/" | HUB_PATH) {
        return Err(format!(
            "the hub URL's path must be {HUB_PATH} (got {path:?})"
        ));
    }
    let bad = || format!("the hub URL has no valid host[:port]: {url:?}");
    if auth.is_empty() || auth.contains('@') {
        return Err(bad());
    }
    let (host, port, v6) = if let Some(r) = auth.strip_prefix('[') {
        let (h, after) = r.split_once(']').ok_or_else(bad)?;
        match after {
            "" => (h, None, true),
            p => (h, Some(p.strip_prefix(':').ok_or_else(bad)?), true),
        }
    } else {
        match auth.split_once(':') {
            Some((h, p)) => (h, Some(p), false),
            None => (auth, None, false),
        }
    };
    let ok_char = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '.' || (v6 && c == ':');
    if host.is_empty() || !host.chars().all(ok_char) {
        return Err(bad());
    }
    let port = match port {
        None => 443,
        Some(p) => match p.parse::<u16>() {
            Ok(n) if n != 0 && p.chars().all(|c| c.is_ascii_digit()) => n,
            _ => return Err(bad()),
        },
    };
    let server_name = ServerName::try_from(host.to_string()).map_err(|_| bad())?;
    let shown = if v6 {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    let host_header = if port == 443 {
        shown
    } else {
        format!("{shown}:{port}")
    };
    Ok(HubTarget {
        host: host.to_string(),
        port,
        host_header,
        server_name,
    })
}

fn client_config(roots: rustls::RootCertStore) -> Result<rustls::ClientConfig, String> {
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| format!("TLS setup: {e}"))?
    .with_root_certificates(roots)
    .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(cfg)
}

type Ws = WsClient<TlsStream<TcpStream>>;

/// Connects to the hub and relays, forever. Returns only on a
/// configuration error (a bad URL).
pub async fn run(cfg: HubConfig, daemon: Daemon) -> Result<(), String> {
    let target = parse_url(&cfg.url)?;
    let tls = TlsConnector::from(Arc::new(client_config(cfg.roots)?));
    let opts = cfg.opts;
    let now = Instant::now();
    let mut limits = Limits {
        opens: Bucket::new(opts.opens, now),
        seal_hellos: Arc::new(Mutex::new(Bucket::new(opts.seal_hellos, now))),
        wakes: Arc::new(Mutex::new(Waker::new(opts.wake_interval))),
        claim_turn: Arc::default(),
    };
    let mut backoff = Backoff::new();
    loop {
        match connect(&target, cfg.connect, &tls, &daemon).await {
            Ok((ws, nonce)) => {
                let up = Instant::now();
                eprintln!("saiife: workspace hub connected");
                let why = serve(ws, nonce, &daemon, &opts, &mut limits).await;
                backoff.connected_for(up.elapsed());
                eprintln!("saiife: warning: workspace hub connection ended: {why}");
            }
            Err(e) => eprintln!("saiife: warning: workspace hub: {e}"),
        }
        tokio::time::sleep(backoff.next(&mut jitter)).await;
    }
}

fn daemon_err(e: LinkError) -> String {
    match e {
        LinkError::Unreachable(m) => format!("daemon unreachable: {m}"),
        LinkError::Refused { error, rule, .. } => {
            format!("daemon refused ({error}, {})", rule.unwrap_or_default())
        }
    }
}

fn str_field(m: &Map<String, Value>, k: &str) -> Option<String> {
    m.get(k).and_then(Value::as_str).map(str::to_string)
}

/// TCP, TLS, WebSocket, challenge, hello; all within [`CONNECT_TIMEOUT`].
/// The connection and its challenge nonce (claims and releases sent on it
/// are signed over it).
async fn connect(
    t: &HubTarget,
    addr: Option<SocketAddr>,
    tls: &TlsConnector,
    daemon: &Daemon,
) -> Result<(Ws, Vec<u8>), String> {
    let go = async {
        let hello = daemon
            .call(OP_WORKSPACE_HELLO, Map::new())
            .await
            .map_err(daemon_err)?;
        let (Some(machine_id), Some(machine_pub)) = (
            str_field(&hello, "machine_id"),
            str_field(&hello, "machine_pub"),
        ) else {
            return Err("the daemon's hello has no machine id".to_string());
        };
        let tcp = match addr {
            Some(a) => TcpStream::connect(a).await,
            None => TcpStream::connect((t.host.as_str(), t.port)).await,
        }
        .map_err(|e| format!("cannot connect to {}: {e}", t.host_header))?;
        let _ = tcp.set_nodelay(true);
        let stream = tls
            .connect(t.server_name.clone(), tcp)
            .await
            .map_err(|e| format!("TLS with {}: {e}", t.host_header))?;
        let mut ws = WsClient::handshake(stream, &t.host_header, HUB_PATH, &[])
            .await
            .map_err(|e| e.to_string())?;
        let nonce = match ws.recv().await.map_err(|e| e.to_string())? {
            Message::Text(s) => parse_challenge(&s),
            _ => None,
        }
        .ok_or("the hub did not send a challenge")?;
        let data = hub_hello_msg(&nonce, &machine_id);
        let mut a = Map::new();
        a.insert("purpose".into(), "hub_hello".into());
        a.insert("data".into(), b64::enc(&data).into());
        let ans = daemon
            .call(OP_WORKSPACE_SIGN, a)
            .await
            .map_err(daemon_err)?;
        let sig = str_field(&ans, "sig").ok_or("the daemon's signature is missing")?;
        let hello = json!({
            "t": "hello", "v": 1, "machine_id": machine_id,
            "machine_pub": machine_pub, "challenge_sig": sig,
        });
        ws.send(Message::Text(hello.to_string()))
            .await
            .map_err(|e| e.to_string())?;
        Ok((ws, nonce))
    };
    tokio::time::timeout(CONNECT_TIMEOUT, go)
        .await
        .map_err(|_| "connecting to the hub timed out".to_string())?
}

/// `{"t":"challenge","nonce"}` -> the nonce.
fn parse_challenge(s: &str) -> Option<Vec<u8>> {
    let v: Value = serde_json::from_str(s).ok()?;
    let m = v.as_object()?;
    if m.len() != 2 || m.get("t")?.as_str()? != "challenge" {
        return None;
    }
    let n = b64::dec(m.get("nonce")?.as_str()?).ok()?;
    NONCE_LEN.contains(&n.len()).then_some(n)
}

/// The hub's answer to the claim `(pair_session, pair_id, device_id)`. No
/// `Debug`: the claim id is never logged.
#[derive(Clone, PartialEq, Eq)]
struct ClaimAnswer {
    pair_session: String,
    pair_id: String,
    device_id: String,
    /// The claim id of a `claim_ok`; `None` for a `claim_refused`.
    claim: Option<String>,
}

impl ClaimAnswer {
    /// The args of `workspace.hub.claim`.
    fn args(&self) -> Map<String, Value> {
        let mut a = Map::new();
        a.insert("pair_session".into(), self.pair_session.clone().into());
        a.insert("pair_id".into(), self.pair_id.clone().into());
        a.insert("device_id".into(), self.device_id.clone().into());
        a.insert("claim".into(), self.claim.clone().into());
        a
    }
}

/// A hub message, parsed.
enum HubMsg {
    Open(String),
    Msg(String, Vec<u8>),
    Close(String),
    /// `{"t":"released"}`: the hub took the machine's release.
    Released,
    /// `claim_ok` or `claim_refused`: the hub's answer to a claim.
    Claim(ClaimAnswer),
    /// `{"t":"events_ok","v":2,"epoch":E,"n":N}`: the hub is done with
    /// batch `N` of epoch `E`.
    EventsOk {
        epoch: String,
        n: u64,
    },
    /// `{"t":"events_later","after":N}`: resend the batch after `N` s.
    EventsLater(u64),
    /// An account-rules message (`t` in `RULES_TYPES`), the whole text.
    Rules(String),
}

/// A hub session or pairing id: 1..=255 b64u characters. Which ids count is
/// decided by the claims sent ([`ClaimsSent::has`]).
fn is_id(s: &str) -> bool {
    (1..=255).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// A device id: `d-` and 16 lowercase hex.
fn is_device_id(s: &str) -> bool {
    s.strip_prefix("d-")
        .is_some_and(|h| h.len() == 16 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

/// `claim_ok` or `claim_refused`, with exactly its keys.
fn parse_claim_answer(m: &Map<String, Value>) -> Option<ClaimAnswer> {
    let text = |k: &str, valid: fn(&str) -> bool| {
        let s = m.get(k).and_then(Value::as_str).filter(|s| valid(s));
        s.map(str::to_string)
    };
    let (keys, claim) = match m.get("t").and_then(Value::as_str)? {
        "claim_ok" => (5, Some(text("claim", is_claim_id)?)),
        "claim_refused" => (4, None),
        _ => return None,
    };
    let a = ClaimAnswer {
        pair_session: text("pair_session", is_id)?,
        pair_id: text("pair_id", is_id)?,
        device_id: text("device_id", is_device_id)?,
        claim,
    };
    (m.len() == keys).then_some(a)
}

/// `v` = 2, `epoch` and `n` of an `events` or `events_ok` message.
fn epoch_and_n(m: &Map<String, Value>) -> Option<(String, u64)> {
    let int = |k: &str| m.get(k).and_then(Value::as_u64);
    let epoch = m.get("epoch")?.as_str().filter(|e| is_epoch(e))?;
    let n = int("n").filter(|n| EVENTS_N.contains(n))?;
    (int("v") == Some(EVENTS_VERSION)).then(|| (epoch.to_string(), n))
}

/// `Err(Some(S))`: not a valid message, but it names session `S`.
fn parse_hub(s: &str) -> Result<HubMsg, Option<String>> {
    let Ok(Value::Object(m)) = serde_json::from_str::<Value>(s) else {
        return Err(None);
    };
    let t = m.get("t").and_then(Value::as_str);
    // Account rules: before the session path (a rules message never names
    // one). The daemon parses it strictly; link checks the type and size.
    if t.is_some_and(|t| RULES_TYPES.contains(&t)) {
        if s.len() <= RULES_MAX_BYTES {
            return Ok(HubMsg::Rules(s.to_string()));
        }
        return Err(None);
    }
    if m.len() == 1 && t == Some("released") {
        return Ok(HubMsg::Released);
    }
    // Never names a session: one that does not fit is dropped.
    if matches!(t, Some("claim_ok" | "claim_refused")) {
        return parse_claim_answer(&m).map(HubMsg::Claim).ok_or(None);
    }
    // Exactly two keys, the second an integer (`as_u64` is `None` for a
    // float, a negative number or a string).
    let int = |k: &str| m.get(k).and_then(Value::as_u64).filter(|_| m.len() == 2);
    match t {
        Some("events_ok") => {
            if let Some((epoch, n)) = epoch_and_n(&m).filter(|_| m.len() == 4) {
                return Ok(HubMsg::EventsOk { epoch, n });
            }
        }
        Some("events_later") => {
            if let Some(n) = int("after").filter(|n| EVENTS_LATER_SECS.contains(n)) {
                return Ok(HubMsg::EventsLater(n));
            }
        }
        _ => {}
    }
    let session = m.get("session").and_then(Value::as_str).map(str::to_string);
    let Some(sid) = session.clone() else {
        return Err(None);
    };
    let keys = |want: &[&str]| m.len() == want.len() && want.iter().all(|k| m.contains_key(*k));
    match m.get("t").and_then(Value::as_str) {
        Some("open") if keys(&["t", "session"]) => Ok(HubMsg::Open(sid)),
        Some("close") if keys(&["t", "session"]) => Ok(HubMsg::Close(sid)),
        Some("msg") if keys(&["t", "session", "data"]) => {
            match m.get("data").and_then(Value::as_str).map(b64::dec) {
                Some(Ok(d)) => Ok(HubMsg::Msg(sid, d)),
                _ => Err(session),
            }
        }
        _ => Err(session),
    }
}

/// What a session task asks the connection to write.
enum Out {
    Msg {
        session: String,
        gen: u64,
        data: Vec<u8>,
    },
    Close {
        session: String,
        gen: u64,
    },
    /// `{"t":"wake"}`.
    Wake,
    /// A connection-level message (a claim, a release), as is.
    Text(String),
}

/// A session's task, aborted when its entry goes.
struct Session {
    gen: u64,
    tx: mpsc::Sender<Vec<u8>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn send_json(ws: &mut Ws, v: Value) -> Result<(), String> {
    send_text(ws, v.to_string()).await
}

async fn send_text(ws: &mut Ws, t: String) -> Result<(), String> {
    match tokio::time::timeout(SEND_TIMEOUT, ws.send(Message::Text(t))).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("a write to the hub timed out".into()),
    }
}

fn close_msg(session: &str) -> Value {
    json!({"t": "close", "session": session})
}

/// Relays until the connection fails; returns why. Dropping `sessions`
/// aborts every session task (their daemon calls still hold their permits
/// until they end: see [`crate::daemon`]).
async fn serve(
    mut ws: Ws,
    nonce: Vec<u8>,
    daemon: &Daemon,
    opts: &HubOpts,
    limits: &mut Limits,
) -> String {
    let (out_tx, mut out_rx) = mpsc::channel::<Out>(OUT_QUEUE);
    // Aborted when this connection ends.
    let _wakes = AbortOnDrop(tokio::spawn(poll_wakes(
        daemon.clone(),
        Arc::clone(&limits.wakes),
        opts.wake_poll,
        out_tx.clone(),
    )));
    // The id of the release sent on this connection, for the hub's answer.
    let release_id: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    // The activity batch sent last on this connection, for the hub's
    // `events_ok` / `events_later`.
    let events_sent: Arc<Mutex<Option<BatchSent>>> = Arc::new(Mutex::new(None));
    // The claims sent on this connection: only an answer to one of them is
    // reported, in order, without blocking.
    let claims_sent = Arc::new(Mutex::new(ClaimsSent::new(opts.claim_resend)));
    let (claims_tx, claims_rx) = mpsc::channel::<QueuedAnswer>(CLAIM_QUEUE);
    let (d, turn) = (daemon.clone(), Arc::clone(&limits.claim_turn));
    let listed = Arc::clone(&claims_sent);
    let _claims = AbortOnDrop(tokio::spawn(pass_claims(
        claims_rx,
        (opts.claim_retry, opts.claim_report_max),
        move |a| listed.lock().is_ok_and(|g| g.gone(a)),
        move |a| {
            let (d, turn) = (d.clone(), Arc::clone(&turn));
            async move { report_claim(&d, turn, a).await }
        },
    )));
    // Account-rules texts for the daemon, in order, without blocking.
    let (rules_tx, rules_rx) = mpsc::channel::<String>(RULES_QUEUE);
    let _rules = AbortOnDrop(tokio::spawn(pass_rules(
        daemon.clone(),
        rules_rx,
        opts.rules_call_timeout,
    )));
    let _outbox = AbortOnDrop(tokio::spawn(poll_outbox(
        daemon.clone(),
        nonce,
        opts.outbox_poll,
        out_tx.clone(),
        Sent {
            release_id: Arc::clone(&release_id),
            events: Arc::clone(&events_sent),
            claims: Arc::clone(&claims_sent),
        },
    )));
    let mut sessions: HashMap<String, Session> = HashMap::new();
    let mut gen: u64 = 0;
    let mut tick = tokio::time::interval_at(
        tokio::time::Instant::now() + opts.ping_interval,
        opts.ping_interval,
    );
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    enum Ev {
        In(Result<Message, crate::ws::WsError>),
        Out(Out),
        Tick,
        PongDeadline,
    }
    loop {
        // Re-armed every turn from the last pong; `recv` notes pongs
        // without returning, so the deadline is checked again when it fires.
        let pong_deadline = tokio::time::Instant::from_std(ws.last_pong() + opts.pong_timeout);
        // `recv`, `mpsc::recv`, `tick` and `sleep_until` are cancel-safe;
        // writes happen outside the select.
        let ev = tokio::select! {
            m = ws.recv() => Ev::In(m),
            Some(o) = out_rx.recv() => Ev::Out(o),
            _ = tick.tick() => Ev::Tick,
            () = tokio::time::sleep_until(pong_deadline) => Ev::PongDeadline,
        };
        let r = match ev {
            Ev::In(Err(e)) => return e.to_string(),
            Ev::In(Ok(Message::Close(_))) => return "the hub closed the connection".into(),
            Ev::In(Ok(Message::Binary(_))) => Ok(()),
            Ev::In(Ok(Message::Text(t))) => match parse_hub(&t) {
                Ok(HubMsg::Open(s)) => {
                    if sessions.contains_key(&s) {
                        sessions.remove(&s);
                        send_json(&mut ws, close_msg(&s)).await
                    } else if sessions.len() >= MAX_SESSIONS || !limits.opens.take() {
                        send_json(&mut ws, close_msg(&s)).await
                    } else {
                        gen += 1;
                        let (tx, rx) = mpsc::channel(SESSION_QUEUE);
                        let task = tokio::spawn(session(
                            daemon.clone(),
                            rx,
                            out_tx.clone(),
                            s.clone(),
                            gen,
                            SessionCfg {
                                handshake_timeout: opts.handshake_timeout,
                                seal_hellos: Arc::clone(&limits.seal_hellos),
                            },
                        ));
                        sessions.insert(s, Session { gen, tx, task });
                        Ok(())
                    }
                }
                Ok(HubMsg::Msg(s, data)) => match sessions.get(&s) {
                    // Unknown session: dropped.
                    None => Ok(()),
                    Some(x) => match x.tx.try_send(data) {
                        Ok(()) => Ok(()),
                        // Flooding (or already ending): closed.
                        Err(_) => {
                            sessions.remove(&s);
                            send_json(&mut ws, close_msg(&s)).await
                        }
                    },
                },
                Ok(HubMsg::Close(s)) => {
                    sessions.remove(&s);
                    Ok(())
                }
                Ok(HubMsg::Released) => {
                    // Only for a release sent on this connection; the daemon
                    // checks its id. Never blocks the connection on the daemon.
                    let rid = release_id.lock().ok().and_then(|g| g.clone());
                    let d = daemon.clone();
                    tokio::spawn(async move {
                        let Some(rid) = rid else { return };
                        let mut a = Map::new();
                        a.insert("release".into(), rid.into());
                        if let Err(e) = d.call(OP_WORKSPACE_HUB_RELEASED, a).await {
                            eprintln!(
                                "saiife: warning: workspace hub: the release could not be \
                                 noted: {}",
                                daemon_err(e)
                            );
                        }
                    });
                    Ok(())
                }
                Ok(HubMsg::Claim(a)) => {
                    if claims_sent.lock().is_ok_and(|g| g.has(&a)) {
                        queue_claim(&claims_tx, a);
                    }
                    Ok(())
                }
                Ok(m @ (HubMsg::EventsOk { .. } | HubMsg::EventsLater(_))) => {
                    // Only for the batch sent last on this connection.
                    let sent = events_sent.lock().ok().and_then(|g| g.clone());
                    if let Some(a) = events_report(sent.as_ref(), &m) {
                        report_events(daemon, a);
                    }
                    Ok(())
                }
                Ok(HubMsg::Rules(text)) => {
                    queue_rules(&rules_tx, text);
                    Ok(())
                }
                Err(Some(s)) => {
                    if sessions.remove(&s).is_some() {
                        send_json(&mut ws, close_msg(&s)).await
                    } else {
                        Ok(())
                    }
                }
                Err(None) => Ok(()),
            },
            Ev::Out(Out::Msg { session, gen, data }) => {
                if sessions.get(&session).is_some_and(|x| x.gen == gen) {
                    let v = json!({"t": "msg", "session": session, "data": b64::enc(&data)});
                    send_json(&mut ws, v).await
                } else {
                    Ok(())
                }
            }
            Ev::Out(Out::Close { session, gen }) => {
                if sessions.get(&session).is_some_and(|x| x.gen == gen) {
                    sessions.remove(&session);
                    send_json(&mut ws, close_msg(&session)).await
                } else {
                    Ok(())
                }
            }
            Ev::Out(Out::Wake) => send_text(&mut ws, WAKE_MSG.into()).await,
            Ev::Out(Out::Text(t)) => send_text(&mut ws, t).await,
            Ev::PongDeadline => {
                if Instant::now() >= ws.last_pong() + opts.pong_timeout {
                    return "no pong from the hub".into();
                }
                Ok(())
            }
            Ev::Tick => match tokio::time::timeout(SEND_TIMEOUT, ws.ping()).await {
                Ok(Ok(())) => Ok(()),
                Ok(Err(e)) => Err(e.to_string()),
                Err(_) => Err("a ping to the hub timed out".into()),
            },
        };
        if let Err(e) = r {
            return e;
        }
    }
}

/// Aborts its task when dropped.
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Asks the daemon for new Workspace events every `every` and queues a wake
/// when [`Waker`] says so. A daemon that does not answer (or an older one
/// without `workspace.wake`) sends nothing.
async fn poll_wakes(
    daemon: Daemon,
    waker: Arc<Mutex<Waker>>,
    every: Duration,
    out: mpsc::Sender<Out>,
) {
    let mut tick = tokio::time::interval(every);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let Ok(ans) = daemon.call(OP_WORKSPACE_WAKE, Map::new()).await else {
            continue;
        };
        let push = ans.get("push").and_then(Value::as_bool) == Some(true);
        let Some(seq) = ans.get("seq").and_then(Value::as_u64) else {
            continue;
        };
        let send = waker
            .lock()
            .is_ok_and(|mut w| w.on_poll(push, seq, Instant::now()));
        if send && out.send(Out::Wake).await.is_err() {
            return;
        }
    }
}

/// The args of `workspace.hub.events` for the hub's activity answer `m`,
/// given the batch sent last on this connection: an `events_ok` counts only
/// with that batch's epoch and `n`; nothing before a batch was sent.
fn events_report(sent: Option<&BatchSent>, m: &HubMsg) -> Option<Map<String, Value>> {
    let sent = sent?;
    let mut a = Map::new();
    a.insert("batch".into(), sent.id.into());
    match m {
        HubMsg::EventsOk { epoch, n } if *epoch == sent.epoch && *n == sent.n => {
            a.insert("epoch".into(), epoch.clone().into());
            a.insert("n".into(), (*n).into());
        }
        HubMsg::EventsLater(after) => {
            a.insert("after".into(), (*after).into());
        }
        _ => return None,
    }
    Some(a)
}

/// Reports the hub's answer to an activity batch (`args` as
/// [`events_report`] gives them) to the daemon, without blocking the
/// connection. A refusal (`forbidden` for a link that is not the activity
/// owner's) is one warning, never retried.
fn report_events(daemon: &Daemon, args: Map<String, Value>) {
    let d = daemon.clone();
    tokio::spawn(async move {
        if let Err(e) = d.call(OP_WORKSPACE_HUB_EVENTS, args).await {
            eprintln!(
                "saiife: warning: workspace hub: the hub's activity answer could not be \
                 noted: {}",
                daemon_err(e)
            );
        }
    });
}

/// An answer waiting for [`pass_claims`], and when it came.
type QueuedAnswer = (ClaimAnswer, Instant);

/// Queues the hub's answer to a claim for [`pass_claims`] without waiting;
/// `false` (and a warning) when the queue is full and the answer is
/// dropped. The daemon then still lists the claim, so it is sent again and
/// the hub answers again.
fn queue_claim(tx: &mpsc::Sender<QueuedAnswer>, a: ClaimAnswer) -> bool {
    if tx.try_send((a, Instant::now())).is_err() {
        eprintln!(
            "saiife: warning: workspace hub: an answer to a claim was dropped (the daemon \
             is behind); the claim is sent again"
        );
        return false;
    }
    true
}

/// Whether the daemon refused a report for good: repeating it would not
/// help. `unknown_op` is an older daemon.
fn is_final(e: &LinkError) -> bool {
    matches!(e, LinkError::Refused { error, .. }
        if matches!(error.as_str(), "bad_request" | "forbidden" | "unknown_op"))
}

/// One `workspace.hub.claim` call with the args `a`, when it is its `turn`
/// among all connections of this link. It keeps the turn until the call
/// ended, also when this connection ends first.
async fn report_claim(
    daemon: &Daemon,
    turn: Arc<tokio::sync::Mutex<()>>,
    a: Map<String, Value>,
) -> Result<(), LinkError> {
    let turn = turn.lock_owned().await;
    let r = daemon.call_holding(OP_WORKSPACE_HUB_CLAIM, a, turn).await;
    r.map(|_| ())
}

/// Reports the hub's claim answers to the daemon with `report`
/// ([`report_claim`]) one at a time, in the order they came. A report that
/// failed is repeated after `pause` until the daemon takes it or refuses it
/// for good ([`is_final`]); the later answers wait. It is given up once its
/// claim is over (`gone`), and `max` after it came, also while the call still
/// runs. The connection's end ends this task and what still waits. A warning
/// never holds the answer.
async fn pass_claims<G, F, Fut>(
    mut rx: mpsc::Receiver<QueuedAnswer>,
    (pause, max): (Duration, Duration),
    gone: G,
    mut report: F,
) where
    G: Fn(&ClaimAnswer) -> bool,
    F: FnMut(Map<String, Value>) -> Fut,
    Fut: std::future::Future<Output = Result<(), LinkError>>,
{
    while let Some((a, came)) = rx.recv().await {
        let end = tokio::time::Instant::from_std(came + max);
        let mut warned = false;
        // Ends with the reason why the answer is given up, if it is.
        let given_up = loop {
            // Not even tried when its time passed while it waited.
            if tokio::time::Instant::now() >= end {
                break Some("the daemon did not take it in time".to_string());
            }
            let e = match tokio::time::timeout_at(end, report(a.args())).await {
                Ok(Ok(())) => break None,
                Ok(Err(e)) => e,
                Err(_) => continue,
            };
            if is_final(&e) {
                break Some(daemon_err(e));
            }
            if !warned {
                eprintln!(
                    "saiife: warning: workspace hub: the hub's answer to a claim could not \
                     be reported yet: {}",
                    daemon_err(e)
                );
                warned = true;
            }
            tokio::time::sleep(pause).await;
            if gone(&a) {
                break Some("its claim is over".to_string());
            }
        };
        if let Some(why) = given_up {
            eprintln!(
                "saiife: warning: workspace hub: the hub's answer to a claim could not be \
                 reported: {why}"
            );
        }
    }
}

/// Queues a hub account-rules text for [`pass_rules`] without waiting;
/// `false` (and a warning) when the queue is full and the text is dropped.
fn queue_rules(tx: &mpsc::Sender<String>, text: String) -> bool {
    if tx.try_send(text).is_err() {
        eprintln!(
            "saiife: warning: workspace hub: an account-rules message was dropped (the \
             daemon is behind)"
        );
        return false;
    }
    true
}

/// Passes the hub's account-rules texts to the daemon one at a time, in
/// the order they came (`workspace.hub.rules {msg}`), each text as
/// [`rules_daemon_texts`] gives it and each call bounded by `timeout`. A
/// refusal (an older daemon, a malformed message) is one warning; a
/// timeout is one warning and ends that text (its later chunks are not
/// sent); nothing is retried.
async fn pass_rules(daemon: Daemon, mut rx: mpsc::Receiver<String>, timeout: Duration) {
    while let Some(text) = rx.recv().await {
        for chunk in rules_daemon_texts(text) {
            let mut a = Map::new();
            a.insert("msg".into(), chunk.into());
            let r = tokio::time::timeout(timeout, daemon.call(OP_WORKSPACE_HUB_RULES, a)).await;
            let (why, stop) = match r {
                Ok(Ok(_)) => continue,
                Ok(Err(e)) => (daemon_err(e), false),
                Err(_) => ("the daemon did not answer in time".to_string(), true),
            };
            eprintln!(
                "saiife: warning: workspace hub: an account-rules message could not be \
                 passed to the daemon: {why}"
            );
            // A call still running may yet land: do not race it with the
            // next chunk. A refusal is the daemon's (it parses strictly).
            if stop {
                break;
            }
        }
    }
}

/// The texts one hub account-rules text goes to the daemon as. Up to
/// [`RULES_CHUNK_BYTES`]: the text itself, verbatim. Longer: a `rules`
/// page is split into pages with the same other keys and consecutive
/// slices of `statements`, `bundles` and `refused`, in order, each at most
/// [`RULES_CHUNK_BYTES`] (a single item always fits: a statement of at
/// most 128 KiB and a bundle of at most 256 KiB are under 520 KiB as
/// b64u); a page whose arrays are not three of the same length is passed
/// as is (the daemon refuses it). Any other longer type: nothing (a
/// warning).
fn rules_daemon_texts(text: String) -> Vec<String> {
    if text.len() <= RULES_CHUNK_BYTES {
        return vec![text];
    }
    let Ok(Value::Object(m)) = serde_json::from_str::<Value>(&text) else {
        return vec![text];
    };
    if m.get("t").and_then(Value::as_str) != Some("rules") {
        eprintln!(
            "saiife: warning: workspace hub: an account-rules message over {RULES_CHUNK_BYTES} \
             bytes was dropped"
        );
        return Vec::new();
    }
    const ARRAYS: [&str; 3] = ["statements", "bundles", "refused"];
    let arrays: Vec<&Vec<Value>> = ARRAYS
        .iter()
        .filter_map(|k| m.get(*k).and_then(Value::as_array))
        .collect();
    let n = arrays.first().map_or(0, |a| a.len());
    if arrays.len() != ARRAYS.len() || arrays.iter().any(|a| a.len() != n) || n < 2 {
        return vec![text];
    }
    // The page with empty arrays, then each item's serialized size (its
    // three values plus three separating commas, an upper bound).
    let page = |from: usize, to: usize| -> String {
        let mut p = m.clone();
        for (k, a) in ARRAYS.iter().zip(&arrays) {
            p.insert((*k).to_string(), Value::Array(a[from..to].to_vec()));
        }
        Value::Object(p).to_string()
    };
    let base = page(0, 0).len();
    let size = |i: usize| -> usize {
        arrays
            .iter()
            .map(|a| a[i].to_string().len() + 1)
            .sum::<usize>()
    };
    let mut out = Vec::new();
    let (mut from, mut len) = (0, base);
    for i in 0..n {
        let s = size(i);
        if i > from && len + s > RULES_CHUNK_BYTES {
            out.push(page(from, i));
            (from, len) = (i, base);
        }
        len += s;
    }
    out.push(page(from, n));
    out
}

/// What the outbox poller shares with its connection: the id of the
/// release and the activity batch sent last, and the claims sent.
struct Sent {
    release_id: Arc<Mutex<Option<String>>>,
    events: Arc<Mutex<Option<BatchSent>>>,
    claims: Arc<Mutex<ClaimsSent>>,
}

/// An activity batch as it was sent: the outbox's id, and its epoch and
/// number.
#[derive(Debug, Clone, PartialEq, Eq)]
struct BatchSent {
    id: u64,
    epoch: String,
    n: u64,
}

/// Activity batches sent on one connection.
#[derive(Debug, Default)]
struct EventsSent {
    /// Every batch id sent on this connection (each goes once).
    ids: HashSet<u64>,
    /// The one sent last.
    last: Option<BatchSent>,
}

/// The claims sent on one connection, by (pairing session, offer). An offer
/// is accepted once, so that names one device.
struct ClaimsSent {
    resend: Duration,
    sent: HashMap<(String, String), ClaimSent>,
}

struct ClaimSent {
    device_id: String,
    /// The last send.
    at: Instant,
    /// The outbox answers in a row, up to the latest, that did not list it.
    missed: u8,
}

impl ClaimsSent {
    fn new(resend: Duration) -> ClaimsSent {
        ClaimsSent {
            resend,
            sent: HashMap::new(),
        }
    }

    /// Whether the claim goes out at `now`: not sent on this connection yet,
    /// or last sent [`CLAIM_RESEND`] ago. Notes the send.
    fn take_due(&mut self, session: &str, pair_id: &str, device_id: &str, now: Instant) -> bool {
        let key = (session.to_string(), pair_id.to_string());
        let wait = |c: &ClaimSent| now.saturating_duration_since(c.at) < self.resend;
        if self.sent.get(&key).is_some_and(wait) {
            return false;
        }
        let device_id = device_id.to_string();
        let c = ClaimSent {
            device_id,
            at: now,
            missed: 0,
        };
        self.sent.insert(key, c);
        true
    }

    /// Notes which claims one outbox answer lists, and forgets those it does
    /// not list any more (answered or lapsed), once their last send is
    /// [`CLAIM_RESEND`] old: one missing from a single poll is not sent again
    /// early.
    fn forget(&mut self, listed: &HashSet<(String, String)>, now: Instant) {
        let resend = self.resend;
        self.sent.retain(|key, c| {
            let there = listed.contains(key);
            c.missed = if there { 0 } else { c.missed.saturating_add(1) };
            there || now.saturating_duration_since(c.at) < resend
        });
    }

    /// Whether `a` answers a claim sent on this connection: all three ids.
    fn has(&self, a: &ClaimAnswer) -> bool {
        self.sent
            .get(&(a.pair_session.clone(), a.pair_id.clone()))
            .is_some_and(|c| c.device_id == a.device_id)
    }

    /// Whether the claim that `a` answers is over: the outbox does not list
    /// it any more ([`CLAIM_GONE_POLLS`]). Never while the outbox gives no
    /// answer.
    fn gone(&self, a: &ClaimAnswer) -> bool {
        self.sent
            .get(&(a.pair_session.clone(), a.pair_id.clone()))
            .is_none_or(|c| c.missed >= CLAIM_GONE_POLLS)
    }
}

/// Asks the daemon every `every` for claims, a release, account-rules
/// texts and an activity batch to send on this connection
/// (`workspace.hub.outbox`, signed over its `nonce`), and queues each once
/// per connection: a release per release id, a rules text per id, a batch
/// per batch id. Only a claim goes again, while the outbox lists it
/// ([`ClaimsSent`]). The id of the release sent last goes to
/// `shared.release_id`, for the hub's `released`; the claims sent are in
/// `shared.claims`, for `claim_ok` and `claim_refused`; the batch sent last
/// goes to `shared.events`, for `events_ok` and `events_later`. A daemon that
/// does not answer sends nothing.
async fn poll_outbox(
    daemon: Daemon,
    nonce: Vec<u8>,
    every: Duration,
    out: mpsc::Sender<Out>,
    shared: Sent,
) {
    let mut tick = tokio::time::interval(every);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut release_sent: Option<String> = None;
    let mut events_sent = EventsSent::default();
    let mut rules_sent: HashSet<u64> = HashSet::new();
    loop {
        tick.tick().await;
        let mut a = Map::new();
        a.insert("nonce".into(), b64::enc(&nonce).into());
        let Ok(ans) = daemon.call(OP_WORKSPACE_HUB_OUTBOX, a).await else {
            continue;
        };
        // Noted before it is queued: an answer cannot outrun it.
        let mut msgs = match shared.claims.lock() {
            Ok(mut g) => outbox_messages(&ans, &mut g, &mut release_sent, Instant::now()),
            Err(_) => return,
        };
        if let Ok(mut g) = shared.release_id.lock() {
            g.clone_from(&release_sent);
        }
        msgs.extend(outbox_rules(&ans, &mut rules_sent));
        if let Some(msg) = outbox_events(&ans, &mut events_sent) {
            // Noted before it is queued: an answer cannot outrun it.
            if let Ok(mut g) = shared.events.lock() {
                g.clone_from(&events_sent.last);
            }
            msgs.push(msg);
        }
        for msg in msgs {
            if out.send(Out::Text(msg)).await.is_err() {
                return;
            }
        }
    }
}

/// The link messages of one outbox answer due at `now`, the release before
/// the claims: a release not sent on this connection yet, a claim not sent
/// yet or sent [`CLAIM_RESEND`] ago ([`ClaimsSent`]).
fn outbox_messages(
    ans: &Map<String, Value>,
    sent: &mut ClaimsSent,
    release_sent: &mut Option<String>,
    now: Instant,
) -> Vec<String> {
    let mut v = Vec::new();
    // The release first: a claim the daemon queued after it (a re-pairing
    // while the link was down) must not be undone by it. Each release (its
    // id) goes once per connection.
    let release = ans.get("release").and_then(Value::as_str);
    let release_id = ans.get("release_id").and_then(Value::as_str);
    match (release, release_id) {
        (Some(sig), Some(rid)) => {
            if release_sent.as_deref() != Some(rid) {
                *release_sent = Some(rid.to_string());
                v.push(json!({"t": "release", "sig": sig}).to_string());
            }
        }
        _ => *release_sent = None,
    }
    let mut listed = HashSet::new();
    let claims = ans.get("claims").and_then(Value::as_array);
    for c in claims.into_iter().flatten() {
        let (Some(s), Some(p), Some(d), Some(sig)) = (
            c.get("pair_session").and_then(Value::as_str),
            c.get("pair_id").and_then(Value::as_str),
            c.get("device_id").and_then(Value::as_str),
            c.get("sig").and_then(Value::as_str),
        ) else {
            continue;
        };
        listed.insert((s.to_string(), p.to_string()));
        if sent.take_due(s, p, d, now) {
            v.push(
                json!({"t": "claim", "pair_session": s, "pair_id": p, "device_id": d, "sig": sig})
                    .to_string(),
            );
        }
    }
    sent.forget(&listed, now);
    v
}

/// The outbox's account-rules texts (`rules: [{id, msg}]`) not sent on this
/// connection yet, as is (never re-serialised), in the outbox's order. An
/// entry without an integer `id`, or whose `msg` is not a JSON object with
/// a `t` starting `rules_`, is skipped.
fn outbox_rules(ans: &Map<String, Value>, sent: &mut HashSet<u64>) -> Vec<String> {
    let mut v = Vec::new();
    let list = ans.get("rules").and_then(Value::as_array);
    for r in list.into_iter().flatten() {
        let (Some(id), Some(msg)) = (
            r.get("id").and_then(Value::as_u64),
            r.get("msg").and_then(Value::as_str),
        ) else {
            continue;
        };
        if sent.contains(&id) {
            continue;
        }
        let Ok(Value::Object(m)) = serde_json::from_str::<Value>(msg) else {
            continue;
        };
        if !m
            .get("t")
            .and_then(Value::as_str)
            .is_some_and(|t| t.starts_with("rules_"))
        {
            continue;
        }
        sent.insert(id);
        v.push(msg.to_string());
    }
    v
}

/// The outbox's activity batch (`events: {id, msg}`), as is, if its id was
/// not sent on this connection yet. Its `epoch` and `n` are read from `msg`
/// (never re-serialised: its `items` bytes are what the machine signed); a
/// `msg` that is not an `events` v2 text with both is not sent.
fn outbox_events(ans: &Map<String, Value>, sent: &mut EventsSent) -> Option<String> {
    let ev = ans.get("events")?.as_object()?;
    let id = ev.get("id")?.as_u64()?;
    let msg = ev.get("msg")?.as_str()?;
    if sent.ids.contains(&id) {
        return None;
    }
    let Ok(Value::Object(m)) = serde_json::from_str::<Value>(msg) else {
        return None;
    };
    if m.get("t").and_then(Value::as_str) != Some("events") {
        return None;
    }
    let (epoch, n) = epoch_and_n(&m)?;
    sent.ids.insert(id);
    sent.last = Some(BatchSent { id, epoch, n });
    Some(msg.to_string())
}

/// Why a session closed (never sent; the hub only learns `close`).
type Closed = ();

/// What a session task needs from its connection.
struct SessionCfg {
    handshake_timeout: Duration,
    seal_hellos: Arc<Mutex<Bucket>>,
}

/// One session: handshake, then sealed request/answer pairs, then `close`.
async fn session(
    daemon: Daemon,
    mut rx: mpsc::Receiver<Vec<u8>>,
    out: mpsc::Sender<Out>,
    id: String,
    gen: u64,
    cfg: SessionCfg,
) {
    let _ = run_session(&daemon, &mut rx, &out, &id, gen, &cfg).await;
    let _ = out.send(Out::Close { session: id, gen }).await;
}

/// A sealed session's state.
struct Sealed {
    channel: Channel,
    /// The offer of a pairing session.
    pair_id: Option<String>,
    /// The hub's id of this session (`S`).
    session: String,
}

async fn run_session(
    daemon: &Daemon,
    rx: &mut mpsc::Receiver<Vec<u8>>,
    out: &mpsc::Sender<Out>,
    id: &str,
    gen: u64,
    cfg: &SessionCfg,
) -> Result<(), Closed> {
    let send = |data: Vec<u8>| {
        out.send(Out::Msg {
            session: id.to_string(),
            gen,
            data,
        })
    };
    let hs = handshake(daemon, rx, &send, &cfg.seal_hellos);
    let mut s = tokio::time::timeout(cfg.handshake_timeout, hs)
        .await
        .map_err(|_| ())??;
    s.session = id.to_string();
    while let Some(sealed) = rx.recv().await {
        let plain = s.channel.open(&sealed).map_err(|_| ())?;
        let answer = handle(daemon, &s, &plain).await?;
        let sealed = s
            .channel
            .seal(answer.to_string().as_bytes())
            .map_err(|_| ())?;
        send(sealed).await.map_err(|_| ())?;
    }
    Ok(())
}

/// A JSON object with exactly `required` (strings) and at most `optional`.
fn object(
    bytes: &[u8],
    t: &str,
    required: &[&str],
    optional: &[&str],
) -> Result<Map<String, Value>, Closed> {
    let Ok(Value::Object(m)) = serde_json::from_slice::<Value>(bytes) else {
        return Err(());
    };
    let ok = m.get("t").and_then(Value::as_str) == Some(t)
        && required
            .iter()
            .all(|k| m.get(*k).is_some_and(Value::is_string))
        && m.keys()
            .all(|k| k == "t" || required.contains(&k.as_str()) || optional.contains(&k.as_str()));
    if ok {
        Ok(m)
    } else {
        Err(())
    }
}

fn get_str<'a>(m: &'a Map<String, Value>, k: &str) -> Result<&'a str, Closed> {
    m.get(k).and_then(Value::as_str).ok_or(())
}

/// Steps 1–3 of the session handshake (see the module docs).
async fn handshake<F, Fut>(
    daemon: &Daemon,
    rx: &mut mpsc::Receiver<Vec<u8>>,
    send: &F,
    seal_hellos: &Mutex<Bucket>,
) -> Result<Sealed, Closed>
where
    F: Fn(Vec<u8>) -> Fut,
    Fut: std::future::Future<Output = Result<(), mpsc::error::SendError<Out>>>,
{
    let first = rx.recv().await.ok_or(())?;
    let m = object(
        &first,
        "seal_hello",
        &["browser_eph"],
        &["device_id", "pair_id"],
    )?;
    let browser_eph = b64::dec_n::<65>(get_str(&m, "browser_eph")?).map_err(|_| ())?;
    let opt = |k: &str| -> Result<Option<String>, Closed> {
        match m.get(k) {
            None => Ok(None),
            Some(Value::String(s)) => Ok(Some(s.clone())),
            Some(_) => Err(()),
        }
    };
    let (device_id, pair_id) = (opt("device_id")?, opt("pair_id")?);
    // Over the rate: closed before the daemon is asked to sign.
    if !seal_hellos.lock().is_ok_and(|mut b| b.take()) {
        return Err(());
    }
    let mh = MachineHandshake::new(&ring::rand::SystemRandom::new()).map_err(|_| ())?;
    let mut data = mh.session_id().to_vec();
    data.extend_from_slice(&mh.eph_pub());
    let mut a = Map::new();
    a.insert("purpose".into(), "seal".into());
    a.insert("data".into(), b64::enc(&data).into());
    match (&device_id, &pair_id) {
        (Some(d), None) => a.insert("device_id".into(), d.clone().into()),
        (None, Some(p)) => a.insert("pair_id".into(), p.clone().into()),
        _ => return Err(()),
    };
    let ans = daemon.call(OP_WORKSPACE_SIGN, a).await.map_err(|_| ())?;
    let machine_sig = get_str(&ans, "sig")?.to_string();
    let device_pub = match device_id {
        Some(_) => Some(b64::dec_n::<65>(get_str(&ans, "device_pub")?).map_err(|_| ())?),
        None => None,
    };
    let reply = json!({
        "t": "seal_hello",
        "machine_eph": b64::enc(&mh.eph_pub()),
        "session_id": b64::enc(&mh.session_id()),
        "machine_sig": machine_sig,
    });
    send(reply.to_string().into_bytes()).await.map_err(|_| ())?;
    let channel = match device_pub {
        None => mh.finish(&browser_eph, None, None).map_err(|_| ())?,
        Some(pk) => {
            let third = rx.recv().await.ok_or(())?;
            let m = object(&third, "seal_auth", &["sig"], &[])?;
            let sig = b64::dec_n::<64>(get_str(&m, "sig")?).map_err(|_| ())?;
            let ch = mh
                .finish(&browser_eph, Some(&sig), Some(&pk))
                .map_err(|_| ())?;
            // The daemon's key is for the device the browser named.
            if ch.device_id() != device_id.as_deref() {
                return Err(());
            }
            ch
        }
    };
    Ok(Sealed {
        channel,
        pair_id,
        session: String::new(),
    })
}

/// A daemon answer as the browser reads it.
fn result(r: Result<Value, LinkError>) -> Value {
    match r {
        Ok(v) => json!({"t": "result", "ok": true, "result": v}),
        Err(LinkError::Refused {
            error,
            rule,
            message,
        }) => json!({"t": "result", "ok": false, "error": error, "rule": rule, "message": message}),
        Err(LinkError::Unreachable(_)) => json!({
            "t": "result", "ok": false, "error": "unreachable", "rule": null,
            "message": "the saiife daemon is not reachable",
        }),
    }
}

/// One opened plaintext -> its answer, or `Err` to close the session.
async fn handle(daemon: &Daemon, s: &Sealed, plain: &[u8]) -> Result<Value, Closed> {
    let t = match serde_json::from_slice::<Value>(plain) {
        Ok(Value::Object(m)) => m.get("t").and_then(Value::as_str).map(str::to_string),
        _ => None,
    };
    match (t.as_deref(), s.channel.device_id()) {
        (Some("frame"), Some(dev)) => {
            let mut m = object(plain, "frame", &["body", "sig"], &["touch"])?;
            m.remove("t");
            m.insert("via".into(), "hub".into());
            m.insert("channel_device".into(), dev.into());
            let r = daemon.call(OP_WORKSPACE_FRAME, m).await;
            Ok(result(
                r.map(|m| m.get("result").cloned().unwrap_or(Value::Null)),
            ))
        }
        (Some("hello"), Some(_)) => {
            object(plain, "hello", &[], &[])?;
            let r = daemon.call(OP_WORKSPACE_HELLO, Map::new()).await;
            Ok(result(r.map(|mut m| {
                m.remove("id");
                m.remove("ok");
                Value::Object(m)
            })))
        }
        (Some("pair"), None) => {
            let mut m = object(
                plain,
                "pair",
                &["pair_id", "device_pub", "label", "proof"],
                &["passkey", "app_key", "read_key"],
            )?;
            if s.pair_id.as_deref() != Some(get_str(&m, "pair_id")?) {
                return Err(());
            }
            m.remove("t");
            // The session the proof came over: an accepted pairing's hub
            // claim names it (the device cannot set it: `object` refused
            // any key of its own).
            m.insert("hub_session".into(), s.session.clone().into());
            let r = daemon.call(OP_WORKSPACE_PAIR_FINISH, m).await;
            Ok(result(r.map(
                |m| json!({"device_id": m.get("device_id"), "short_code": m.get("short_code")}),
            )))
        }
        _ => Err(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        let t = parse_url("wss://hub.test/v1/link").unwrap();
        assert_eq!((t.host.as_str(), t.port), ("hub.test", 443));
        assert_eq!(t.host_header, "hub.test");
        let t = parse_url("wss://hub.test:8443").unwrap();
        assert_eq!((t.port, t.host_header.as_str()), (8443, "hub.test:8443"));
        let t = parse_url("WSS://[::1]:9/").unwrap();
        assert_eq!(
            (t.host.as_str(), t.host_header.as_str()),
            ("::1", "[::1]:9")
        );
        for bad in [
            "ws://hub.test/v1/link",
            "https://hub.test/v1/link",
            "wss://hub.test/v2/link",
            "wss://hub.test/v1/link?x=1",
            "wss://u@hub.test/v1/link",
            "wss://hub.test:0/v1/link",
            "wss://hub.test:+1/v1/link",
            "wss://:443/v1/link",
            "wss://hub test/v1/link",
            "wss://",
        ] {
            assert!(parse_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn hub_messages() {
        assert!(matches!(
            parse_hub(r#"{"t":"open","session":"a"}"#),
            Ok(HubMsg::Open(s)) if s == "a"
        ));
        assert!(matches!(
            parse_hub(r#"{"t":"msg","session":"a","data":"AAE"}"#),
            Ok(HubMsg::Msg(s, d)) if s == "a" && d == [0, 1]
        ));
        assert!(
            matches!(parse_hub(r#"{"t":"msg","session":"a","data":"=="}"#), Err(Some(s)) if s == "a")
        );
        assert!(matches!(
            parse_hub(r#"{"t":"open","session":"a","x":1}"#),
            Err(Some(_))
        ));
        assert!(matches!(parse_hub(r#"{"t":"open"}"#), Err(None)));
        assert!(matches!(parse_hub("nope"), Err(None)));
        assert!(matches!(parse_hub(RELEASED_MSG), Ok(HubMsg::Released)));
        assert!(matches!(parse_hub(r#"{"t":"released","x":1}"#), Err(None)));
        // `events_later`: exact key set, an integer in range.
        for n in [1, 3600] {
            let text = format!(r#"{{"t":"events_later","after":{n}}}"#);
            assert!(matches!(parse_hub(&text), Ok(HubMsg::EventsLater(x)) if x == n));
        }
        for bad in [
            r#"{"t":"events_later","after":0}"#,
            r#"{"t":"events_later","after":3601}"#,
            r#"{"t":"events_later","after":30.0}"#,
            r#"{"t":"events_later","after":"30"}"#,
            r#"{"t":"events_later","after":30,"to":5}"#,
            r#"{"t":"events_later","to":30}"#,
            r#"{"t":"events_later"}"#,
            r#"{"to":180}"#,
        ] {
            assert!(matches!(parse_hub(bad), Err(None)), "{bad}");
        }
    }

    /// The vector file `name` of the wire crate.
    fn vector(name: &str) -> Value {
        let text = match name {
            "claim" => include_str!("../../wire/tests/vectors/claim-answer-v1.json"),
            "events" => include_str!("../../wire/tests/vectors/events-v2.json"),
            _ => unreachable!(),
        };
        serde_json::from_str(text).unwrap()
    }

    #[test]
    fn claim_answers_parse_exactly() {
        // The shared vectors, as they are.
        let v = vector("claim");
        let s = |k: &str| v[k].as_str().unwrap().to_string();
        let want = |claim: Option<String>| ClaimAnswer {
            pair_session: s("pair_session"),
            pair_id: s("pair_id"),
            device_id: s("device_id"),
            claim,
        };
        let (ok, refused) = (s("claim_ok"), s("claim_refused"));
        assert!(matches!(
            parse_hub(&ok),
            Ok(HubMsg::Claim(a)) if a == want(Some(s("claim")))
        ));
        assert!(matches!(
            parse_hub(&refused),
            Ok(HubMsg::Claim(a)) if a == want(None)
        ));
        // What goes to the daemon: exactly the four keys, null for refused.
        assert_eq!(
            Value::Object(want(None).args()),
            json!({"pair_session": s("pair_session"), "pair_id": s("pair_id"),
                   "device_id": s("device_id"), "claim": null})
        );
        assert_eq!(want(Some(s("claim"))).args()["claim"], v["claim"]);
        // Anything else with one of the two types is dropped: it neither
        // counts as the other answer nor closes a session it names.
        let with = |text: &str, k: &str, x: Value| {
            let mut m: Value = serde_json::from_str(text).unwrap();
            m[k] = x;
            m.to_string()
        };
        let without = |text: &str, k: &str| {
            let mut m: Value = serde_json::from_str(text).unwrap();
            m.as_object_mut().unwrap().remove(k);
            m.to_string()
        };
        let mut bad = vec![
            with(&refused, "claim", s("claim").into()),
            with(&refused, "claim", Value::Null),
            with(&ok, "claim", Value::Null),
            with(&ok, "claim", "".into()),
            with(&ok, "claim", s("claim").to_uppercase().into()),
            with(&ok, "claim", s("claim")[1..].into()),
            with(&ok, "claim", format!("{}0", s("claim")).into()),
            with(&ok, "claim", 5.into()),
            without(&ok, "claim"),
        ];
        for text in [&ok, &refused] {
            bad.push(with(text, "session", "a".into()));
            bad.push(with(text, "x", 1.into()));
            for k in ["pair_session", "pair_id", "device_id"] {
                bad.push(without(text, k));
                for x in [json!(null), json!(5), json!(""), json!("a b"), json!("é")] {
                    bad.push(with(text, k, x));
                }
                bad.push(with(text, k, "a".repeat(256).into()));
            }
            for d in [
                "d-5302211822A7695D",
                "5302211822a7695d",
                "d-5302211822a7695",
            ] {
                bad.push(with(text, "device_id", d.into()));
            }
        }
        for b in bad {
            assert!(matches!(parse_hub(&b), Err(None)), "{b}");
        }
        assert!(matches!(
            parse_hub(&with(&ok, "pair_session", "a".repeat(255).into())),
            Ok(HubMsg::Claim(_))
        ));
    }

    const EPOCH: &str = "00112233aabbccdd";

    fn events_ok(epoch: &str, n: u64) -> HubMsg {
        let epoch = epoch.to_string();
        HubMsg::EventsOk { epoch, n }
    }

    #[test]
    fn events_ok_needs_the_epoch_and_number_sent_last() {
        // Exactly the contract's keys, integers as such.
        let v = vector("events");
        assert!(matches!(
            parse_hub(v["events_ok"].as_str().unwrap()),
            Ok(HubMsg::EventsOk { epoch, n: 42 }) if epoch == EPOCH
        ));
        let max = format!(r#"{{"t":"events_ok","v":2,"epoch":"{EPOCH}","n":9007199254740991}}"#);
        assert!(matches!(parse_hub(&max), Ok(HubMsg::EventsOk { .. })));
        for rest in [
            r#""v":2,"epoch":"00112233aabbccdd","n":0"#,
            r#""v":2,"epoch":"00112233aabbccdd","n":9007199254740992"#,
            r#""v":2,"epoch":"00112233aabbccdd","n":42.0"#,
            r#""v":2,"epoch":"00112233aabbccdd","n":"42""#,
            r#""v":2,"epoch":"00112233aabbccdd","n":-1"#,
            r#""v":2,"epoch":"00112233aabbccdd","n":null"#,
            r#""v":2,"epoch":"00112233aabbccdd""#,
            r#""v":2,"epoch":"00112233AABBCCDD","n":42"#,
            r#""v":2,"epoch":"00112233aabbccd","n":42"#,
            r#""v":2,"epoch":7,"n":42"#,
            r#""v":2,"n":42"#,
            r#""v":2.0,"epoch":"00112233aabbccdd","n":42"#,
            r#""v":"2","epoch":"00112233aabbccdd","n":42"#,
            r#""v":3,"epoch":"00112233aabbccdd","n":42"#,
            r#""epoch":"00112233aabbccdd","n":42"#,
            r#""v":2,"epoch":"00112233aabbccdd","n":42,"x":1"#,
            r#""v":2,"epoch":"00112233aabbccdd","n":42,"to":42"#,
        ] {
            let bad = format!(r#"{{"t":"events_ok",{rest}}}"#);
            assert!(matches!(parse_hub(&bad), Err(None)), "{bad}");
        }
        // Nothing sent on this connection: nothing reported.
        assert_eq!(events_report(None, &events_ok(EPOCH, 9)), None);
        assert_eq!(events_report(None, &HubMsg::EventsLater(30)), None);
        let last = BatchSent {
            id: 4,
            epoch: EPOCH.into(),
            n: 9,
        };
        let report = |m: &HubMsg| events_report(Some(&last), m).map(Value::Object);
        assert_eq!(
            report(&events_ok(EPOCH, 9)),
            Some(json!({"batch": 4, "epoch": EPOCH, "n": 9}))
        );
        // Another number, or the same one of another epoch: ignored.
        assert_eq!(report(&events_ok(EPOCH, 8)), None);
        assert_eq!(report(&events_ok(EPOCH, 10)), None);
        assert_eq!(report(&events_ok("00112233aabbccde", 9)), None);
        assert_eq!(
            report(&HubMsg::EventsLater(30)),
            Some(json!({"batch": 4, "after": 30}))
        );
        assert_eq!(report(&HubMsg::Released), None);
    }

    #[test]
    fn a_v1_events_ok_is_ignored() {
        for bad in [
            r#"{"t":"events_ok","to":180}"#,
            r#"{"t":"events_ok","to":0}"#,
            r#"{"t":"events_ok","v":1,"to":180}"#,
            r#"{"t":"events_ok","v":2,"to":180}"#,
            r#"{"t":"events_ok","v":1,"epoch":"00112233aabbccdd","n":42}"#,
            r#"{"t":"events_ok","to":180.0}"#,
            r#"{"t":"events_ok","to":"180"}"#,
            r#"{"t":"events_ok","to":-1}"#,
            r#"{"t":"events_ok","to":180,"x":1}"#,
            r#"{"t":"events_ok","after":5}"#,
            r#"{"t":"events_ok"}"#,
        ] {
            assert!(matches!(parse_hub(bad), Err(None)), "{bad}");
        }
        // One that names a session keeps today's rule: it closes it.
        let v2 = format!(r#"{{"t":"events_ok","v":2,"epoch":"{EPOCH}","n":1,"session":"a"}}"#);
        for named in [v2.as_str(), r#"{"t":"events_ok","to":1,"session":"a"}"#] {
            assert!(
                matches!(parse_hub(named), Err(Some(s)) if s == "a"),
                "{named}"
            );
        }
    }

    #[test]
    fn outbox_events_go_once_per_connection() {
        let msg = |n: u64| {
            format!(
                r#"{{"t":"events","v":2,"claim":"0123456789abcdef0123456789abcdef","epoch":"{EPOCH}","n":{n},"items":[{{"kind":"lockdown","at":1765280000,"count":1,"attrs":{{"on":true}}}}],"sig":"SIG"}}"#
            )
        };
        let ans = |events: Value| json!({"claims": [], "release": null, "events": events});
        let ev = |id: u64, n: u64| json!({"id": id, "msg": msg(n)});
        let last = |id: u64, n: u64| {
            let epoch = EPOCH.to_string();
            Some(BatchSent { id, epoch, n })
        };
        let go = |a: Value, s: &mut EventsSent| outbox_events(a.as_object().unwrap(), s);
        let mut s = EventsSent::default();
        // Nothing pending: nothing sent, nothing noted.
        assert_eq!(go(ans(Value::Null), &mut s), None);
        assert_eq!(go(json!({"claims": []}), &mut s), None);
        assert_eq!(s.last, None);
        // Sent byte for byte, its id, epoch and number noted.
        assert_eq!(go(ans(ev(1, 9)), &mut s).as_deref(), Some(msg(9).as_str()));
        assert_eq!(s.last, last(1, 9));
        // The same id again (a fresh signature from the next poll): not sent.
        assert_eq!(go(ans(ev(1, 9)), &mut s), None);
        // The outbox no longer offers it: nothing, and the last stays noted
        // for a late answer.
        assert_eq!(go(ans(Value::Null), &mut s), None);
        assert_eq!(s.last, last(1, 9));
        // A newer batch goes and becomes the last.
        assert_eq!(
            go(ans(ev(2, 12)), &mut s).as_deref(),
            Some(msg(12).as_str())
        );
        assert_eq!(s.last, last(2, 12));
        // An older id offered again is still not resent on this connection.
        assert_eq!(go(ans(ev(1, 9)), &mut s), None);
        assert_eq!(s.last, last(2, 12));
        // Not sent, and the last is kept: an entry without an integer id, and
        // a msg that is no `events` text or has no valid epoch, no integer
        // `n` or another `v`.
        for bad in [
            json!({"msg": msg(20)}),
            json!({"id": 3.0, "msg": msg(20)}),
            json!({"id": 3, "msg": 5}),
            json!({"id": 3, "msg": "nope"}),
            json!({"id": 3, "msg": msg(20).replace(r#""t":"events""#, r#""t":"claim""#)}),
            json!({"id": 3, "msg": msg(20).replace(r#""n":20"#, r#""n":20.5"#)}),
            json!({"id": 3, "msg": msg(20).replace(EPOCH, "x")}),
            json!({"id": 3, "msg": msg(20).replace(r#""v":2"#, r#""v":1"#)}),
            json!({"id": 3, "msg": r#"{"t":"events","v":1,"from":3,"to":20}"#}),
            json!("x"),
        ] {
            assert_eq!(go(ans(bad.clone()), &mut s), None, "{bad}");
        }
        assert_eq!(s.last, last(2, 12));
        // A new connection (fresh state) sends id 2 again, once.
        let mut s2 = EventsSent::default();
        assert_eq!(
            go(ans(ev(2, 12)), &mut s2).as_deref(),
            Some(msg(12).as_str())
        );
        assert_eq!(go(ans(ev(2, 12)), &mut s2), None);
    }

    #[test]
    fn rules_messages_are_classified_before_sessions() {
        // Every account-rules type goes to the daemon as the whole text.
        for t in RULES_TYPES {
            let text = format!(r#"{{"t":"{t}","x":[1,2],"y":"z"}}"#);
            assert!(
                matches!(parse_hub(&text), Ok(HubMsg::Rules(ref m)) if *m == text),
                "{t}"
            );
        }
        // Link stays dumb: odd key sets still go (the daemon parses).
        assert!(matches!(
            parse_hub(r#"{"t":"rules"}"#),
            Ok(HubMsg::Rules(_))
        ));
        // Up to the limit, byte for byte; one more byte is dropped.
        let pad = |n: usize| {
            let head = r#"{"t":"rules","p":""#;
            let tail = r#""}"#;
            format!("{head}{}{tail}", "a".repeat(n - head.len() - tail.len()))
        };
        let at = pad(RULES_MAX_BYTES);
        assert_eq!(at.len(), RULES_MAX_BYTES);
        assert!(matches!(parse_hub(&at), Ok(HubMsg::Rules(ref m)) if *m == at));
        assert!(matches!(parse_hub(&pad(RULES_MAX_BYTES + 1)), Err(None)));
    }

    #[test]
    fn unknown_rules_type_dropped() {
        for bad in [
            r#"{"t":"rules_ack"}"#,
            r#"{"t":"rules_want","head":1}"#,
            r#"{"t":"rules_x"}"#,
            r#"{"t":"Rules"}"#,
            r#"{"t":"rules "}"#,
            r#"{"t":["rules"]}"#,
            r#"["rules"]"#,
            r#""rules""#,
        ] {
            assert!(matches!(parse_hub(bad), Err(None)), "{bad}");
        }
    }

    /// A `rules` page of `items` (statement bytes, bundle bytes or none),
    /// its strings b64u, compact and in contract key order.
    fn rules_page(items: &[(usize, Option<usize>)]) -> String {
        let st: Vec<Value> = items
            .iter()
            .enumerate()
            .map(|(i, (n, _))| b64::enc(&vec![i as u8; *n]).into())
            .collect();
        let bu: Vec<Value> = items
            .iter()
            .enumerate()
            .map(|(i, (_, b))| b.map_or(Value::Null, |n| b64::enc(&vec![!(i as u8); n]).into()))
            .collect();
        let re = vec![Value::Null; items.len()];
        format!(
            r#"{{"t":"rules","org":"acct_{}","chain":"sha256:{}","head":7,"statements":{},"bundles":{},"refused":{}}}"#,
            "a".repeat(32),
            "b".repeat(64),
            Value::Array(st),
            Value::Array(bu),
            Value::Array(re)
        )
    }

    #[test]
    fn oversize_rules_pages_are_split_under_the_chunk_cap() {
        use saiife_wire::rules::{parse_hub_rules, HubRules};
        // Contract-maximal: three bundles near the 256 KiB cap and their
        // statements, plus small statement-only items, just under 1 MiB.
        let mut items = vec![(10_000, Some(245_000)); 3];
        items.extend([(2_000, None); 4]);
        let page = rules_page(&items);
        assert!(page.len() > RULES_CHUNK_BYTES, "{}", page.len());
        assert!(page.len() <= RULES_MAX_BYTES, "{}", page.len());
        assert!(matches!(parse_hub(&page), Ok(HubMsg::Rules(_))));
        let chunks = rules_daemon_texts(page.clone());
        assert!(chunks.len() >= 2, "{} chunks", chunks.len());
        let whole = parse_hub_rules(&page).expect("the page parses");
        let HubRules::Rules {
            org, chain, head, ..
        } = whole.clone()
        else {
            panic!("not a rules page");
        };
        let mut joined = Vec::new();
        let orig: Value = serde_json::from_str(&page).unwrap();
        let mut arrays: [Vec<Value>; 3] = Default::default();
        for c in &chunks {
            assert!(c.len() <= RULES_CHUNK_BYTES, "{}", c.len());
            let Some(HubRules::Rules {
                org: o,
                chain: ch,
                head: h,
                items,
            }) = parse_hub_rules(c)
            else {
                panic!("a chunk does not parse");
            };
            assert_eq!((&o, &ch, &h), (&org, &chain, &head));
            assert!(!items.is_empty());
            joined.extend(items);
            // The strings are copied unchanged.
            let v: Value = serde_json::from_str(c).unwrap();
            for (k, a) in ["statements", "bundles", "refused"].iter().zip(&mut arrays) {
                a.extend(v[*k].as_array().unwrap().iter().cloned());
            }
        }
        let HubRules::Rules { items: all, .. } = whole else {
            unreachable!()
        };
        assert_eq!(joined, all);
        for (k, a) in ["statements", "bundles", "refused"].iter().zip(&arrays) {
            assert_eq!(orig[*k].as_array().unwrap(), a, "{k}");
        }
    }

    #[test]
    fn small_and_odd_rules_texts_go_as_they_are() {
        // Small: verbatim, never re-serialised.
        let small = r#"{"t":"rules",  "org":"x","statements":[ ],"bundles":[],"refused":[]}"#;
        assert_eq!(
            rules_daemon_texts(small.to_string()),
            vec![small.to_string()]
        );
        let page = rules_page(&[(10_000, Some(200_000)), (1_000, None)]);
        assert!(page.len() <= RULES_CHUNK_BYTES);
        assert_eq!(rules_daemon_texts(page.clone()), vec![page]);
        // Oversize, but not a page that can be split: passed as is.
        let big = "a".repeat(RULES_CHUNK_BYTES);
        for odd in [
            format!(r#"{{"t":"rules","statements":["{big}"],"bundles":[],"refused":[]}}"#),
            format!(r#"{{"t":"rules","statements":"{big}","bundles":[],"refused":[]}}"#),
            format!(r#"{{"t":"rules","statements":["{big}"],"bundles":[null],"refused":[null]}}"#),
        ] {
            assert_eq!(rules_daemon_texts(odd.clone()), vec![odd]);
        }
        // Another type over the chunk cap: dropped.
        let drafts = format!(r#"{{"t":"rules_drafts","drafts":["{big}"]}}"#);
        assert!(rules_daemon_texts(drafts).is_empty());
    }

    #[test]
    fn a_full_rules_queue_drops_and_later_texts_still_flow() {
        let (tx, mut rx) = mpsc::channel::<String>(1);
        assert!(queue_rules(&tx, "a".into()));
        // Full: dropped with a warning, no panic, no wait.
        assert!(!queue_rules(&tx, "b".into()));
        assert_eq!(rx.try_recv().ok().as_deref(), Some("a"));
        assert!(queue_rules(&tx, "c".into()));
        assert_eq!(rx.try_recv().ok().as_deref(), Some("c"));
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn outbox_rules_go_once_per_connection() {
        let ack = |seq: u64| {
            format!(
                r#"{{"t":"rules_ack","chain":"sha256:ab","seq":{seq},"outcome":"applied","sig":"SIG"}}"#
            )
        };
        let want = r#"{"t":"rules_want", "head":3}"#.to_string();
        let ans =
            |rules: Value| json!({"claims": [], "release": null, "events": null, "rules": rules});
        let go = |a: Value, s: &mut HashSet<u64>| outbox_rules(a.as_object().unwrap(), s);
        let mut s = HashSet::new();
        // Nothing pending: nothing sent.
        assert!(go(json!({"claims": []}), &mut s).is_empty());
        assert!(go(ans(Value::Null), &mut s).is_empty());
        assert!(go(ans(json!([])), &mut s).is_empty());
        // Sent byte for byte (the odd space survives), in order.
        let two = json!([{"id": 1, "msg": want}, {"id": 2, "msg": ack(4)}]);
        assert_eq!(go(ans(two.clone()), &mut s), vec![want.clone(), ack(4)]);
        // The same ids again (fresh signatures from the next poll): not sent.
        assert!(go(ans(two), &mut s).is_empty());
        assert!(go(ans(json!([{"id": 2, "msg": ack(5)}])), &mut s).is_empty());
        // A new id goes, the old ones stay quiet.
        let three = json!([{"id": 1, "msg": want}, {"id": 3, "msg": ack(5)}]);
        assert_eq!(go(ans(three), &mut s), vec![ack(5)]);
        // Malformed entries are skipped (and not noted), good ones still go.
        let mixed = json!([
            {"msg": ack(6)},
            {"id": 4.0, "msg": ack(6)},
            {"id": -4, "msg": ack(6)},
            {"id": "4", "msg": ack(6)},
            {"id": 4, "msg": 5},
            {"id": 4, "msg": "nope"},
            {"id": 4, "msg": r#"["rules_ack"]"#},
            {"id": 4, "msg": r#"{"t":"events","to":1}"#},
            {"id": 4, "msg": r#"{"t":"rules"}"#},
            {"id": 4, "msg": r#"{"seq":1}"#},
            "x",
            {"id": 5, "msg": ack(7)},
        ]);
        assert_eq!(go(ans(mixed), &mut s), vec![ack(7)]);
        assert_eq!(
            go(ans(json!([{"id": 4, "msg": ack(6)}])), &mut s),
            vec![ack(6)]
        );
        // Not a list: nothing.
        assert!(go(ans(json!({"id": 9, "msg": ack(9)})), &mut s).is_empty());
        // A new connection (fresh state) sends id 1 again, once.
        let mut s2 = HashSet::new();
        let one = json!([{"id": 1, "msg": want}]);
        assert_eq!(go(ans(one.clone()), &mut s2), vec![want.clone()]);
        assert!(go(ans(one), &mut s2).is_empty());
    }

    #[test]
    fn outbox_messages_are_not_repeated_by_the_next_poll() {
        let ans = |release: Value| {
            let id = if release.is_null() {
                Value::Null
            } else {
                json!(format!("id-{release}"))
            };
            json!({
                "claims": [{"pair_session": "S", "pair_id": "P", "device_id": "d-0123456789abcdef", "sig": "SIG"}],
                "release": release,
                "release_id": id,
            })
            .as_object()
            .unwrap()
            .clone()
        };
        let (mut sent, mut rel) = (ClaimsSent::new(CLAIM_RESEND), None);
        let t0 = Instant::now();
        // The release goes first: a claim made after it (a re-pairing while
        // the link was down) must not be undone by it.
        let first = outbox_messages(&ans(json!("RSIG")), &mut sent, &mut rel, t0);
        assert_eq!(
            first,
            [
                r#"{"t":"release","sig":"RSIG"}"#,
                r#"{"t":"claim","pair_session":"S","pair_id":"P","device_id":"d-0123456789abcdef","sig":"SIG"}"#,
            ]
        );
        assert_eq!(rel.as_deref(), Some(r#"id-"RSIG""#));
        assert!(outbox_messages(&ans(json!("RSIG")), &mut sent, &mut rel, t0).is_empty());
        // A new release (a new id) goes too, on the same connection.
        assert_eq!(
            outbox_messages(&ans(json!("R2")), &mut sent, &mut rel, t0),
            [r#"{"t":"release","sig":"R2"}"#]
        );
        // The daemon stopped asking for it: nothing waits.
        assert!(outbox_messages(&ans(Value::Null), &mut sent, &mut rel, t0).is_empty());
        assert_eq!(rel, None);
        // A release without its id is not sent (it could never be confirmed).
        let no_id = json!({"claims": [], "release": "R3", "release_id": null});
        assert!(outbox_messages(no_id.as_object().unwrap(), &mut sent, &mut rel, t0).is_empty());
        // A malformed claim is skipped.
        let bad = json!({"claims": [{"pair_session": "S2"}], "release": null});
        assert!(outbox_messages(bad.as_object().unwrap(), &mut sent, &mut rel, t0).is_empty());
    }

    /// An outbox answer listing `claims` as (session, offer).
    fn claims(claims: &[(&str, &str)]) -> Map<String, Value> {
        let claims: Vec<Value> = claims
            .iter()
            .map(|(s, p)| json!({"pair_session": s, "pair_id": p, "device_id": DEV, "sig": "SIG"}))
            .collect();
        let ans = json!({"claims": claims, "release": null, "release_id": null});
        ans.as_object().unwrap().clone()
    }

    const DEV: &str = "d-0123456789abcdef";

    fn answer(session: &str, pair_id: &str, device_id: &str) -> ClaimAnswer {
        ClaimAnswer {
            pair_session: session.into(),
            pair_id: pair_id.into(),
            device_id: device_id.into(),
            claim: Some("0123456789abcdef0123456789abcdef".into()),
        }
    }

    #[test]
    fn an_unanswered_claim_is_sent_again_after_60_s() {
        assert_eq!(HubOpts::default().claim_resend, Duration::from_secs(60));
        let t0 = Instant::now();
        let at = |ms: u64| t0 + Duration::from_millis(ms);
        let mut sent = ClaimsSent::new(CLAIM_RESEND);
        let mut go = |ans: &Map<String, Value>, now: Instant| {
            outbox_messages(ans, &mut sent, &mut None, now).len()
        };
        let one = claims(&[("S", "P")]);
        let two = claims(&[("S", "P"), ("S2", "P2")]);
        assert_eq!(go(&one, at(0)), 1);
        // Polled many times: never again within 60 s. Each claim has its
        // own clock.
        for ms in (20..30_000).step_by(20) {
            assert_eq!(go(&one, at(ms)), 0);
        }
        assert_eq!(go(&two, at(30_000)), 1);
        assert_eq!(go(&two, at(59_999)), 0);
        assert_eq!(go(&two, at(60_000)), 1);
        assert_eq!(go(&two, at(60_001)), 0);
        assert_eq!(go(&two, at(90_000)), 1);
        // From its last send on, again and again while the outbox lists it.
        assert_eq!(go(&two, at(119_999)), 0);
        assert_eq!(go(&two, at(120_000)), 1);
        // Missing from one poll: not sent again early.
        assert_eq!(go(&claims(&[]), at(130_000)), 0);
        assert_eq!(go(&one, at(131_000)), 0);
        assert_eq!(go(&one, at(180_000)), 1);
        // A new connection (fresh state) sends it at once.
        let mut sent = ClaimsSent::new(CLAIM_RESEND);
        assert_eq!(
            outbox_messages(&one, &mut sent, &mut None, at(180_001)).len(),
            1
        );
    }

    #[test]
    fn a_claim_gone_from_the_outbox_is_forgotten() {
        let t0 = Instant::now();
        let s = Duration::from_secs;
        let mut sent = ClaimsSent::new(CLAIM_RESEND);
        let mut go = |ans: &Map<String, Value>, now: Instant| {
            let sent_now = outbox_messages(ans, &mut sent, &mut None, now).len();
            (sent_now, sent.has(&answer("S", "P", DEV)), sent.sent.len())
        };
        assert_eq!(go(&claims(&[("S", "P")]), t0), (1, true, 1));
        assert_eq!(go(&claims(&[]), t0 + s(59)), (0, true, 1));
        assert_eq!(go(&claims(&[]), t0 + s(60)), (0, false, 0));
    }

    #[test]
    fn only_an_answer_to_a_claim_sent_counts() {
        let mut sent = ClaimsSent::new(CLAIM_RESEND);
        assert!(!sent.has(&answer("S", "P", DEV)));
        let ans = claims(&[("S", "P"), ("S2", "P2")]);
        outbox_messages(&ans, &mut sent, &mut None, Instant::now());
        assert!(sent.has(&answer("S", "P", DEV)));
        assert!(sent.has(&answer("S2", "P2", DEV)));
        // Each of the three ids changed alone, also to another claim's.
        assert!(!sent.has(&answer("S3", "P", DEV)));
        assert!(!sent.has(&answer("S2", "P", DEV)));
        assert!(!sent.has(&answer("S", "P3", DEV)));
        assert!(!sent.has(&answer("S", "P2", DEV)));
        assert!(!sent.has(&answer("S", "P", "d-0123456789abcdee")));
    }

    /// Runs [`pass_claims`] on `answers` with the daemon's answers `results`
    /// (then always good); the sessions of the calls, in order.
    /// A claim is gone once `gone_after` reports were made, if given.
    async fn passed_until(
        answers: &[&str],
        results: Vec<Result<(), LinkError>>,
        gone_after: Option<usize>,
    ) -> Vec<String> {
        let (tx, rx) = mpsc::channel(CLAIM_QUEUE);
        for s in answers {
            assert!(queue_claim(&tx, answer(s, "P", DEV)));
        }
        drop(tx);
        let calls = std::cell::RefCell::new(Vec::new());
        let mut results = results.into_iter();
        let times = (Duration::from_millis(1), CLAIM_REPORT_MAX);
        let gone = |_: &ClaimAnswer| gone_after.is_some_and(|n| calls.borrow().len() >= n);
        let run = pass_claims(rx, times, gone, |a| {
            let s = a["pair_session"].as_str().unwrap().to_string();
            calls.borrow_mut().push(s);
            std::future::ready(results.next().unwrap_or(Ok(())))
        });
        tokio::time::timeout(Duration::from_secs(10), run)
            .await
            .expect("still reporting");
        calls.into_inner()
    }

    async fn passed(answers: &[&str], results: Vec<Result<(), LinkError>>) -> Vec<String> {
        passed_until(answers, results, None).await
    }

    fn refusal(error: &str) -> Result<(), LinkError> {
        Err(LinkError::Refused {
            error: error.into(),
            rule: None,
            message: String::new(),
        })
    }

    #[tokio::test]
    async fn a_failed_claim_report_is_repeated_before_the_next() {
        let gone = || Err(LinkError::Unreachable("gone".into()));
        let results = vec![gone(), refusal("busy"), gone(), Ok(()), gone()];
        assert_eq!(
            passed(&["a", "b", "c"], results).await,
            ["a", "a", "a", "a", "b", "b", "c"]
        );
    }

    #[tokio::test]
    async fn a_claim_report_refused_for_good_is_not_repeated() {
        for e in ["bad_request", "forbidden", "unknown_op"] {
            assert_eq!(
                passed(&["a", "b"], vec![refusal(e)]).await,
                ["a", "b"],
                "{e}"
            );
        }
    }

    /// A report that keeps failing ends with its claim; the next answers are
    /// reported, at least once each.
    #[tokio::test]
    async fn a_failing_claim_report_ends_with_its_claim() {
        let results = (0..6).map(|_| refusal("internal")).collect();
        assert_eq!(
            passed_until(&["a", "b"], results, Some(3)).await,
            ["a", "a", "a", "b"]
        );
    }

    /// Without any word of the claim it ends after the time a claim lives,
    /// also when the call hangs; a later answer is then reported.
    #[tokio::test]
    async fn a_claim_report_is_given_up_after_its_time() {
        assert_eq!(
            HubOpts::default().claim_report_max,
            Duration::from_secs(600)
        );
        let (pause, max) = (Duration::from_millis(5), Duration::from_millis(100));
        for hangs in [false, true] {
            let (tx, rx) = mpsc::channel(CLAIM_QUEUE);
            let (seen_tx, mut seen) = mpsc::unbounded_channel();
            let task = AbortOnDrop(tokio::spawn(pass_claims(
                rx,
                (pause, max),
                |_: &ClaimAnswer| false,
                move |a| {
                    let s = a["pair_session"].as_str().unwrap().to_string();
                    seen_tx.send(s.clone()).unwrap();
                    async move {
                        match s.as_str() {
                            "b" => Ok(()),
                            _ if hangs => std::future::pending().await,
                            _ => refusal("internal"),
                        }
                    }
                },
            )));
            queue_claim(&tx, answer("a", "P", DEV));
            tokio::time::sleep(max / 2).await;
            assert_eq!(seen.recv().await.as_deref(), Some("a"));
            tokio::time::sleep(max / 2).await;
            queue_claim(&tx, answer("b", "P", DEV));
            let next = async { while seen.recv().await.is_some_and(|s| s != "b") {} };
            tokio::time::timeout(Duration::from_secs(5), next)
                .await
                .expect("the failing report blocks the next answer");
            drop(task);
        }
    }

    /// A claim is over once two outbox answers in a row do not list it; one
    /// may be a failed user lookup.
    #[test]
    fn a_claim_is_over_after_two_polls_without_it() {
        let t0 = Instant::now();
        let mut sent = ClaimsSent::new(CLAIM_RESEND);
        let a = answer("S", "P", DEV);
        let mut poll = |ans: &Map<String, Value>| {
            outbox_messages(ans, &mut sent, &mut None, t0);
            sent.gone(&a)
        };
        let (with, without) = (claims(&[("S", "P"), ("S2", "P2")]), claims(&[("S2", "P2")]));
        assert!(!poll(&with));
        assert!(!poll(&without));
        assert!(!poll(&with));
        assert!(!poll(&without));
        assert!(poll(&without));
        // Never sent, or forgotten.
        assert!(sent.gone(&answer("S3", "P", DEV)));
        assert!(!sent.gone(&answer("S2", "P2", DEV)));
    }

    #[test]
    fn a_full_claim_queue_drops_the_newest() {
        let (tx, mut rx) = mpsc::channel(CLAIM_QUEUE);
        let name = |i: usize| format!("s{i}");
        for i in 0..CLAIM_QUEUE {
            assert!(queue_claim(&tx, answer(&name(i), "P", DEV)));
        }
        assert!(!queue_claim(&tx, answer("late", "P", DEV)));
        for i in 0..CLAIM_QUEUE {
            assert_eq!(
                rx.try_recv().ok().map(|(a, _)| a.pair_session),
                Some(name(i))
            );
        }
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn bucket_allows_the_burst_then_the_rate() {
        let t0 = Instant::now();
        let r = Rate {
            per_sec: RATE_PER_SEC,
            burst: RATE_BURST,
        };
        let mut b = Bucket::new(r, t0);
        let taken = (0..30).filter(|_| b.take_at(t0)).count();
        assert_eq!(taken, RATE_BURST as usize);
        // 100 ms later: one more (10 a second).
        assert!(b.take_at(t0 + Duration::from_millis(100)));
        assert!(!b.take_at(t0 + Duration::from_millis(100)));
        // A long pause refills to the burst, never beyond.
        let later = t0 + Duration::from_secs(3600);
        let taken = (0..30).filter(|_| b.take_at(later)).count();
        assert_eq!(taken, RATE_BURST as usize);
        // A clock that goes back adds nothing.
        assert!(!b.take_at(t0));
    }

    #[test]
    fn wake_message_is_its_type_only() {
        assert_eq!(WAKE_MSG, r#"{"t":"wake"}"#);
        assert_eq!(
            serde_json::from_str::<Value>(WAKE_MSG).unwrap(),
            json!({"t": "wake"})
        );
    }

    #[test]
    fn waker_baseline_push_and_interval() {
        let t0 = Instant::now();
        let s = Duration::from_secs;
        let mut w = Waker::new(s(30));
        // The first poll is the baseline: old events send nothing.
        assert!(!w.on_poll(true, 5, t0));
        assert!(!w.on_poll(true, 5, t0 + s(1)));
        // A new event: one wake.
        assert!(w.on_poll(true, 6, t0 + s(2)));
        // More inside the interval: owed, not sent.
        assert!(!w.on_poll(true, 9, t0 + s(3)));
        assert!(!w.on_poll(true, 9, t0 + s(31)));
        // The interval ends: one wake for all of them, then nothing owed.
        assert!(w.on_poll(true, 9, t0 + s(32)));
        assert!(!w.on_poll(true, 9, t0 + s(100)));
        // Push off: events are seen but never owed, even once it is on.
        assert!(!w.on_poll(false, 12, t0 + s(101)));
        assert!(!w.on_poll(true, 12, t0 + s(102)));
        assert!(w.on_poll(true, 13, t0 + s(103)));
        // A daemon restart (a lower count) with an event: owed.
        assert!(!w.on_poll(true, 1, t0 + s(104)));
        assert!(w.on_poll(true, 1, t0 + s(140)));
        // A restart with none: nothing.
        let mut w = Waker::new(s(30));
        assert!(!w.on_poll(true, 4, t0));
        assert!(!w.on_poll(true, 0, t0 + s(1)));
        assert!(!w.on_poll(true, 0, t0 + s(60)));
    }

    #[test]
    fn challenges() {
        let ok = format!(r#"{{"t":"challenge","nonce":"{}"}}"#, b64::enc(&[7u8; 16]));
        assert_eq!(parse_challenge(&ok), Some(vec![7u8; 16]));
        let short = format!(r#"{{"t":"challenge","nonce":"{}"}}"#, b64::enc(&[7u8; 15]));
        assert_eq!(parse_challenge(&short), None);
        let long = format!(r#"{{"t":"challenge","nonce":"{}"}}"#, b64::enc(&[7u8; 65]));
        assert_eq!(parse_challenge(&long), None);
    }
}
