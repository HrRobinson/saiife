//! The Workspace link's state in the daemon (plan 29): the machine key, the
//! paired devices, the open pairing offers and the frame verifier.
//!
//! Files, under `<state_dir>/state/workspace/` (mode 0600 in a 0700 dir):
//! - `machine.p256`: the machine's P-256 key, PKCS#8. Created once with
//!   `O_EXCL`; an existing file is never overwritten, not even when it does
//!   not parse.
//! - `devices.json`: the paired devices, replaced atomically.
//! - `activity-owner.json`: the local user whose hub link owns the
//!   machine's activity ([`ActivityOwner`]), replaced atomically; removed
//!   by a confirmed hub release.
//!
//! A file that cannot be used leaves the Workspace *locked*: no device is
//! trusted, pairing is refused and nothing is written, so the file the owner
//! may want to repair is kept as it is.

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use ring::rand::SystemRandom;
use saiife_touch::Credential;
use saiife_wire::device::{Device, DeviceList, DeviceState};
use saiife_wire::frame::{SignedFrame, FRAME_VERSION};
use saiife_wire::pair::{Offers, PairOffer, PairRequest, PairStatus};
use saiife_wire::sig::MachineKey;
use saiife_wire::verify::{new_epoch, Verified, Verifier};
use saiife_wire::{b64, WireError};

pub const KEY_FILE: &str = "machine.p256";
pub const DEVICES_FILE: &str = "devices.json";
pub const ACTIVITY_OWNER_FILE: &str = "activity-owner.json";
/// Far more than a person's devices; a larger file is not ours.
const MAX_FILE_BYTES: u64 = 1024 * 1024;

/// `<state_dir>/state/workspace`.
pub fn dir_in(state_dir: &Path) -> PathBuf {
    state_dir.join("state").join("workspace")
}

/// Seconds since the epoch (the daemon's clock, including a debug build's
/// `SAIIFE_DAEMON_NOW`).
pub fn now_secs() -> u64 {
    crate::import_backup::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// What the machine key is asked to sign.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignPurpose {
    /// The machine's seal handshake (`saiife_wire::seal::MACHINE_HELLO_DOMAIN`,
    /// over `saiife_wire::seal::machine_hello_msg`).
    Seal,
    /// The hub hello (`saiife_wire::seal::HUB_HELLO_DOMAIN`, over
    /// `saiife_wire::seal::hub_hello_msg`).
    HubHello,
    /// A hub claim statement (`saiife_wire::seal::HUB_CLAIM_DOMAIN`, over
    /// `saiife_wire::seal::hub_claim_msg`).
    HubClaim,
    /// A hub release statement (`saiife_wire::seal::HUB_RELEASE_DOMAIN`,
    /// over `saiife_wire::seal::hub_release_msg`).
    HubRelease,
    /// An activity batch (`saiife_wire::events::EVENTS_DOMAIN_V2`, over
    /// `saiife_wire::events::events_msg_v2`); only `workspace.hub.outbox`
    /// signs one.
    HubEvents,
    /// An account-rules ack (`saiife_wire::rules::RULES_ACK_DOMAIN`, over
    /// `saiife_wire::rules::rules_ack_msg`); only `workspace.hub.outbox`
    /// signs one.
    RulesAck,
}

/// How long a confirmed hub pairing's claim waits for the hub link.
pub const HUB_CLAIM_TTL_SECS: u64 = 600;
/// How long a requested hub release waits for the hub link to confirm it.
pub const HUB_RELEASE_TTL_SECS: u64 = 600;

/// A hub pairing the owner accepted: the link sends the hub a machine-signed
/// claim for it (`workspace.hub.outbox`). The hub claims the machine only
/// on such a statement, never on a `p:` seal hello (security review
/// 2026-12-01, M1): so only a device that proved the offer's secret, and
/// that the owner then confirmed, makes the claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HubClaim {
    /// The hub's id of the pairing session the device's proof came over;
    /// the hub knows which account opened it.
    pub pair_session: String,
    pub pair_id: String,
    /// The device the owner confirmed.
    pub device_id: String,
    /// Who began the offer (the link that sends it must run as this user).
    pub owner_user: String,
    /// Dropped from then on.
    pub until: u64,
    /// The accepter when it began the offer itself: the claim is then that
    /// user's attempt to own the activity. `None` for an accept by anybody
    /// else, which never makes an owner.
    pub accepter: Option<Principal>,
    /// The peer whose outbox answer had this claim, on this daemon run; only
    /// that peer's link may report the hub's answer.
    pub served: Option<Principal>,
    /// The owner it confirmed could not be saved; logged and recorded once.
    pub save_failed: bool,
}

/// A peer as `(uid, sid)`; the SID on Windows only.
pub type Principal = (u32, Option<String>);

impl HubClaim {
    /// Whether this is the attempt of `(uid, sid)`, known as `user`.
    fn is_attempt_of(&self, uid: u32, sid: Option<&str>, user: &str) -> bool {
        self.owner_user == user
            && self
                .accepter
                .as_ref()
                .is_some_and(|(u, s)| crate::ops::same_principal(*u, s.as_deref(), uid, sid))
    }
}

/// The local user whose hub link owns the machine's activity: the uid that
/// accepted a hub pairing it began itself, once the hub confirmed the claim
/// ([`Workspace::note_hub_claim`]). Only that uid (and, on Windows, that
/// SID) reads or acks the activity batches. Only a confirmed hub release
/// clears it.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActivityOwner {
    /// Always [`ACTIVITY_OWNER_VERSION`].
    pub v: u32,
    /// The offer's owner (the device's `owner_user`).
    pub user: String,
    pub uid: u32,
    /// Windows: the accepting token's user SID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
    /// When the hub confirmed the claim (seconds since the epoch).
    pub since: u64,
    /// The hub's id of the claim. Never shown, logged or recorded.
    #[serde(default)]
    pub claim: String,
}

/// The version of `activity-owner.json`. Version 1 was written before the
/// hub confirmed the claim, so it names no owner.
pub const ACTIVITY_OWNER_VERSION: u32 = 2;

/// Without the claim id.
impl std::fmt::Debug for ActivityOwner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActivityOwner")
            .field("v", &self.v)
            .field("user", &self.user)
            .field("uid", &self.uid)
            .field("sid", &self.sid)
            .field("since", &self.since)
            .finish_non_exhaustive()
    }
}

impl ActivityOwner {
    /// The same principal as [`crate::ops::same_principal`]: by SID when
    /// both sides have one (on Windows the uid is only a label that changes
    /// with elevation), by uid when neither has, and never when only one
    /// side has a SID.
    pub fn is(&self, uid: u32, sid: Option<&str>) -> bool {
        crate::ops::same_principal(self.uid, self.sid.as_deref(), uid, sid)
    }
}

/// What an accepted pairing did about the hub claim
/// ([`Workspace::confirm_pair_with`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimOutcome {
    /// Not a hub pairing: no claim.
    NotHub,
    /// The claim is queued; the accepter becomes the activity owner when
    /// the hub confirms it.
    Pending,
    /// The claim is queued for an accept by somebody else than the user who
    /// began the offer: it never makes an activity owner.
    Queued,
    /// Another local user owns the machine's hub claim: no claim is sent.
    /// The device is paired locally only.
    RefusedOtherOwner,
    /// Another local user's claim waits for the hub's answer: no claim is
    /// sent. The device is paired locally only.
    RefusedOtherAttempt,
    /// Somebody else accepted a further pairing of the user who already owns
    /// the machine's hub claim: no claim is sent, and none is needed.
    OwnerHasClaim,
    /// The same while that user's own claim still waits for the hub's
    /// answer: no second one is sent.
    OwnerWaits,
    /// A hub release waits (or came after the device's request): no claim is
    /// sent. The device is paired locally only.
    ReleaseWaiting,
}

/// The hub's answer to a claim, as the link reports it. No `Debug`: it
/// holds the claim id.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ClaimAnswer<'a> {
    /// Confirmed, with the claim id.
    Ok(&'a str),
    Refused,
}

/// What a reported claim answer did ([`Workspace::note_hub_claim`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimNoted {
    /// No live claim of this peer fits the answer: nothing changed.
    Unknown,
    /// The peer became the activity owner.
    Confirmed,
    /// The peer already owns the activity under this claim.
    Unchanged,
    /// The peer owns the activity under a new claim.
    Replaced,
    /// The hub has the claim, but it makes no activity owner.
    ClaimedOnly,
    /// The claim is over; an activity owner stays as it was.
    Refused,
    /// The owner could not be saved: there is none, and the claim stays for
    /// the next resend.
    NotSaved,
    /// The same again for the same attempt: already said.
    StillNotSaved,
}

/// Where the machine's activity ownership stands
/// ([`Workspace::activity_status`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActivityStatus {
    /// No owner and no attempt.
    None,
    /// A user's claim waits for the hub's answer.
    Waiting,
    /// Confirmed by the hub.
    On(ActivityOwner),
    /// The hub refused an attempt of this daemon run or did not answer it
    /// in time, and there is no owner.
    NotConfirmed,
    /// The hub confirmed a claim, but the owner could not be saved
    /// ([`ClaimNoted::NotSaved`]), and there is no owner.
    NotSaved,
}

/// A release of the hub claim waiting for the hub link.
#[derive(Debug, Clone)]
struct HubRelease {
    /// Dropped from then on.
    until: u64,
    /// The admin who asked for it: only that uid's link gets it and may
    /// report its confirmation.
    requester: u32,
    /// Fresh per release; the confirmation must carry it.
    id: String,
}

impl SignPurpose {
    fn domain(self) -> &'static [u8] {
        match self {
            SignPurpose::Seal => saiife_wire::seal::MACHINE_HELLO_DOMAIN,
            SignPurpose::HubHello => saiife_wire::seal::HUB_HELLO_DOMAIN,
            SignPurpose::HubClaim => saiife_wire::seal::HUB_CLAIM_DOMAIN,
            SignPurpose::HubRelease => saiife_wire::seal::HUB_RELEASE_DOMAIN,
            SignPurpose::HubEvents => saiife_wire::events::EVENTS_DOMAIN_V2,
            SignPurpose::RulesAck => saiife_wire::rules::RULES_ACK_DOMAIN,
        }
    }
}

struct Inner {
    devices: DeviceList,
    offers: Offers,
    verifier: Verifier,
    /// A revocation is in effect in memory but `devices.json` does not have
    /// it yet; the next successful save (any write, or a retried revoke)
    /// clears it.
    dirty: bool,
    /// Who began each open offer: `pair_id -> (owner_user, expires_at)`.
    owners: std::collections::HashMap<String, (String, u64)>,
    /// A verified passkey held with its offer until the owner decides
    /// (`pair_id -> credential`); never stored before an accept.
    passkeys: std::collections::HashMap<String, Credential>,
    /// The hub pairing session a device's request came over (`pair_id ->
    /// session`), held with the offer until the owner decides; only a
    /// request whose proof verified is held. `None`: a hub release dropped
    /// the session, so the pairing claims nothing.
    hub_sessions: std::collections::HashMap<String, Option<String>>,
    /// Accepted hub pairings whose claim the link sends; read only after
    /// [`Inner::expire`].
    hub_claims: Vec<HubClaim>,
    /// An attempt was refused or lapsed since the last new attempt or
    /// release request.
    attempt_failed: bool,
    /// The last owner the hub confirmed could not be saved. Until an owner is
    /// saved, a new attempt or a release request.
    owner_not_saved: bool,
    /// A release of the hub claim, waiting for the hub link.
    hub_release: Option<HubRelease>,
    /// Releases the hub confirmed, since this opened.
    hub_releases: u64,
    /// The local user whose hub link owns the activity (`activity-owner.json`).
    activity_owner: Option<ActivityOwner>,
}

impl Inner {
    /// Drops the lapsed claims and a lapsed release, and notes a lapsed
    /// attempt.
    fn expire(&mut self, now: u64) {
        let failed = &mut self.attempt_failed;
        self.hub_claims.retain(|c| {
            let live = now < c.until;
            *failed |= !live && c.accepter.is_some();
            live
        });
        if self.hub_release.as_ref().is_some_and(|r| now >= r.until) {
            self.hub_release = None;
        }
    }
}

pub struct Workspace {
    machine: MachineKey,
    rng: SystemRandom,
    inner: Mutex<Inner>,
    /// Where the state lives; `None` for [`Workspace::memory`].
    dir: Option<PathBuf>,
    /// Why this Workspace trusts no device and writes nothing.
    locked: Option<String>,
    /// Frames refused before their signature verified (never recorded;
    /// `status` shows the count as `workspace.refused_unsigned`).
    unsigned: AtomicU64,
    /// Workspace events a hub wake-up is for, since this opened (see
    /// [`Workspace::note_wake`]).
    wakes: AtomicU64,
    /// Tests: replaces [`now_secs`] for this Workspace.
    clock: Option<Clock>,
}

/// A replacement clock, seconds since the epoch.
pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

impl Workspace {
    /// Loads or creates the machine key and loads `devices.json`. A file that
    /// cannot be used is kept untouched and returned as the warning; the
    /// Workspace then trusts no device, refuses pairing and writes nothing
    /// (a bad key file is served by an ephemeral in-memory key, so no frame
    /// verifies against it).
    pub fn open(dir: PathBuf) -> (Workspace, Option<String>) {
        let rng = SystemRandom::new();
        let mut locked = None;
        let machine = match load_or_create_key(&dir, &rng) {
            Ok(k) => k,
            Err(why) => {
                locked = Some(why);
                MachineKey::generate(&rng)
                    .expect("system random source failed while generating a key")
                    .0
            }
        };
        let mut devices = DeviceList::default();
        if locked.is_none() {
            match load_devices(&dir.join(DEVICES_FILE)) {
                Ok(d) => devices = d,
                Err(why) => locked = Some(why),
            }
        }
        let owner = load_activity_owner(&dir.join(ACTIVITY_OWNER_FILE));
        let ws = Workspace::build(machine, rng, devices, Some(dir), locked.clone());
        ws.inner().activity_owner = owner;
        (ws, locked)
    }

    /// No files: a fresh key and no devices. For tests.
    pub fn memory() -> Workspace {
        let rng = SystemRandom::new();
        let machine = MachineKey::generate(&rng)
            .expect("system random source failed while generating a key")
            .0;
        Workspace::build(machine, rng, DeviceList::default(), None, None)
    }

    fn build(
        machine: MachineKey,
        rng: SystemRandom,
        devices: DeviceList,
        dir: Option<PathBuf>,
        locked: Option<String>,
    ) -> Workspace {
        let verifier = Verifier::new(machine.machine_id(), new_epoch(&rng));
        Workspace {
            machine,
            rng,
            inner: Mutex::new(Inner {
                devices,
                offers: Offers::new(),
                verifier,
                dirty: false,
                owners: Default::default(),
                passkeys: Default::default(),
                hub_sessions: Default::default(),
                hub_claims: Vec::new(),
                attempt_failed: false,
                owner_not_saved: false,
                hub_release: None,
                hub_releases: 0,
                activity_owner: None,
            }),
            dir,
            locked,
            unsigned: AtomicU64::new(0),
            wakes: AtomicU64::new(0),
            clock: None,
        }
    }

    /// This Workspace reads the time from `clock` (tests).
    pub fn with_clock(mut self, clock: Clock) -> Workspace {
        self.clock = Some(clock);
        self
    }

    /// The time the Workspace ops use: [`now_secs`], or the test clock.
    pub fn now(&self) -> u64 {
        match &self.clock {
            Some(c) => c(),
            None => now_secs(),
        }
    }

    /// Counts a frame refused before its signature verified.
    pub fn note_unsigned(&self) {
        self.unsigned.fetch_add(1, Ordering::Relaxed);
    }

    /// Frames refused before their signature verified, since this opened.
    pub fn refused_unsigned(&self) -> u64 {
        self.unsigned.load(Ordering::Relaxed)
    }

    /// Counts an event the owner may want a phone wake-up for (a land
    /// waiting in the inbox, a new approval request). Only the count leaves
    /// the daemon (`workspace.wake`); nothing about the event does.
    pub fn note_wake(&self) {
        self.wakes.fetch_add(1, Ordering::Relaxed);
    }

    /// The events [`Workspace::note_wake`] counted, since this opened.
    pub fn wakes(&self) -> u64 {
        self.wakes.load(Ordering::Relaxed)
    }

    fn inner(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn machine_id(&self) -> String {
        self.machine.machine_id()
    }

    /// `{machine_id, machine_pub, epoch, frame_version}` (the key as b64u).
    pub fn hello(&self) -> serde_json::Value {
        serde_json::json!({
            "machine_id": self.machine.machine_id(),
            "machine_pub": b64::enc(&self.machine.public_raw()),
            "epoch": self.inner().verifier.epoch,
            "frame_version": FRAME_VERSION,
        })
    }

    pub fn device(&self, id: &str) -> Option<Device> {
        self.inner().devices.get(id).cloned()
    }

    pub fn devices(&self) -> Vec<Device> {
        let mut v = self.inner().devices.devices.clone();
        v.sort_by(|a, b| a.id.cmp(&b.id));
        v
    }

    fn unlocked(&self) -> Result<(), WireError> {
        match &self.locked {
            Some(why) => Err(WireError::Store(format!("the Workspace is locked: {why}"))),
            None => Ok(()),
        }
    }

    /// Opens a pairing offer owned by `owner_user` (the peer that asked for
    /// it; the link never names an owner).
    pub fn begin_pair(
        &self,
        owner_user: &str,
        label: Option<String>,
        now: u64,
    ) -> Result<PairOffer, WireError> {
        self.unlocked()?;
        let mut g = self.inner();
        let offer = g
            .offers
            .open(&self.machine, owner_user, label, &self.rng, now)?;
        g.owners.retain(|_, (_, exp)| now < *exp);
        let Inner {
            owners,
            passkeys,
            hub_sessions,
            ..
        } = &mut *g;
        passkeys.retain(|k, _| owners.contains_key(k));
        hub_sessions.retain(|k, _| owners.contains_key(k));
        g.owners.insert(
            offer.pair_id.clone(),
            (owner_user.to_string(), offer.expires_at),
        );
        Ok(offer)
    }

    /// Who began the offer `pair_id`, while it is open.
    pub fn offer_owner(&self, pair_id: &str, now: u64) -> Option<String> {
        self.inner()
            .owners
            .get(pair_id)
            .filter(|(_, exp)| now < *exp)
            .map(|(o, _)| o.clone())
    }

    /// A device answers an offer. The device is Pending (not in the list)
    /// until [`Workspace::confirm_pair`] accepts it; the short code is shown
    /// on both screens.
    pub fn finish_pair(&self, req: &PairRequest, now: u64) -> Result<(Device, String), WireError> {
        self.finish_pair_with(req, None, now)
    }

    /// As [`Workspace::finish_pair`], plus a verified passkey held with the
    /// offer until [`Workspace::confirm_pair_with`]. A refused request (bad
    /// proof, expired offer) holds nothing.
    pub fn finish_pair_with(
        &self,
        req: &PairRequest,
        passkey: Option<Credential>,
        now: u64,
    ) -> Result<(Device, String), WireError> {
        self.finish_pair_via(req, passkey, None, now)
    }

    /// As [`Workspace::finish_pair_with`], for a request that came over the
    /// hub pairing session `hub_session`: once the owner accepts it, the
    /// link sends the hub a claim for that session ([`HubClaim`]). A refused
    /// request holds nothing, its session included.
    pub fn finish_pair_via(
        &self,
        req: &PairRequest,
        passkey: Option<Credential>,
        hub_session: Option<&str>,
        now: u64,
    ) -> Result<(Device, String), WireError> {
        self.unlocked()?;
        let mut g = self.inner();
        let Inner {
            devices, offers, ..
        } = &mut *g;
        // A revoked key never comes back (the tombstone must stay): the
        // browser makes a new key. `Offers::request` only knows Active and
        // Pending.
        let key = b64::dec_n::<65>(&req.device_pub)?;
        if devices
            .get(&saiife_wire::sig::device_id_of(&key))
            .is_some_and(|d| d.state == DeviceState::Revoked)
        {
            return Err(WireError::Malformed(
                "this device key was revoked; make a new key".into(),
            ));
        }
        // What the machine attested about a phone's touch key, for the
        // status the owner is asked with: the same verdict that later
        // decides whether the key approves a command.
        let attest = passkey
            .as_ref()
            .filter(|c| c.rp_id == saiife_touch::APP_RP_ID)
            .map(|c| {
                c.app_attest
                    .unwrap_or(saiife_touch::AppKeyAttestation::NONE)
            });
        let device = offers.request_attested(req, devices, attest, now)?;
        match offers.status(&req.pair_id, now) {
            PairStatus::Requested { short_code, .. } => {
                if let Some(c) = passkey {
                    g.passkeys.insert(req.pair_id.clone(), c);
                }
                if let Some(s) = hub_session {
                    g.hub_sessions
                        .insert(req.pair_id.clone(), Some(s.to_string()));
                }
                Ok((device, short_code))
            }
            _ => Err(WireError::PairExpired),
        }
    }

    pub fn pair_status(&self, pair_id: &str, now: u64) -> PairStatus {
        self.inner().offers.status(pair_id, now)
    }

    /// Records why the phone that answered `pair_id` has a touch key the
    /// machine could not attest; `workspace.pair.status` then says it.
    pub fn note_pair_attest(&self, pair_id: &str, why: &str, now: u64) {
        self.inner().offers.note_attest(pair_id, why, now);
    }

    /// The owner's decision on a requested device. Accept: the device becomes
    /// Active and `devices.json` is saved (on a failed save the list does not
    /// change and the offer is spent). Reject: the offer is dropped. `Ok(None)` when
    /// there is no requested device under `pair_id` or it was rejected.
    pub fn confirm_pair(
        &self,
        pair_id: &str,
        accept: bool,
        now: u64,
    ) -> io::Result<Option<Device>> {
        Ok(self
            .confirm_pair_with(pair_id, accept, now, &|_| Ok(()), None)?
            .map(|(d, _)| d))
    }

    /// [`Workspace::confirm_pair`] with the passkey held for the offer. On an
    /// accept `add` stores it first; the device then lists its id in
    /// `touch_credentials`. When `add` fails the device is paired without a
    /// passkey. When the device save fails the list is unchanged and the
    /// error is returned: the caller removes a credential `add` stored. A
    /// reject (or a lapsed offer) drops the held passkey and stores nothing.
    ///
    /// `accepter` is the accepting peer's `(uid, sid)`, given only when it
    /// is the user who began the offer. This never sets the activity owner:
    /// only the hub's answer does ([`Workspace::note_hub_claim`]). On an
    /// accepted hub pairing, the first that fits:
    /// - a hub release waits, or dropped this pairing's session: no claim
    ///   ([`ClaimOutcome::ReleaseWaiting`]);
    /// - an activity owner or a live attempt that is not the `accepter`'s
    ///   (or no `accepter`): no claim ([`ClaimOutcome::RefusedOtherOwner`],
    ///   [`ClaimOutcome::RefusedOtherAttempt`]; for somebody else's accept
    ///   of a further offer of that very user
    ///   [`ClaimOutcome::OwnerHasClaim`], [`ClaimOutcome::OwnerWaits`]);
    /// - an `accepter`: the claim is queued as that user's attempt
    ///   ([`ClaimOutcome::Pending`]), and claims queued for accepts by
    ///   others are dropped;
    /// - no `accepter`: the claim is queued ([`ClaimOutcome::Queued`]).
    ///
    /// Without a claim the device is paired locally all the same.
    pub fn confirm_pair_with(
        &self,
        pair_id: &str,
        accept: bool,
        now: u64,
        add: &dyn Fn(&Credential) -> Result<(), String>,
        accepter: Option<(u32, Option<String>)>,
    ) -> io::Result<Option<(Device, ClaimOutcome)>> {
        let mut g = self.inner();
        // Whatever the decision, the offer's hub session is spent here.
        let hub_session = g.hub_sessions.remove(pair_id);
        if !matches!(g.offers.status(pair_id, now), PairStatus::Requested { .. }) {
            g.passkeys.remove(pair_id);
            return Ok(None);
        }
        if !accept {
            let _ = g.offers.take(pair_id, now);
            g.passkeys.remove(pair_id);
            return Ok(None);
        }
        self.unlocked().map_err(io::Error::other)?;
        let held = g.passkeys.remove(pair_id);
        let Some(mut device) = g.offers.take(pair_id, now) else {
            return Ok(None);
        };
        device.state = DeviceState::Active;
        if let Some(c) = held {
            if add(&c).is_ok() {
                device.touch_credentials = vec![b64::enc(&c.id)];
                // M3: the label of an app touch key, as attested at pairing.
                if c.rp_id == saiife_touch::APP_RP_ID {
                    let a = c
                        .app_attest
                        .unwrap_or(saiife_touch::AppKeyAttestation::NONE);
                    device.touch_key = Some(a.label().into());
                }
            }
        }
        let mut next = g.devices.clone();
        next.upsert(device.clone());
        // A failed save leaves the list as it was; the offer is spent, so
        // the device pairs again.
        // `next` carries any unsaved revocation too, so this save persists it.
        self.save(&next)?;
        g.devices = next;
        g.dirty = false;
        let Some(pair_session) = hub_session else {
            return Ok(Some((device, ClaimOutcome::NotHub)));
        };
        g.expire(now);
        let Some(pair_session) = pair_session.filter(|_| g.hub_release.is_none()) else {
            return Ok(Some((device, ClaimOutcome::ReleaseWaiting)));
        };
        let user = device.owner_user.as_str();
        let others_owner = g.activity_owner.as_ref().is_some_and(|o| {
            !accepter
                .as_ref()
                .is_some_and(|(uid, sid)| o.user == user && o.is(*uid, sid.as_deref()))
        });
        let others_attempt = g.hub_claims.iter().any(|c| {
            c.accepter.is_some()
                && !accepter
                    .as_ref()
                    .is_some_and(|(uid, sid)| c.is_attempt_of(*uid, sid.as_deref(), user))
        });
        // No claim either way: this only tells whose pairing it is. An
        // accepter that is not the owner stays another principal, whatever
        // the name.
        if others_owner {
            let same =
                accepter.is_none() && g.activity_owner.as_ref().is_some_and(|o| o.user == user);
            let outcome = if same {
                ClaimOutcome::OwnerHasClaim
            } else {
                ClaimOutcome::RefusedOtherOwner
            };
            return Ok(Some((device, outcome)));
        }
        if others_attempt {
            let mut attempts = g.hub_claims.iter().filter(|c| c.accepter.is_some());
            let outcome = if accepter.is_none() && attempts.all(|c| c.owner_user == user) {
                ClaimOutcome::OwnerWaits
            } else {
                ClaimOutcome::RefusedOtherAttempt
            };
            return Ok(Some((device, outcome)));
        }
        let outcome = if accepter.is_some() {
            g.hub_claims.retain(|c| c.accepter.is_some());
            g.attempt_failed = false;
            g.owner_not_saved = false;
            ClaimOutcome::Pending
        } else {
            ClaimOutcome::Queued
        };
        g.hub_claims.push(HubClaim {
            pair_session,
            pair_id: pair_id.to_string(),
            device_id: device.id.clone(),
            owner_user: device.owner_user.clone(),
            until: now + HUB_CLAIM_TTL_SECS,
            accepter,
            served: None,
            save_failed: false,
        });
        Ok(Some((device, outcome)))
    }

    /// The local user whose hub link owns the machine's activity, if any.
    pub fn activity_owner(&self) -> Option<ActivityOwner> {
        self.inner().activity_owner.clone()
    }

    /// The accepted hub pairings whose claims wait for the hub's answer
    /// (lapsed ones are dropped first), of every user. Listing them hands
    /// nothing out: [`Workspace::hand_out_claim`] does.
    pub fn hub_claims(&self, now: u64) -> Vec<HubClaim> {
        let mut g = self.inner();
        g.expire(now);
        // While an activity owner exists, no other user's claim is ever
        // sent (fail closed: none should be queued).
        let Inner {
            hub_claims,
            activity_owner,
            ..
        } = &mut *g;
        if let Some(o) = activity_owner {
            hub_claims.retain(|c| c.owner_user == o.user);
        }
        hub_claims.clone()
    }

    /// Whether the claim `c` may go into the outbox answer of `(uid, sid)`.
    /// If so, the answer to it counts from then on, from that peer only. No
    /// for a claim that is gone (answered, lapsed, released), for an attempt
    /// of another user and for a claim another peer already got.
    pub fn hand_out_claim(&self, c: &HubClaim, uid: u32, sid: Option<&str>, now: u64) -> bool {
        let mut g = self.inner();
        g.expire(now);
        if g.hub_release.is_some() {
            return false;
        }
        let Some(e) = g.hub_claims.iter_mut().find(|e| {
            e.pair_session == c.pair_session && e.pair_id == c.pair_id && e.device_id == c.device_id
        }) else {
            return false;
        };
        let is_peer = |p: &Option<Principal>| {
            p.as_ref()
                .is_none_or(|(u, s)| crate::ops::same_principal(*u, s.as_deref(), uid, sid))
        };
        if !is_peer(&e.accepter) || !is_peer(&e.served) {
            return false;
        }
        e.served = Some((uid, sid.map(str::to_string)));
        true
    }

    /// The link of `(uid, sid)` reports the hub's answer to the claim for
    /// the pairing session `session`, the offer `pair_id` and the device
    /// `device_id`. It counts once, for that claim only, while it is live
    /// and only from the peer it was handed to
    /// ([`Workspace::hand_out_claim`]); anything else changes nothing.
    ///
    /// A `claim_ok` for an attempt is the only thing that makes an activity
    /// owner. The owner is saved first: when that fails there is no owner,
    /// not even the one of the claim before (the hub said it is over), and
    /// the attempt stays for the next resend.
    #[allow(clippy::too_many_arguments)]
    pub fn note_hub_claim(
        &self,
        uid: u32,
        sid: Option<&str>,
        session: &str,
        pair_id: &str,
        device_id: &str,
        answer: ClaimAnswer<'_>,
        now: u64,
    ) -> ClaimNoted {
        let is_peer = |p: &Option<Principal>| {
            p.as_ref()
                .is_some_and(|(u, s)| crate::ops::same_principal(*u, s.as_deref(), uid, sid))
        };
        let mut g = self.inner();
        g.expire(now);
        if g.hub_release.is_some() {
            return ClaimNoted::Unknown;
        }
        let Some(at) = g.hub_claims.iter().position(|c| {
            c.pair_session == session
                && c.pair_id == pair_id
                && c.device_id == device_id
                && is_peer(&c.served)
                && (c.accepter.is_none() || is_peer(&c.accepter))
        }) else {
            return ClaimNoted::Unknown;
        };
        let attempt = g.hub_claims[at].accepter.is_some();
        let claim = match answer {
            ClaimAnswer::Refused => {
                g.hub_claims.remove(at);
                g.attempt_failed |= attempt;
                // With no attempt left the refusal of one is what stands.
                if attempt && g.hub_claims.iter().all(|c| c.accepter.is_none()) {
                    g.owner_not_saved = false;
                }
                return ClaimNoted::Refused;
            }
            ClaimAnswer::Ok(c) if saiife_wire::events::is_claim_id(c) => c,
            ClaimAnswer::Ok(_) => return ClaimNoted::Unknown,
        };
        if !attempt {
            g.hub_claims.remove(at);
            return ClaimNoted::ClaimedOnly;
        }
        let user = g.hub_claims[at].owner_user.clone();
        let noted = match &g.activity_owner {
            None => ClaimNoted::Confirmed,
            // No attempt is queued beside another user's ownership.
            Some(o) if o.user != user || !o.is(uid, sid) => return ClaimNoted::Unknown,
            Some(o) if o.claim == claim => {
                g.hub_claims.remove(at);
                return ClaimNoted::Unchanged;
            }
            Some(_) => ClaimNoted::Replaced,
        };
        let owner = ActivityOwner {
            v: ACTIVITY_OWNER_VERSION,
            user,
            uid,
            sid: sid.map(str::to_string),
            since: now,
            claim: claim.to_string(),
        };
        if let Err(e) = self.save_activity_owner(&owner) {
            g.activity_owner = None;
            g.owner_not_saved = true;
            let voided = self.void_activity_owner();
            // The hub repeats its answer every minute: said once for each
            // attempt.
            if std::mem::replace(&mut g.hub_claims[at].save_failed, true) {
                return ClaimNoted::StillNotSaved;
            }
            eprintln!(
                "saiifed: warning: the activity owner was not saved ({e}); no activity is \
                 sent until the hub confirms the claim again"
            );
            // Neither the owner before nor a half-done save may come back
            // with a restart.
            if let Err(e) = voided {
                eprintln!(
                    "saiifed: warning: {ACTIVITY_OWNER_FILE} could not be removed or emptied \
                     ({e}); a daemon restart may bring back the owner it names"
                );
            }
            return ClaimNoted::NotSaved;
        }
        g.activity_owner = Some(owner);
        g.owner_not_saved = false;
        g.hub_claims.remove(at);
        noted
    }

    /// Where the activity ownership stands now. Notices a lapsed attempt
    /// itself.
    pub fn activity_status(&self, now: u64) -> ActivityStatus {
        let mut g = self.inner();
        g.expire(now);
        match &g.activity_owner {
            Some(o) => ActivityStatus::On(o.clone()),
            None if g.owner_not_saved => ActivityStatus::NotSaved,
            None if g.hub_claims.iter().any(|c| c.accepter.is_some()) => ActivityStatus::Waiting,
            None if g.attempt_failed => ActivityStatus::NotConfirmed,
            None => ActivityStatus::None,
        }
    }

    /// The owner gives up the machine's hub claim: claims not answered yet
    /// and the sessions of hub pairings not decided yet are dropped (they
    /// would claim again; a late answer counts for nothing), and the link of
    /// `requester` (the admin's uid) sends the hub a release until the hub
    /// confirms it or [`HUB_RELEASE_TTL_SECS`] pass. Each release gets a
    /// fresh random id that its confirmation must carry.
    /// Returns [`Workspace::hub_releases`] as it was, so the caller can wait
    /// for it to grow.
    pub fn request_hub_release(&self, now: u64, requester: u32) -> u64 {
        let mut id = [0u8; 16];
        // SystemRandom only fails when the OS has no randomness at all.
        ring::rand::SecureRandom::fill(&self.rng, &mut id).expect("system randomness");
        let mut g = self.inner();
        g.hub_claims.clear();
        g.attempt_failed = false;
        g.owner_not_saved = false;
        for s in g.hub_sessions.values_mut() {
            *s = None;
        }
        g.hub_release = Some(HubRelease {
            until: now + HUB_RELEASE_TTL_SECS,
            requester,
            id: b64::enc(&id),
        });
        g.hub_releases
    }

    /// Whether a release waits for the hub link.
    pub fn hub_release_pending(&self, now: u64) -> bool {
        let mut g = self.inner();
        g.expire(now);
        g.hub_release.is_some()
    }

    /// The id of the release waiting for the link running as `uid`: only
    /// the link of the admin who asked for it gets it to send.
    pub fn hub_release_for(&self, uid: u32, now: u64) -> Option<String> {
        if !self.hub_release_pending(now) {
            return None;
        }
        let g = self.inner();
        g.hub_release
            .as_ref()
            .filter(|r| r.requester == uid)
            .map(|r| r.id.clone())
    }

    /// The hub confirmed a release (the link's `workspace.hub.released`).
    /// Counts only from the requesting admin's uid and with the id of the
    /// waiting release, so another local user cannot cancel a waiting
    /// release or fake its confirmation, and a stale one does not count.
    ///
    /// A confirmed release also ends the activity owner: its file is
    /// removed (or emptied, when it cannot be removed), then the memory
    /// copy. When both fail the owner stays in memory, and on disk when the
    /// file itself remains, and a warning is logged: a leftover marker only
    /// keeps the old owner, which refuses every other user's hub claim,
    /// never grants anyone activity. The next confirmed release tries again.
    pub fn note_hub_released(&self, uid: u32, id: &str) {
        let mut g = self.inner();
        if g.hub_release
            .as_ref()
            .is_some_and(|r| r.requester == uid && r.id == id)
        {
            g.hub_release = None;
            g.hub_releases += 1;
            match self.void_activity_owner() {
                Ok(()) => g.activity_owner = None,
                Err(e) => eprintln!(
                    "saiifed: warning: the hub claim is released, but {ACTIVITY_OWNER_FILE} \
                     could not be removed or emptied ({e}); its owner stays the \
                     activity owner until a later release removes it"
                ),
            }
        }
    }

    /// Releases the hub confirmed, since this opened.
    pub fn hub_releases(&self) -> u64 {
        self.inner().hub_releases
    }

    /// Marks a device Revoked (the tombstone stays), in memory first and
    /// unconditionally (frames from it are refused at once, even when the
    /// Workspace is locked or the save fails), then saves the whole list.
    ///
    /// Returns `Ok(true)` when it revoked the device or saved a revocation
    /// that an earlier call could not write (a retry), `Ok(false)` when the
    /// device is unknown or already revoked and saved. If the save fails the
    /// error says the revocation is in effect now but not saved, and the
    /// next successful write (or a retry) persists it.
    pub fn revoke(&self, id: &str) -> io::Result<bool> {
        let mut g = self.inner();
        let changed = g.devices.revoke(id);
        let retry = !changed
            && g.dirty
            && g.devices
                .get(id)
                .is_some_and(|d| d.state == DeviceState::Revoked);
        if !changed && !retry {
            return Ok(false);
        }
        g.dirty = true;
        let saved = self
            .unlocked()
            .map_err(|e| io::Error::other(e.to_string()))
            .and_then(|()| self.save(&g.devices));
        match saved {
            Ok(()) => {
                g.dirty = false;
                Ok(true)
            }
            Err(e) => Err(io::Error::other(format!(
                "device {id} is revoked now, but the revocation is NOT saved and will \
                 come back after a daemon restart; run `saiife workspace revoke {id}` \
                 again once the problem is fixed ({e})"
            ))),
        }
    }

    /// Drops every command grant whose approving device is not an active
    /// device in this store (revoked, pending, or not there at all: a store
    /// that could not be read trusts none). At start, so a revoke whose
    /// drop could not be saved still holds. Grants with no device stay. The
    /// approval ids dropped, and whether that was saved.
    pub fn drop_untrusted_grants(
        &self,
        grants: &crate::grants::Grants,
    ) -> (Vec<u64>, io::Result<()>) {
        let g = self.inner();
        grants.drop_devices(&|d| {
            !g.devices
                .get(d)
                .is_some_and(|d| d.state == DeviceState::Active)
        })
    }

    /// Whether `id` is revoked and nothing about it waits to be saved (a
    /// revoke of it changes nothing).
    pub fn revoked_and_saved(&self, id: &str) -> bool {
        let g = self.inner();
        !g.dirty
            && g.devices
                .get(id)
                .is_some_and(|d| d.state == DeviceState::Revoked)
    }

    /// The gate every frame passes (`saiife_wire::verify::Verifier::check`).
    /// A frame that passes has its nonce burned here, before the caller's
    /// `wrong_owner` / `wrong_device` checks: a frame refused by those is
    /// spent and cannot be replayed (intended).
    pub fn check(&self, sf: &SignedFrame, now: u64) -> Result<Verified, WireError> {
        let mut g = self.inner();
        let Inner {
            devices, verifier, ..
        } = &mut *g;
        verifier.check(sf, &|id| devices.get(id).cloned(), now)
    }

    /// Whether a bad file keeps this Workspace from trusting anything. A
    /// locked Workspace has only a throwaway key: it refuses to sign.
    pub fn locked(&self) -> bool {
        self.locked.is_some()
    }

    /// The raw signing primitive: `domain(purpose) || data` signed with the
    /// machine key. What may be signed is the caller's rule. Refused with
    /// `WireError::Store` ("the Workspace is locked") while [`locked`]
    /// (`Workspace::locked`).
    pub fn sign(&self, purpose: SignPurpose, data: &[u8]) -> Result<[u8; 64], WireError> {
        self.unlocked()?;
        Ok(self.machine.sign(purpose.domain(), data, &self.rng))
    }

    fn save(&self, list: &DeviceList) -> io::Result<()> {
        match &self.dir {
            Some(dir) => write_atomic(dir, DEVICES_FILE, &list.to_bytes()),
            None => Ok(()),
        }
    }

    fn save_activity_owner(&self, owner: &ActivityOwner) -> io::Result<()> {
        let Some(dir) = &self.dir else {
            return Ok(());
        };
        let bytes = serde_json::to_vec(owner).map_err(io::Error::other)?;
        write_atomic(dir, ACTIVITY_OWNER_FILE, &bytes)
    }

    fn remove_activity_owner(&self) -> io::Result<()> {
        let Some(dir) = &self.dir else {
            return Ok(());
        };
        match std::fs::remove_file(dir.join(ACTIVITY_OWNER_FILE)) {
            Ok(()) => crate::fsx::sync_dir(dir),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// [`Self::remove_activity_owner`]; a file that cannot be removed is
    /// emptied, which names no owner either.
    fn void_activity_owner(&self) -> io::Result<()> {
        let Err(e) = self.remove_activity_owner() else {
            return Ok(());
        };
        let Some(dir) = &self.dir else {
            return Err(e);
        };
        let path = dir.join(ACTIVITY_OWNER_FILE);
        if !std::fs::symlink_metadata(&path).is_ok_and(|md| md.file_type().is_file()) {
            return Err(e);
        }
        let mut o = std::fs::OpenOptions::new();
        o.write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32);
        }
        let f = o.open(&path)?;
        f.set_len(0)?;
        f.sync_all()
    }
}

/// `activity-owner.json`: missing is no owner; a file that is not a
/// regular file, cannot be read, does not parse, has another version or no
/// valid claim id is no owner too, with one warning (fail closed: no
/// activity is sent). It is left for the next write. The warning quotes
/// nothing from the file: it may hold a claim id.
fn load_activity_owner(path: &Path) -> Option<ActivityOwner> {
    let warn = |why: &str| {
        eprintln!(
            "saiifed: warning: {ACTIVITY_OWNER_FILE} is not usable ({why}); no activity \
             is sent until a user pairs over the hub again"
        );
        None
    };
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return None,
        Err(e) => return warn(&e.to_string()),
        Ok(md) if !md.file_type().is_file() => return warn("not a regular file"),
        Ok(_) => {}
    }
    let bytes = match read_capped(path) {
        Ok(b) => b,
        Err(e) => return warn(&e.to_string()),
    };
    match serde_json::from_slice::<ActivityOwner>(&bytes) {
        Ok(o) if o.v != ACTIVITY_OWNER_VERSION => warn(&format!("version {}", o.v)),
        Ok(o) if !saiife_wire::events::is_claim_id(&o.claim) => warn("no valid claim"),
        Ok(o) => Some(o),
        Err(e) => warn(&format!("line {} column {}", e.line(), e.column())),
    }
}

fn load_or_create_key(dir: &Path, rng: &SystemRandom) -> Result<MachineKey, String> {
    let path = dir.join(KEY_FILE);
    for _ in 0..2 {
        key_file_ok(&path)?;
        match read_capped(&path) {
            Ok(bytes) => {
                return MachineKey::from_pkcs8(&bytes, rng).map_err(|_| {
                    format!(
                        "{} is not a PKCS#8 P-256 key (kept as it is)",
                        path.display()
                    )
                });
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
        }
        let (key, pkcs8) = MachineKey::generate(rng).map_err(|e| e.to_string())?;
        crate::fsx::create_private_dirs(dir)
            .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
        match write_new(&path, &pkcs8) {
            Ok(()) => return Ok(key),
            // Another opener won the race: read its key.
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(format!("cannot write {}: {e}", path.display())),
        }
    }
    Err(format!("cannot settle on a key in {}", path.display()))
}

/// An existing key file must be a regular file (not a link) and, on Unix,
/// no broader than 0600. A missing file is fine (it is created).
fn key_file_ok(path: &Path) -> Result<(), String> {
    let md = match std::fs::symlink_metadata(path) {
        Ok(md) => md,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if !md.file_type().is_file() {
        return Err(format!(
            "{} is not a regular file (kept as it is)",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if md.permissions().mode() & 0o077 != 0 {
            return Err(format!(
                "{} is readable by others, its mode is broader than 0600 (kept as it is)",
                path.display()
            ));
        }
    }
    Ok(())
}

fn write_new(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut f = crate::fsx::new_private_file(path)?;
    let done = f.write_all(bytes).and_then(|_| f.sync_all());
    if let Err(e) = done {
        let _ = std::fs::remove_file(path);
        return Err(e);
    }
    drop(f);
    path.parent().map_or(Ok(()), crate::fsx::sync_dir)
}

fn read_capped(path: &Path) -> io::Result<Vec<u8>> {
    use std::io::Read;
    let f = std::fs::File::open(path)?;
    let mut buf = Vec::new();
    f.take(MAX_FILE_BYTES + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > MAX_FILE_BYTES {
        return Err(io::Error::other("file too large"));
    }
    Ok(buf)
}

fn load_devices(path: &Path) -> Result<DeviceList, String> {
    match read_capped(path) {
        Ok(bytes) => DeviceList::parse(&bytes)
            .map_err(|e| format!("{} is not usable ({e}; kept as it is)", path.display())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(DeviceList::default()),
        Err(e) => Err(format!("cannot read {}: {e}", path.display())),
    }
}

/// Temp file in the same directory (new, 0600), then rename over `name`.
fn write_atomic(dir: &Path, name: &str, bytes: &[u8]) -> io::Result<()> {
    crate::fsx::create_private_dirs(dir)?;
    let tmp = dir.join(format!(".{name}.tmp"));
    let _ = std::fs::remove_file(&tmp);
    let staged = (|| {
        let mut f = crate::fsx::new_private_file(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, dir.join(name))
    })();
    if let Err(e) = staged {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    crate::fsx::sync_dir(dir)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use saiife_wire::pair::proof;
    use saiife_wire::sig::TestDevice;
    use std::os::unix::fs::PermissionsExt;

    const NOW: u64 = 1_000;

    fn mode(p: &Path) -> u32 {
        std::fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    fn request(o: &PairOffer, d: &TestDevice, label: &str) -> PairRequest {
        let pubkey = d.public_raw();
        PairRequest {
            pair_id: o.pair_id.clone(),
            device_pub: b64::enc(&pubkey),
            label: label.into(),
            proof: b64::enc(&proof(&o.secret, &o.pair_id, &pubkey)),
            passkey: None,
            app_key: None,
            read_key: None,
        }
    }

    fn pair(ws: &Workspace, d: &TestDevice) -> (PairOffer, String) {
        let o = ws.begin_pair("alice", None, NOW).unwrap();
        let (dev, code) = ws.finish_pair(&request(&o, d, "phone"), NOW).unwrap();
        assert_eq!(dev.state, DeviceState::Pending);
        (o, code)
    }

    #[test]
    fn creates_key_once() {
        let t = tempfile::tempdir().unwrap();
        let dir = dir_in(t.path());
        let (a, w) = Workspace::open(dir.clone());
        assert!(w.is_none());
        assert_eq!(mode(&dir.join(KEY_FILE)), 0o600);
        let (b, w) = Workspace::open(dir);
        assert!(w.is_none());
        assert_eq!(a.machine_id(), b.machine_id());
    }

    #[test]
    fn does_not_overwrite_a_key() {
        let t = tempfile::tempdir().unwrap();
        let dir = dir_in(t.path());
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(KEY_FILE), b"not a key").unwrap();
        std::fs::set_permissions(dir.join(KEY_FILE), std::fs::Permissions::from_mode(0o600))
            .unwrap();
        // A valid device list next to the bad key: still trusted by nobody.
        let d = TestDevice::generate();
        let list = DeviceList {
            v: 1,
            devices: vec![Device {
                id: d.device_id(),
                label: "phone".into(),
                owner_user: "alice".into(),
                public_key: b64::enc(&d.public_raw()),
                state: DeviceState::Active,
                added_at: 1,
                touch_credentials: vec![],
                read_key: None,
                touch_key: None,
            }],
        };
        std::fs::write(dir.join(DEVICES_FILE), list.to_bytes()).unwrap();
        let (ws, warning) = Workspace::open(dir.clone());
        assert!(warning.unwrap().contains("PKCS#8"));
        assert_eq!(std::fs::read(dir.join(KEY_FILE)).unwrap(), b"not a key");
        assert!(ws.devices().is_empty());
        assert!(ws.device(&d.device_id()).is_none());
        assert!(ws.locked());
        assert!(matches!(
            ws.sign(SignPurpose::HubHello, b"x"),
            Err(WireError::Store(_))
        ));
        let e = ws.begin_pair("alice", None, NOW).unwrap_err();
        assert!(matches!(e, WireError::Store(_)));
    }

    #[test]
    fn epoch_changes_on_open() {
        let t = tempfile::tempdir().unwrap();
        let dir = dir_in(t.path());
        let (a, _) = Workspace::open(dir.clone());
        let (b, _) = Workspace::open(dir);
        assert_ne!(a.hello()["epoch"], b.hello()["epoch"]);
        assert_eq!(a.hello()["machine_id"], b.hello()["machine_id"]);
        assert_eq!(a.hello()["frame_version"], 1);
    }

    #[test]
    fn pair_flow_persists() {
        let t = tempfile::tempdir().unwrap();
        let dir = dir_in(t.path());
        let (ws, _) = Workspace::open(dir.clone());
        let d = TestDevice::generate();
        let (o, code) = pair(&ws, &d);
        assert_eq!(code.len(), 7);
        assert!(ws.devices().is_empty(), "pending is not trusted");
        let dev = ws.confirm_pair(&o.pair_id, true, NOW).unwrap().unwrap();
        assert_eq!(dev.owner_user, "alice");
        assert_eq!(dev.state, DeviceState::Active);
        assert_eq!(mode(&dir.join(DEVICES_FILE)), 0o600);
        let (again, w) = Workspace::open(dir);
        assert!(w.is_none());
        assert_eq!(
            again.device(&d.device_id()).unwrap().state,
            DeviceState::Active
        );
    }

    #[test]
    fn reject_leaves_no_device() {
        let t = tempfile::tempdir().unwrap();
        let dir = dir_in(t.path());
        let (ws, _) = Workspace::open(dir.clone());
        let d = TestDevice::generate();
        let (o, _) = pair(&ws, &d);
        assert!(ws.confirm_pair(&o.pair_id, false, NOW).unwrap().is_none());
        assert!(ws.devices().is_empty());
        assert_eq!(ws.pair_status(&o.pair_id, NOW), PairStatus::Expired);
        assert!(!dir.join(DEVICES_FILE).exists());
    }

    #[test]
    fn revoke_persists() {
        let t = tempfile::tempdir().unwrap();
        let dir = dir_in(t.path());
        let (ws, _) = Workspace::open(dir.clone());
        let d = TestDevice::generate();
        let (o, _) = pair(&ws, &d);
        ws.confirm_pair(&o.pair_id, true, NOW).unwrap();
        assert!(ws.revoke(&d.device_id()).unwrap());
        assert!(!ws.revoke(&d.device_id()).unwrap());
        assert!(!ws.revoke("d-unknown").unwrap());
        let (again, _) = Workspace::open(dir);
        assert_eq!(
            again.device(&d.device_id()).unwrap().state,
            DeviceState::Revoked
        );
    }

    /// A revoked device's grant that a failed save left on disk is dropped
    /// at the next start, and so is one from a pending device or one the
    /// store does not have; an active device's grant and one with no device stay.
    #[test]
    fn a_start_drops_the_grants_of_revoked_devices() {
        let t = tempfile::tempdir().unwrap();
        let (ws, _) = Workspace::open(dir_in(t.path()));
        let (p, q) = (TestDevice::generate(), TestDevice::generate());
        for d in [&p, &q] {
            let (o, _) = pair(&ws, d);
            ws.confirm_pair(&o.pair_id, true, NOW).unwrap();
        }
        // Paired but never confirmed: pending.
        let r = TestDevice::generate();
        let _ = pair(&ws, &r);
        let now = std::time::SystemTime::now();
        let later = now + std::time::Duration::from_secs(600);
        let path = crate::grants::path_in(t.path());
        let (g, _) = crate::grants::Grants::open(path.clone(), now);
        g.insert_by([1; 32], 7, later, Some(&p.device_id()))
            .unwrap();
        g.insert_by([2; 32], 8, later, Some(&q.device_id()))
            .unwrap();
        g.insert([3; 32], 9, later).unwrap();
        g.insert_by([4; 32], 10, later, Some("d-not-in-the-store"))
            .unwrap();
        g.insert_by([5; 32], 11, later, Some(&r.device_id()))
            .unwrap();
        drop(g);
        // Revoked, but its grants were never dropped from the file.
        assert!(ws.revoke(&p.device_id()).unwrap());
        drop(ws);
        let (ws, _) = Workspace::open(dir_in(t.path()));
        let (g, _) = crate::grants::Grants::open(path.clone(), now);
        let (gone, saved) = ws.drop_untrusted_grants(&g);
        saved.unwrap();
        assert_eq!(gone, vec![7, 10, 11]);
        let (g, _) = crate::grants::Grants::open(path, now);
        assert_eq!(g.consume(&[1; 32], now).unwrap(), None);
        assert_eq!(g.consume(&[2; 32], now).unwrap(), Some(8));
        assert_eq!(g.consume(&[3; 32], now).unwrap(), Some(9));
        assert_eq!(g.consume(&[4; 32], now).unwrap(), None);
        assert_eq!(g.consume(&[5; 32], now).unwrap(), None);
    }

    #[test]
    fn bad_devices_file_trusts_nobody() {
        let t = tempfile::tempdir().unwrap();
        let dir = dir_in(t.path());
        let (ws, _) = Workspace::open(dir.clone());
        let d = TestDevice::generate();
        let (o, _) = pair(&ws, &d);
        ws.confirm_pair(&o.pair_id, true, NOW).unwrap();
        drop(ws);
        std::fs::write(dir.join(DEVICES_FILE), b"{ not json").unwrap();
        let (again, warning) = Workspace::open(dir.clone());
        assert!(warning.unwrap().contains(DEVICES_FILE));
        assert!(again.devices().is_empty());
        assert!(again.device(&d.device_id()).is_none());
        assert!(again.begin_pair("alice", None, NOW).is_err());
        assert_eq!(
            std::fs::read(dir.join(DEVICES_FILE)).unwrap(),
            b"{ not json"
        );
    }

    #[test]
    fn paired_device_passes_check_and_revoked_does_not() {
        let t = tempfile::tempdir().unwrap();
        let (ws, _) = Workspace::open(dir_in(t.path()));
        let d = TestDevice::generate();
        let (o, _) = pair(&ws, &d);
        ws.confirm_pair(&o.pair_id, true, NOW).unwrap();
        let h = ws.hello();
        let f = saiife_wire::frame::Frame {
            v: 1,
            machine_id: h["machine_id"].as_str().unwrap().into(),
            epoch: h["epoch"].as_str().unwrap().into(),
            device_id: d.device_id(),
            action: "box.list".into(),
            args: Default::default(),
            nonce: b64::enc(&[7; 16]),
            issued_at: NOW,
            expires_at: NOW + 100,
        };
        let v = ws.check(&d.frame(&f), NOW).unwrap();
        assert_eq!(v.owner_user, "alice");
        ws.revoke(&d.device_id()).unwrap();
        let mut g = f.clone();
        g.nonce = b64::enc(&[8; 16]);
        assert!(matches!(
            ws.check(&d.frame(&g), NOW),
            Err(WireError::UnknownDevice)
        ));
    }

    #[test]
    fn sign_uses_the_purpose_domain() {
        let ws = Workspace::memory();
        let h = ws.hello();
        let pubkey = b64::dec_n::<65>(h["machine_pub"].as_str().unwrap()).unwrap();
        let sig = ws.sign(SignPurpose::HubHello, b"x").unwrap();
        assert!(saiife_wire::sig::verify_p256_domain(
            &pubkey,
            saiife_wire::seal::HUB_HELLO_DOMAIN,
            b"x",
            &sig
        ));
        let sig = ws.sign(SignPurpose::Seal, b"x").unwrap();
        assert!(saiife_wire::sig::verify_p256_domain(
            &pubkey,
            saiife_wire::seal::MACHINE_HELLO_DOMAIN,
            b"x",
            &sig
        ));
        assert!(!saiife_wire::sig::verify_p256_domain(
            &pubkey,
            saiife_wire::seal::HUB_HELLO_DOMAIN,
            b"x",
            &sig
        ));
    }

    fn active(ws: &Workspace, d: &TestDevice) {
        let (o, _) = pair(ws, d);
        ws.confirm_pair(&o.pair_id, true, NOW).unwrap();
    }

    fn frame_of(ws: &Workspace, d: &TestDevice, nonce: u8) -> SignedFrame {
        let h = ws.hello();
        d.frame(&saiife_wire::frame::Frame {
            v: 1,
            machine_id: h["machine_id"].as_str().unwrap().into(),
            epoch: h["epoch"].as_str().unwrap().into(),
            device_id: d.device_id(),
            action: "box.list".into(),
            args: Default::default(),
            nonce: b64::enc(&[nonce; 16]),
            issued_at: NOW,
            expires_at: NOW + 100,
        })
    }

    #[test]
    fn a_failed_save_still_revokes() {
        let t = tempfile::tempdir().unwrap();
        let dir = dir_in(t.path());
        let (ws, _) = Workspace::open(dir.clone());
        let d = TestDevice::generate();
        active(&ws, &d);
        ws.check(&frame_of(&ws, &d, 1), NOW).unwrap();
        // A directory where the temp file goes: the save cannot be staged.
        let blocker = dir.join(format!(".{DEVICES_FILE}.tmp"));
        std::fs::create_dir(&blocker).unwrap();
        let e = ws.revoke(&d.device_id()).unwrap_err().to_string();
        assert!(e.contains("revoked now") && e.contains("NOT saved"), "{e}");
        assert!(
            e.contains("restart") && e.contains("saiife workspace revoke"),
            "{e}"
        );
        // In effect at once.
        assert!(matches!(
            ws.check(&frame_of(&ws, &d, 2), NOW),
            Err(WireError::UnknownDevice)
        ));
        assert_eq!(
            ws.device(&d.device_id()).unwrap().state,
            DeviceState::Revoked
        );
        // The file still has the old state; a retry persists it.
        let (old, _) = Workspace::open(dir.clone());
        assert_eq!(
            old.device(&d.device_id()).unwrap().state,
            DeviceState::Active
        );
        assert!(ws.revoke(&d.device_id()).is_err());
        std::fs::remove_dir(&blocker).unwrap();
        assert!(ws.revoke(&d.device_id()).unwrap(), "the retry saved it");
        assert!(
            !ws.revoke(&d.device_id()).unwrap(),
            "now nothing is pending"
        );
        let (again, _) = Workspace::open(dir);
        assert_eq!(
            again.device(&d.device_id()).unwrap().state,
            DeviceState::Revoked
        );
    }

    #[test]
    fn a_later_write_persists_an_unsaved_revocation() {
        let t = tempfile::tempdir().unwrap();
        let dir = dir_in(t.path());
        let (ws, _) = Workspace::open(dir.clone());
        let (a, b) = (TestDevice::generate(), TestDevice::generate());
        active(&ws, &a);
        let blocker = dir.join(format!(".{DEVICES_FILE}.tmp"));
        std::fs::create_dir(&blocker).unwrap();
        assert!(ws.revoke(&a.device_id()).is_err());
        std::fs::remove_dir(&blocker).unwrap();
        active(&ws, &b);
        let (again, _) = Workspace::open(dir);
        assert_eq!(
            again.device(&a.device_id()).unwrap().state,
            DeviceState::Revoked
        );
        assert_eq!(
            again.device(&b.device_id()).unwrap().state,
            DeviceState::Active
        );
    }

    #[test]
    fn revoked_key_cannot_pair_again() {
        let t = tempfile::tempdir().unwrap();
        let (ws, _) = Workspace::open(dir_in(t.path()));
        let d = TestDevice::generate();
        active(&ws, &d);
        ws.revoke(&d.device_id()).unwrap();
        let o = ws.begin_pair("alice", None, NOW).unwrap();
        let e = ws.finish_pair(&request(&o, &d, "phone"), NOW).unwrap_err();
        assert!(matches!(e, WireError::Malformed(_)), "{e:?}");
        assert_eq!(
            ws.device(&d.device_id()).unwrap().state,
            DeviceState::Revoked
        );
        // The offer was not burned; a new key can use it.
        let n = TestDevice::generate();
        ws.finish_pair(&request(&o, &n, "new"), NOW).unwrap();
    }

    #[test]
    fn a_key_file_open_to_others_locks() {
        let t = tempfile::tempdir().unwrap();
        let dir = dir_in(t.path());
        let (a, _) = Workspace::open(dir.clone());
        drop(a);
        let p = dir.join(KEY_FILE);
        let before = std::fs::read(&p).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        let (ws, warning) = Workspace::open(dir.clone());
        assert!(warning.unwrap().contains("0600"));
        assert!(ws.locked());
        assert_eq!(std::fs::read(&p).unwrap(), before);
    }

    #[test]
    fn a_key_symlink_locks() {
        let t = tempfile::tempdir().unwrap();
        let dir = dir_in(t.path());
        let (a, _) = Workspace::open(dir.clone());
        drop(a);
        let real = dir.join("real.p256");
        std::fs::rename(dir.join(KEY_FILE), &real).unwrap();
        std::os::unix::fs::symlink(&real, dir.join(KEY_FILE)).unwrap();
        let (ws, warning) = Workspace::open(dir);
        assert!(warning.unwrap().contains("regular file"));
        assert!(ws.locked());
    }

    // ---- hub claims (security review 2026-12-01, M1) ------------------------------------

    fn finish_via(ws: &Workspace, d: &TestDevice, session: Option<&str>) -> PairOffer {
        let o = ws.begin_pair("alice", None, NOW).unwrap();
        ws.finish_pair_via(&request(&o, d, "phone"), None, session, NOW)
            .unwrap();
        o
    }

    #[test]
    fn a_hub_pairing_queues_its_claim_only_on_accept() {
        let ws = Workspace::memory();
        let d = TestDevice::generate();
        let o = finish_via(&ws, &d, Some("S1"));
        // Proven but not confirmed: nothing to claim yet.
        assert!(ws.hub_claims(NOW).is_empty());
        ws.confirm_pair(&o.pair_id, true, NOW).unwrap().unwrap();
        let c = ws.hub_claims(NOW);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].pair_session, "S1");
        assert_eq!(c[0].pair_id, o.pair_id);
        assert_eq!(c[0].device_id, d.device_id());
        assert_eq!(c[0].owner_user, "alice");
        // Kept for the link (sent once per hub connection) until it lapses.
        assert_eq!(ws.hub_claims(NOW + 1).len(), 1);
        assert!(ws.hub_claims(NOW + HUB_CLAIM_TTL_SECS).is_empty());
    }

    #[test]
    fn a_rejected_or_lapsed_hub_pairing_queues_no_claim() {
        let ws = Workspace::memory();
        let o = finish_via(&ws, &TestDevice::generate(), Some("S1"));
        assert!(ws.confirm_pair(&o.pair_id, false, NOW).unwrap().is_none());
        assert!(ws.hub_claims(NOW).is_empty());
        let o = finish_via(&ws, &TestDevice::generate(), Some("S2"));
        let late = NOW + saiife_wire::pair::OFFER_TTL_SECS;
        assert!(ws.confirm_pair(&o.pair_id, true, late).unwrap().is_none());
        assert!(ws.hub_claims(late).is_empty());
    }

    #[test]
    fn a_local_pairing_queues_no_claim() {
        let ws = Workspace::memory();
        let o = finish_via(&ws, &TestDevice::generate(), None);
        ws.confirm_pair(&o.pair_id, true, NOW).unwrap().unwrap();
        assert!(ws.hub_claims(NOW).is_empty());
    }

    #[test]
    fn a_proof_that_fails_holds_no_hub_session() {
        let ws = Workspace::memory();
        let d = TestDevice::generate();
        let o = ws.begin_pair("alice", None, NOW).unwrap();
        let mut bad = request(&o, &d, "phone");
        bad.proof = b64::enc(&[0u8; 32]);
        assert!(ws
            .finish_pair_via(&bad, None, Some("S-attacker"), NOW)
            .is_err());
        // The right device then pairs over another session: only that one claims.
        ws.finish_pair_via(&request(&o, &d, "phone"), None, Some("S-owner"), NOW)
            .unwrap();
        ws.confirm_pair(&o.pair_id, true, NOW).unwrap().unwrap();
        let c = ws.hub_claims(NOW);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].pair_session, "S-owner");
    }

    #[test]
    fn a_release_drops_waiting_claims_and_waits_for_the_hub() {
        let ws = Workspace::memory();
        let o = finish_via(&ws, &TestDevice::generate(), Some("S1"));
        ws.confirm_pair(&o.pair_id, true, NOW).unwrap().unwrap();
        assert!(!ws.hub_release_pending(NOW));
        let before = ws.request_hub_release(NOW, 1000);
        assert!(ws.hub_claims(NOW).is_empty());
        assert!(ws.hub_release_pending(NOW));
        assert_eq!(ws.hub_releases(), before);
        // Only the requesting admin's uid gets the release for its link.
        assert!(ws.hub_release_for(1001, NOW).is_none());
        let id = ws.hub_release_for(1000, NOW).unwrap();
        assert_eq!(ws.hub_release_for(1000, NOW).as_deref(), Some(id.as_str()));
        // Another uid, or a confirmation of another release: ignored.
        ws.note_hub_released(1001, &id);
        ws.note_hub_released(1000, "not-this-release");
        assert_eq!(ws.hub_releases(), before);
        assert!(ws.hub_release_pending(NOW));
        ws.note_hub_released(1000, &id);
        assert!(!ws.hub_release_pending(NOW));
        assert_eq!(ws.hub_releases(), before + 1);
        // A new release has a new id: the old confirmation does not count.
        ws.request_hub_release(NOW, 1000);
        let id2 = ws.hub_release_for(1000, NOW).unwrap();
        assert_ne!(id, id2);
        ws.note_hub_released(1000, &id);
        assert!(ws.hub_release_pending(NOW));
        // A release nobody sends lapses.
        assert!(!ws.hub_release_pending(NOW + HUB_RELEASE_TTL_SECS));
        assert!(ws
            .hub_release_for(1000, NOW + HUB_RELEASE_TTL_SECS)
            .is_none());
    }

    // ---- the activity owner -----------------------------------------------------------

    const CLAIM: &str = "0123456789abcdef0123456789abcdef";
    const CLAIM2: &str = "fedcba9876543210fedcba9876543210";

    fn finish_as(ws: &Workspace, user: &str, session: Option<&str>) -> (PairOffer, TestDevice) {
        let d = TestDevice::generate();
        let o = ws.begin_pair(user, None, NOW).unwrap();
        ws.finish_pair_via(&request(&o, &d, "phone"), None, session, NOW)
            .unwrap();
        (o, d)
    }

    fn accept_by(
        ws: &Workspace,
        o: &PairOffer,
        accepter: Option<(u32, Option<String>)>,
    ) -> (Device, ClaimOutcome) {
        ws.confirm_pair_with(&o.pair_id, true, NOW, &|_| Ok(()), accepter)
            .unwrap()
            .unwrap()
    }

    fn alice_owner() -> ActivityOwner {
        ActivityOwner {
            v: ACTIVITY_OWNER_VERSION,
            user: "alice".into(),
            uid: 1000,
            sid: None,
            since: NOW,
            claim: CLAIM.into(),
        }
    }

    /// What a claim and its answer name: `(session, pair id, device id)`.
    type Key = (String, String, String);

    /// `user` (`uid`) hub-pairs over `session` and accepts it: the attempt.
    fn attempt(ws: &Workspace, user: &str, uid: u32, session: &str) -> Key {
        let (o, d) = finish_as(ws, user, Some(session));
        assert_eq!(
            accept_by(ws, &o, Some((uid, None))).1,
            ClaimOutcome::Pending
        );
        (session.into(), o.pair_id, d.device_id())
    }

    /// Hands every claim `uid`'s link may get to it, as its outbox does;
    /// the sessions it got.
    fn serve(ws: &Workspace, uid: u32, now: u64) -> Vec<String> {
        ws.hub_claims(now)
            .into_iter()
            .filter(|c| ws.hand_out_claim(c, uid, None, now))
            .map(|c| c.pair_session)
            .collect()
    }

    /// `uid`'s link reports the hub's answer to the claim `k`.
    fn answer(ws: &Workspace, uid: u32, k: &Key, a: ClaimAnswer<'_>, now: u64) -> ClaimNoted {
        ws.note_hub_claim(uid, None, &k.0, &k.1, &k.2, a, now)
    }

    /// `uid` as `user` owns the activity under `claim`.
    fn confirmed(ws: &Workspace, user: &str, uid: u32, session: &str, claim: &str) {
        let k = attempt(ws, user, uid, session);
        assert_eq!(serve(ws, uid, NOW), [session]);
        assert_eq!(
            answer(ws, uid, &k, ClaimAnswer::Ok(claim), NOW),
            ClaimNoted::Confirmed
        );
    }

    fn sessions(ws: &Workspace) -> Vec<String> {
        ws.hub_claims(NOW)
            .into_iter()
            .map(|c| c.pair_session)
            .collect()
    }

    /// A directory where the owner's temp file goes: no save can be staged.
    fn block_owner_save(dir: &Path) -> PathBuf {
        let b = dir.join(format!(".{ACTIVITY_OWNER_FILE}.tmp"));
        std::fs::create_dir(&b).unwrap();
        b
    }

    #[test]
    fn a_local_accept_sets_no_owner() {
        let t = tempfile::tempdir().unwrap();
        let dir = dir_in(t.path());
        let (ws, _) = Workspace::open(dir.clone());
        let (o, d) = finish_as(&ws, "alice", Some("S1"));
        let (dev, outcome) = accept_by(&ws, &o, Some((1000, None)));
        assert_eq!(outcome, ClaimOutcome::Pending);
        assert_eq!(dev.id, d.device_id());
        // Not by the accept, and not by handing the claim to the link.
        assert_eq!(ws.activity_owner(), None);
        assert_eq!(serve(&ws, 1000, NOW), ["S1"]);
        assert_eq!(ws.activity_owner(), None);
        assert!(!dir.join(ACTIVITY_OWNER_FILE).exists());
    }

    #[test]
    fn claim_ok_confirms_the_owner_and_saves_it() {
        let t = tempfile::tempdir().unwrap();
        let dir = dir_in(t.path());
        let (ws, _) = Workspace::open(dir.clone());
        let k = attempt(&ws, "alice", 1000, "S1");
        serve(&ws, 1000, NOW);
        assert_eq!(
            answer(&ws, 1000, &k, ClaimAnswer::Ok(CLAIM), NOW + 5),
            ClaimNoted::Confirmed
        );
        // Owner since the confirmation, not since the accept.
        let want = ActivityOwner {
            since: NOW + 5,
            ..alice_owner()
        };
        assert_eq!(ws.activity_owner(), Some(want.clone()));
        assert!(ws.hub_claims(NOW + 5).is_empty());
        let file = dir.join(ACTIVITY_OWNER_FILE);
        assert_eq!(mode(&file), 0o600);
        let v: serde_json::Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        assert_eq!(
            v,
            serde_json::json!({"v": 2, "user": "alice", "uid": 1000, "since": NOW + 5,
                "claim": CLAIM})
        );
        let (again, w) = Workspace::open(dir);
        assert!(w.is_none());
        assert_eq!(again.activity_owner(), Some(want));
    }

    #[test]
    fn a_refused_claim_leaves_no_owner() {
        let t = tempfile::tempdir().unwrap();
        let dir = dir_in(t.path());
        let (ws, _) = Workspace::open(dir.clone());
        let k = attempt(&ws, "alice", 1000, "S1");
        serve(&ws, 1000, NOW);
        assert_eq!(
            answer(&ws, 1000, &k, ClaimAnswer::Refused, NOW),
            ClaimNoted::Refused
        );
        assert_eq!(ws.activity_owner(), None);
        assert!(!dir.join(ACTIVITY_OWNER_FILE).exists());
        assert!(ws.hub_claims(NOW).is_empty());
        // The attempt is over: a late `claim_ok` does not revive it.
        assert_eq!(
            answer(&ws, 1000, &k, ClaimAnswer::Ok(CLAIM), NOW),
            ClaimNoted::Unknown
        );
        assert_eq!(ws.activity_owner(), None);
    }

    #[test]
    fn a_refused_claim_keeps_a_confirmed_owner() {
        let ws = Workspace::memory();
        confirmed(&ws, "alice", 1000, "S1", CLAIM);
        let k = attempt(&ws, "alice", 1000, "S2");
        serve(&ws, 1000, NOW);
        assert_eq!(
            answer(&ws, 1000, &k, ClaimAnswer::Refused, NOW),
            ClaimNoted::Refused
        );
        assert_eq!(ws.activity_owner(), Some(alice_owner()));
        assert!(ws.hub_claims(NOW).is_empty());
    }

    #[test]
    fn claim_ok_for_an_admin_accept_makes_no_owner() {
        let t = tempfile::tempdir().unwrap();
        let dir = dir_in(t.path());
        let (ws, _) = Workspace::open(dir.clone());
        let (o, d) = finish_as(&ws, "alice", Some("S1"));
        assert_eq!(accept_by(&ws, &o, None).1, ClaimOutcome::Queued);
        assert_eq!(serve(&ws, 1000, NOW), ["S1"]);
        let k = ("S1".to_string(), o.pair_id, d.device_id());
        assert_eq!(
            answer(&ws, 1000, &k, ClaimAnswer::Ok(CLAIM), NOW),
            ClaimNoted::ClaimedOnly
        );
        assert_eq!(ws.activity_owner(), None);
        assert!(!dir.join(ACTIVITY_OWNER_FILE).exists());
        assert!(ws.hub_claims(NOW).is_empty());
    }

    #[test]
    fn claim_ok_never_served_is_ignored() {
        let ws = Workspace::memory();
        let k = attempt(&ws, "alice", 1000, "S1");
        // Listing the claims is not handing them out.
        assert_eq!(ws.hub_claims(NOW).len(), 1);
        for a in [ClaimAnswer::Ok(CLAIM), ClaimAnswer::Refused] {
            assert_eq!(answer(&ws, 1000, &k, a, NOW), ClaimNoted::Unknown);
        }
        assert_eq!(ws.activity_owner(), None);
        assert_eq!(sessions(&ws), ["S1"], "the attempt is still there");
        serve(&ws, 1000, NOW);
        assert_eq!(
            answer(&ws, 1000, &k, ClaimAnswer::Ok(CLAIM), NOW),
            ClaimNoted::Confirmed
        );
    }

    #[test]
    fn claim_ok_from_another_users_link_is_ignored() {
        let ws = Workspace::memory();
        let k = attempt(&ws, "alice", 1000, "S1");
        // Another user's link does not even get it.
        assert!(serve(&ws, 1001, NOW).is_empty());
        serve(&ws, 1000, NOW);
        let note = |uid, sid, a| ws.note_hub_claim(uid, sid, &k.0, &k.1, &k.2, a, NOW);
        for a in [ClaimAnswer::Ok(CLAIM), ClaimAnswer::Refused] {
            assert_eq!(note(1001, None, a), ClaimNoted::Unknown);
            assert_eq!(note(1000, Some("S-1-5-21-1"), a), ClaimNoted::Unknown);
        }
        assert_eq!(ws.activity_owner(), None);
        assert_eq!(sessions(&ws), ["S1"]);
        // An admin's accept: only the link that got the claim reports it.
        let ws = Workspace::memory();
        let (o, d) = finish_as(&ws, "alice", Some("S2"));
        accept_by(&ws, &o, None);
        serve(&ws, 1000, NOW);
        assert!(serve(&ws, 1001, NOW).is_empty(), "handed out to one peer");
        let k = ("S2".to_string(), o.pair_id, d.device_id());
        assert_eq!(
            answer(&ws, 1001, &k, ClaimAnswer::Ok(CLAIM), NOW),
            ClaimNoted::Unknown
        );
        assert_eq!(sessions(&ws), ["S2"]);
    }

    #[test]
    fn an_attempt_with_a_sid_is_answered_by_that_sid() {
        let ws = Workspace::memory();
        let (o, d) = finish_as(&ws, "alice", Some("S1"));
        let sid = "S-1-5-21-1";
        accept_by(&ws, &o, Some((7, Some(sid.into()))));
        let c = ws.hub_claims(NOW).remove(0);
        for (uid, s) in [(7, None), (7, Some("S-1-5-21-2"))] {
            assert!(!ws.hand_out_claim(&c, uid, s, NOW));
        }
        // The uid is only a label there.
        assert!(ws.hand_out_claim(&c, 8, Some(sid), NOW));
        let note = |uid, s| {
            let a = ClaimAnswer::Ok(CLAIM);
            ws.note_hub_claim(uid, s, "S1", &o.pair_id, &d.device_id(), a, NOW)
        };
        assert_eq!(note(7, None), ClaimNoted::Unknown);
        assert_eq!(note(7, Some("S-1-5-21-2")), ClaimNoted::Unknown);
        assert_eq!(note(9, Some(sid)), ClaimNoted::Confirmed);
        assert_eq!(ws.activity_owner().unwrap().sid.as_deref(), Some(sid));
    }

    #[test]
    fn claim_ok_for_another_session_offer_or_device_is_ignored() {
        let ws = Workspace::memory();
        let k = attempt(&ws, "alice", 1000, "S1");
        serve(&ws, 1000, NOW);
        let x = || "x".to_string();
        for other in [
            (x(), k.1.clone(), k.2.clone()),
            (k.0.clone(), x(), k.2.clone()),
            (k.0.clone(), k.1.clone(), x()),
        ] {
            for a in [ClaimAnswer::Ok(CLAIM), ClaimAnswer::Refused] {
                assert_eq!(answer(&ws, 1000, &other, a, NOW), ClaimNoted::Unknown);
            }
        }
        // Nor is something that is not a claim id.
        for bad in ["", "x", &CLAIM[1..], &CLAIM.to_uppercase()] {
            assert_eq!(
                answer(&ws, 1000, &k, ClaimAnswer::Ok(bad), NOW),
                ClaimNoted::Unknown
            );
        }
        assert_eq!(ws.activity_owner(), None);
        assert_eq!(sessions(&ws), ["S1"]);
    }

    #[test]
    fn a_second_claim_ok_for_the_same_attempt_is_ignored() {
        let ws = Workspace::memory();
        let k = attempt(&ws, "alice", 1000, "S1");
        // Two links of the same user both got the claim.
        serve(&ws, 1000, NOW);
        serve(&ws, 1000, NOW);
        assert_eq!(
            answer(&ws, 1000, &k, ClaimAnswer::Ok(CLAIM), NOW),
            ClaimNoted::Confirmed
        );
        for a in [
            ClaimAnswer::Ok(CLAIM),
            ClaimAnswer::Ok(CLAIM2),
            ClaimAnswer::Refused,
        ] {
            assert_eq!(answer(&ws, 1000, &k, a, NOW + 1), ClaimNoted::Unknown);
        }
        assert_eq!(ws.activity_owner(), Some(alice_owner()));
    }

    #[test]
    fn two_attempts_of_one_user_are_answered_on_their_own() {
        let ws = Workspace::memory();
        let a = attempt(&ws, "alice", 1000, "S1");
        let b = attempt(&ws, "alice", 1000, "S2");
        assert_eq!(serve(&ws, 1000, NOW), ["S1", "S2"]);
        assert_eq!(
            answer(&ws, 1000, &a, ClaimAnswer::Refused, NOW),
            ClaimNoted::Refused
        );
        assert_eq!(ws.activity_owner(), None);
        assert_eq!(sessions(&ws), ["S2"]);
        assert_eq!(
            answer(&ws, 1000, &b, ClaimAnswer::Ok(CLAIM), NOW),
            ClaimNoted::Confirmed
        );
        assert_eq!(ws.activity_owner(), Some(alice_owner()));
    }

    #[test]
    fn an_attempt_of_another_user_queues_no_claim() {
        let ws = Workspace::memory();
        let k = attempt(&ws, "alice", 1000, "S1");
        let (o, d) = finish_as(&ws, "bob", Some("S2"));
        assert_eq!(
            accept_by(&ws, &o, Some((1001, None))).1,
            ClaimOutcome::RefusedOtherAttempt
        );
        // Paired locally all the same.
        assert_eq!(
            ws.device(&d.device_id()).unwrap().state,
            DeviceState::Active
        );
        // An admin's accept, for bob or for alice: no claim either. Alice's
        // own one is the one that waits.
        for (user, outcome) in [
            ("bob", ClaimOutcome::RefusedOtherAttempt),
            ("alice", ClaimOutcome::OwnerWaits),
        ] {
            let (o, _) = finish_as(&ws, user, Some("S3"));
            assert_eq!(accept_by(&ws, &o, None).1, outcome);
        }
        // A uid under another name is another user.
        let (o, _) = finish_as(&ws, "carol", Some("S4"));
        assert_eq!(
            accept_by(&ws, &o, Some((1000, None))).1,
            ClaimOutcome::RefusedOtherAttempt
        );
        assert_eq!(sessions(&ws), ["S1"]);
        // Once alice's attempt is over, bob may try.
        serve(&ws, 1000, NOW);
        answer(&ws, 1000, &k, ClaimAnswer::Refused, NOW);
        attempt(&ws, "bob", 1001, "S5");
    }

    #[test]
    fn concurrent_accepts_leave_one_users_attempt() {
        let ws = Workspace::memory();
        let offers = [("alice", 1000), ("bob", 1001)]
            .map(|(user, uid)| (finish_as(&ws, user, Some(user)).0, uid));
        let outcomes: Vec<ClaimOutcome> = std::thread::scope(|s| {
            let ws = &ws;
            offers
                .iter()
                .map(|(o, uid)| s.spawn(move || accept_by(ws, o, Some((*uid, None))).1))
                .collect::<Vec<_>>()
                .into_iter()
                .map(|h| h.join().unwrap())
                .collect()
        });
        let count = |w| outcomes.iter().filter(|o| **o == w).count();
        assert_eq!(count(ClaimOutcome::Pending), 1, "{outcomes:?}");
        assert_eq!(count(ClaimOutcome::RefusedOtherAttempt), 1, "{outcomes:?}");
        assert_eq!(ws.hub_claims(NOW).len(), 1);
    }

    #[test]
    fn claim_ok_with_another_claim_replaces_the_owner() {
        let t = tempfile::tempdir().unwrap();
        let dir = dir_in(t.path());
        let (ws, _) = Workspace::open(dir.clone());
        confirmed(&ws, "alice", 1000, "S1", CLAIM);
        // Another device under the same claim: the owner stays as it was.
        let k = attempt(&ws, "alice", 1000, "S2");
        serve(&ws, 1000, NOW);
        assert_eq!(
            answer(&ws, 1000, &k, ClaimAnswer::Ok(CLAIM), NOW + 1),
            ClaimNoted::Unchanged
        );
        assert_eq!(ws.activity_owner(), Some(alice_owner()));
        assert!(ws.hub_claims(NOW).is_empty());
        let k = attempt(&ws, "alice", 1000, "S3");
        serve(&ws, 1000, NOW);
        assert_eq!(
            answer(&ws, 1000, &k, ClaimAnswer::Ok(CLAIM2), NOW + 2),
            ClaimNoted::Replaced
        );
        let want = ActivityOwner {
            since: NOW + 2,
            claim: CLAIM2.into(),
            ..alice_owner()
        };
        assert_eq!(ws.activity_owner(), Some(want.clone()));
        assert!(ws.hub_claims(NOW).is_empty());
        assert_eq!(Workspace::open(dir).0.activity_owner(), Some(want));
    }

    #[test]
    fn claim_ok_after_the_ttl_is_ignored() {
        let ws = Workspace::memory();
        let k = attempt(&ws, "alice", 1000, "S1");
        serve(&ws, 1000, NOW);
        let late = NOW + HUB_CLAIM_TTL_SECS;
        // Nobody listed the claims since: the answer itself finds it lapsed.
        assert_eq!(
            answer(&ws, 1000, &k, ClaimAnswer::Ok(CLAIM), late),
            ClaimNoted::Unknown
        );
        assert_eq!(ws.activity_owner(), None);
        // Nor is a lapsed claim handed out.
        let ws = Workspace::memory();
        attempt(&ws, "alice", 1000, "S1");
        let c = ws.hub_claims(NOW).remove(0);
        assert!(!ws.hand_out_claim(&c, 1000, None, late));
        // It blocks nobody any more.
        let d = TestDevice::generate();
        let o = ws.begin_pair("bob", None, late).unwrap();
        ws.finish_pair_via(&request(&o, &d, "phone"), None, Some("S2"), late)
            .unwrap();
        let (_, outcome) = ws
            .confirm_pair_with(&o.pair_id, true, late, &|_| Ok(()), Some((1001, None)))
            .unwrap()
            .unwrap();
        assert_eq!(outcome, ClaimOutcome::Pending);
    }

    #[test]
    fn a_release_request_ends_every_attempt() {
        let ws = Workspace::memory();
        let a = attempt(&ws, "alice", 1000, "S1");
        let b = attempt(&ws, "alice", 1000, "S2");
        let listed = ws.hub_claims(NOW);
        serve(&ws, 1000, NOW);
        ws.request_hub_release(NOW, 0);
        assert!(ws.hub_claims(NOW).is_empty());
        // An outbox answer being built does not hand them out any more.
        assert!(!ws.hand_out_claim(&listed[0], 1000, None, NOW));
        assert_eq!(
            answer(&ws, 1000, &a, ClaimAnswer::Ok(CLAIM), NOW),
            ClaimNoted::Unknown
        );
        // Nor does an answer count once the release is done.
        let id = ws.hub_release_for(0, NOW).unwrap();
        ws.note_hub_released(0, &id);
        assert_eq!(
            answer(&ws, 1000, &b, ClaimAnswer::Ok(CLAIM), NOW),
            ClaimNoted::Unknown
        );
        assert_eq!(ws.activity_owner(), None);
    }

    #[test]
    fn a_claim_while_a_release_waits_is_not_queued() {
        let ws = Workspace::memory();
        // Before the release: a request nobody accepted yet.
        let (early, _) = finish_as(&ws, "alice", Some("S0"));
        let (late, _) = finish_as(&ws, "alice", Some("S1"));
        ws.request_hub_release(NOW, 0);
        assert_eq!(
            accept_by(&ws, &early, Some((1000, None))).1,
            ClaimOutcome::ReleaseWaiting
        );
        // During the release, by its owner and by an admin.
        for accepter in [Some((1000, None)), None] {
            let (o, d) = finish_as(&ws, "alice", Some("S2"));
            assert_eq!(accept_by(&ws, &o, accepter).1, ClaimOutcome::ReleaseWaiting);
            assert_eq!(
                ws.device(&d.device_id()).unwrap().state,
                DeviceState::Active
            );
        }
        assert!(ws.hub_claims(NOW).is_empty());
        // Done: the request from before it still claims nothing (its
        // session was dropped), a new one does.
        let id = ws.hub_release_for(0, NOW).unwrap();
        ws.note_hub_released(0, &id);
        assert_eq!(
            accept_by(&ws, &late, Some((1000, None))).1,
            ClaimOutcome::ReleaseWaiting
        );
        assert!(ws.hub_claims(NOW).is_empty());
        attempt(&ws, "alice", 1000, "S3");
        // A release that lapsed blocks nothing.
        let ws = Workspace::memory();
        ws.request_hub_release(NOW - HUB_RELEASE_TTL_SECS, 0);
        attempt(&ws, "alice", 1000, "S1");
    }

    #[test]
    fn owner_write_failure_leaves_no_owner_and_keeps_the_attempt() {
        let t = tempfile::tempdir().unwrap();
        let dir = dir_in(t.path());
        let (ws, _) = Workspace::open(dir.clone());
        let k = attempt(&ws, "alice", 1000, "S1");
        serve(&ws, 1000, NOW);
        let blocker = block_owner_save(&dir);
        assert_eq!(
            answer(&ws, 1000, &k, ClaimAnswer::Ok(CLAIM), NOW),
            ClaimNoted::NotSaved
        );
        assert_eq!(ws.activity_owner(), None);
        assert!(!dir.join(ACTIVITY_OWNER_FILE).exists());
        assert_eq!(sessions(&ws), ["S1"]);
        // The status names the failed save, not the hub, also once the
        // attempt lapsed.
        let lapsed = NOW + HUB_CLAIM_TTL_SECS;
        assert_eq!(ws.activity_status(NOW), ActivityStatus::NotSaved);
        // The hub repeats its answer to the resent claim: still not saved,
        // which is new only for another attempt.
        let again = |k| answer(&ws, 1000, k, ClaimAnswer::Ok(CLAIM), NOW);
        assert_eq!(again(&k), ClaimNoted::StillNotSaved);
        let k2 = attempt(&ws, "alice", 1000, "S2");
        serve(&ws, 1000, NOW);
        assert_eq!(again(&k2), ClaimNoted::NotSaved);
        assert_eq!(again(&k2), ClaimNoted::StillNotSaved);
        assert_eq!(again(&k), ClaimNoted::StillNotSaved);
        assert_eq!(ws.activity_status(NOW), ActivityStatus::NotSaved);
        std::fs::remove_dir(blocker).unwrap();
        assert_eq!(
            answer(&ws, 1000, &k, ClaimAnswer::Ok(CLAIM), NOW),
            ClaimNoted::Confirmed
        );
        assert_eq!(ws.activity_owner(), Some(alice_owner()));
        assert_eq!(
            ws.activity_status(lapsed),
            ActivityStatus::On(alice_owner())
        );
    }

    #[test]
    fn a_failed_owner_save_shows_until_something_newer() {
        let t = tempfile::tempdir().unwrap();
        let dir = dir_in(t.path());
        let (ws, _) = Workspace::open(dir.clone());
        block_owner_save(&dir);
        let lapsed = NOW + HUB_CLAIM_TTL_SECS;
        let fails = |session: &str| {
            let k = attempt(&ws, "alice", 1000, session);
            assert_eq!(ws.activity_status(NOW), ActivityStatus::Waiting);
            serve(&ws, 1000, NOW);
            assert_eq!(
                answer(&ws, 1000, &k, ClaimAnswer::Ok(CLAIM), NOW),
                ClaimNoted::NotSaved
            );
            assert_eq!(ws.activity_status(NOW), ActivityStatus::NotSaved);
            k
        };
        // The hub then refuses that claim: that is what stands now.
        let k = fails("S1");
        answer(&ws, 1000, &k, ClaimAnswer::Refused, NOW);
        assert_eq!(ws.activity_status(NOW), ActivityStatus::NotConfirmed);
        // A release request clears it.
        fails("S2");
        ws.request_hub_release(NOW - HUB_RELEASE_TTL_SECS, 0);
        assert_eq!(ws.activity_status(NOW), ActivityStatus::None);
        // It outlasts the attempt; a new attempt (in `fails`) waits again.
        fails("S3");
        assert_eq!(ws.activity_status(NOW), ActivityStatus::NotSaved);
        fails("S4");
        assert_eq!(ws.activity_status(lapsed), ActivityStatus::NotSaved);
        // Nor does the refusal of a claim that is no attempt (an admin's
        // accept) end it.
        let (o, d) = finish_as(&ws, "alice", Some("S5"));
        assert_eq!(accept_by(&ws, &o, None).1, ClaimOutcome::Queued);
        assert_eq!(serve(&ws, 1000, NOW), ["S5"]);
        let k = ("S5".to_string(), o.pair_id, d.device_id());
        assert_eq!(
            answer(&ws, 1000, &k, ClaimAnswer::Refused, NOW),
            ClaimNoted::Refused
        );
        assert_eq!(ws.activity_status(NOW), ActivityStatus::NotSaved);
    }

    #[test]
    fn a_failed_replacement_removes_the_old_owner() {
        let t = tempfile::tempdir().unwrap();
        let dir = dir_in(t.path());
        let (ws, _) = Workspace::open(dir.clone());
        confirmed(&ws, "alice", 1000, "S1", CLAIM);
        let k = attempt(&ws, "alice", 1000, "S2");
        serve(&ws, 1000, NOW);
        let blocker = block_owner_save(&dir);
        assert_eq!(
            answer(&ws, 1000, &k, ClaimAnswer::Ok(CLAIM2), NOW),
            ClaimNoted::NotSaved
        );
        // Its claim is over: gone from memory and disk.
        assert_eq!(ws.activity_owner(), None);
        assert!(!dir.join(ACTIVITY_OWNER_FILE).exists());
        assert_eq!(Workspace::open(dir.clone()).0.activity_owner(), None);
        assert_eq!(sessions(&ws), ["S2"]);
        std::fs::remove_dir(blocker).unwrap();
        assert_eq!(
            answer(&ws, 1000, &k, ClaimAnswer::Ok(CLAIM2), NOW),
            ClaimNoted::Confirmed
        );
        assert_eq!(ws.activity_owner().unwrap().claim, CLAIM2);
    }

    /// The directory takes no change, so the old file can be neither
    /// replaced nor removed: it is emptied, which a restart reads as no
    /// owner.
    #[test]
    fn an_owner_file_that_cannot_be_removed_is_emptied() {
        if rustix::process::geteuid().is_root() {
            return; // root writes to any directory
        }
        let t = tempfile::tempdir().unwrap();
        let dir = dir_in(t.path());
        let (ws, _) = Workspace::open(dir.clone());
        confirmed(&ws, "alice", 1000, "S1", CLAIM);
        let k = attempt(&ws, "alice", 1000, "S2");
        serve(&ws, 1000, NOW);
        let set = |m| std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(m)).unwrap();
        set(0o500);
        let noted = answer(&ws, 1000, &k, ClaimAnswer::Ok(CLAIM2), NOW);
        let again = Workspace::open(dir.clone()).0.activity_owner();
        set(0o700);
        assert_eq!(noted, ClaimNoted::NotSaved);
        assert_eq!(ws.activity_owner(), None);
        assert_eq!(again, None);
    }

    #[test]
    fn a_v1_owner_file_is_no_owner() {
        let t = tempfile::tempdir().unwrap();
        let dir = dir_in(t.path());
        drop(Workspace::open(dir.clone()));
        let file = dir.join(ACTIVITY_OWNER_FILE);
        let v1 = br#"{"v":1,"user":"alice","uid":1000,"since":1000}"#;
        std::fs::write(&file, v1).unwrap();
        let (ws, w) = Workspace::open(dir.clone());
        assert!(w.is_none(), "the Workspace itself stays usable");
        assert_eq!(ws.activity_owner(), None);
        assert_eq!(std::fs::read(&file).unwrap(), v1, "left as it is");
        // It blocks nobody; the next confirmed claim replaces it.
        confirmed(&ws, "bob", 1001, "S1", CLAIM);
        assert_eq!(
            Workspace::open(dir).0.activity_owner().map(|o| o.uid),
            Some(1001)
        );
    }

    #[test]
    fn activity_status_follows_the_attempts() {
        let ws = Workspace::memory();
        let lapsed = NOW + HUB_CLAIM_TTL_SECS;
        assert_eq!(ws.activity_status(NOW), ActivityStatus::None);
        attempt(&ws, "alice", 1000, "S1");
        assert_eq!(ws.activity_status(NOW), ActivityStatus::Waiting);
        // The status itself notices the lapse.
        assert_eq!(ws.activity_status(lapsed), ActivityStatus::NotConfirmed);
        // A new attempt waits again; refused, it is not confirmed.
        let k = attempt(&ws, "alice", 1000, "S2");
        assert_eq!(ws.activity_status(NOW), ActivityStatus::Waiting);
        serve(&ws, 1000, NOW);
        answer(&ws, 1000, &k, ClaimAnswer::Refused, NOW);
        assert_eq!(ws.activity_status(NOW), ActivityStatus::NotConfirmed);
        // A release request clears that, and ends attempts quietly.
        attempt(&ws, "alice", 1000, "S3");
        ws.request_hub_release(NOW, 0);
        assert_eq!(ws.activity_status(lapsed), ActivityStatus::None);
        let ws = Workspace::memory();
        confirmed(&ws, "alice", 1000, "S4", CLAIM);
        assert_eq!(ws.activity_status(NOW), ActivityStatus::On(alice_owner()));
        // A further attempt changes nothing while there is an owner.
        attempt(&ws, "alice", 1000, "S5");
        assert_eq!(
            ws.activity_status(lapsed),
            ActivityStatus::On(alice_owner())
        );
        // An admin's accept is no attempt: nobody waits for an owner.
        let ws = Workspace::memory();
        let (o, _) = finish_as(&ws, "alice", Some("S6"));
        accept_by(&ws, &o, None);
        assert_eq!(ws.activity_status(NOW), ActivityStatus::None);
        assert_eq!(ws.activity_status(lapsed), ActivityStatus::None);
    }

    #[test]
    fn debug_output_has_no_claim_id() {
        let o = alice_owner();
        for s in [
            format!("{o:?}"),
            format!("{o:#?}"),
            format!("{:?}", ActivityStatus::On(o.clone())),
        ] {
            assert!(s.contains("alice") && !s.contains(CLAIM), "{s}");
        }
    }

    #[test]
    fn non_hub_pairing_sets_no_owner() {
        let t = tempfile::tempdir().unwrap();
        let dir = dir_in(t.path());
        let (ws, _) = Workspace::open(dir.clone());
        let (o, _) = finish_as(&ws, "alice", None);
        let (_, outcome) = accept_by(&ws, &o, Some((1000, None)));
        assert_eq!(outcome, ClaimOutcome::NotHub);
        assert_eq!(ws.activity_owner(), None);
        assert!(ws.hub_claims(NOW).is_empty());
        assert!(!dir.join(ACTIVITY_OWNER_FILE).exists());
    }

    #[test]
    fn second_hub_pairing_does_not_move_the_confirmed_owner() {
        let t = tempfile::tempdir().unwrap();
        let dir = dir_in(t.path());
        let (ws, _) = Workspace::open(dir.clone());
        confirmed(&ws, "alice", 1000, "S1", CLAIM);
        // bob hub-pairs and accepts his own offer: paired, but no claim.
        let (o, d) = finish_as(&ws, "bob", Some("S2"));
        let (dev, outcome) = accept_by(&ws, &o, Some((1001, None)));
        assert_eq!(outcome, ClaimOutcome::RefusedOtherOwner);
        assert_eq!(dev.state, DeviceState::Active);
        assert_eq!(
            ws.device(&d.device_id()).unwrap().state,
            DeviceState::Active
        );
        assert_eq!(ws.activity_owner(), Some(alice_owner()));
        // An accept with no accepter while an owner exists: no claim either.
        let (o, _) = finish_as(&ws, "bob", Some("S3"));
        assert_eq!(accept_by(&ws, &o, None).1, ClaimOutcome::RefusedOtherOwner);
        // An admin accepts a further pairing of the owner's: no claim, and
        // none is needed.
        let (o, _) = finish_as(&ws, "alice", Some("S7"));
        assert_eq!(accept_by(&ws, &o, None).1, ClaimOutcome::OwnerHasClaim);
        // The owner was set with no SID: an accepter with a SID is another
        // principal, even with the owner's uid.
        let (o, _) = finish_as(&ws, "alice", Some("S5"));
        let (_, outcome) = accept_by(&ws, &o, Some((1000, Some("S-1-5-21-9".into()))));
        assert_eq!(
            outcome,
            ClaimOutcome::RefusedOtherOwner,
            "a SID on only one side is not the same principal"
        );
        // The owner's uid under another name is not the owner.
        let (o, _) = finish_as(&ws, "carol", Some("S6"));
        assert_eq!(
            accept_by(&ws, &o, Some((1000, None))).1,
            ClaimOutcome::RefusedOtherOwner
        );
        assert!(ws.hub_claims(NOW).is_empty());
        // The owner's uid with no SID: the same principal.
        attempt(&ws, "alice", 1000, "S4");
        assert_eq!(sessions(&ws), ["S4"]);
        assert_eq!(ws.activity_owner(), Some(alice_owner()));
        let (again, _) = Workspace::open(dir);
        assert_eq!(again.activity_owner(), Some(alice_owner()));
    }

    #[test]
    fn a_claim_of_an_admin_accept_is_dropped_for_an_attempt() {
        let ws = Workspace::memory();
        // An admin accepts alice's hub offer: a claim, but no attempt.
        let (o, d) = finish_as(&ws, "alice", Some("S1"));
        assert_eq!(accept_by(&ws, &o, None).1, ClaimOutcome::Queued);
        assert_eq!(serve(&ws, 1000, NOW), ["S1"]);
        // bob then accepts his own hub offer: only his claim is sent.
        attempt(&ws, "bob", 1001, "S2");
        assert_eq!(sessions(&ws), ["S2"]);
        // The answer to the dropped one counts for nothing.
        let k = ("S1".to_string(), o.pair_id, d.device_id());
        assert_eq!(
            answer(&ws, 1000, &k, ClaimAnswer::Ok(CLAIM), NOW),
            ClaimNoted::Unknown
        );
        assert_eq!(ws.activity_owner(), None);
    }

    #[test]
    fn activity_owner_with_a_sid_needs_that_sid() {
        let o = ActivityOwner {
            sid: Some("S-1-5-21-1".into()),
            ..alice_owner()
        };
        assert!(o.is(1000, Some("S-1-5-21-1")));
        assert!(!o.is(1000, Some("S-1-5-21-2")));
        assert!(!o.is(1000, None));
        // The SID decides: the uid is an elevation-dependent label there.
        assert!(o.is(0, Some("S-1-5-21-1")));
        assert!(alice_owner().is(1000, None));
        assert!(!alice_owner().is(1001, None));
        // A SID on one side only is never the same principal.
        assert!(!alice_owner().is(1000, Some("S-1-5-21-1")));
    }

    #[test]
    fn only_a_confirmed_release_clears_the_confirmed_owner() {
        let t = tempfile::tempdir().unwrap();
        let dir = dir_in(t.path());
        let (ws, _) = Workspace::open(dir.clone());
        confirmed(&ws, "alice", 1000, "S1", CLAIM);
        // Asked for, not confirmed: the owner stays.
        ws.request_hub_release(NOW, 1000);
        let id = ws.hub_release_for(1000, NOW).unwrap();
        ws.note_hub_released(1001, &id);
        assert_eq!(ws.activity_owner(), Some(alice_owner()));
        ws.note_hub_released(1000, &id);
        assert_eq!(ws.activity_owner(), None);
        assert!(!dir.join(ACTIVITY_OWNER_FILE).exists());
        let (again, _) = Workspace::open(dir.clone());
        assert_eq!(again.activity_owner(), None);
        drop(again);
        // A new owner, then a release whose file cannot be removed: the
        // owner stays in memory (fail closed: it keeps refusing other
        // users' claims), and on disk only when the file itself remains
        // (here a directory took its place, which a restart reads as no
        // owner).
        confirmed(&ws, "bob", 1001, "S2", CLAIM2);
        let file = dir.join(ACTIVITY_OWNER_FILE);
        std::fs::remove_file(&file).unwrap();
        std::fs::create_dir(&file).unwrap();
        std::fs::write(file.join("x"), b"x").unwrap();
        ws.request_hub_release(NOW, 1000);
        let id = ws.hub_release_for(1000, NOW).unwrap();
        ws.note_hub_released(1000, &id);
        assert_eq!(ws.activity_owner().map(|o| o.uid), Some(1001));
        let (o, _) = finish_as(&ws, "alice", Some("S3"));
        assert_eq!(
            accept_by(&ws, &o, Some((1000, None))).1,
            ClaimOutcome::RefusedOtherOwner
        );
    }

    /// The directory takes no change, but the file does: a confirmed
    /// release empties it, so the owner is gone, also after a restart.
    #[test]
    fn a_released_owner_file_that_cannot_be_removed_is_emptied() {
        if rustix::process::geteuid().is_root() {
            return; // root writes to any directory
        }
        let t = tempfile::tempdir().unwrap();
        let dir = dir_in(t.path());
        let (ws, _) = Workspace::open(dir.clone());
        confirmed(&ws, "alice", 1000, "S1", CLAIM);
        ws.request_hub_release(NOW, 1000);
        let id = ws.hub_release_for(1000, NOW).unwrap();
        let set = |m| std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(m)).unwrap();
        set(0o500);
        ws.note_hub_released(1000, &id);
        let again = Workspace::open(dir.clone()).0.activity_owner();
        set(0o700);
        assert_eq!(ws.activity_owner(), None);
        assert_eq!(again, None);
        // Another user's pairing is free to claim.
        confirmed(&ws, "bob", 1001, "S2", CLAIM2);
        assert_eq!(
            Workspace::open(dir).0.activity_owner().map(|o| o.uid),
            Some(1001)
        );
    }

    #[test]
    fn malformed_owner_file_is_no_owner() {
        let t = tempfile::tempdir().unwrap();
        let dir = dir_in(t.path());
        drop(Workspace::open(dir.clone()));
        let file = dir.join(ACTIVITY_OWNER_FILE);
        let full = |v: u32, claim: &str| {
            format!(r#"{{"v":{v},"user":"alice","uid":1000,"since":1000,"claim":"{claim}"}}"#)
        };
        let good = full(2, CLAIM);
        for bad in [
            "",
            "{",
            &good.replace("}", r#","x":1}"#),
            r#"{"v":2,"user":"alice","uid":1000,"since":1000}"#,
            &good.replace(r#""uid":1000,"#, ""),
            &good.replace("1000,\"since", "\"1000\",\"since"),
            &full(1, CLAIM),
            &full(3, CLAIM),
            &full(2, ""),
            &full(2, &CLAIM[1..]),
            &full(2, &CLAIM.to_uppercase()),
        ] {
            assert_ne!(bad, good);
            std::fs::write(&file, bad).unwrap();
            let (ws, w) = Workspace::open(dir.clone());
            assert!(w.is_none(), "the Workspace itself stays usable");
            assert_eq!(ws.activity_owner(), None, "{bad}");
        }
        // A link to a good file is not the marker.
        let real = dir.join("owner.json");
        std::fs::write(&real, &good).unwrap();
        std::fs::remove_file(&file).unwrap();
        std::os::unix::fs::symlink(&real, &file).unwrap();
        assert_eq!(Workspace::open(dir.clone()).0.activity_owner(), None);
        std::fs::remove_file(&file).unwrap();
        std::fs::write(&file, good).unwrap();
        assert_eq!(Workspace::open(dir).0.activity_owner(), Some(alice_owner()));
    }

    #[test]
    fn claim_and_release_sign_under_their_own_domains() {
        let ws = Workspace::memory();
        let pubkey = b64::dec_n::<65>(ws.hello()["machine_pub"].as_str().unwrap()).unwrap();
        for (p, dom) in [
            (SignPurpose::HubClaim, saiife_wire::seal::HUB_CLAIM_DOMAIN),
            (
                SignPurpose::HubRelease,
                saiife_wire::seal::HUB_RELEASE_DOMAIN,
            ),
            (
                SignPurpose::HubEvents,
                saiife_wire::events::EVENTS_DOMAIN_V2,
            ),
            (SignPurpose::RulesAck, saiife_wire::rules::RULES_ACK_DOMAIN),
        ] {
            let sig = ws.sign(p, b"x").unwrap();
            assert!(saiife_wire::sig::verify_p256_domain(
                &pubkey, dom, b"x", &sig
            ));
            assert!(!saiife_wire::sig::verify_p256_domain(
                &pubkey,
                saiife_wire::seal::HUB_HELLO_DOMAIN,
                b"x",
                &sig
            ));
        }
    }
}
