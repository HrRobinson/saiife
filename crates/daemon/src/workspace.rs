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
    /// An activity batch (`saiife_wire::events::EVENTS_DOMAIN`, over
    /// `saiife_wire::events::events_msg`); only `workspace.hub.outbox`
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
}

/// The local user whose hub link owns the machine's activity: the uid that
/// accepted a hub pairing it began itself. Only that uid (and, on Windows,
/// that SID) reads or acks the activity batches. The first accepted hub
/// pairing sets it; only a confirmed hub release clears it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActivityOwner {
    /// Always 1.
    pub v: u32,
    /// The offer's owner (the device's `owner_user`).
    pub user: String,
    pub uid: u32,
    /// Windows: the accepting token's user SID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
    /// When the hub pairing was accepted (seconds since the epoch).
    pub since: u64,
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
    /// The claim is queued; the activity owner did not change.
    Queued,
    /// The accepter became the activity owner, then the claim was queued.
    OwnerSet,
    /// Another local user owns the machine's hub claim: no claim is sent.
    /// The device is paired locally only.
    RefusedOtherOwner,
    /// The activity-owner marker could not be saved: no claim is sent. The
    /// device is paired locally only.
    OwnerNotSaved,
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
            SignPurpose::HubEvents => saiife_wire::events::EVENTS_DOMAIN,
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
    /// request whose proof verified is held.
    hub_sessions: std::collections::HashMap<String, String>,
    /// Accepted hub pairings whose claim the link sends.
    hub_claims: Vec<HubClaim>,
    /// A release of the hub claim, waiting for the hub link.
    hub_release: Option<HubRelease>,
    /// Releases the hub confirmed, since this opened.
    hub_releases: u64,
    /// The local user whose hub link owns the activity (`activity-owner.json`).
    activity_owner: Option<ActivityOwner>,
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
        let device = offers.request(req, devices, now)?;
        match offers.status(&req.pair_id, now) {
            PairStatus::Requested { short_code, .. } => {
                if let Some(c) = passkey {
                    g.passkeys.insert(req.pair_id.clone(), c);
                }
                if let Some(s) = hub_session {
                    g.hub_sessions.insert(req.pair_id.clone(), s.to_string());
                }
                Ok((device, short_code))
            }
            _ => Err(WireError::PairExpired),
        }
    }

    pub fn pair_status(&self, pair_id: &str, now: u64) -> PairStatus {
        self.inner().offers.status(pair_id, now)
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
    /// is the user who began the offer. On an accepted hub pairing:
    /// - no activity owner yet and an `accepter`: the marker is saved first,
    ///   then the claim is queued ([`ClaimOutcome::OwnerSet`]); a marker
    ///   that cannot be saved queues no claim ([`ClaimOutcome::OwnerNotSaved`]);
    /// - an owner that is the `accepter`, or no owner and no `accepter`: the
    ///   claim is queued ([`ClaimOutcome::Queued`]);
    /// - an owner that is not the `accepter` (or no `accepter`): no claim
    ///   ([`ClaimOutcome::RefusedOtherOwner`]), so no other uid's claim is
    ///   sent while an owner exists.
    ///
    /// In the last two refusals the device is paired locally all the same.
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
        let outcome = match (&g.activity_owner, accepter) {
            (Some(o), Some((uid, sid))) if o.is(uid, sid.as_deref()) => ClaimOutcome::Queued,
            (Some(_), _) => ClaimOutcome::RefusedOtherOwner,
            (None, None) => ClaimOutcome::Queued,
            (None, Some((uid, sid))) => {
                let owner = ActivityOwner {
                    v: 1,
                    user: device.owner_user.clone(),
                    uid,
                    sid,
                    since: now,
                };
                // The marker first: a claim never goes out for an owner
                // that is not on disk.
                match self.save_activity_owner(&owner) {
                    Ok(()) => {
                        // A claim queued before there was an owner (an
                        // admin's accept of another user's offer) is not
                        // sent once the owner is someone else.
                        g.hub_claims.retain(|c| c.owner_user == owner.user);
                        g.activity_owner = Some(owner);
                        ClaimOutcome::OwnerSet
                    }
                    Err(e) => {
                        eprintln!(
                            "saiifed: warning: the activity owner was not saved ({e}); \
                             no hub claim is sent for this pairing"
                        );
                        ClaimOutcome::OwnerNotSaved
                    }
                }
            }
        };
        if matches!(outcome, ClaimOutcome::Queued | ClaimOutcome::OwnerSet) {
            g.hub_claims.push(HubClaim {
                pair_session,
                pair_id: pair_id.to_string(),
                device_id: device.id.clone(),
                owner_user: device.owner_user.clone(),
                until: now + HUB_CLAIM_TTL_SECS,
            });
        }
        Ok(Some((device, outcome)))
    }

    /// The local user whose hub link owns the machine's activity, if any.
    pub fn activity_owner(&self) -> Option<ActivityOwner> {
        self.inner().activity_owner.clone()
    }

    /// The accepted hub pairings whose claims the link sends (lapsed ones
    /// are dropped first). While an activity owner exists only that user's
    /// claims are kept: no other user's claim is ever sent (fail closed).
    pub fn hub_claims(&self, now: u64) -> Vec<HubClaim> {
        let mut g = self.inner();
        let Inner {
            hub_claims,
            activity_owner,
            ..
        } = &mut *g;
        hub_claims.retain(|c| {
            now < c.until
                && activity_owner
                    .as_ref()
                    .is_none_or(|o| c.owner_user == o.user)
        });
        g.hub_claims.clone()
    }

    /// The owner gives up the machine's hub claim: claims not sent yet and
    /// hub pairings not decided yet are dropped (they would claim again),
    /// and the link of `requester` (the admin's uid) sends the hub a release
    /// until the hub confirms it or [`HUB_RELEASE_TTL_SECS`] pass. Each
    /// release gets a fresh random id that its confirmation must carry.
    /// Returns [`Workspace::hub_releases`] as it was, so the caller can wait
    /// for it to grow.
    pub fn request_hub_release(&self, now: u64, requester: u32) -> u64 {
        let mut id = [0u8; 16];
        // SystemRandom only fails when the OS has no randomness at all.
        ring::rand::SecureRandom::fill(&self.rng, &mut id).expect("system randomness");
        let mut g = self.inner();
        g.hub_claims.clear();
        g.hub_sessions.clear();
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
        if g.hub_release.as_ref().is_some_and(|r| now >= r.until) {
            g.hub_release = None;
        }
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
    /// removed, then the memory copy. When the removal fails the owner
    /// stays in memory, and on disk when the file itself remains, and a
    /// warning is logged: a leftover marker only keeps the old owner, which
    /// refuses every other user's hub claim, never grants anyone activity.
    /// The next confirmed release tries again.
    pub fn note_hub_released(&self, uid: u32, id: &str) {
        let mut g = self.inner();
        if g.hub_release
            .as_ref()
            .is_some_and(|r| r.requester == uid && r.id == id)
        {
            g.hub_release = None;
            g.hub_releases += 1;
            match self.remove_activity_owner() {
                Ok(()) => g.activity_owner = None,
                Err(e) => eprintln!(
                    "saiifed: warning: the hub claim is released, but {ACTIVITY_OWNER_FILE} \
                     could not be removed ({e}); its owner stays the activity owner \
                     until a later release removes it"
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
}

/// `activity-owner.json`: missing is no owner; a file that is not a
/// regular file, cannot be read, does not parse or is not `v: 1` is no
/// owner too, with one warning (fail closed: no activity is sent).
fn load_activity_owner(path: &Path) -> Option<ActivityOwner> {
    let warn = |why: &str| {
        eprintln!(
            "saiifed: warning: {ACTIVITY_OWNER_FILE} is not usable ({why}); no activity \
             is sent until the hub claim's owner pairs over the hub again"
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
        Ok(o) if o.v == 1 => Some(o),
        Ok(o) => warn(&format!("version {}", o.v)),
        Err(e) => warn(&e.to_string()),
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
            v: 1,
            user: "alice".into(),
            uid: 1000,
            sid: None,
            since: NOW,
        }
    }

    #[test]
    fn hub_pairing_accept_by_its_owner_sets_the_activity_owner() {
        let t = tempfile::tempdir().unwrap();
        let dir = dir_in(t.path());
        let (ws, _) = Workspace::open(dir.clone());
        assert_eq!(ws.activity_owner(), None);
        let (o, d) = finish_as(&ws, "alice", Some("S1"));
        let (dev, outcome) = accept_by(&ws, &o, Some((1000, None)));
        assert_eq!(outcome, ClaimOutcome::OwnerSet);
        assert_eq!(dev.id, d.device_id());
        assert_eq!(ws.activity_owner(), Some(alice_owner()));
        assert_eq!(ws.hub_claims(NOW).len(), 1);
        let file = dir.join(ACTIVITY_OWNER_FILE);
        assert_eq!(mode(&file), 0o600);
        let v: serde_json::Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        assert_eq!(
            v,
            serde_json::json!({"v": 1, "user": "alice", "uid": 1000, "since": NOW})
        );
        let (again, w) = Workspace::open(dir);
        assert!(w.is_none());
        assert_eq!(again.activity_owner(), Some(alice_owner()));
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
    fn accept_by_another_uid_sets_no_owner() {
        let t = tempfile::tempdir().unwrap();
        let dir = dir_in(t.path());
        let (ws, _) = Workspace::open(dir.clone());
        let (o, _) = finish_as(&ws, "alice", Some("S1"));
        // An admin who did not begin the offer: no accepter.
        let (_, outcome) = accept_by(&ws, &o, None);
        assert_eq!(outcome, ClaimOutcome::Queued);
        assert_eq!(ws.activity_owner(), None);
        let c = ws.hub_claims(NOW);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].pair_session, "S1");
        assert!(!dir.join(ACTIVITY_OWNER_FILE).exists());
    }

    #[test]
    fn second_hub_pairing_does_not_move_the_activity_owner() {
        let t = tempfile::tempdir().unwrap();
        let dir = dir_in(t.path());
        let (ws, _) = Workspace::open(dir.clone());
        let (o, _) = finish_as(&ws, "alice", Some("S1"));
        assert_eq!(
            accept_by(&ws, &o, Some((1000, None))).1,
            ClaimOutcome::OwnerSet
        );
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
        // The owner was set with no SID: an accepter with a SID is another
        // principal, even with the owner's uid.
        let (o, _) = finish_as(&ws, "alice", Some("S5"));
        let (_, outcome) = accept_by(&ws, &o, Some((1000, Some("S-1-5-21-9".into()))));
        assert_eq!(
            outcome,
            ClaimOutcome::RefusedOtherOwner,
            "a SID on only one side is not the same principal"
        );
        // The owner's uid with no SID: the same principal.
        let (o, _) = finish_as(&ws, "alice", Some("S4"));
        let (_, outcome) = accept_by(&ws, &o, Some((1000, None)));
        assert_eq!(
            outcome,
            ClaimOutcome::Queued,
            "no SID on either side: uid decides"
        );
        let sessions: Vec<String> = ws
            .hub_claims(NOW)
            .into_iter()
            .map(|c| c.pair_session)
            .collect();
        assert_eq!(sessions, ["S1", "S4"]);
        let (again, _) = Workspace::open(dir);
        assert_eq!(again.activity_owner(), Some(alice_owner()));
    }

    #[test]
    fn a_claim_queued_before_the_owner_is_dropped_for_another_owner() {
        let t = tempfile::tempdir().unwrap();
        let (ws, _) = Workspace::open(dir_in(t.path()));
        // An admin accepts alice's hub offer: no accepter, so no owner.
        let (o, _) = finish_as(&ws, "alice", Some("S1"));
        assert_eq!(accept_by(&ws, &o, None).1, ClaimOutcome::Queued);
        assert_eq!(ws.hub_claims(NOW).len(), 1);
        // bob then accepts his own hub offer and becomes the owner.
        let (o, _) = finish_as(&ws, "bob", Some("S2"));
        assert_eq!(
            accept_by(&ws, &o, Some((1001, None))).1,
            ClaimOutcome::OwnerSet
        );
        let sessions: Vec<String> = ws
            .hub_claims(NOW)
            .into_iter()
            .map(|c| c.pair_session)
            .collect();
        assert_eq!(sessions, ["S2"]);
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
    fn owner_write_failure_queues_no_claim() {
        let t = tempfile::tempdir().unwrap();
        let dir = dir_in(t.path());
        let (ws, _) = Workspace::open(dir.clone());
        // A directory where the temp file goes: the marker cannot be staged.
        std::fs::create_dir(dir.join(format!(".{ACTIVITY_OWNER_FILE}.tmp"))).unwrap();
        let (o, d) = finish_as(&ws, "alice", Some("S1"));
        let (_, outcome) = accept_by(&ws, &o, Some((1000, None)));
        assert_eq!(outcome, ClaimOutcome::OwnerNotSaved);
        assert!(ws.hub_claims(NOW).is_empty());
        assert_eq!(ws.activity_owner(), None);
        assert_eq!(
            ws.device(&d.device_id()).unwrap().state,
            DeviceState::Active
        );
        assert!(!dir.join(ACTIVITY_OWNER_FILE).exists());
    }

    #[test]
    fn confirmed_release_clears_the_owner() {
        let t = tempfile::tempdir().unwrap();
        let dir = dir_in(t.path());
        let (ws, _) = Workspace::open(dir.clone());
        let (o, _) = finish_as(&ws, "alice", Some("S1"));
        accept_by(&ws, &o, Some((1000, None)));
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
        let (o, _) = finish_as(&ws, "bob", Some("S2"));
        assert_eq!(
            accept_by(&ws, &o, Some((1001, None))).1,
            ClaimOutcome::OwnerSet
        );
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

    #[test]
    fn malformed_owner_file_is_no_owner() {
        let t = tempfile::tempdir().unwrap();
        let dir = dir_in(t.path());
        drop(Workspace::open(dir.clone()));
        let file = dir.join(ACTIVITY_OWNER_FILE);
        let good = br#"{"v":1,"user":"alice","uid":1000,"since":1000}"#;
        for bad in [
            &b"{"[..],
            br#"{"v":1,"user":"alice","uid":1000,"since":1000,"x":1}"#,
            br#"{"v":2,"user":"alice","uid":1000,"since":1000}"#,
            br#"{"v":1,"user":"alice","since":1000}"#,
            br#"{"v":1,"user":"alice","uid":"1000","since":1000}"#,
        ] {
            std::fs::write(&file, bad).unwrap();
            let (ws, w) = Workspace::open(dir.clone());
            assert!(w.is_none(), "the Workspace itself stays usable");
            assert_eq!(
                ws.activity_owner(),
                None,
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
        // A link to a good file is not the marker.
        let real = dir.join("owner.json");
        std::fs::write(&real, good).unwrap();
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
            (SignPurpose::HubEvents, saiife_wire::events::EVENTS_DOMAIN),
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
