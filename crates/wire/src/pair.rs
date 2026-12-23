//! Pairing offers: the QR fragment, the proof, the short code and the
//! offer book. A browser proves it saw the QR (HMAC over the secret); the
//! owner then confirms on the machine by comparing the short codes.

use crate::device::{Device, DeviceList, DeviceState};
use crate::sig::{device_id_of, machine_id_of, MachineKey};
use crate::{b64, frame::strict_json, WireError};
use ring::rand::SecureRandom;
use sha2::{Digest, Sha256};
use std::collections::HashMap;

pub const OFFER_TTL_SECS: u64 = 300;
pub const MAX_OPEN_OFFERS: usize = 4;
pub const PAIR_PROOF_DOMAIN: &[u8] = b"saiife-pair-v1\n";
pub const SHORT_CODE_DOMAIN: &[u8] = b"saiife-pair-code-v1\n";
/// The domain of the device key's signature over a passkey attestation (plan 31).
pub const PASSKEY_DOMAIN: &[u8] = b"saiife-pair-passkey-v1 sig\n";
/// The domain of the passkey create challenge.
pub const PASSKEY_CHALLENGE_DOMAIN: &[u8] = b"saiife-pair-passkey-v1\n";
/// Domains of the app touch key's proof of possession (DER, by the touch key)
/// and of the device key's signature over the same binding message.
pub const APP_KEY_POP_DOMAIN: &[u8] = b"saiife-pair-app-key-v1 pop\n";
pub const APP_KEY_SIG_DOMAIN: &[u8] = b"saiife-pair-app-key-v1 sig\n";
/// The same two for the read key (both signatures raw r||s).
pub const READ_KEY_POP_DOMAIN: &[u8] = b"saiife-pair-read-key-v1 pop\n";
pub const READ_KEY_SIG_DOMAIN: &[u8] = b"saiife-pair-read-key-v1 sig\n";
const MAX_LABEL_CHARS: usize = 40;

#[derive(Clone)]
pub struct PairOffer {
    /// 8 random bytes, b64u.
    pub pair_id: String,
    pub secret: [u8; 32],
    pub machine_id: String,
    pub machine_pub: [u8; 65],
    pub expires_at: u64,
    pub owner_user: String,
    pub label_hint: Option<String>,
}

impl std::fmt::Debug for PairOffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PairOffer")
            .field("pair_id", &self.pair_id)
            .field("secret", &"<redacted>")
            .field("machine_id", &self.machine_id)
            .field("expires_at", &self.expires_at)
            .field("owner_user", &self.owner_user)
            .field("label_hint", &self.label_hint)
            .finish_non_exhaustive()
    }
}

/// The URL fragment payload: b64u of compact JSON.
pub fn fragment(o: &PairOffer) -> String {
    let j = serde_json::json!({
        "v": 1,
        "pair_id": o.pair_id,
        "secret": b64::enc(&o.secret),
        "machine_id": o.machine_id,
        "machine_pub": b64::enc(&o.machine_pub),
    });
    b64::enc(j.to_string().as_bytes())
}

/// Strict inverse of `fragment`: (pair_id, secret, machine_id, machine_pub).
pub fn parse_fragment(s: &str) -> Result<(String, [u8; 32], String, [u8; 65]), WireError> {
    let bad = |m: &str| WireError::Malformed(format!("pairing fragment: {m}"));
    let raw = b64::dec(s)?;
    let v = strict_json(&raw).ok_or_else(|| bad("not strict JSON"))?;
    let o = v.as_object().ok_or_else(|| bad("not an object"))?;
    if o.len() != 5 || o.get("v").and_then(|x| x.as_u64()) != Some(1) {
        return Err(bad("wrong fields or version"));
    }
    let get = |k: &str| {
        o.get(k)
            .and_then(|x| x.as_str())
            .ok_or_else(|| bad("missing field"))
    };
    let pair_id = get("pair_id")?.to_string();
    if b64::dec_n::<8>(&pair_id).is_err() {
        return Err(bad("pair_id"));
    }
    let secret = b64::dec_n::<32>(get("secret")?)?;
    let machine_id = get("machine_id")?.to_string();
    let machine_pub = b64::dec_n::<65>(get("machine_pub")?)?;
    if machine_id_of(&machine_pub) != machine_id {
        return Err(bad("machine_id does not match machine_pub"));
    }
    Ok((pair_id, secret, machine_id, machine_pub))
}

#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairRequest {
    pub pair_id: String,
    pub device_pub: String,
    pub label: String,
    pub proof: String,
    /// A passkey made with this pairing (plan 31); held with the offer until
    /// the owner confirms.
    #[serde(default)]
    pub passkey: Option<PasskeyAttestation>,
    /// The phone app's touch key (CLI-T1).
    #[serde(default)]
    pub app_key: Option<AppKey>,
    /// The phone app's read key (CLI-K1; stored only).
    #[serde(default)]
    pub read_key: Option<ReadKey>,
}

/// The app's touch key made during pairing (all fields base64url).
/// `pop_sig` is DER ECDSA by the touch key over `APP_KEY_POP_DOMAIN || msg`;
/// `device_sig` is raw 64 by the device key over `APP_KEY_SIG_DOMAIN || msg`.
#[derive(Debug, Clone, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct AppKey {
    pub public_key: String,
    pub credential_id: String,
    pub pop_sig: String,
    pub device_sig: String,
    /// The touch key's Android Key Attestation chain (M3): DER
    /// certificates, base64url, leaf first, made with
    /// [`crate::attest::attestation_challenge`]. Empty or absent: not
    /// attested.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attestation: Vec<String>,
    /// The touch key's Apple App Attest (iPhone), made over
    /// [`crate::apple_attest::apple_client_data_hash`]. Never together
    /// with `attestation`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apple_attest: Option<AppleAttest>,
}

/// An App Attest of the iPhone app's touch key: the App Attest key id (32
/// bytes) and the attestation object (CBOR), both base64url.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct AppleAttest {
    pub key_id: String,
    pub object: String,
}

/// The app's read key; both signatures raw 64 under the `READ_KEY_*` domains.
#[derive(Debug, Clone, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReadKey {
    pub public_key: String,
    pub pop_sig: String,
    pub device_sig: String,
}

/// What both signatures of a key binding cover: pair_id ASCII || device_pub
/// || key_pub (the signer adds the domain).
pub fn key_binding_msg(pair_id: &str, device_pub: &[u8; 65], key_pub: &[u8; 65]) -> Vec<u8> {
    let mut m = Vec::with_capacity(pair_id.len() + 130);
    m.extend_from_slice(pair_id.as_bytes());
    m.extend_from_slice(device_pub);
    m.extend_from_slice(key_pub);
    m
}

fn bad_key(m: &str) -> WireError {
    WireError::Malformed(m.into())
}

/// Point, not the device key, and the device key's signature (raw 64).
fn check_bound_key(
    what: &str,
    pair_id: &str,
    device_pub: &[u8; 65],
    key_pub: &str,
    device_sig: &str,
    sig_domain: &[u8],
) -> Result<([u8; 65], Vec<u8>), WireError> {
    let kp = b64::dec_n::<65>(key_pub).map_err(|_| bad_key(&format!("{what} is not 65 bytes")))?;
    if !crate::sig::is_p256_point(&kp) {
        return Err(bad_key(&format!("{what} is not a P-256 point")));
    }
    if &kp == device_pub {
        return Err(bad_key(&format!("{what} is the device key")));
    }
    let msg = key_binding_msg(pair_id, device_pub, &kp);
    let ds = b64::dec_n::<64>(device_sig)
        .map_err(|_| bad_key(&format!("{what} device signature is malformed")))?;
    if !crate::sig::verify_p256_domain(device_pub, sig_domain, &msg, &ds) {
        return Err(bad_key(&format!("{what} device signature is wrong")));
    }
    Ok((kp, msg))
}

/// Verifies the app's touch key for this pairing; returns its public key.
pub fn verify_app_key(
    pair_id: &str,
    device_pub: &[u8; 65],
    k: &AppKey,
) -> Result<[u8; 65], WireError> {
    let (kp, msg) = check_bound_key(
        "app_key",
        pair_id,
        device_pub,
        &k.public_key,
        &k.device_sig,
        APP_KEY_SIG_DOMAIN,
    )?;
    if let Some(a) = &k.apple_attest {
        if !k.attestation.is_empty() {
            return Err(bad_key(
                "app_key carries both an Android and an Apple attestation",
            ));
        }
        let id_ok =
            b64::dec(&a.key_id).is_ok_and(|b| b.len() == crate::apple_attest::APPLE_ATTEST_KEY_ID);
        if !id_ok {
            return Err(bad_key("app_key App Attest key id is not 32 bytes"));
        }
        let obj_ok = b64::dec(&a.object)
            .is_ok_and(|b| (1..=crate::apple_attest::MAX_APPLE_ATTEST_OBJECT).contains(&b.len()));
        if !obj_ok {
            return Err(bad_key("app_key App Attest object is not 1 to 32768 bytes"));
        }
    }
    let cid =
        b64::dec(&k.credential_id).map_err(|_| bad_key("app_key credential id is malformed"))?;
    if cid != saiife_touch::app_credential_id(&kp) {
        return Err(bad_key("app_key credential id does not match the key"));
    }
    let pop = b64::dec(&k.pop_sig).map_err(|_| bad_key("app_key proof is malformed"))?;
    let m = [APP_KEY_POP_DOMAIN, msg.as_slice()].concat();
    ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_ASN1, &kp)
        .verify(&m, &pop)
        .map_err(|_| bad_key("app_key proof is wrong"))?;
    Ok(kp)
}

/// What the machine can attest about the app's touch key `key_pub` (from
/// [`verify_app_key`]) for this pairing, against `trust`
/// ([`crate::attest::Trust::machine`] outside tests): an
/// [`AppKeyAttestation`](saiife_touch::AppKeyAttestation), and why it is
/// [`NONE`](saiife_touch::AppKeyAttestation::NONE) when it is. An iPhone's
/// App Attest is checked against `apple`
/// ([`crate::apple_attest::AppleTrust::machine`] outside tests), an
/// Android chain against `trust`.
pub fn attest_app_key(
    pair_id: &str,
    device_pub: &[u8; 65],
    k: &AppKey,
    key_pub: &[u8; 65],
    trust: &crate::attest::Trust,
    apple: &crate::apple_attest::AppleTrust,
) -> (saiife_touch::AppKeyAttestation, Option<String>) {
    if let Some(a) = &k.apple_attest {
        if !k.attestation.is_empty() {
            return (
                saiife_touch::AppKeyAttestation::NONE,
                Some("both an Android and an Apple attestation".into()),
            );
        }
        let h = crate::apple_attest::apple_client_data_hash(pair_id, device_pub, key_pub);
        return crate::apple_attest::apple_attest_or_none(&a.key_id, &a.object, &h, apple);
    }
    let ch = crate::attest::attestation_challenge(pair_id, device_pub);
    crate::attest::attest_or_none(&k.attestation, &ch, key_pub, trust)
}

/// Verifies the app's read key for this pairing; returns its public key.
pub fn verify_read_key(
    pair_id: &str,
    device_pub: &[u8; 65],
    k: &ReadKey,
) -> Result<[u8; 65], WireError> {
    let (kp, msg) = check_bound_key(
        "read_key",
        pair_id,
        device_pub,
        &k.public_key,
        &k.device_sig,
        READ_KEY_SIG_DOMAIN,
    )?;
    let pop = b64::dec_n::<64>(&k.pop_sig).map_err(|_| bad_key("read_key proof is malformed"))?;
    if !crate::sig::verify_p256_domain(&kp, READ_KEY_POP_DOMAIN, &msg, &pop) {
        return Err(bad_key("read_key proof is wrong"));
    }
    Ok(kp)
}

/// A passkey created during pairing, with the device key's signature over it
/// (all fields base64url). The machine verifies and stores it only when the
/// owner confirms the pairing.
#[derive(Debug, Clone, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct PasskeyAttestation {
    pub credential_id: String,
    pub authenticator_data: String,
    pub client_data_json: String,
    pub device_sig: String,
}

/// The passkey create challenge: SHA-256(domain || pair_id ASCII || device_pub).
pub fn passkey_challenge(pair_id: &str, device_pub: &[u8; 65]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(PASSKEY_CHALLENGE_DOMAIN);
    h.update(pair_id.as_bytes());
    h.update(device_pub);
    h.finalize().into()
}

/// What the device key signs (under [`PASSKEY_DOMAIN`]): pair_id ASCII ||
/// credential id || SHA-256(authenticator data) || SHA-256(clientDataJSON),
/// the last three decoded.
pub fn passkey_sig_msg(pair_id: &str, p: &PasskeyAttestation) -> Result<Vec<u8>, WireError> {
    let cred = b64::dec(&p.credential_id)?;
    let ad = b64::dec(&p.authenticator_data)?;
    let cdj = b64::dec(&p.client_data_json)?;
    let mut m = Vec::with_capacity(pair_id.len() + cred.len() + 64);
    m.extend_from_slice(pair_id.as_bytes());
    m.extend_from_slice(&cred);
    m.extend_from_slice(&Sha256::digest(&ad));
    m.extend_from_slice(&Sha256::digest(&cdj));
    Ok(m)
}

fn hmac_key(secret: &[u8; 32]) -> ring::hmac::Key {
    ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret)
}

fn proof_msg(pair_id: &str, device_pub: &[u8; 65]) -> Vec<u8> {
    let mut m = Vec::with_capacity(PAIR_PROOF_DOMAIN.len() + pair_id.len() + 65);
    m.extend_from_slice(PAIR_PROOF_DOMAIN);
    m.extend_from_slice(pair_id.as_bytes());
    m.extend_from_slice(device_pub);
    m
}

/// HMAC-SHA256(secret, domain || pair_id ASCII || device_pub raw).
pub fn proof(secret: &[u8; 32], pair_id: &str, device_pub: &[u8; 65]) -> [u8; 32] {
    let tag = ring::hmac::sign(&hmac_key(secret), &proof_msg(pair_id, device_pub));
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

/// "NNN NNN", both screens compute it independently.
pub fn short_code(machine_pub: &[u8; 65], device_pub: &[u8; 65], secret: &[u8; 32]) -> String {
    let mut h = Sha256::new();
    h.update(SHORT_CODE_DOMAIN);
    h.update(machine_pub);
    h.update(device_pub);
    h.update(secret);
    let d = h.finalize();
    let n = u32::from_be_bytes([d[0], d[1], d[2], d[3]]) % 1_000_000;
    format!("{:03} {:03}", n / 1000, n % 1000)
}

fn check_label(l: &str) -> Result<(), WireError> {
    if l.chars().count() > MAX_LABEL_CHARS {
        return Err(WireError::Malformed("a label is 1 to 40 characters".into()));
    }
    saiife_touch::check_label(l).map_err(WireError::Malformed)
}

/// 65 bytes, 0x04 prefix, and ring accepts it as a P-256 point.
fn check_device_pub(p: &[u8; 65]) -> Result<(), WireError> {
    if crate::sig::is_p256_point(p) {
        Ok(())
    } else {
        Err(WireError::Malformed(
            "device_pub is not a P-256 point".into(),
        ))
    }
}

struct Entry {
    offer: PairOffer,
    requested: Option<Requested>,
}

struct Requested {
    device: Device,
    short_code: String,
    kind: DeviceKind,
    can_approve_commands: bool,
    /// Why the machine could not attest the phone's touch key, if it could
    /// not ([`Offers::note_attest`]).
    attest_note: Option<String>,
}

/// The longest attestation note a pairing status carries, in characters.
pub const MAX_ATTEST_NOTE: usize = 200;

/// What answered a pairing offer, from the keys the machine verified in the
/// request, never from the device's own label.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceKind {
    /// No app key and no read key: a browser, with or without a passkey.
    Browser,
    /// The request carried a verified app touch key or read key.
    Phone,
}

impl DeviceKind {
    /// The name in answers, records and signed fields.
    pub fn name(self) -> &'static str {
        match self {
            DeviceKind::Browser => "browser",
            DeviceKind::Phone => "phone",
        }
    }
}

pub struct Offers {
    by_id: HashMap<String, Entry>,
}

impl Default for Offers {
    fn default() -> Self {
        Offers::new()
    }
}

impl Offers {
    pub fn new() -> Offers {
        Offers {
            by_id: HashMap::new(),
        }
    }

    fn live(&self, id: &str, now: u64) -> Option<&Entry> {
        self.by_id.get(id).filter(|e| now < e.offer.expires_at)
    }

    pub fn open(
        &mut self,
        machine: &MachineKey,
        owner_user: &str,
        label_hint: Option<String>,
        rng: &dyn SecureRandom,
        now: u64,
    ) -> Result<PairOffer, WireError> {
        self.by_id.retain(|_, e| now < e.offer.expires_at);
        if self.by_id.len() >= MAX_OPEN_OFFERS {
            return Err(WireError::PairFull);
        }
        let mut id = [0u8; 8];
        let mut secret = [0u8; 32];
        rng.fill(&mut id)
            .and_then(|_| rng.fill(&mut secret))
            .map_err(|_| WireError::Store("random source failed".into()))?;
        let machine_pub = machine.public_raw();
        let offer = PairOffer {
            pair_id: b64::enc(&id),
            secret,
            machine_id: machine_id_of(&machine_pub),
            machine_pub,
            expires_at: now + OFFER_TTL_SECS,
            owner_user: owner_user.to_string(),
            label_hint,
        };
        self.by_id.insert(
            offer.pair_id.clone(),
            Entry {
                offer: offer.clone(),
                requested: None,
            },
        );
        Ok(offer)
    }

    /// A wrong proof does NOT burn the offer: otherwise anyone on the path
    /// who knows a pair_id (it is sent in the clear) could kill every
    /// offer. Only a valid proof moves the offer to "requested".
    pub fn request(
        &mut self,
        req: &PairRequest,
        known: &DeviceList,
        now: u64,
    ) -> Result<Device, WireError> {
        self.request_attested(req, known, None, now)
    }

    /// [`Offers::request`] with what the machine attested about the app
    /// touch key (see [`attest_app_key`]). It decides whether the status
    /// says the phone can approve commands; `None` for a request with an app
    /// key counts as able to, so a caller that does not know over-warns.
    /// The kind and this answer are set once, with the request: an offer
    /// takes one request, so neither changes before the confirm.
    pub fn request_attested(
        &mut self,
        req: &PairRequest,
        known: &DeviceList,
        app_attest: Option<saiife_touch::AppKeyAttestation>,
        now: u64,
    ) -> Result<Device, WireError> {
        let entry = match self.by_id.get_mut(&req.pair_id) {
            Some(e) if now < e.offer.expires_at && e.requested.is_none() => e,
            _ => return Err(WireError::PairExpired),
        };
        check_label(&req.label)?;
        let pubkey = b64::dec_n::<65>(&req.device_pub)?;
        check_device_pub(&pubkey)?;
        let tag = b64::dec_n::<32>(&req.proof).map_err(|_| WireError::PairProof)?;
        ring::hmac::verify(
            &hmac_key(&entry.offer.secret),
            &proof_msg(&req.pair_id, &pubkey),
            &tag,
        )
        .map_err(|_| WireError::PairProof)?;
        let id = device_id_of(&pubkey);
        if known
            .get(&id)
            .is_some_and(|d| matches!(d.state, DeviceState::Active | DeviceState::Pending))
        {
            return Err(WireError::Malformed("device already paired".into()));
        }
        let touch_pub = req
            .app_key
            .as_ref()
            .map(|k| verify_app_key(&req.pair_id, &pubkey, k))
            .transpose()?;
        let read_pub = req
            .read_key
            .as_ref()
            .map(|k| verify_read_key(&req.pair_id, &pubkey, k))
            .transpose()?;
        if touch_pub.is_some() && touch_pub == read_pub {
            return Err(bad_key("read_key is the app touch key"));
        }
        let kind = if touch_pub.is_some() || read_pub.is_some() {
            DeviceKind::Phone
        } else {
            DeviceKind::Browser
        };
        let can_approve_commands = touch_pub.is_some() && app_attest.is_none_or(|a| a.uv_bound());
        let device = Device {
            id,
            label: req.label.clone(),
            owner_user: entry.offer.owner_user.clone(),
            public_key: req.device_pub.clone(),
            state: DeviceState::Pending,
            added_at: now,
            touch_credentials: vec![],
            read_key: read_pub.map(|k| b64::enc(&k)),
            touch_key: None,
        };
        entry.requested = Some(Requested {
            device: device.clone(),
            short_code: short_code(&entry.offer.machine_pub, &pubkey, &entry.offer.secret),
            kind,
            can_approve_commands,
            attest_note: None,
        });
        Ok(device)
    }

    pub fn status(&self, pair_id: &str, now: u64) -> PairStatus {
        match self.live(pair_id, now) {
            None => PairStatus::Expired,
            Some(Entry {
                requested: None, ..
            }) => PairStatus::Waiting,
            Some(Entry {
                requested: Some(r), ..
            }) => PairStatus::Requested {
                short_code: r.short_code.clone(),
                label: r.device.label.clone(),
                device_id: r.device.id.clone(),
                kind: r.kind,
                can_approve_commands: r.can_approve_commands,
                attest_note: r.attest_note.clone(),
            },
        }
    }

    /// Records why the machine could not attest the touch key of the device
    /// that answered `pair_id` (cut to [`MAX_ATTEST_NOTE`] characters), so
    /// the owner sees it in the status they are asked with. Nothing happens
    /// without a live answered offer.
    pub fn note_attest(&mut self, pair_id: &str, note: &str, now: u64) {
        if let Some(r) = self
            .by_id
            .get_mut(pair_id)
            .filter(|e| now < e.offer.expires_at)
            .and_then(|e| e.requested.as_mut())
        {
            r.attest_note = Some(note.chars().take(MAX_ATTEST_NOTE).collect());
        }
    }

    /// The requested device, once; the offer is removed.
    pub fn take(&mut self, pair_id: &str, now: u64) -> Option<Device> {
        self.live(pair_id, now)?.requested.as_ref()?;
        self.by_id
            .remove(pair_id)
            .and_then(|e| e.requested)
            .map(|r| r.device)
    }
}

#[derive(Debug, Clone, PartialEq, serde::Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum PairStatus {
    Waiting,
    Requested {
        short_code: String,
        label: String,
        device_id: String,
        kind: DeviceKind,
        can_approve_commands: bool,
        /// Why the phone's touch key is not attested, when it is not.
        #[serde(skip_serializing_if = "Option::is_none")]
        attest_note: Option<String>,
    },
    Expired,
}

#[cfg(test)]
mod tests {

    fn att() -> PasskeyAttestation {
        PasskeyAttestation {
            credential_id: b64::enc(b"cred"),
            authenticator_data: b64::enc(b"authdata"),
            client_data_json: b64::enc(b"{\"a\":1}"),
            device_sig: b64::enc(&[0u8; 64]),
        }
    }

    #[test]
    fn passkey_sig_msg_layout() {
        let m = passkey_sig_msg("AQIDBAUGBwg", &att()).unwrap();
        let mut want = Vec::new();
        want.extend_from_slice(b"AQIDBAUGBwg");
        want.extend_from_slice(b"cred");
        want.extend_from_slice(&Sha256::digest(b"authdata"));
        want.extend_from_slice(&Sha256::digest(b"{\"a\":1}"));
        assert_eq!(m, want);
        // The domain is not part of the message (the signer adds it).
        assert!(!m.starts_with(PASSKEY_DOMAIN));
        let mut bad = att();
        bad.credential_id = "a=".into();
        assert!(matches!(
            passkey_sig_msg("x", &bad),
            Err(WireError::Malformed(_))
        ));
        let mut bad = att();
        bad.client_data_json = "***".into();
        assert!(passkey_sig_msg("x", &bad).is_err());
    }

    #[test]
    fn passkey_attestation_rejects_unknown_fields() {
        let j = serde_json::json!({
            "credential_id": "a", "authenticator_data": "b",
            "client_data_json": "c", "device_sig": "d", "extra": 1
        });
        assert!(serde_json::from_value::<PasskeyAttestation>(j).is_err());
    }

    #[test]
    fn pair_request_without_passkey_still_parses() {
        let j = r#"{"pair_id":"AQIDBAUGBwg","device_pub":"x","label":"l","proof":"p"}"#;
        let r: PairRequest = serde_json::from_str(j).unwrap();
        assert_eq!(r.pair_id, "AQIDBAUGBwg");
    }
    use super::*;
    use crate::sig::TestDevice;
    use ring::rand::SystemRandom;

    struct Fx {
        rng: SystemRandom,
        machine: MachineKey,
        offers: Offers,
    }

    fn fx() -> Fx {
        let rng = SystemRandom::new();
        let (machine, _) = MachineKey::generate(&rng).unwrap();
        Fx {
            rng,
            machine,
            offers: Offers::new(),
        }
    }

    fn open(f: &mut Fx, now: u64) -> PairOffer {
        f.offers
            .open(&f.machine, "alice", None, &f.rng, now)
            .unwrap()
    }

    fn req(o: &PairOffer, d: &TestDevice, label: &str) -> PairRequest {
        PairRequest {
            pair_id: o.pair_id.clone(),
            device_pub: b64::enc(&d.public_raw()),
            label: label.into(),
            proof: b64::enc(&proof(&o.secret, &o.pair_id, &d.public_raw())),
            passkey: None,
            app_key: None,
            read_key: None,
        }
    }

    #[test]
    fn fragment_roundtrip() {
        let mut f = fx();
        let o = open(&mut f, 100);
        let (id, secret, mid, mpub) = parse_fragment(&fragment(&o)).unwrap();
        assert_eq!(id, o.pair_id);
        assert_eq!(secret, o.secret);
        assert_eq!(mid, o.machine_id);
        assert_eq!(mpub, o.machine_pub);
        assert!(parse_fragment("!!").is_err());
        assert!(parse_fragment(&b64::enc(br#"{"v":2}"#)).is_err());
        let dup = format!(r#"{{"v":1,"v":1,"pair_id":"{}"}}"#, o.pair_id);
        assert!(parse_fragment(&b64::enc(dup.as_bytes())).is_err());
    }

    #[test]
    fn debug_hides_the_secret() {
        let mut f = fx();
        let o = open(&mut f, 100);
        let s = format!("{o:?}");
        assert!(!s.contains(&b64::enc(&o.secret)));
        assert!(s.contains("redacted"));
    }

    #[test]
    fn good_proof_gives_a_pending_device() {
        let mut f = fx();
        let o = open(&mut f, 100);
        let d = TestDevice::generate();
        let dev = f
            .offers
            .request(&req(&o, &d, "my phone"), &DeviceList::default(), 101)
            .unwrap();
        assert_eq!(dev.state, DeviceState::Pending);
        assert_eq!(dev.id, d.device_id());
        assert_eq!(dev.owner_user, "alice");
        assert_eq!(dev.added_at, 101);
        match f.offers.status(&o.pair_id, 102) {
            PairStatus::Requested {
                short_code: c,
                label,
                device_id,
                ..
            } => {
                assert_eq!(c, short_code(&o.machine_pub, &d.public_raw(), &o.secret));
                assert_eq!(label, "my phone");
                assert_eq!(device_id, d.device_id());
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(f.offers.take(&o.pair_id, 103), Some(dev));
        assert_eq!(f.offers.take(&o.pair_id, 103), None);
        assert_eq!(f.offers.status(&o.pair_id, 103), PairStatus::Expired);
    }

    #[test]
    fn bad_proof_is_refused_and_does_not_burn_the_offer() {
        let mut f = fx();
        let o = open(&mut f, 100);
        let d = TestDevice::generate();
        let mut r = req(&o, &d, "x");
        r.proof = b64::enc(&[0u8; 32]);
        let known = DeviceList::default();
        assert_eq!(
            f.offers.request(&r, &known, 101).unwrap_err(),
            WireError::PairProof
        );
        assert_eq!(f.offers.status(&o.pair_id, 101), PairStatus::Waiting);
        // proof bound to another device key
        let other = TestDevice::generate();
        let mut r2 = req(&o, &d, "x");
        r2.proof = req(&o, &other, "x").proof;
        assert_eq!(
            f.offers.request(&r2, &known, 101).unwrap_err(),
            WireError::PairProof
        );
        assert!(f.offers.request(&req(&o, &d, "x"), &known, 102).is_ok());
    }

    #[test]
    fn offer_is_single_use() {
        let mut f = fx();
        let o = open(&mut f, 100);
        let d = TestDevice::generate();
        let known = DeviceList::default();
        f.offers.request(&req(&o, &d, "a"), &known, 101).unwrap();
        let d2 = TestDevice::generate();
        assert_eq!(
            f.offers
                .request(&req(&o, &d2, "b"), &known, 102)
                .unwrap_err(),
            WireError::PairExpired
        );
        assert_eq!(
            f.offers
                .request(&req(&o, &d, "a"), &known, 102)
                .unwrap_err(),
            WireError::PairExpired
        );
    }

    #[test]
    fn expired_offer_is_refused() {
        let mut f = fx();
        let o = open(&mut f, 100);
        assert_eq!(o.expires_at, 400);
        let d = TestDevice::generate();
        let known = DeviceList::default();
        assert_eq!(
            f.offers
                .request(&req(&o, &d, "a"), &known, 400)
                .unwrap_err(),
            WireError::PairExpired
        );
        assert_eq!(f.offers.status(&o.pair_id, 400), PairStatus::Expired);
        assert_eq!(f.offers.status("nope", 100), PairStatus::Expired);
        assert!(f.offers.request(&req(&o, &d, "a"), &known, 399).is_ok());
        assert_eq!(f.offers.take(&o.pair_id, 400), None);
    }

    #[test]
    fn fifth_open_offer_is_refused() {
        let mut f = fx();
        for _ in 0..MAX_OPEN_OFFERS {
            open(&mut f, 100);
        }
        assert_eq!(
            f.offers
                .open(&f.machine, "a", None, &f.rng, 101)
                .unwrap_err(),
            WireError::PairFull
        );
        // all expired at 400: a slot frees up
        assert!(f.offers.open(&f.machine, "a", None, &f.rng, 400).is_ok());
    }

    #[test]
    fn swapped_device_key_changes_the_code() {
        let mut f = fx();
        let o = open(&mut f, 100);
        let a = TestDevice::generate();
        let b = TestDevice::generate();
        assert_ne!(
            short_code(&o.machine_pub, &a.public_raw(), &o.secret),
            short_code(&o.machine_pub, &b.public_raw(), &o.secret)
        );
    }

    #[test]
    fn code_format() {
        let re = |s: &str| {
            s.len() == 7
                && s.as_bytes()[3] == b' '
                && s.bytes()
                    .enumerate()
                    .all(|(i, c)| i == 3 || c.is_ascii_digit())
        };
        let mut f = fx();
        let o = open(&mut f, 100);
        let mut leading_zero = false;
        for _ in 0..400 {
            let d = TestDevice::generate();
            let c = short_code(&o.machine_pub, &d.public_raw(), &o.secret);
            assert!(re(&c), "{c}");
            leading_zero |= c.starts_with('0');
        }
        assert!(leading_zero, "leading zeros are kept");
    }

    #[test]
    fn hostile_label_is_refused() {
        let mut f = fx();
        let known = DeviceList::default();
        let long = "a".repeat(41);
        let o = open(&mut f, 100);
        for bad in ["a\u{202e}b", "x\n", "", long.as_str()] {
            let d = TestDevice::generate();
            assert!(
                matches!(
                    f.offers.request(&req(&o, &d, bad), &known, 101),
                    Err(WireError::Malformed(_))
                ),
                "{bad:?}"
            );
        }
        let d = TestDevice::generate();
        let ok = "é".repeat(40);
        assert!(f.offers.request(&req(&o, &d, &ok), &known, 101).is_ok());
    }

    #[test]
    fn bad_device_pub_is_malformed() {
        let mut f = fx();
        let known = DeviceList::default();
        let o = open(&mut f, 100);
        let d = TestDevice::generate();
        let mut off_curve = d.public_raw();
        off_curve[64] ^= 1;
        let mut compressed = d.public_raw();
        compressed[0] = 0x02;
        for p in [off_curve, compressed, [0u8; 65]] {
            let r = PairRequest {
                pair_id: o.pair_id.clone(),
                device_pub: b64::enc(&p),
                label: "x".into(),
                proof: b64::enc(&proof(&o.secret, &o.pair_id, &p)),
                passkey: None,
                app_key: None,
                read_key: None,
            };
            assert!(matches!(
                f.offers.request(&r, &known, 101),
                Err(WireError::Malformed(_))
            ));
        }
        let r = PairRequest {
            pair_id: o.pair_id.clone(),
            device_pub: b64::enc(&[4u8; 10]),
            label: "x".into(),
            proof: b64::enc(&[0u8; 32]),
            passkey: None,
            app_key: None,
            read_key: None,
        };
        assert!(matches!(
            f.offers.request(&r, &known, 101),
            Err(WireError::Malformed(_))
        ));
        assert_eq!(f.offers.status(&o.pair_id, 101), PairStatus::Waiting);
    }

    #[test]
    fn already_paired_device_is_refused() {
        let mut f = fx();
        let d = TestDevice::generate();
        for state in [DeviceState::Active, DeviceState::Pending] {
            let o = open(&mut f, 100);
            let mut known = DeviceList::default();
            known.upsert(Device {
                id: d.device_id(),
                label: "old".into(),
                owner_user: "alice".into(),
                public_key: b64::enc(&d.public_raw()),
                state,
                added_at: 1,
                touch_credentials: vec![],
                read_key: None,
                touch_key: None,
            });
            assert_eq!(
                f.offers
                    .request(&req(&o, &d, "x"), &known, 101)
                    .unwrap_err(),
                WireError::Malformed("device already paired".into())
            );
        }
        // a revoked tombstone may pair again
        let o = open(&mut f, 100);
        let mut known = DeviceList::default();
        known.upsert(Device {
            id: d.device_id(),
            label: "old".into(),
            owner_user: "alice".into(),
            public_key: b64::enc(&d.public_raw()),
            state: DeviceState::Revoked,
            added_at: 1,
            touch_credentials: vec![],
            read_key: None,
            touch_key: None,
        });
        assert!(f.offers.request(&req(&o, &d, "x"), &known, 101).is_ok());
    }

    // ---- app_key / read_key (CLI-T1, CLI-T5, CLI-K1 storage)

    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

    /// A touch key (DER signer) for tests.
    struct DerKey(EcdsaKeyPair);
    impl DerKey {
        fn generate() -> DerKey {
            let rng = SystemRandom::new();
            let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
            DerKey(
                EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, doc.as_ref(), &rng)
                    .unwrap(),
            )
        }
        fn public(&self) -> [u8; 65] {
            self.0.public_key().as_ref().try_into().unwrap()
        }
        fn sign(&self, domain: &[u8], msg: &[u8]) -> Vec<u8> {
            let m = [domain, msg].concat();
            self.0
                .sign(&SystemRandom::new(), &m)
                .unwrap()
                .as_ref()
                .to_vec()
        }
    }

    /// A read key (raw signer) for tests.
    fn raw_key() -> MachineKey {
        MachineKey::generate(&SystemRandom::new()).unwrap().0
    }

    fn app_key_for(pair_id: &str, d: &TestDevice, t: &DerKey) -> AppKey {
        let msg = key_binding_msg(pair_id, &d.public_raw(), &t.public());
        AppKey {
            public_key: b64::enc(&t.public()),
            credential_id: b64::enc(&saiife_touch::app_credential_id(&t.public())),
            pop_sig: b64::enc(&t.sign(APP_KEY_POP_DOMAIN, &msg)),
            device_sig: b64::enc(&d.sign_domain(APP_KEY_SIG_DOMAIN, &msg)),
            attestation: vec![],
            apple_attest: None,
        }
    }

    fn read_key_for(pair_id: &str, d: &TestDevice, k: &MachineKey) -> ReadKey {
        let msg = key_binding_msg(pair_id, &d.public_raw(), &k.public_raw());
        let rng = SystemRandom::new();
        ReadKey {
            public_key: b64::enc(&k.public_raw()),
            pop_sig: b64::enc(&k.sign(READ_KEY_POP_DOMAIN, &msg, &rng)),
            device_sig: b64::enc(&d.sign_domain(READ_KEY_SIG_DOMAIN, &msg)),
        }
    }

    #[test]
    fn app_key_verifies() {
        let d = TestDevice::generate();
        let t = DerKey::generate();
        let k = app_key_for("AQIDBAUGBwg", &d, &t);
        assert_eq!(
            verify_app_key("AQIDBAUGBwg", &d.public_raw(), &k).unwrap(),
            t.public()
        );
    }

    #[test]
    fn app_key_wrong_device_sig() {
        let d = TestDevice::generate();
        let other = TestDevice::generate();
        let t = DerKey::generate();
        let mut k = app_key_for("AQIDBAUGBwg", &d, &t);
        k.device_sig = app_key_for("AQIDBAUGBwg", &other, &t).device_sig;
        assert!(matches!(
            verify_app_key("AQIDBAUGBwg", &d.public_raw(), &k),
            Err(WireError::Malformed(_))
        ));
    }

    #[test]
    fn app_key_pop_for_other_pair() {
        let d = TestDevice::generate();
        let t = DerKey::generate();
        let mut k = app_key_for("AQIDBAUGBwg", &d, &t);
        k.pop_sig = app_key_for("CQkJCQkJCQk", &d, &t).pop_sig;
        assert!(matches!(
            verify_app_key("AQIDBAUGBwg", &d.public_raw(), &k),
            Err(WireError::Malformed(_))
        ));
        // a pop under the read-key domain does not count either
        let mut k = app_key_for("AQIDBAUGBwg", &d, &t);
        let msg = key_binding_msg("AQIDBAUGBwg", &d.public_raw(), &t.public());
        k.pop_sig = b64::enc(&t.sign(READ_KEY_POP_DOMAIN, &msg));
        assert!(verify_app_key("AQIDBAUGBwg", &d.public_raw(), &k).is_err());
    }

    #[test]
    fn app_key_is_device_key() {
        let d = TestDevice::generate();
        let mut k = app_key_for("AQIDBAUGBwg", &d, &DerKey::generate());
        k.public_key = b64::enc(&d.public_raw());
        k.credential_id = b64::enc(&saiife_touch::app_credential_id(&d.public_raw()));
        assert!(matches!(
            verify_app_key("AQIDBAUGBwg", &d.public_raw(), &k),
            Err(WireError::Malformed(_))
        ));
    }

    #[test]
    fn app_key_wrong_credential_id() {
        let d = TestDevice::generate();
        let t = DerKey::generate();
        let mut k = app_key_for("AQIDBAUGBwg", &d, &t);
        k.credential_id = b64::enc(&[7u8; 16]);
        assert!(matches!(
            verify_app_key("AQIDBAUGBwg", &d.public_raw(), &k),
            Err(WireError::Malformed(_))
        ));
    }

    /// The kind follows the verified keys, the power to approve commands the
    /// attestation; the label says nothing. An app key whose attestation the
    /// caller does not know counts as able to.
    #[test]
    fn status_names_the_kind_from_the_verified_keys() {
        use saiife_touch::{AppKeyAttestation, KeySecurity};
        let att = |security, user_auth| {
            Some(AppKeyAttestation {
                security,
                user_auth,
            })
        };
        let tee = att(KeySecurity::Tee, true);
        for (app, read, attest, kind, commands) in [
            (false, false, None, DeviceKind::Browser, false),
            (false, false, tee, DeviceKind::Browser, false),
            (false, true, tee, DeviceKind::Phone, false),
            (true, false, tee, DeviceKind::Phone, true),
            (
                true,
                true,
                att(KeySecurity::StrongBox, true),
                DeviceKind::Phone,
                true,
            ),
            (
                true,
                false,
                att(KeySecurity::Tee, false),
                DeviceKind::Phone,
                false,
            ),
            (
                true,
                false,
                Some(AppKeyAttestation::NONE),
                DeviceKind::Phone,
                false,
            ),
            (true, false, None, DeviceKind::Phone, true),
        ] {
            let mut f = fx();
            let o = open(&mut f, 100);
            let d = TestDevice::generate();
            let mut r = req(&o, &d, "Browser");
            r.app_key = app.then(|| app_key_for(&o.pair_id, &d, &DerKey::generate()));
            r.read_key = read.then(|| read_key_for(&o.pair_id, &d, &raw_key()));
            f.offers
                .request_attested(&r, &DeviceList::default(), attest, 101)
                .unwrap();
            let st = serde_json::to_value(f.offers.status(&o.pair_id, 101)).unwrap();
            assert_eq!(st["state"], "requested");
            assert_eq!(st["kind"], kind.name(), "{app} {read} {attest:?}");
            assert_eq!(
                st["can_approve_commands"], commands,
                "{app} {read} {attest:?}"
            );
            assert_eq!(st["device_id"], d.device_id());
        }
    }

    #[test]
    fn read_key_verifies_and_is_stored() {
        let mut f = fx();
        let o = open(&mut f, 100);
        let d = TestDevice::generate();
        let t = DerKey::generate();
        let rk = raw_key();
        let mut r = req(&o, &d, "phone");
        r.app_key = Some(app_key_for(&o.pair_id, &d, &t));
        r.read_key = Some(read_key_for(&o.pair_id, &d, &rk));
        let dev = f.offers.request(&r, &DeviceList::default(), 101).unwrap();
        assert_eq!(dev.read_key, Some(b64::enc(&rk.public_raw())));
        // a wrong read-key pop signature is refused
        let o2 = open(&mut f, 100);
        let d2 = TestDevice::generate();
        let mut r = req(&o2, &d2, "phone");
        let mut bad = read_key_for(&o2.pair_id, &d2, &rk);
        bad.pop_sig = read_key_for(&o2.pair_id, &d2, &raw_key()).pop_sig;
        r.read_key = Some(bad);
        assert!(matches!(
            f.offers.request(&r, &DeviceList::default(), 101),
            Err(WireError::Malformed(_))
        ));
        assert_eq!(f.offers.status(&o2.pair_id, 101), PairStatus::Waiting);
        // read key equal to the device key is refused
        let mut r = req(&o2, &d2, "phone");
        let msg = key_binding_msg(&o2.pair_id, &d2.public_raw(), &d2.public_raw());
        r.read_key = Some(ReadKey {
            public_key: b64::enc(&d2.public_raw()),
            pop_sig: b64::enc(&d2.sign_domain(READ_KEY_POP_DOMAIN, &msg)),
            device_sig: b64::enc(&d2.sign_domain(READ_KEY_SIG_DOMAIN, &msg)),
        });
        assert!(f.offers.request(&r, &DeviceList::default(), 101).is_err());
        assert_eq!(f.offers.status(&o2.pair_id, 101), PairStatus::Waiting);
    }

    #[test]
    fn bad_app_key_leaves_the_offer_open() {
        let mut f = fx();
        let o = open(&mut f, 100);
        let d = TestDevice::generate();
        let mut r = req(&o, &d, "phone");
        let mut k = app_key_for(&o.pair_id, &d, &DerKey::generate());
        k.device_sig = b64::enc(&[0u8; 64]);
        r.app_key = Some(k);
        assert!(matches!(
            f.offers.request(&r, &DeviceList::default(), 101),
            Err(WireError::Malformed(_))
        ));
        assert_eq!(f.offers.status(&o.pair_id, 101), PairStatus::Waiting);
        assert!(f
            .offers
            .request(&req(&o, &d, "phone"), &DeviceList::default(), 102)
            .is_ok());
    }

    #[test]
    fn read_key_same_as_touch_key_refused() {
        let mut f = fx();
        let o = open(&mut f, 100);
        let d = TestDevice::generate();
        // A key usable both as DER touch key and raw read key: same P-256 key.
        let rng = SystemRandom::new();
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let der =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, doc.as_ref(), &rng).unwrap();
        let raw = MachineKey::from_pkcs8(doc.as_ref(), &rng).unwrap();
        let t = DerKey(der);
        let mut r = req(&o, &d, "phone");
        r.app_key = Some(app_key_for(&o.pair_id, &d, &t));
        r.read_key = Some(read_key_for(&o.pair_id, &d, &raw));
        assert_eq!(t.public(), raw.public_raw());
        assert!(matches!(
            f.offers.request(&r, &DeviceList::default(), 101),
            Err(WireError::Malformed(_))
        ));
        assert_eq!(f.offers.status(&o.pair_id, 101), PairStatus::Waiting);
    }

    #[test]
    fn pair_request_unknown_field_still_refused() {
        let j = r#"{"pair_id":"a","device_pub":"x","label":"l","proof":"p","extra":1}"#;
        assert!(serde_json::from_str::<PairRequest>(j).is_err());
        let j = r#"{"pair_id":"a","device_pub":"x","label":"l","proof":"p","read_key":null,"app_key":null}"#;
        assert!(serde_json::from_str::<PairRequest>(j).is_ok());
        let j = r#"{"public_key":"a","pop_sig":"b","device_sig":"c","extra":1}"#;
        assert!(serde_json::from_str::<ReadKey>(j).is_err());
        let j =
            r#"{"public_key":"a","credential_id":"d","pop_sig":"b","device_sig":"c","extra":1}"#;
        assert!(serde_json::from_str::<AppKey>(j).is_err());
        let j = r#"{"public_key":"a","credential_id":"d","pop_sig":"b","device_sig":"c","apple_attest":{"key_id":"k","object":"o","extra":1}}"#;
        assert!(serde_json::from_str::<AppKey>(j).is_err());
        let j = r#"{"public_key":"a","credential_id":"d","pop_sig":"b","device_sig":"c","apple_attest":{"key_id":"k","object":"o"}}"#;
        assert!(serde_json::from_str::<AppKey>(j).is_ok());
    }

    // ---- apple_attest (iPhone)

    use saiife_touch::{AppKeyAttestation, KeySecurity};

    fn apple_key_for(pair_id: &str, d: &TestDevice, t: &DerKey) -> AppKey {
        use crate::apple_attest::{apple_client_data_hash, testing as aa};
        let h = apple_client_data_hash(pair_id, &d.public_raw(), &t.public());
        let o = aa::object(&aa::ObjOpts::good(&h));
        let mut k = app_key_for(pair_id, d, t);
        k.apple_attest = Some(AppleAttest {
            key_id: b64::enc(&o.key_id),
            object: b64::enc(&o.object),
        });
        k
    }

    fn attest_of(pair_id: &str, d: &TestDevice, k: &AppKey) -> (AppKeyAttestation, Option<String>) {
        let kp = verify_app_key(pair_id, &d.public_raw(), k).unwrap();
        attest_app_key(
            pair_id,
            &d.public_raw(),
            k,
            &kp,
            &crate::attest::testing::trust(vec![]),
            &crate::apple_attest::testing::trust(),
        )
    }

    #[test]
    fn apple_attested_key_is_app_attested() {
        let d = TestDevice::generate();
        let t = DerKey::generate();
        let k = apple_key_for("AQIDBAUGBwg", &d, &t);
        let (a, why) = attest_of("AQIDBAUGBwg", &d, &k);
        assert_eq!(a.security, KeySecurity::AppAttested, "{why:?}");
        assert!(a.uv_bound());
        // Made for another pairing: labelled, not refused.
        let other = apple_key_for("CQkJCQkJCQk", &d, &t);
        let mut k2 = app_key_for("AQIDBAUGBwg", &d, &t);
        k2.apple_attest = other.apple_attest;
        let (a, why) = attest_of("AQIDBAUGBwg", &d, &k2);
        assert_eq!(a, AppKeyAttestation::NONE);
        assert!(why.is_some());
        // The same object for another touch key: not attested.
        let mut k3 = app_key_for("AQIDBAUGBwg", &d, &DerKey::generate());
        k3.apple_attest = k.apple_attest.clone();
        assert_eq!(attest_of("AQIDBAUGBwg", &d, &k3).0, AppKeyAttestation::NONE);
        // No App ID known: not attested.
        let kp = verify_app_key("AQIDBAUGBwg", &d.public_raw(), &k).unwrap();
        let mut apple = crate::apple_attest::testing::trust();
        apple.app_ids.clear();
        let (a, why) = attest_app_key(
            "AQIDBAUGBwg",
            &d.public_raw(),
            &k,
            &kp,
            &crate::attest::testing::trust(vec![]),
            &apple,
        );
        assert_eq!(a, AppKeyAttestation::NONE);
        assert!(why.unwrap().contains("does not know the iOS app"));
    }

    #[test]
    fn apple_attest_shape_is_checked() {
        let d = TestDevice::generate();
        let t = DerKey::generate();
        let good = apple_key_for("AQIDBAUGBwg", &d, &t);
        let refused = |k: &AppKey| {
            matches!(
                verify_app_key("AQIDBAUGBwg", &d.public_raw(), k),
                Err(WireError::Malformed(_))
            )
        };
        assert!(!refused(&good));
        let mut both = good.clone();
        both.attestation = vec![b64::enc(b"cert")];
        assert!(refused(&both));
        let edit = |f: &dyn Fn(&mut AppleAttest)| {
            let mut k = good.clone();
            f(k.apple_attest.as_mut().unwrap());
            k
        };
        assert!(refused(&edit(&|a| a.key_id = b64::enc(&[1; 31]))));
        assert!(refused(&edit(&|a| a.key_id = "!".into())));
        assert!(refused(&edit(&|a| a.object = String::new())));
        assert!(refused(&edit(&|a| a.object = "!".into())));
        assert!(refused(&edit(&|a| {
            a.object = b64::enc(&vec![0; crate::apple_attest::MAX_APPLE_ATTEST_OBJECT + 1])
        })));
    }
}
