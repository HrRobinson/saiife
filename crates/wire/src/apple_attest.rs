//! Apple App Attest of the iPhone app's touch key.
//!
//! At pairing the iPhone app makes a fresh App Attest key and has Apple
//! attest it over [`apple_client_data_hash`]: the pairing, the device key
//! and the touch key, under a domain that names the touch key's policy
//! (`se-uv-1`: a Secure Enclave key that needs Face ID or the passcode for
//! every signature). The machine checks the attestation object as Apple's
//! "Validating apps that connect to your server" says:
//!
//! - the `x5c` chain (leaf, intermediate) verifies to the pinned Apple App
//!   Attestation Root CA ([`APPLE_ROOT_PIN`]), every certificate but the
//!   root in date;
//! - the leaf's nonce extension (1.2.840.113635.100.8.2) is
//!   `SHA-256(authData || clientDataHash)`;
//! - the key id is SHA-256 of the leaf's public key and is the authData
//!   credentialId (and the authData key is the leaf's);
//! - the authData RP ID hash is SHA-256 of an App ID in
//!   [`APP_IDS_SNAPSHOT`] (empty: nothing is attested);
//! - the counter is 0, and the aaguid is the production one (the
//!   development one only in `test-attest` builds);
//! - the authData extensions map, when present, holds only
//!   `apple_validation_category_01` (4 bytes) and `apple_bundle_version_01`
//!   (text). Their values are returned, not judged yet.
//!
//! What this proves, and what it does not: Apple attests the **app**, not
//! the touch key. A verified object shows that a genuine saiife app on
//! genuine Apple hardware bound these keys to this pairing. That the touch
//! key is a Secure Enclave key needing Face ID or the passcode per use is
//! what that app reports (the `se-uv-1` policy); Apple does not prove it,
//! and a hooked app on a jailbroken phone passes. So such a key gets its
//! own class, [`KeySecurity::AppAttested`] (label `app_attested_uv`): it
//! approves what a `hardware_uv` key approves, and stays distinguishable
//! from one in the devices list, the audit and on the wire.
//!
//! A failure is never a refusal: the key is labelled
//! [`AppKeyAttestation::NONE`] with the reason, as on Android.
//!
//! The CBOR reader is `saiife_touch::cbor` (definite lengths, bounded); the
//! certificates go through the DER reader of [`crate::attest`].

use crate::attest::{hex32, in_date, parse_cert, walk_chain, R};
use saiife_touch::cbor::{self, Item};
use saiife_touch::{AppKeyAttestation, CoseKey, KeySecurity};
use sha2::{Digest, Sha256};

/// The domain of the App Attest clientDataHash of a touch key made under
/// the `se-uv-1` policy.
pub const APP_KEY_APPLE_ATTEST_DOMAIN: &[u8] = b"saiife-pair-app-key-v1 apple-attest se-uv-1\n";
/// The largest attestation object, in bytes.
pub const MAX_APPLE_ATTEST_OBJECT: usize = 32 * 1024;
/// The length of an App Attest key id (SHA-256 of the key).
pub const APPLE_ATTEST_KEY_ID: usize = 32;
/// The largest receipt in an attestation statement, in bytes.
pub const MAX_RECEIPT: usize = 16 * 1024;
/// The longest `apple_bundle_version_01`.
pub const MAX_BUNDLE_VERSION: usize = 64;

/// The Apple App Attestation Root CA
/// (<https://www.apple.com/certificateauthority/Apple_App_Attestation_Root_CA.pem>,
/// fetched 2026-12-22; P-384, valid 2020 to 2045). Not sent in `x5c`.
pub const APPLE_ROOT_DER: &[u8] = include_bytes!("../data/apple-app-attestation-root.der");

/// SHA-256 of [`APPLE_ROOT_DER`]'s SubjectPublicKeyInfo: the pin.
pub const APPLE_ROOT_PIN: [u8; 32] =
    hex32("1ae751fd29896d0f1f13fe226c063f445d40d8938acc6245c251ecc0679330bd");

/// The aaguid of a production App Attest key.
pub const AAGUID_PRODUCTION: [u8; 16] = *b"appattest\0\0\0\0\0\0\0";
/// The aaguid of a development App Attest key.
pub const AAGUID_DEVELOPMENT: [u8; 16] = *b"appattestdevelop";

/// The App IDs (`TEAMID.bundle.id`) whose attestations this build trusts,
/// one per line; `#` lines are comments.
pub const APP_IDS_SNAPSHOT: &str = include_str!("../data/apple-app-ids.txt");

const KEY_CATEGORY: &str = "apple_validation_category_01";
const KEY_BUNDLE_VERSION: &str = "apple_bundle_version_01";

/// The clientDataHash the iPhone app attests over:
/// `SHA-256(APP_KEY_APPLE_ATTEST_DOMAIN || pair_id || device_pub || touch_pub)`.
pub fn apple_client_data_hash(
    pair_id: &str,
    device_pub: &[u8; 65],
    touch_pub: &[u8; 65],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(APP_KEY_APPLE_ATTEST_DOMAIN);
    h.update(pair_id.as_bytes());
    h.update(device_pub);
    h.update(touch_pub);
    h.finalize().into()
}

/// The App IDs of [`APP_IDS_SNAPSHOT`].
pub fn app_ids() -> Vec<String> {
    APP_IDS_SNAPSHOT
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_string)
        .collect()
}

/// Whether `id` looks like an App ID: a 10-character team id of `A-Z0-9`,
/// a period, and a bundle id of letters, digits, `.` and `-`.
pub fn is_app_id(id: &str) -> bool {
    let Some((team, bundle)) = id.split_once('.') else {
        return false;
    };
    team.len() == 10
        && team
            .bytes()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
        && !bundle.is_empty()
        && bundle.len() <= 155
        && !bundle.starts_with('.')
        && !bundle.ends_with('.')
        && bundle
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'.' || c == b'-')
}

/// SHA-256 of an App ID: what the authData RP ID hash holds.
pub fn app_id_hash(id: &str) -> [u8; 32] {
    Sha256::digest(id.as_bytes()).into()
}

/// What an attestation is checked against.
#[derive(Debug, Clone)]
pub struct AppleTrust {
    /// Root certificates (DER) put after `x5c`, tried in turn.
    pub anchors: Vec<Vec<u8>>,
    /// SubjectPublicKeyInfo SHA-256 of the trusted roots.
    pub pins: Vec<[u8; 32]>,
    /// [`app_id_hash`] of each trusted App ID; empty trusts none.
    pub app_ids: Vec<[u8; 32]>,
    /// Whether a development-environment key is accepted.
    pub allow_develop: bool,
    /// The machine's clock, Unix seconds.
    pub now: i64,
}

impl AppleTrust {
    /// The machine's trust at `now`: the Apple root and [`app_ids`]; a
    /// `test-attest` build (tests only, never a release) also trusts the
    /// process's test root, the test App ID and development keys.
    pub fn machine(now: u64) -> AppleTrust {
        #[allow(unused_mut)]
        let mut anchors = vec![APPLE_ROOT_DER.to_vec()];
        #[allow(unused_mut)]
        let mut pins = vec![APPLE_ROOT_PIN];
        #[allow(unused_mut)]
        let mut ids: Vec<[u8; 32]> = app_ids().iter().map(|a| app_id_hash(a)).collect();
        #[cfg(feature = "test-attest")]
        {
            // Refused in a release binary (scripts/release/check-no-test-attest.sh).
            std::hint::black_box(crate::attest::testing::TEST_ROOT_MARKER);
            anchors.push(testing::root_cert().to_vec());
            pins.push(crate::attest::testing::root_spki_sha256());
            ids.push(app_id_hash(testing::TEST_APP_ID));
        }
        AppleTrust {
            anchors,
            pins,
            app_ids: ids,
            allow_develop: cfg!(feature = "test-attest"),
            now: i64::try_from(now).unwrap_or(i64::MAX),
        }
    }
}

/// What a verified attestation says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppleVerified {
    /// Always [`KeySecurity::AppAttested`] with user verification, as the
    /// attested app reports (`se-uv-1`).
    pub attestation: AppKeyAttestation,
    /// The key is from the development environment.
    pub develop: bool,
    /// `apple_validation_category_01`, if present.
    pub validation_category: Option<u32>,
    /// `apple_bundle_version_01`, if present.
    pub bundle_version: Option<String>,
}

fn bad<T>(m: &str) -> R<T> {
    Err(m.to_string())
}

/// The values of a CBOR map with exactly the text keys `keys` (each once,
/// no other), in the order of `keys`.
fn fields<'a>(it: Item<'a>, keys: &[&str], what: &str) -> R<Vec<Item<'a>>> {
    let Item::Map(m) = it else {
        return bad(&format!("{what} is not a map"));
    };
    if m.len() != keys.len() {
        return bad(&format!("{what} does not have exactly its fields"));
    }
    let mut out: Vec<Option<Item<'a>>> = vec![None; keys.len()];
    for (k, v) in m {
        let Item::Text(k) = k else {
            return bad(&format!("{what} has a key that is not text"));
        };
        let Some(i) = keys.iter().position(|x| *x == k) else {
            return bad(&format!("{what} has an unknown field"));
        };
        if out[i].is_some() {
            return bad(&format!("{what} has a duplicate field"));
        }
        out[i] = Some(v);
    }
    out.into_iter()
        .map(|v| v.ok_or_else(|| format!("{what} is missing a field")))
        .collect()
}

/// The authData extensions map: only the two known keys, each at most once.
fn extensions(it: Item<'_>) -> R<(Option<u32>, Option<String>)> {
    let Item::Map(m) = it else {
        return bad("the authData extensions are not a map");
    };
    let (mut category, mut version) = (None, None);
    for (k, v) in m {
        match (k, v) {
            (Item::Text(KEY_CATEGORY), Item::Bytes(b)) if category.is_none() => {
                let b: [u8; 4] = b
                    .try_into()
                    .map_err(|_| "the validation category is not 4 bytes".to_string())?;
                category = Some(u32::from_le_bytes(b));
            }
            (Item::Text(KEY_BUNDLE_VERSION), Item::Text(s)) if version.is_none() => {
                if s.is_empty() || s.len() > MAX_BUNDLE_VERSION || s.chars().any(char::is_control) {
                    return bad("the bundle version is malformed");
                }
                version = Some(s.to_string());
            }
            _ => return bad("the authData extensions hold an unknown or repeated entry"),
        }
    }
    Ok((category, version))
}

/// App Attest authenticator data.
struct AuthData<'a> {
    rp_id_hash: [u8; 32],
    counter: u32,
    aaguid: [u8; 16],
    credential_id: &'a [u8],
    key: CoseKey,
    category: Option<u32>,
    version: Option<String>,
}

/// AT flag: attested credential data follows.
const FLAG_AT: u8 = 0x40;
/// ED flag: extensions follow.
const FLAG_ED: u8 = 0x80;

/// Parses App Attest authData: rpIdHash, flags (AT set), counter, aaguid, a
/// 32-byte credentialId, a COSE key, then optionally one extensions map
/// (Apple sends it with or without the ED flag) and nothing else.
fn auth_data(raw: &[u8]) -> R<AuthData<'_>> {
    let short = || "the authData is truncated".to_string();
    if raw.len() < 37 + 16 + 2 {
        return Err(short());
    }
    let rp_id_hash: [u8; 32] = raw[..32].try_into().map_err(|_| short())?;
    let flags = raw[32];
    if flags & FLAG_AT == 0 {
        return bad("the authData has no attested credential");
    }
    let counter = u32::from_be_bytes([raw[33], raw[34], raw[35], raw[36]]);
    let aaguid: [u8; 16] = raw[37..53].try_into().map_err(|_| short())?;
    let n = usize::from(u16::from_be_bytes([raw[53], raw[54]]));
    if n != APPLE_ATTEST_KEY_ID {
        return bad("the credentialId is not 32 bytes");
    }
    let rest = &raw[55..];
    let credential_id = rest.get(..n).ok_or_else(short)?;
    let (key, used) = CoseKey::parse(&rest[n..])
        .map_err(|_| "the authData key is not a P-256 COSE key".to_string())?;
    let rest = &rest[n + used..];
    let (category, version) = if rest.is_empty() {
        if flags & FLAG_ED != 0 {
            return bad("the authData says extensions follow but has none");
        }
        (None, None)
    } else {
        let (it, tail) =
            cbor::read(rest).map_err(|_| "the authData extensions are not CBOR".to_string())?;
        if !tail.is_empty() {
            return bad("the authData has trailing bytes");
        }
        extensions(it)?
    };
    Ok(AuthData {
        rp_id_hash,
        counter,
        aaguid,
        credential_id,
        key,
        category,
        version,
    })
}

/// Checks App Attest `object` for `key_id` and `client_data_hash` (ours is
/// always [`apple_client_data_hash`]; Apple's own sample uses its raw
/// challenge) against `trust`. An error says why the key is not attested.
pub fn verify_apple_attest(
    key_id: &[u8],
    object: &[u8],
    client_data_hash: &[u8],
    trust: &AppleTrust,
) -> R<AppleVerified> {
    if key_id.len() != APPLE_ATTEST_KEY_ID {
        return bad("the key id is not 32 bytes");
    }
    if object.is_empty() || object.len() > MAX_APPLE_ATTEST_OBJECT {
        return bad("the attestation object is not 1 to 32768 bytes");
    }
    let (top, tail) =
        cbor::read(object).map_err(|_| "the attestation object is not valid CBOR".to_string())?;
    if !tail.is_empty() {
        return bad("the attestation object has trailing bytes");
    }
    let [fmt, stmt, auth]: [Item<'_>; 3] = fields(
        top,
        &["fmt", "attStmt", "authData"],
        "the attestation object",
    )?
    .try_into()
    .map_err(|_| "the attestation object is malformed".to_string())?;
    if fmt != Item::Text("apple-appattest") {
        return bad("the attestation format is not apple-appattest");
    }
    let [x5c, receipt]: [Item<'_>; 2] = fields(stmt, &["x5c", "receipt"], "the statement")?
        .try_into()
        .map_err(|_| "the statement is malformed".to_string())?;
    match receipt {
        Item::Bytes(r) if r.len() <= MAX_RECEIPT => {}
        _ => return bad("the receipt is not a bounded byte string"),
    }
    let Item::Bytes(auth_raw) = auth else {
        return bad("the authData is not a byte string");
    };
    let x5c: Vec<&[u8]> = match x5c {
        Item::Array(a) if a.len() == 2 => a
            .into_iter()
            .map(|c| match c {
                Item::Bytes(b) if !b.is_empty() && b.len() <= crate::attest::MAX_CERT => Ok(b),
                _ => bad("an x5c entry is not a certificate"),
            })
            .collect::<R<_>>()?,
        _ => return bad("x5c does not hold exactly a leaf and an intermediate"),
    };

    // 1. The chain, to a pinned root, in date.
    let mut certs = x5c.iter().map(|c| parse_cert(c)).collect::<R<Vec<_>>>()?;
    let mut walked = Err("no trusted App Attest root".to_string());
    for a in &trust.anchors {
        let anchor = parse_cert(a)?;
        certs.push(anchor);
        walked = walk_chain(&certs, &trust.pins);
        if walked.is_ok() {
            break;
        }
        certs.pop();
    }
    walked?;
    in_date(&certs, trust.now)?;

    // 2-4. The nonce binds authData and clientDataHash, in the leaf only.
    let leaf = &certs[0];
    if certs[1..]
        .iter()
        .map(|c| c.apple_nonce())
        .collect::<R<Vec<_>>>()?
        .iter()
        .any(Option::is_some)
    {
        return bad("an issuing certificate carries an App Attest nonce");
    }
    let nonce = leaf
        .apple_nonce()?
        .ok_or_else(|| "the leaf has no App Attest nonce".to_string())?;
    let want: [u8; 32] = Sha256::new()
        .chain_update(auth_raw)
        .chain_update(client_data_hash)
        .finalize()
        .into();
    if nonce != want {
        return bad("the attestation nonce is not this pairing's");
    }

    // 5. The key id is the leaf's key.
    let point = leaf
        .p256_point()
        .ok_or_else(|| "the leaf key is not a P-256 key".to_string())?;
    if Sha256::digest(point).as_slice() != key_id {
        return bad("the key id is not the attested key's");
    }

    let ad = auth_data(auth_raw)?;
    // 9. credentialId is the key id; and the authData key is the leaf's.
    if ad.credential_id != key_id {
        return bad("the credentialId is not the key id");
    }
    match ad.key {
        CoseKey::Es256 { x, y } if x == point[1..33] && y == point[33..65] => {}
        _ => return bad("the authData key is not the leaf's key"),
    }
    // 6. The App ID.
    if trust.app_ids.is_empty() {
        return bad("this saiife does not know the iOS app yet");
    }
    if !trust.app_ids.contains(&ad.rp_id_hash) {
        return bad("the attestation is not for the saiife iOS app");
    }
    // 7. A fresh key.
    if ad.counter != 0 {
        return bad("the attestation counter is not 0");
    }
    // 8. The environment.
    let develop = match ad.aaguid {
        AAGUID_PRODUCTION => false,
        AAGUID_DEVELOPMENT if trust.allow_develop => true,
        AAGUID_DEVELOPMENT => return bad("the key is from the App Attest development environment"),
        _ => return bad("the aaguid is not App Attest's"),
    };
    Ok(AppleVerified {
        attestation: AppKeyAttestation {
            security: KeySecurity::AppAttested,
            user_auth: true,
        },
        develop,
        validation_category: ad.category,
        bundle_version: ad.version,
    })
}

/// [`verify_apple_attest`] over base64url `key_id` and `object` with our
/// [`apple_client_data_hash`], or [`AppKeyAttestation::NONE`] and the
/// reason: a key the machine cannot attest is labelled, not refused.
pub fn apple_attest_or_none(
    key_id_b64: &str,
    object_b64: &str,
    client_data_hash: &[u8; 32],
    trust: &AppleTrust,
) -> (AppKeyAttestation, Option<String>) {
    let none = |m: &str| (AppKeyAttestation::NONE, Some(m.to_string()));
    if object_b64.len() > MAX_APPLE_ATTEST_OBJECT.div_ceil(3) * 4 {
        return none("the attestation object is not 1 to 32768 bytes");
    }
    let Ok(key_id) = crate::b64::dec(key_id_b64) else {
        return none("the key id is not base64url");
    };
    let Ok(object) = crate::b64::dec(object_b64) else {
        return none("the attestation object is not base64url");
    };
    match verify_apple_attest(&key_id, &object, client_data_hash, trust) {
        Ok(v) => (v.attestation, None),
        Err(e) => (AppKeyAttestation::NONE, Some(e)),
    }
}

/// Test App Attest objects under the process's test root
/// ([`crate::attest::testing::root`]). Only in tests and `test-attest`
/// builds.
#[cfg(any(test, feature = "test-attest"))]
pub mod testing {
    pub use crate::attest::testing::root_cert;
    use crate::attest::testing::{ca_exts, cert_with, key, seq, t, CertOpts};
    use ring::signature::{EcdsaKeyPair, KeyPair};
    use sha2::{Digest, Sha256};

    /// The App ID of test objects (not a real team).
    pub const TEST_APP_ID: &str = "TEST000001.com.saiife.app";
    /// The clock of [`trust`]: 2027-01-15.
    pub const TEST_NOW: i64 = 1_800_000_000;

    fn head(major: u8, n: usize) -> Vec<u8> {
        let m = major << 5;
        if n < 24 {
            vec![m | n as u8]
        } else if n < 0x100 {
            vec![m | 24, n as u8]
        } else if n < 0x1_0000 {
            vec![m | 25, (n >> 8) as u8, n as u8]
        } else {
            let mut v = vec![m | 26];
            v.extend((n as u32).to_be_bytes());
            v
        }
    }

    /// A CBOR byte string.
    pub fn cb_bytes(b: &[u8]) -> Vec<u8> {
        [head(2, b.len()), b.to_vec()].concat()
    }

    /// A CBOR text string.
    pub fn cb_text(s: &str) -> Vec<u8> {
        [head(3, s.len()), s.as_bytes().to_vec()].concat()
    }

    /// A CBOR array of encoded items.
    pub fn cb_array(items: &[Vec<u8>]) -> Vec<u8> {
        [head(4, items.len()), items.concat()].concat()
    }

    /// A CBOR map of encoded (key, value) pairs, in this order.
    pub fn cb_map(pairs: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
        let mut v = head(5, pairs.len());
        for (k, x) in pairs {
            v.extend(k);
            v.extend(x);
        }
        v
    }

    /// The extensions map Apple sends: category 1, bundle version "1".
    pub fn default_extensions() -> Vec<u8> {
        cb_map(&[
            (cb_text("apple_bundle_version_01"), cb_text("1")),
            (
                cb_text("apple_validation_category_01"),
                cb_bytes(&1u32.to_le_bytes()),
            ),
        ])
    }

    /// How a test object is made ([`ObjOpts::good`]: what Apple sends).
    #[derive(Clone, Debug)]
    pub struct ObjOpts {
        pub client_data_hash: Vec<u8>,
        pub app_id: String,
        pub counter: u32,
        pub aaguid: [u8; 16],
        pub flags: u8,
        pub fmt: String,
        /// Replaces SHA-256(authData || clientDataHash) in the leaf.
        pub nonce: Option<Vec<u8>>,
        /// The leaf carries the nonce extension (twice if `two_nonces`).
        pub leaf_nonce: bool,
        pub two_nonces: bool,
        /// The intermediate also carries the nonce extension.
        pub inter_nonce: bool,
        /// Replaces the credentialId (32 bytes) in authData.
        pub credential_id: Option<Vec<u8>>,
        /// Puts another key's point in the authData COSE key.
        pub other_cose_key: bool,
        /// The trailing extensions map (raw CBOR), if any.
        pub extensions: Option<Vec<u8>>,
        /// The leaf's and the intermediate's serial, validity, extensions.
        pub leaf: CertOpts,
        pub inter: CertOpts,
        /// Also put the root certificate in `x5c`.
        pub x5c_root: bool,
        /// Leave the intermediate out of `x5c`.
        pub x5c_leaf_only: bool,
        pub receipt: Vec<u8>,
        /// An extra top-level field.
        pub extra_field: bool,
    }

    impl ObjOpts {
        /// A production object for [`TEST_APP_ID`] over `client_data_hash`.
        pub fn good(client_data_hash: &[u8]) -> ObjOpts {
            ObjOpts {
                client_data_hash: client_data_hash.to_vec(),
                app_id: TEST_APP_ID.into(),
                counter: 0,
                aaguid: super::AAGUID_PRODUCTION,
                flags: 0x40,
                fmt: "apple-appattest".into(),
                nonce: None,
                leaf_nonce: true,
                two_nonces: false,
                inter_nonce: false,
                credential_id: None,
                other_cose_key: false,
                extensions: Some(default_extensions()),
                leaf: CertOpts::new(1, &[]),
                inter: CertOpts::new(2, &ca_exts()),
                x5c_root: false,
                x5c_leaf_only: false,
                receipt: b"test receipt".to_vec(),
                extra_field: false,
            }
        }
    }

    /// A made object: the attested key's id and point, and the object.
    pub struct Obj {
        pub key_id: [u8; 32],
        pub point: [u8; 65],
        pub object: Vec<u8>,
    }

    /// The nonce extension holding `nonce`.
    pub fn nonce_ext(nonce: &[u8]) -> Vec<u8> {
        let oid = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x63, 0x64, 0x08, 0x02];
        let inner = seq(&[crate::attest::testing::ctx(1, &t(0x04, nonce))]);
        seq(&[t(0x06, &oid), t(0x04, &inner)])
    }

    fn cose(point: &[u8]) -> Vec<u8> {
        saiife_touch::CoseKey::Es256 {
            x: point[1..33].try_into().expect("x"),
            y: point[33..65].try_into().expect("y"),
        }
        .to_cose()
    }

    /// The authData `o` describes for `key_id` and `point`.
    pub fn auth_data(o: &ObjOpts, key_id: &[u8; 32], point: &[u8]) -> Vec<u8> {
        let mut a = Sha256::digest(o.app_id.as_bytes()).to_vec();
        a.push(o.flags);
        a.extend(o.counter.to_be_bytes());
        a.extend(o.aaguid);
        let cid = o.credential_id.clone().unwrap_or(key_id.to_vec());
        a.extend((cid.len() as u16).to_be_bytes());
        a.extend(cid);
        if o.other_cose_key {
            a.extend(cose(key().public_key().as_ref()));
        } else {
            a.extend(cose(point));
        }
        if let Some(e) = &o.extensions {
            a.extend(e);
        }
        a
    }

    /// An object as `o` says, chained to `root` (whose certificate is
    /// `root_der` when `x5c_root`).
    pub fn object_under(root: &EcdsaKeyPair, root_der: &[u8], o: &ObjOpts) -> Obj {
        let k = key();
        let point: [u8; 65] = k.public_key().as_ref().try_into().expect("point");
        let key_id: [u8; 32] = Sha256::digest(point).into();
        let ad = auth_data(o, &key_id, &point);
        let nonce = o.nonce.clone().unwrap_or_else(|| {
            Sha256::new()
                .chain_update(&ad)
                .chain_update(&o.client_data_hash)
                .finalize()
                .to_vec()
        });
        let mid = key();
        let mut lc = o.leaf.clone();
        if o.leaf_nonce {
            lc.exts.push(nonce_ext(&nonce));
        }
        if o.two_nonces {
            lc.exts.push(nonce_ext(&nonce));
        }
        let mut ic = o.inter.clone();
        if o.inter_nonce {
            ic.exts.push(nonce_ext(&nonce));
        }
        let leaf = cert_with(
            "test app attest key",
            "test app attest ca",
            &point,
            &mid,
            &lc,
        );
        let inter = cert_with(
            "test app attest ca",
            "test root",
            mid.public_key().as_ref(),
            root,
            &ic,
        );
        let mut x5c = vec![cb_bytes(&leaf)];
        if !o.x5c_leaf_only {
            x5c.push(cb_bytes(&inter));
        }
        if o.x5c_root {
            x5c.push(cb_bytes(root_der));
        }
        let stmt = cb_map(&[
            (cb_text("x5c"), cb_array(&x5c)),
            (cb_text("receipt"), cb_bytes(&o.receipt)),
        ]);
        let mut top = vec![
            (cb_text("fmt"), cb_text(&o.fmt)),
            (cb_text("attStmt"), stmt),
            (cb_text("authData"), cb_bytes(&ad)),
        ];
        if o.extra_field {
            top.push((cb_text("extra"), cb_bytes(b"x")));
        }
        Obj {
            key_id,
            point,
            object: cb_map(&top),
        }
    }

    /// [`object_under`] the process's test root.
    pub fn object(o: &ObjOpts) -> Obj {
        object_under(crate::attest::testing::root(), root_cert(), o)
    }

    /// Trust in the test root and [`TEST_APP_ID`] at [`TEST_NOW`],
    /// production keys only.
    pub fn trust() -> super::AppleTrust {
        super::AppleTrust {
            anchors: vec![root_cert().to_vec()],
            pins: vec![crate::attest::testing::root_spki_sha256()],
            app_ids: vec![super::app_id_hash(TEST_APP_ID)],
            allow_develop: false,
            now: TEST_NOW,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;
    use crate::attest::testing::{ca_exts, CertOpts};

    fn cdh() -> [u8; 32] {
        apple_client_data_hash("pair-0001", &[0x04; 65], &[0x05; 65])
    }

    fn check(o: &ObjOpts) -> R<AppleVerified> {
        let b = object(o);
        verify_apple_attest(&b.key_id, &b.object, &cdh(), &trust())
    }

    #[test]
    fn binding_hash_is_frozen() {
        let mut d = [0x11u8; 65];
        d[0] = 4;
        let mut t = [0x22u8; 65];
        t[0] = 4;
        assert_eq!(
            crate::b64::hex(&apple_client_data_hash("pair-0001", &d, &t)),
            "7270aee54840a0e78102efd964b96c29df85e84d9154c4ef217321545f0e3c94"
        );
    }

    #[test]
    fn apple_root_matches_its_pin() {
        assert_eq!(
            crate::attest::spki_sha256(APPLE_ROOT_DER).unwrap(),
            APPLE_ROOT_PIN
        );
    }

    #[test]
    fn app_id_list_is_well_formed() {
        for id in app_ids() {
            assert!(is_app_id(&id), "{id}");
        }
        assert!(is_app_id(TEST_APP_ID));
        assert!(is_app_id("1234567890.com.example.myapp"));
        for bad in [
            "",
            "com.saiife.app",
            "123456789.com.saiife.app",
            "abcdefghij.com.saiife.app",
            "1234567890.",
            "1234567890.com saiife",
            "1234567890..com",
        ] {
            assert!(!is_app_id(bad), "{bad}");
        }
        #[cfg(not(feature = "test-attest"))]
        assert_eq!(
            AppleTrust::machine(0).app_ids,
            app_ids().iter().map(|a| app_id_hash(a)).collect::<Vec<_>>()
        );
    }

    #[test]
    fn good_object_is_an_app_attested_key() {
        let v = check(&ObjOpts::good(&cdh())).unwrap();
        assert_eq!(v.attestation.security, KeySecurity::AppAttested);
        assert!(v.attestation.uv_bound());
        assert!(!v.develop);
        assert_eq!(v.validation_category, Some(1));
        assert_eq!(v.bundle_version.as_deref(), Some("1"));
        // No extensions (an older iOS), or the ED flag set: fine too.
        let mut o = ObjOpts::good(&cdh());
        o.extensions = None;
        assert_eq!(check(&o).unwrap().validation_category, None);
        let mut o = ObjOpts::good(&cdh());
        o.flags |= 0x80;
        assert!(check(&o).is_ok());
    }

    #[test]
    fn develop_key_only_when_allowed() {
        let mut o = ObjOpts::good(&cdh());
        o.aaguid = AAGUID_DEVELOPMENT;
        let b = object(&o);
        assert!(verify_apple_attest(&b.key_id, &b.object, &cdh(), &trust()).is_err());
        let mut tr = trust();
        tr.allow_develop = true;
        let v = verify_apple_attest(&b.key_id, &b.object, &cdh(), &tr).unwrap();
        assert!(v.develop);
    }

    #[test]
    fn wrong_binding_is_refused() {
        let b = object(&ObjOpts::good(&cdh()));
        for (pair, dev, touch) in [
            ("pair-0002", [0x04; 65], [0x05; 65]),
            ("pair-0001", [0x06; 65], [0x05; 65]),
            ("pair-0001", [0x04; 65], [0x06; 65]),
        ] {
            let h = apple_client_data_hash(pair, &dev, &touch);
            assert!(verify_apple_attest(&b.key_id, &b.object, &h, &trust()).is_err());
        }
        // Another policy tag hashes differently.
        let other: [u8; 32] = Sha256::new()
            .chain_update(b"saiife-pair-app-key-v1 apple-attest se-uv-2\n")
            .chain_update(b"pair-0001")
            .chain_update([0x04; 65])
            .chain_update([0x05; 65])
            .finalize()
            .into();
        assert!(verify_apple_attest(&b.key_id, &b.object, &other, &trust()).is_err());
    }

    #[test]
    fn app_id_must_be_pinned() {
        let b = object(&ObjOpts::good(&cdh()));
        let mut tr = trust();
        tr.app_ids = vec![];
        let e = verify_apple_attest(&b.key_id, &b.object, &cdh(), &tr).unwrap_err();
        assert!(e.contains("does not know the iOS app"), "{e}");
        tr.app_ids = vec![app_id_hash("TEST000002.com.saiife.app")];
        assert!(verify_apple_attest(&b.key_id, &b.object, &cdh(), &tr).is_err());
        let mut o = ObjOpts::good(&cdh());
        o.app_id = "TEST000001.com.saiife.other".into();
        assert!(check(&o).is_err());
    }

    #[test]
    fn key_id_must_be_the_attested_key() {
        let b = object(&ObjOpts::good(&cdh()));
        let mut other = b.key_id;
        other[0] ^= 1;
        assert!(verify_apple_attest(&other, &b.object, &cdh(), &trust()).is_err());
        assert!(verify_apple_attest(&b.key_id[..31], &b.object, &cdh(), &trust()).is_err());
        let mut o = ObjOpts::good(&cdh());
        o.credential_id = Some(vec![7; 32]);
        assert!(check(&o).is_err());
        let mut o = ObjOpts::good(&cdh());
        o.credential_id = Some(vec![7; 31]);
        assert!(check(&o).is_err());
        let mut o = ObjOpts::good(&cdh());
        o.other_cose_key = true;
        assert!(check(&o).is_err());
    }

    #[test]
    fn authdata_rules_are_enforced() {
        type Case = (&'static str, Box<dyn Fn(&mut ObjOpts)>);
        let cases: Vec<Case> = vec![
            ("counter 1", Box::new(|o| o.counter = 1)),
            ("other aaguid", Box::new(|o| o.aaguid = [0; 16])),
            ("no AT flag", Box::new(|o| o.flags = 0)),
            (
                "ED flag, no extensions",
                Box::new(|o| {
                    o.flags |= 0x80;
                    o.extensions = None;
                }),
            ),
            (
                "unknown extension",
                Box::new(|o| {
                    o.extensions = Some(cb_map(&[(cb_text("other"), cb_text("x"))]));
                }),
            ),
            (
                "category of 3 bytes",
                Box::new(|o| {
                    o.extensions = Some(cb_map(&[(
                        cb_text("apple_validation_category_01"),
                        cb_bytes(&[1, 0, 0]),
                    )]));
                }),
            ),
            (
                "repeated extension",
                Box::new(|o| {
                    o.extensions = Some(cb_map(&[
                        (cb_text("apple_bundle_version_01"), cb_text("1")),
                        (cb_text("apple_bundle_version_01"), cb_text("2")),
                    ]));
                }),
            ),
            (
                "extensions not a map",
                Box::new(|o| o.extensions = Some(cb_text("x"))),
            ),
            (
                "trailing byte after the extensions",
                Box::new(|o| o.extensions = Some([default_extensions(), vec![0]].concat())),
            ),
            (
                "indefinite-length extensions",
                Box::new(|o| o.extensions = Some(vec![0xbf, 0xff])),
            ),
        ];
        for (why, f) in cases {
            let mut o = ObjOpts::good(&cdh());
            f(&mut o);
            assert!(check(&o).is_err(), "{why}");
        }
    }

    #[test]
    fn chain_rules_are_enforced() {
        type Case = (&'static str, Box<dyn Fn(&mut ObjOpts)>);
        let expired = CertOpts {
            validity: (
                crate::attest::testing::t(0x17, b"200101000000Z"),
                crate::attest::testing::t(0x17, b"210101000000Z"),
            ),
            ..CertOpts::new(2, &ca_exts())
        };
        let future = CertOpts {
            validity: (
                crate::attest::testing::t(0x18, b"20300101000000Z"),
                crate::attest::testing::t(0x18, b"20400101000000Z"),
            ),
            ..CertOpts::new(1, &[])
        };
        let cases: Vec<Case> = vec![
            (
                "expired intermediate",
                Box::new(move |o| o.inter = expired.clone()),
            ),
            (
                "leaf not yet valid",
                Box::new(move |o| o.leaf = future.clone()),
            ),
            (
                "intermediate not a CA",
                Box::new(|o| o.inter = CertOpts::new(2, &[])),
            ),
            ("no nonce", Box::new(|o| o.leaf_nonce = false)),
            ("two nonces", Box::new(|o| o.two_nonces = true)),
            (
                "nonce in the intermediate",
                Box::new(|o| o.inter_nonce = true),
            ),
            ("wrong nonce", Box::new(|o| o.nonce = Some(vec![9; 32]))),
            ("short nonce", Box::new(|o| o.nonce = Some(vec![9; 31]))),
            ("three certificates", Box::new(|o| o.x5c_root = true)),
            ("one certificate", Box::new(|o| o.x5c_leaf_only = true)),
        ];
        for (why, f) in cases {
            let mut o = ObjOpts::good(&cdh());
            f(&mut o);
            assert!(check(&o).is_err(), "{why}");
        }
    }

    #[test]
    fn untrusted_root_is_refused() {
        let o = ObjOpts::good(&cdh());
        let other = crate::attest::testing::key();
        let b = object_under(&other, root_cert(), &o);
        assert!(verify_apple_attest(&b.key_id, &b.object, &cdh(), &trust()).is_err());
        // The test root, but only Apple's pin: refused.
        let b = object(&o);
        let mut tr = trust();
        tr.pins = vec![APPLE_ROOT_PIN];
        assert!(verify_apple_attest(&b.key_id, &b.object, &cdh(), &tr).is_err());
        // The machine trust of a build without `test-attest` holds only Apple.
        #[cfg(not(feature = "test-attest"))]
        {
            let mut tr = AppleTrust::machine(TEST_NOW as u64);
            tr.app_ids = vec![app_id_hash(TEST_APP_ID)];
            assert!(verify_apple_attest(&b.key_id, &b.object, &cdh(), &tr).is_err());
        }
    }

    #[test]
    fn object_shape_is_strict() {
        let mut o = ObjOpts::good(&cdh());
        o.fmt = "packed".into();
        assert!(check(&o).is_err());
        let mut o = ObjOpts::good(&cdh());
        o.extra_field = true;
        assert!(check(&o).is_err());
        let mut o = ObjOpts::good(&cdh());
        o.receipt = vec![0; MAX_RECEIPT + 1];
        assert!(check(&o).is_err());

        // No receipt: its bytes are not checked, so flipping one would pass.
        let mut o = ObjOpts::good(&cdh());
        o.receipt = vec![];
        let b = object(&o);
        let v = |obj: &[u8]| verify_apple_attest(&b.key_id, obj, &cdh(), &trust());
        assert!(v(&b.object).is_ok());
        // Truncated, trailing byte, empty, too large.
        assert!(v(&b.object[..b.object.len() - 1]).is_err());
        assert!(v(&[b.object.clone(), vec![0]].concat()).is_err());
        assert!(v(&[]).is_err());
        assert!(v(&[0u8; MAX_APPLE_ATTEST_OBJECT + 1]).is_err());
        // Indefinite-length top map.
        let mut indef = b.object.clone();
        indef[0] = 0xbf;
        indef.push(0xff);
        assert!(v(&indef).is_err());
        // A duplicate top-level key.
        let dup = cb_map(&[
            (cb_text("fmt"), cb_text("apple-appattest")),
            (cb_text("fmt"), cb_text("apple-appattest")),
            (cb_text("authData"), cb_bytes(b"x")),
        ]);
        assert!(v(&dup).is_err());
        // Any single flipped byte is refused (never a panic).
        for i in (0..b.object.len()).step_by(7) {
            let mut m = b.object.clone();
            m[i] ^= 0x01;
            assert!(v(&m).is_err(), "byte {i}");
        }
    }

    #[test]
    fn or_none_labels_instead_of_refusing() {
        let b = object(&ObjOpts::good(&cdh()));
        let (a, why) = apple_attest_or_none(
            &crate::b64::enc(&b.key_id),
            &crate::b64::enc(&b.object),
            &cdh(),
            &trust(),
        );
        assert!(a.uv_bound(), "{why:?}");
        assert!(why.is_none());
        let (a, why) = apple_attest_or_none("!!", &crate::b64::enc(&b.object), &cdh(), &trust());
        assert_eq!(a, AppKeyAttestation::NONE);
        assert!(why.is_some());
        let mut tr = trust();
        tr.app_ids.clear();
        let (a, why) = apple_attest_or_none(
            &crate::b64::enc(&b.key_id),
            &crate::b64::enc(&b.object),
            &cdh(),
            &tr,
        );
        assert_eq!(a, AppKeyAttestation::NONE);
        assert!(why.unwrap().contains("does not know"));
    }
    /// The frozen App Attest vectors: `cargo test -p saiife-wire --lib
    /// print_apple_attest_vectors -- --ignored --nocapture`, then paste the
    /// JSON over `tests/vectors/app-key-apple-attest-v1.json`.
    #[test]
    #[ignore = "prints a fresh vector file; the frozen file is not regenerated by a normal run"]
    fn print_apple_attest_vectors() {
        use crate::attest::testing::key;
        use ring::signature::KeyPair;
        use serde_json::json;
        let b = |v: &[u8]| crate::b64::enc(v);
        let pair_id = "AQIDBAUGBwg";
        let p = |k: &ring::signature::EcdsaKeyPair| -> [u8; 65] {
            k.public_key().as_ref().try_into().unwrap()
        };
        let (dev, touch) = (p(&key()), p(&key()));
        let h = apple_client_data_hash(pair_id, &dev, &touch);
        let good = ObjOpts::good(&h);
        let with = |f: &dyn Fn(&mut ObjOpts)| {
            let mut o = good.clone();
            f(&mut o);
            o
        };
        let ok = json!({"security": "app_attested", "user_auth": true});
        let case = |name: &str, o: &ObjOpts, want: &serde_json::Value, note: &str| {
            let x = object(o);
            json!({"name": name, "key_id": b(&x.key_id), "object": b(&x.object), "want": want, "note": note})
        };
        let raw = |name: &str, key_id: &[u8], obj: &[u8], note: &str| json!({"name": name, "key_id": b(key_id), "object": b(obj), "want": null, "note": note});
        let g = object(&good);
        let mut indef = g.object.clone();
        indef[0] = 0xbf;
        indef.push(0xff);
        let other_root = key();
        let foreign = object_under(&other_root, root_cert(), &good);
        let dup = cb_map(&[
            (cb_text("fmt"), cb_text("apple-appattest")),
            (cb_text("fmt"), cb_text("apple-appattest")),
            (cb_text("authData"), cb_bytes(b"x")),
        ]);
        let expired = CertOpts {
            validity: (
                crate::attest::testing::t(0x17, b"200101000000Z"),
                crate::attest::testing::t(0x17, b"210101000000Z"),
            ),
            ..CertOpts::new(2, &ca_exts())
        };
        let null = serde_json::Value::Null;
        let cases = vec![
            case("good", &good, &ok, "A production App Attest key of the test App ID over this pairing: an app-attested key (the app reports a Secure Enclave key with user verification)."),
            case("develop_aaguid", &with(&|o| o.aaguid = AAGUID_DEVELOPMENT), &null, "A development-environment key: not attested by a release machine."),
            case("counter_1", &with(&|o| o.counter = 1), &null, "Counter 1: not a fresh attestation."),
            case("other_app_id", &with(&|o| o.app_id = "TEST000002.com.saiife.app".into()), &null, "Another App ID."),
            case("wrong_nonce", &with(&|o| o.nonce = Some(vec![9; 32])), &null, "The leaf nonce is not SHA-256(authData || clientDataHash)."),
            case("no_nonce", &with(&|o| o.leaf_nonce = false), &null, "The leaf has no nonce extension."),
            case("credential_id_mismatch", &with(&|o| o.credential_id = Some(vec![7; 32])), &null, "The authData credentialId is not the key id."),
            case("cose_key_mismatch", &with(&|o| o.other_cose_key = true), &null, "The authData key is not the leaf's key."),
            case("unknown_extension", &with(&|o| o.extensions = Some(cb_map(&[(cb_text("other"), cb_text("x"))]))), &null, "An unknown authData extension."),
            case("expired_intermediate", &with(&|o| o.inter = expired.clone()), &null, "The intermediate expired in 2021."),
            case("three_certificates", &with(&|o| o.x5c_root = true), &null, "x5c holds three certificates."),
            raw("untrusted_root", &foreign.key_id, &foreign.object, "A good object under a root that is not pinned."),
            raw("truncated", &g.key_id, &g.object[..g.object.len() - 1], "The good object less its last byte."),
            raw("trailing_byte", &g.key_id, &[g.object.clone(), vec![0]].concat(), "The good object and one more byte."),
            raw("indefinite_length", &g.key_id, &indef, "The good object as an indefinite-length map."),
            raw("duplicate_key", &g.key_id, &dup, "A map with fmt twice."),
        ];
        let v = json!({
            "version": 1,
            "note": "App Attest objects of an iPhone touch key under a test root. Frozen: the test verifies them, never regenerates and compares. The machine trusts the test root, the test App ID and production keys only.",
            "pair_id": pair_id,
            "device_pub": b(&dev),
            "touch_pub": b(&touch),
            "client_data_hash_hex": crate::b64::hex(&h),
            "domain": std::str::from_utf8(APP_KEY_APPLE_ATTEST_DOMAIN).unwrap(),
            "app_id": TEST_APP_ID,
            "now": TEST_NOW,
            "test_root": b(root_cert()),
            "binding": {
                "pair_id": "pair-0001",
                "device_pub_hex": format!("04{}", "11".repeat(64)),
                "touch_pub_hex": format!("04{}", "22".repeat(64)),
                "client_data_hash_hex": "7270aee54840a0e78102efd964b96c29df85e84d9154c4ef217321545f0e3c94",
            },
            "cases": cases,
        });
        println!("{}", serde_json::to_string_pretty(&v).unwrap());
    }
}
