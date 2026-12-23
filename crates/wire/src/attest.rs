//! Android Key Attestation of the phone app's touch key (M3).
//!
//! At pairing the app sends its touch key's attestation certificate chain
//! (leaf first, DER, base64url). The machine checks it against pinned Google
//! attestation roots and reads the leaf's KeyDescription: only a key that
//! lives in a TEE or StrongBox, was generated there for signing, is bound to
//! this pairing by the attestation challenge, on a locked verified-boot
//! phone, and needs user verification (biometric or device PIN) for every
//! signature gets an [`AppKeyAttestation`] that makes its UV bit
//! credible. Anything else (no chain, an emulator's software root, a
//! malformed or unknown chain) is [`AppKeyAttestation::NONE`]: the pairing
//! goes on, labelled `not_hardware`, and the key cannot touch a class
//! that needs UV.
//!
//! The DER reader below is deliberately small: definite lengths only, every
//! element bounded by its parent, nothing read past the end. The signatures
//! are checked with `ring`.
//!
//! Leaked keyboxes: OEM attestation keys have leaked, and a rooted phone
//! with one can sign a leaf for a software key that says "TEE, biometric".
//! So the chain must also:
//! - have no certificate whose serial is in [`REVOKED_SNAPSHOT`], a pinned
//!   copy of Google's attestation status list
//!   (`scripts/refresh-attestation-status.sh`, refreshed by hand before
//!   every release; never fetched at runtime);
//! - be in date at pairing: every certificate but the pinned root (a trust
//!   anchor is its key, and old keyboxes carry a root certificate that
//!   expired in 2026);
//! - say the device booted verified and locked (`rootOfTrust`).
//!
//! The key must also have been made by the saiife app: the leaf's
//! attestationApplicationId must name only [`APP_PACKAGE`] and every
//! signing certificate digest in it must be one in [`APP_SIGNING_SNAPSHOT`].
//! Another app on a genuine phone can make an attested key too; without
//! this check it could pair as the approver.
//!
//! Residual risk: a leaked keybox that Google has not revoked yet, or that
//! was revoked after the snapshot in this build, still passes. It is
//! refused only once the snapshot is refreshed, and a key that paired
//! before that keeps its attestation until it pairs again.

use ring::signature as rs;
use saiife_touch::{AppKeyAttestation, KeySecurity};
use sha2::{Digest, Sha256};

/// The domain of the attestation challenge.
pub const ATTEST_CHALLENGE_DOMAIN: &[u8] = b"saiife-pair-app-key-v1 attest\n";
/// The most certificates a chain may have.
pub const MAX_CHAIN: usize = 8;
/// The largest certificate, in bytes.
pub const MAX_CERT: usize = 16 * 1024;

/// SHA-256 of the SubjectPublicKeyInfo of each pinned Google hardware
/// attestation root (<https://android.googleapis.com/attestation/root>,
/// fetched 2026-12-03): the RSA-4096 root every Google root certificate
/// since 2016 shares, and the ECDSA P-384 "Key Attestation CA1" root of
/// 2025.
pub const GOOGLE_ROOTS: [[u8; 32]; 2] = [
    hex32("feb2ea7551ee316ed4bb443c8293b884dbfdea40b603ee3e4f4a897e4580fbae"),
    hex32("3ee44512a1af2beb39c889490c60ea3f82e43f5d5a5532f5ab9419f676cd07ec"),
];

pub(crate) const fn hex32(s: &str) -> [u8; 32] {
    const fn nib(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => panic!("not lowercase hex"),
        }
    }
    let b = s.as_bytes();
    assert!(b.len() == 64);
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = nib(b[2 * i]) << 4 | nib(b[2 * i + 1]);
        i += 1;
    }
    out
}

/// The roots the machine trusts: [`GOOGLE_ROOTS`], plus, in a build with
/// the `test-attest` feature (tests only, never a release), the process's
/// test root ([`testing::root_spki_sha256`]).
pub fn trusted_roots() -> Vec<[u8; 32]> {
    #[allow(unused_mut)]
    let mut v = GOOGLE_ROOTS.to_vec();
    #[cfg(feature = "test-attest")]
    {
        // Kept in the binary on purpose: the release workflow refuses a
        // binary that contains it (scripts/release/check-no-test-attest.sh).
        std::hint::black_box(testing::TEST_ROOT_MARKER);
        v.push(testing::root_spki_sha256());
    }
    v
}

/// Google's attestation status list as of this build: revoked certificate
/// serials, lowercase hex without leading zeros, one per line; `#` lines
/// are comments. Written by `scripts/refresh-attestation-status.sh`.
pub const REVOKED_SNAPSHOT: &str = include_str!("../data/attestation-revoked.txt");

/// The saiife Android app's package name (its `applicationId`).
pub const APP_PACKAGE: &str = "com.saiife.app";

/// SHA-256 of each certificate that signs the saiife Android app, lowercase
/// hex, one per line; `#` lines are comments. Empty means no app key is
/// attested.
pub const APP_SIGNING_SNAPSHOT: &str = include_str!("../data/app-signing-sha256.txt");

/// The signing certificate digest of the app in test chains
/// ([`testing::Opts::good`]); a `test-attest` build trusts it beside
/// [`APP_SIGNING_SNAPSHOT`].
#[cfg(any(test, feature = "test-attest"))]
pub const TEST_APP_DIGEST: [u8; 32] = [0x5a; 32];

/// The digests of [`APP_SIGNING_SNAPSHOT`]. A line that is not 64 hex
/// digits trusts nothing.
pub fn app_signing_digests() -> Vec<[u8; 32]> {
    APP_SIGNING_SNAPSHOT
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(unhex32)
        .collect()
}

fn unhex32(h: &str) -> Option<[u8; 32]> {
    if h.len() != 64 || !h.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let v: Vec<u8> = (0..32)
        .map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).ok())
        .collect::<Option<_>>()?;
    v.try_into().ok()
}

/// How far a certificate's notBefore may be ahead of the machine's clock
/// (the leaf's is the phone's clock when the key was made).
pub const CLOCK_SKEW: i64 = 24 * 3600;

/// The serials of [`REVOKED_SNAPSHOT`].
pub fn revoked_serials() -> std::collections::HashSet<String> {
    REVOKED_SNAPSHOT
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_string)
        .collect()
}

/// The oldest a revocation snapshot may be at pairing. Past it the machine
/// cannot know which keyboxes have leaked since, so no app key is attested
/// (fail closed) until a newer saiife ships a fresh snapshot.
pub const MAX_SNAPSHOT_AGE: i64 = 90 * 86_400;

/// When [`REVOKED_SNAPSHOT`] was fetched (Unix seconds, midnight UTC), from
/// its `# fetched YYYY-MM-DD` line; `None` if it has none (then every chain
/// is refused as stale).
pub fn snapshot_fetched_at() -> Option<i64> {
    let line = REVOKED_SNAPSHOT
        .lines()
        .find_map(|l| l.strip_prefix("# fetched "))?;
    let d = line.get(..10)?.as_bytes();
    if d.len() != 10 || d[4] != b'-' || d[7] != b'-' {
        return None;
    }
    let num = |s: &[u8]| -> Option<i64> {
        s.iter().try_fold(0i64, |a, c| {
            c.is_ascii_digit().then(|| a * 10 + i64::from(c - b'0'))
        })
    };
    let (y, m, dd) = (num(&d[..4])?, num(&d[5..7])?, num(&d[8..10])?);
    if !(1..=12).contains(&m) || !(1..=31).contains(&dd) {
        return None;
    }
    Some(days_from_civil(y, m, dd) * 86_400)
}

/// What a chain is checked against: the pinned roots, the revoked serials,
/// when that list was fetched, and the machine's clock (Unix seconds).
#[derive(Debug, Clone)]
pub struct Trust {
    pub roots: Vec<[u8; 32]>,
    pub revoked: std::collections::HashSet<String>,
    /// When `revoked` was fetched; `None` is treated as stale.
    pub snapshot_at: Option<i64>,
    pub now: i64,
    /// The signing certificate digests of the saiife app; empty attests
    /// nothing.
    pub app_digests: Vec<[u8; 32]>,
}

impl Trust {
    /// The machine's trust at `now`: [`trusted_roots`] and
    /// [`revoked_serials`].
    pub fn machine(now: u64) -> Trust {
        Trust::with_roots(trusted_roots(), now)
    }

    /// `roots`, the built-in [`revoked_serials`], at `now`.
    pub fn with_roots(roots: Vec<[u8; 32]>, now: u64) -> Trust {
        let now = i64::try_from(now).unwrap_or(i64::MAX);
        // A `test-attest` build (tests only, never a release) never finds
        // the snapshot stale, so the daemon's tests on a real clock do not
        // start failing 90 days after a refresh. The age check itself is
        // tested in this module.
        #[cfg(feature = "test-attest")]
        let snapshot_at = Some(now);
        #[cfg(not(feature = "test-attest"))]
        let snapshot_at = snapshot_fetched_at();
        #[allow(unused_mut)]
        let mut app_digests = app_signing_digests();
        #[cfg(feature = "test-attest")]
        app_digests.push(TEST_APP_DIGEST);
        Trust {
            roots,
            revoked: revoked_serials(),
            snapshot_at,
            now,
            app_digests,
        }
    }
}

/// A certificate serial as the status list writes it: lowercase hex of the
/// INTEGER's bytes, leading zeros dropped.
fn serial_hex(body: &[u8]) -> String {
    let s: String = body.iter().map(|b| format!("{b:02x}")).collect();
    let t = s.trim_start_matches('0');
    if t.is_empty() {
        "0".into()
    } else {
        t.into()
    }
}

/// The attestation challenge the touch key is made with:
/// `SHA-256(ATTEST_CHALLENGE_DOMAIN || pair_id || device_pub)`. The touch
/// key does not exist yet when it is set, so it binds the pairing and the
/// device key; the proof of possession binds the touch key.
pub fn attestation_challenge(pair_id: &str, device_pub: &[u8; 65]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(ATTEST_CHALLENGE_DOMAIN);
    h.update(pair_id.as_bytes());
    h.update(device_pub);
    h.finalize().into()
}

// ---- DER

#[derive(Clone, Copy)]
struct Tlv<'a> {
    /// 0 universal, 1 application, 2 context, 3 private.
    class: u8,
    constructed: bool,
    tag: u32,
    body: &'a [u8],
    raw: &'a [u8],
}

pub(crate) type R<T> = Result<T, String>;

fn bad<T>(m: &str) -> R<T> {
    Err(m.to_string())
}

/// One TLV from the front of `buf`, and the rest.
fn tlv(buf: &[u8]) -> R<(Tlv<'_>, &[u8])> {
    let short = || "truncated DER".to_string();
    let b0 = *buf.first().ok_or_else(short)?;
    let mut i = 1;
    let mut tag = u32::from(b0 & 0x1f);
    if tag == 0x1f {
        tag = 0;
        loop {
            let b = *buf.get(i).ok_or_else(short)?;
            i += 1;
            if tag > (u32::MAX >> 7) {
                return bad("DER tag too large");
            }
            tag = tag << 7 | u32::from(b & 0x7f);
            if b & 0x80 == 0 {
                break;
            }
        }
    }
    let l0 = *buf.get(i).ok_or_else(short)?;
    i += 1;
    let len = if l0 < 0x80 {
        usize::from(l0)
    } else {
        let n = usize::from(l0 & 0x7f);
        if n == 0 || n > 3 {
            return bad("unsupported DER length");
        }
        let mut l = 0usize;
        for _ in 0..n {
            l = l << 8 | usize::from(*buf.get(i).ok_or_else(short)?);
            i += 1;
        }
        l
    };
    let end = i.checked_add(len).ok_or_else(short)?;
    if end > buf.len() {
        return Err(short());
    }
    Ok((
        Tlv {
            class: b0 >> 6,
            constructed: b0 & 0x20 != 0,
            tag,
            body: &buf[i..end],
            raw: &buf[..end],
        },
        &buf[end..],
    ))
}

/// The elements of a constructed body.
struct Items<'a>(&'a [u8]);

impl<'a> Items<'a> {
    fn next(&mut self) -> R<Option<Tlv<'a>>> {
        if self.0.is_empty() {
            return Ok(None);
        }
        let (t, rest) = tlv(self.0)?;
        self.0 = rest;
        Ok(Some(t))
    }

    fn need(&mut self, what: &str) -> R<Tlv<'a>> {
        self.next()?.ok_or_else(|| format!("{what} is missing"))
    }

    /// The next element, if it is universal tag `tag`.
    fn universal(&mut self, tag: u32, what: &str) -> R<Tlv<'a>> {
        let t = self.need(what)?;
        if t.class != 0 || t.tag != tag {
            return bad(&format!("{what} has the wrong type"));
        }
        Ok(t)
    }

    /// The next element if it is context tag `tag`; else nothing is taken.
    fn context(&mut self, tag: u32) -> R<Option<Tlv<'a>>> {
        if self.0.is_empty() {
            return Ok(None);
        }
        let (t, rest) = tlv(self.0)?;
        if t.class == 2 && t.tag == tag {
            self.0 = rest;
            Ok(Some(t))
        } else {
            Ok(None)
        }
    }
}

const SEQ: u32 = 16;
const SET: u32 = 17;
const INT: u32 = 2;
const BITS: u32 = 3;
const OCTETS: u32 = 4;
const NULL: u32 = 5;
const OID: u32 = 6;
const ENUM: u32 = 10;

/// A whole DER element of universal tag `tag` (nothing after it).
fn only<'a>(buf: &'a [u8], tag: u32, what: &str) -> R<Tlv<'a>> {
    let (t, rest) = tlv(buf)?;
    if !rest.is_empty() {
        return bad(&format!("{what} has trailing bytes"));
    }
    if t.class != 0 || t.tag != tag {
        return bad(&format!("{what} has the wrong type"));
    }
    Ok(t)
}

/// A non-negative INTEGER or ENUMERATED that fits in a u64.
fn uint(t: &Tlv<'_>, what: &str) -> R<u64> {
    let b = t.body;
    if b.is_empty() || b.len() > 9 || b[0] & 0x80 != 0 || (b.len() == 9 && b[0] != 0) {
        return bad(&format!("{what} is not a small non-negative integer"));
    }
    Ok(b.iter().fold(0u64, |a, x| a << 8 | u64::from(*x)))
}

/// A BIT STRING's bytes (no unused bits).
fn bits<'a>(t: &Tlv<'a>, what: &str) -> R<&'a [u8]> {
    match t.body.split_first() {
        Some((0, rest)) => Ok(rest),
        _ => bad(&format!("{what} is not a whole-byte bit string")),
    }
}

// ---- OIDs (DER content bytes)

const OID_ATTEST: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x01, 0x11];
/// Apple App Attest's nonce extension, 1.2.840.113635.100.8.2.
const OID_APPLE_NONCE: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x63, 0x64, 0x08, 0x02];
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
const OID_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
const OID_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const OID_ECDSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
const OID_RSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
const OID_RSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c];
const OID_RSA_SHA512: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d];

// ---- certificates

pub(crate) struct Cert<'a> {
    tbs: &'a [u8],
    sig_alg: &'a [u8],
    sig: &'a [u8],
    /// The whole SubjectPublicKeyInfo element.
    spki: &'a [u8],
    key_alg: &'a [u8],
    key_param: Option<&'a [u8]>,
    key: &'a [u8],
    /// The attestation extension's value (a KeyDescription), if present.
    attest: Option<&'a [u8]>,
    /// The App Attest nonce extension's value, if present.
    apple_nonce: Option<&'a [u8]>,
    /// The serial INTEGER's content bytes.
    serial: &'a [u8],
    /// basicConstraints says cA TRUE.
    ca: bool,
    /// keyUsage has keyCertSign.
    cert_sign: bool,
    /// Validity, Unix seconds.
    not_before: i64,
    not_after: i64,
}

impl<'a> Cert<'a> {
    /// The 65-byte uncompressed point of a P-256 key; `None` for any other
    /// key.
    pub(crate) fn p256_point(&self) -> Option<&'a [u8]> {
        (self.key_alg == OID_EC_PUBLIC_KEY
            && self.key_param == Some(OID_P256)
            && self.key.len() == 65)
            .then_some(self.key)
    }

    /// The App Attest nonce: the single OCTET STRING of the nonce
    /// extension, `SEQUENCE { [1] EXPLICIT OCTET STRING }`; `None` if the
    /// certificate has no such extension.
    pub(crate) fn apple_nonce(&self) -> R<Option<&'a [u8]>> {
        let Some(v) = self.apple_nonce else {
            return Ok(None);
        };
        let top = only(v, SEQ, "the App Attest nonce extension")?;
        let mut it = Items(top.body);
        let inner = it.need("the App Attest nonce")?;
        if inner.class != 2 || inner.tag != 1 || !inner.constructed || it.next()?.is_some() {
            return bad("the App Attest nonce extension is malformed");
        }
        Ok(Some(only(inner.body, OCTETS, "the App Attest nonce")?.body))
    }
}

const UTC_TIME: u32 = 23;
const GENERALIZED_TIME: u32 = 24;

/// Days since 1970-01-01 of a proleptic Gregorian date.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// A UTCTime (`YYMMDDHHMMSSZ`, 1950-2049) or GeneralizedTime
/// (`YYYYMMDDHHMMSSZ`) as Unix seconds. Nothing else (no fractions, no
/// offsets) is DER for a certificate.
fn cert_time(t: &Tlv<'_>, what: &str) -> R<i64> {
    let b = t.body;
    let (year, rest) = match (t.class, t.tag, b.len()) {
        (0, UTC_TIME, 13) => (&b[..2], &b[2..]),
        (0, GENERALIZED_TIME, 15) => (&b[..4], &b[4..]),
        _ => return bad(&format!("{what} is not a certificate time")),
    };
    if rest[10] != b'Z' || !year.iter().chain(&rest[..10]).all(u8::is_ascii_digit) {
        return bad(&format!("{what} is not a certificate time"));
    }
    let num = |s: &[u8]| s.iter().fold(0i64, |a, d| a * 10 + i64::from(d - b'0'));
    let mut y = num(year);
    if t.tag == UTC_TIME {
        y += if y < 50 { 2000 } else { 1900 };
    }
    let (mo, d, h, mi, s) = (
        num(&rest[0..2]),
        num(&rest[2..4]),
        num(&rest[4..6]),
        num(&rest[6..8]),
        num(&rest[8..10]),
    );
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || s > 59 {
        return bad(&format!("{what} is not a valid date"));
    }
    Ok(days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + s)
}

/// An `AlgorithmIdentifier`: its OID and an OID parameter, if any.
fn alg_id<'a>(t: &Tlv<'a>, what: &str) -> R<(&'a [u8], Option<&'a [u8]>)> {
    if t.class != 0 || t.tag != SEQ {
        return bad(&format!("{what} is not an algorithm identifier"));
    }
    let mut it = Items(t.body);
    let oid = it.universal(OID, what)?.body;
    let param = match it.next()? {
        Some(p) if p.class == 0 && p.tag == OID => Some(p.body),
        Some(p) if p.class == 0 && p.tag == NULL => None,
        Some(_) => return bad(&format!("{what} has an unknown parameter")),
        None => None,
    };
    if it.next()?.is_some() {
        return bad(&format!("{what} has trailing elements"));
    }
    Ok((oid, param))
}

pub(crate) fn parse_cert(der: &[u8]) -> R<Cert<'_>> {
    let top = only(der, SEQ, "certificate")?;
    let mut it = Items(top.body);
    let tbs = it.universal(SEQ, "tbsCertificate")?;
    let (sig_alg, _) = alg_id(&it.need("signatureAlgorithm")?, "signatureAlgorithm")?;
    let sig = bits(&it.universal(BITS, "signature")?, "signature")?;
    if it.next()?.is_some() {
        return bad("certificate has trailing elements");
    }
    let mut t = Items(tbs.body);
    t.context(0)?; // version
    let serial = t.universal(INT, "serialNumber")?.body;
    let (inner_alg, _) = alg_id(&t.need("signature")?, "tbs signature")?;
    if inner_alg != sig_alg {
        return bad("the certificate's two signature algorithms differ");
    }
    t.universal(SEQ, "issuer")?;
    let validity = t.universal(SEQ, "validity")?;
    let mut v = Items(validity.body);
    let not_before = cert_time(&v.need("notBefore")?, "notBefore")?;
    let not_after = cert_time(&v.need("notAfter")?, "notAfter")?;
    if v.next()?.is_some() {
        return bad("validity has trailing elements");
    }
    t.universal(SEQ, "subject")?;
    let spki = t.universal(SEQ, "subjectPublicKeyInfo")?;
    let mut k = Items(spki.body);
    let (key_alg, key_param) = alg_id(&k.need("key algorithm")?, "key algorithm")?;
    let key = bits(&k.universal(BITS, "subjectPublicKey")?, "subjectPublicKey")?;
    if k.next()?.is_some() {
        return bad("subjectPublicKeyInfo has trailing elements");
    }
    t.context(1)?;
    t.context(2)?;
    let mut attest = None;
    let mut apple_nonce = None;
    let mut ca = None;
    let mut cert_sign = None;
    if let Some(ext) = t.context(3)? {
        let seq = only(ext.body, SEQ, "extensions")?;
        let mut e = Items(seq.body);
        while let Some(x) = e.next()? {
            if x.class != 0 || x.tag != SEQ {
                return bad("an extension is not a sequence");
            }
            let mut f = Items(x.body);
            let oid = f.universal(OID, "extension id")?.body;
            let mut v = f.need("extension value")?;
            if v.class == 0 && v.tag == 1 {
                v = f.need("extension value")?;
            }
            if v.class != 0 || v.tag != OCTETS || f.next()?.is_some() {
                return bad("an extension value is malformed");
            }
            if oid == OID_ATTEST {
                if attest.is_some() {
                    return bad("two attestation extensions");
                }
                attest = Some(v.body);
            } else if oid == OID_APPLE_NONCE {
                if apple_nonce.is_some() {
                    return bad("two App Attest nonce extensions");
                }
                apple_nonce = Some(v.body);
            } else if oid == OID_BASIC_CONSTRAINTS {
                if ca.is_some() {
                    return bad("two basicConstraints extensions");
                }
                ca = Some(basic_constraints_ca(v.body)?);
            } else if oid == OID_KEY_USAGE {
                if cert_sign.is_some() {
                    return bad("two keyUsage extensions");
                }
                cert_sign = Some(key_usage_cert_sign(v.body)?);
            }
        }
    }
    if t.next()?.is_some() {
        return bad("tbsCertificate has trailing elements");
    }
    Ok(Cert {
        tbs: tbs.raw,
        sig_alg,
        sig,
        spki: spki.raw,
        key_alg,
        key_param,
        key,
        attest,
        apple_nonce,
        serial,
        not_before,
        not_after,
        ca: ca.unwrap_or(false),
        cert_sign: cert_sign.unwrap_or(false),
    })
}

/// basicConstraints `SEQUENCE { cA BOOLEAN DEFAULT FALSE, pathLen INTEGER
/// OPTIONAL }`: whether cA is TRUE.
fn basic_constraints_ca(der: &[u8]) -> R<bool> {
    let top = only(der, SEQ, "basicConstraints")?;
    let mut it = Items(top.body);
    let mut ca = false;
    let mut next = it.next()?;
    if let Some(b) = next.filter(|b| b.class == 0 && b.tag == 1) {
        if b.body.len() != 1 {
            return bad("basicConstraints cA is not a boolean");
        }
        ca = b.body[0] != 0;
        next = it.next()?;
    }
    if let Some(p) = next {
        if p.class != 0 || p.tag != INT {
            return bad("basicConstraints is malformed");
        }
        if it.next()?.is_some() {
            return bad("basicConstraints has trailing elements");
        }
    }
    Ok(ca)
}

/// keyUsage BIT STRING: whether keyCertSign (bit 5) is set.
fn key_usage_cert_sign(der: &[u8]) -> R<bool> {
    let t = only(der, BITS, "keyUsage")?;
    match t.body {
        [unused, first, ..] if *unused < 8 => Ok(first & 0x04 != 0),
        [0] => Ok(false),
        _ => bad("keyUsage is malformed"),
    }
}

/// Whether `issuer`'s key signed `cert`.
fn signed_by(cert: &Cert<'_>, issuer: &Cert<'_>) -> bool {
    let alg: &dyn rs::VerificationAlgorithm = match (issuer.key_alg, issuer.key_param, cert.sig_alg)
    {
        (OID_EC_PUBLIC_KEY, Some(OID_P256), OID_ECDSA_SHA256) => &rs::ECDSA_P256_SHA256_ASN1,
        (OID_EC_PUBLIC_KEY, Some(OID_P256), OID_ECDSA_SHA384) => &rs::ECDSA_P256_SHA384_ASN1,
        (OID_EC_PUBLIC_KEY, Some(OID_P384), OID_ECDSA_SHA256) => &rs::ECDSA_P384_SHA256_ASN1,
        (OID_EC_PUBLIC_KEY, Some(OID_P384), OID_ECDSA_SHA384) => &rs::ECDSA_P384_SHA384_ASN1,
        (OID_RSA, None, OID_RSA_SHA256) => &rs::RSA_PKCS1_2048_8192_SHA256,
        (OID_RSA, None, OID_RSA_SHA384) => &rs::RSA_PKCS1_2048_8192_SHA384,
        (OID_RSA, None, OID_RSA_SHA512) => &rs::RSA_PKCS1_2048_8192_SHA512,
        _ => return false,
    };
    rs::UnparsedPublicKey::new(alg, issuer.key)
        .verify(cert.tbs, cert.sig)
        .is_ok()
}

// ---- KeyDescription

/// Tag numbers of the AuthorizationList entries read here.
const PURPOSE: u32 = 1;
const ALGORITHM: u32 = 2;
const EC_CURVE: u32 = 10;
const NO_AUTH_REQUIRED: u32 = 503;
const USER_AUTH_TYPE: u32 = 504;
const AUTH_TIMEOUT: u32 = 505;
const ALLOW_WHILE_ON_BODY: u32 = 506;
const ORIGIN: u32 = 702;
const ROOT_OF_TRUST: u32 = 704;
const APPLICATION_ID: u32 = 709;

const PURPOSE_SIGN: u64 = 2;
const ALGORITHM_EC: u64 = 3;
const CURVE_P256: u64 = 1;
const ORIGIN_GENERATED: u64 = 0;
/// `HardwareAuthenticatorType` bits that count as user verification:
/// PASSWORD (the device PIN, pattern or password) and FINGERPRINT (any
/// strong biometric), as for a passkey. Any other bit (ANY is all of them)
/// is refused.
const AUTH_PASSWORD: u64 = 1;
const AUTH_BIOMETRIC: u64 = 2;
const AUTH_UV_BITS: u64 = AUTH_PASSWORD | AUTH_BIOMETRIC;

/// Whether a `userAuthType` value means user verification: only the
/// PASSWORD and FINGERPRINT bits, and at least one of them.
pub fn user_auth_type_is_uv(t: u64) -> bool {
    t & AUTH_UV_BITS != 0 && t & !AUTH_UV_BITS == 0
}

/// `VerifiedBootState::Verified`.
const BOOT_VERIFIED: u64 = 0;

/// An AuthorizationList: each `[n] EXPLICIT` entry's inner element, by n.
struct AuthList<'a>(std::collections::BTreeMap<u32, Tlv<'a>>);

impl<'a> AuthList<'a> {
    fn parse(t: &Tlv<'a>, what: &str) -> R<AuthList<'a>> {
        if t.class != 0 || t.tag != SEQ {
            return bad(&format!("{what} is not a sequence"));
        }
        let mut m = std::collections::BTreeMap::new();
        let mut it = Items(t.body);
        while let Some(e) = it.next()? {
            if e.class != 2 || !e.constructed {
                return bad(&format!("{what} has an untagged entry"));
            }
            let (inner, rest) = tlv(e.body)?;
            if !rest.is_empty() {
                return bad(&format!("{what} entry [{}] has trailing bytes", e.tag));
            }
            if m.insert(e.tag, inner).is_some() {
                return bad(&format!("{what} has entry [{}] twice", e.tag));
            }
        }
        Ok(AuthList(m))
    }

    fn has(&self, tag: u32) -> bool {
        self.0.contains_key(&tag)
    }

    fn int(&self, tag: u32) -> R<Option<u64>> {
        match self.0.get(&tag) {
            None => Ok(None),
            Some(t) if t.class == 0 && t.tag == INT => uint(t, "an authorization").map(Some),
            Some(_) => bad(&format!("authorization [{tag}] is not an integer")),
        }
    }

    fn int_set(&self, tag: u32) -> R<Option<Vec<u64>>> {
        let Some(t) = self.0.get(&tag) else {
            return Ok(None);
        };
        if t.class != 0 || t.tag != SET {
            return bad(&format!("authorization [{tag}] is not a set"));
        }
        let mut v = Vec::new();
        let mut it = Items(t.body);
        while let Some(x) = it.next()? {
            if x.class != 0 || x.tag != INT {
                return bad(&format!("authorization [{tag}] holds a non-integer"));
            }
            v.push(uint(&x, "a purpose")?);
        }
        Ok(Some(v))
    }
}

fn security_level(t: &Tlv<'_>, what: &str) -> R<KeySecurity> {
    if t.class != 0 || t.tag != ENUM {
        return bad(&format!("{what} is not enumerated"));
    }
    Ok(match uint(t, what)? {
        1 => KeySecurity::Tee,
        2 => KeySecurity::StrongBox,
        _ => KeySecurity::Software,
    })
}

/// `RootOfTrust ::= SEQUENCE { verifiedBootKey OCTET STRING, deviceLocked
/// BOOLEAN, verifiedBootState ENUMERATED, verifiedBootHash OCTET STRING
/// (version 3+) }`: refuses a device that is unlocked or did not boot
/// verified (a rooted phone's usual state).
fn root_of_trust(t: &Tlv<'_>) -> R<()> {
    if t.class != 0 || t.tag != SEQ {
        return bad("rootOfTrust is not a sequence");
    }
    let mut it = Items(t.body);
    it.universal(OCTETS, "verifiedBootKey")?;
    let locked = it.universal(1, "deviceLocked")?;
    if locked.body.len() != 1 {
        return bad("deviceLocked is not a boolean");
    }
    let state = it.need("verifiedBootState")?;
    if state.class != 0 || state.tag != ENUM {
        return bad("verifiedBootState is not enumerated");
    }
    if locked.body[0] == 0 {
        return bad("the phone's bootloader is unlocked");
    }
    if uint(&state, "verifiedBootState")? != BOOT_VERIFIED {
        return bad("the phone did not boot a verified system");
    }
    Ok(())
}

/// `AttestationApplicationId ::= SEQUENCE { package_infos SET OF
/// AttestationPackageInfo, signature_digests SET OF OCTET STRING }`, with
/// `AttestationPackageInfo ::= SEQUENCE { package_name OCTET STRING,
/// version INTEGER }`: refuses a key that another app made. The keystore
/// writes it (in softwareEnforced on most phones), from the package
/// manager's records of the calling app.
fn application_id(sw: &AuthList<'_>, hw: &AuthList<'_>, allowed: &[[u8; 32]]) -> R<()> {
    if allowed.is_empty() {
        return bad("this saiife knows no signing certificate of the saiife app; update saiife");
    }
    let t = match (sw.0.get(&APPLICATION_ID), hw.0.get(&APPLICATION_ID)) {
        (Some(t), None) | (None, Some(t)) => t,
        (None, None) => return bad("the attestation does not say which app made the key"),
        (Some(_), Some(_)) => return bad("the attestation names the app twice"),
    };
    if t.class != 0 || t.tag != OCTETS {
        return bad("attestationApplicationId is not an octet string");
    }
    let top = only(t.body, SEQ, "attestationApplicationId")?;
    let mut it = Items(top.body);
    let infos = it.universal(SET, "package_infos")?;
    let digests = it.universal(SET, "signature_digests")?;
    let mut names = Vec::new();
    let mut pk = Items(infos.body);
    while let Some(p) = pk.next()? {
        if p.class != 0 || p.tag != SEQ {
            return bad("a package_info is not a sequence");
        }
        let mut f = Items(p.body);
        names.push(f.universal(OCTETS, "package_name")?.body);
        f.universal(INT, "package version")?;
    }
    // A shared user id lists every package that shares it: any of them
    // could have made the key, so only the app alone counts.
    if names != [APP_PACKAGE.as_bytes()] {
        return bad("the key was not made by the saiife app");
    }
    let mut n = 0;
    let mut ds = Items(digests.body);
    while let Some(d) = ds.next()? {
        if d.class != 0 || d.tag != OCTETS {
            return bad("a signature digest is not an octet string");
        }
        if !allowed.iter().any(|a| a[..] == *d.body) {
            return bad("the app that made the key is not signed by saiife");
        }
        n += 1;
    }
    if n == 0 {
        return bad("the attestation names no signing certificate of the app");
    }
    Ok(())
}

/// Reads a KeyDescription: the key's security level and whether it needs
/// user verification (biometric or device PIN) for every signature.
/// Refuses one that is not a hardware key generated for signing with this
/// `challenge` on a locked, verified-boot phone.
fn key_description(
    der: &[u8],
    challenge: &[u8; 32],
    app_digests: &[[u8; 32]],
) -> R<AppKeyAttestation> {
    let top = only(der, SEQ, "KeyDescription")?;
    let mut it = Items(top.body);
    it.universal(INT, "attestationVersion")?;
    let att_level = security_level(&it.need("attestationSecurityLevel")?, "attestation level")?;
    it.universal(INT, "keyMintVersion")?;
    let key_level = security_level(&it.need("keyMintSecurityLevel")?, "keymint level")?;
    let ch = it.universal(OCTETS, "attestationChallenge")?;
    it.universal(OCTETS, "uniqueId")?;
    let sw = AuthList::parse(&it.need("softwareEnforced")?, "softwareEnforced")?;
    let hw = AuthList::parse(&it.need("hardwareEnforced")?, "hardwareEnforced")?;
    // Later KeyDescription versions may add fields after these: ignored.
    if att_level == KeySecurity::Software || key_level == KeySecurity::Software {
        return bad("the key is not in secure hardware");
    }
    if ch.body != challenge {
        return bad("the attestation challenge is not this pairing's");
    }
    application_id(&sw, &hw, app_digests)?;
    match hw.int_set(PURPOSE)? {
        Some(p) if !p.is_empty() && p.iter().all(|x| *x == PURPOSE_SIGN) => {}
        _ => return bad("the key is not a signing-only key"),
    }
    if hw.int(ALGORITHM)? != Some(ALGORITHM_EC) {
        return bad("the key is not an EC key");
    }
    if hw.int(EC_CURVE)?.is_some_and(|c| c != CURVE_P256) {
        return bad("the key is not a P-256 key");
    }
    if hw.int(ORIGIN)? != Some(ORIGIN_GENERATED) {
        return bad("the key was not generated in the keystore");
    }
    match hw.0.get(&ROOT_OF_TRUST) {
        Some(r) => root_of_trust(r)?,
        None => return bad("the attestation has no rootOfTrust"),
    }
    let user_auth = !hw.has(NO_AUTH_REQUIRED)
        && !sw.has(NO_AUTH_REQUIRED)
        && !hw.has(ALLOW_WHILE_ON_BODY)
        && !sw.has(ALLOW_WHILE_ON_BODY)
        && hw.int(USER_AUTH_TYPE)?.is_some_and(user_auth_type_is_uv)
        && hw.int(AUTH_TIMEOUT)?.is_none_or(|t| t == 0)
        && sw.int(AUTH_TIMEOUT)?.is_none_or(|t| t == 0);
    Ok(AppKeyAttestation {
        security: key_level,
        user_auth,
    })
}

/// Checks a touch key's attestation `chain` (DER, leaf first) for
/// `key_pub` and `challenge` against `trust`: a revocation snapshot no
/// older than [`MAX_SNAPSHOT_AGE`]; every certificate signed by the next,
/// and every issuing one a CA with keyCertSign; the last one's key pinned;
/// no serial revoked; every certificate but the pinned root in date; the
/// leaf's key `key_pub`; and the attestation extension in the leaf only.
/// Returns what the leaf's KeyDescription says; an error says why the key
/// is not attested.
pub fn verify_chain(
    chain: &[Vec<u8>],
    challenge: &[u8; 32],
    key_pub: &[u8; 65],
    trust: &Trust,
) -> R<AppKeyAttestation> {
    match trust.snapshot_at {
        Some(at) if trust.now.saturating_sub(at) <= MAX_SNAPSHOT_AGE => {}
        _ => {
            return bad(
                "this saiife's list of leaked attestation keys is over 90 days old; update saiife",
            )
        }
    }
    if !(2..=MAX_CHAIN).contains(&chain.len()) {
        return bad("the chain does not have 2 to 8 certificates");
    }
    if chain.iter().any(|c| c.len() > MAX_CERT) {
        return bad("a certificate is too large");
    }
    let certs = chain.iter().map(|c| parse_cert(c)).collect::<R<Vec<_>>>()?;
    walk_chain(&certs, &trust.roots)?;
    if certs
        .iter()
        .any(|c| trust.revoked.contains(&serial_hex(c.serial)))
    {
        return bad("a certificate in the chain is revoked (a leaked attestation key)");
    }
    // The pinned root is a trust anchor: its key is what is trusted, and
    // old keyboxes carry a copy of it that expired in 2026.
    in_date(&certs, trust.now)?;
    let leaf = &certs[0];
    if leaf.key_alg != OID_EC_PUBLIC_KEY || leaf.key_param != Some(OID_P256) || leaf.key != key_pub
    {
        return bad("the leaf certificate is not for this touch key");
    }
    if certs[1..].iter().any(|c| c.attest.is_some()) {
        return bad("an issuing certificate carries an attestation extension");
    }
    let kd = leaf
        .attest
        .ok_or_else(|| "the leaf has no attestation extension".to_string())?;
    key_description(kd, challenge, &trust.app_digests)
}

/// Checks that the last of `certs` (at least two, leaf first) has its key
/// pinned in `roots`, that every certificate is signed by the next one, and
/// that every issuing one is a CA with keyCertSign.
pub(crate) fn walk_chain(certs: &[Cert<'_>], roots: &[[u8; 32]]) -> R<()> {
    let Some(root) = certs.last().filter(|_| certs.len() >= 2) else {
        return bad("the chain has fewer than two certificates");
    };
    let pin: [u8; 32] = Sha256::digest(root.spki).into();
    if !roots.contains(&pin) {
        return bad("the chain does not end at a trusted attestation root");
    }
    for w in certs.windows(2) {
        if !signed_by(&w[0], &w[1]) {
            return bad("a certificate is not signed by the next one");
        }
        if !w[1].ca || !w[1].cert_sign {
            return bad("an issuing certificate is not a CA with keyCertSign");
        }
    }
    Ok(())
}

/// Checks that every certificate of `certs` but the last (the pinned trust
/// anchor) is in date at `now`, allowing [`CLOCK_SKEW`] for notBefore.
pub(crate) fn in_date(certs: &[Cert<'_>], now: i64) -> R<()> {
    let n = certs.len().saturating_sub(1);
    for c in &certs[..n] {
        if c.not_before > now.saturating_add(CLOCK_SKEW) || c.not_after < now {
            return bad("a certificate in the chain is not in date");
        }
    }
    Ok(())
}

/// SHA-256 of a DER certificate's SubjectPublicKeyInfo: what
/// [`GOOGLE_ROOTS`] pins.
pub fn spki_sha256(cert_der: &[u8]) -> Result<[u8; 32], String> {
    Ok(Sha256::digest(parse_cert(cert_der)?.spki).into())
}

/// [`verify_chain`] over base64url certificates, or
/// [`AppKeyAttestation::NONE`] and the reason when it fails or there is no
/// chain: a key the machine cannot attest is labelled, not refused.
pub fn attest_or_none(
    chain_b64: &[String],
    challenge: &[u8; 32],
    key_pub: &[u8; 65],
    trust: &Trust,
) -> (AppKeyAttestation, Option<String>) {
    if chain_b64.is_empty() {
        return (AppKeyAttestation::NONE, Some("no attestation chain".into()));
    }
    if chain_b64.len() > MAX_CHAIN {
        return (
            AppKeyAttestation::NONE,
            Some("the chain does not have 2 to 8 certificates".into()),
        );
    }
    let chain = match chain_b64
        .iter()
        .map(|c| crate::b64::dec(c))
        .collect::<Result<Vec<_>, _>>()
    {
        Ok(c) => c,
        Err(_) => {
            return (
                AppKeyAttestation::NONE,
                Some("a certificate is not base64url".into()),
            )
        }
    };
    match verify_chain(&chain, challenge, key_pub, trust) {
        Ok(a) => (a, None),
        Err(e) => (AppKeyAttestation::NONE, Some(e)),
    }
}

/// Test chains: a per-process test root (P-256, random) and a builder of
/// attestation chains under it. Only in tests and `test-attest` builds.
#[cfg(any(test, feature = "test-attest"))]
pub mod testing {
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
    use sha2::{Digest, Sha256};
    use std::sync::OnceLock;

    /// What the leaf's KeyDescription says ([`Opts::good`]: a TEE key made
    /// for signing with biometric per use, on a locked verified-boot phone).
    #[derive(Clone, Debug)]
    pub struct Opts {
        pub att_level: u64,
        pub key_level: u64,
        pub challenge: Vec<u8>,
        pub purposes: Vec<u64>,
        pub algorithm: u64,
        pub curve: Option<u64>,
        pub origin: Option<u64>,
        pub user_auth_type: Option<u64>,
        pub auth_timeout: Option<u64>,
        pub no_auth_required: bool,
        pub sw_no_auth_required: bool,
        pub sw_auth_timeout: Option<u64>,
        /// `rootOfTrust` (deviceLocked, verifiedBootState); `None` leaves
        /// it out.
        pub root_of_trust: Option<(bool, u64)>,
        /// attestationApplicationId (package names, signing certificate
        /// digests) in softwareEnforced; `None` leaves it out.
        pub app_id: Option<(Vec<String>, Vec<Vec<u8>>)>,
    }

    impl Opts {
        pub fn good(challenge: &[u8; 32]) -> Opts {
            Opts {
                att_level: 1,
                key_level: 1,
                challenge: challenge.to_vec(),
                purposes: vec![2],
                algorithm: 3,
                curve: Some(1),
                origin: Some(0),
                user_auth_type: Some(2),
                auth_timeout: None,
                no_auth_required: false,
                sw_no_auth_required: false,
                sw_auth_timeout: None,
                root_of_trust: Some((true, 0)),
                app_id: Some((
                    vec![super::APP_PACKAGE.to_string()],
                    vec![super::TEST_APP_DIGEST.to_vec()],
                )),
            }
        }
    }

    fn len(n: usize) -> Vec<u8> {
        if n < 0x80 {
            vec![n as u8]
        } else if n < 0x100 {
            vec![0x81, n as u8]
        } else {
            vec![0x82, (n >> 8) as u8, n as u8]
        }
    }

    /// A TLV with a one-byte identifier.
    pub fn t(id: u8, body: &[u8]) -> Vec<u8> {
        [vec![id], len(body.len()), body.to_vec()].concat()
    }

    /// `[n] EXPLICIT` (context, constructed), any tag number.
    pub fn ctx(n: u32, body: &[u8]) -> Vec<u8> {
        let mut id = Vec::new();
        if n < 31 {
            id.push(0xa0 | n as u8);
        } else {
            id.push(0xbf);
            let mut b = Vec::new();
            let mut x = n;
            b.push((x & 0x7f) as u8);
            x >>= 7;
            while x > 0 {
                b.push(0x80 | (x & 0x7f) as u8);
                x >>= 7;
            }
            b.reverse();
            id.extend(b);
        }
        [id, len(body.len()), body.to_vec()].concat()
    }

    pub fn int(v: u64) -> Vec<u8> {
        let mut b = v.to_be_bytes().to_vec();
        while b.len() > 1 && b[0] == 0 && b[1] & 0x80 == 0 {
            b.remove(0);
        }
        if b[0] & 0x80 != 0 {
            b.insert(0, 0);
        }
        t(0x02, &b)
    }

    pub fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
        t(0x30, &parts.concat())
    }

    /// The KeyDescription `o` describes (attestation version 200).
    pub fn key_description_der(o: &Opts) -> Vec<u8> {
        let mut hw = Vec::new();
        let set: Vec<u8> = o.purposes.iter().flat_map(|p| int(*p)).collect();
        hw.push(ctx(1, &t(0x31, &set)));
        hw.push(ctx(2, &int(o.algorithm)));
        hw.push(ctx(3, &int(256)));
        if let Some(c) = o.curve {
            hw.push(ctx(10, &int(c)));
        }
        if o.no_auth_required {
            hw.push(ctx(503, &[0x05, 0x00]));
        }
        if let Some(u) = o.user_auth_type {
            hw.push(ctx(504, &int(u)));
        }
        if let Some(a) = o.auth_timeout {
            hw.push(ctx(505, &int(a)));
        }
        if let Some(g) = o.origin {
            hw.push(ctx(702, &int(g)));
        }
        if let Some((locked, state)) = o.root_of_trust {
            hw.push(ctx(
                704,
                &seq(&[
                    t(0x04, &[7u8; 32]),
                    t(0x01, &[if locked { 0xff } else { 0 }]),
                    t(0x0a, &[state as u8]),
                    t(0x04, &[9u8; 32]),
                ]),
            ));
        }
        let mut sw = vec![ctx(701, &int(1_764_000_000_000))];
        if o.sw_no_auth_required {
            sw.push(ctx(503, &[0x05, 0x00]));
        }
        if let Some(a) = o.sw_auth_timeout {
            sw.push(ctx(505, &int(a)));
        }
        if let Some((names, digests)) = &o.app_id {
            sw.push(ctx(709, &t(0x04, &app_id_der(names, digests))));
        }
        let e = |v: u64| t(0x0a, &[v as u8]);
        seq(&[
            int(200),
            e(o.att_level),
            int(200),
            e(o.key_level),
            t(0x04, &o.challenge),
            t(0x04, &[]),
            seq(&sw),
            seq(&hw),
        ])
    }

    /// An AttestationApplicationId: each name at version 1, and `digests`.
    pub fn app_id_der(names: &[String], digests: &[Vec<u8>]) -> Vec<u8> {
        let infos: Vec<u8> = names
            .iter()
            .flat_map(|n| seq(&[t(0x04, n.as_bytes()), int(1)]))
            .collect();
        let ds: Vec<u8> = digests.iter().flat_map(|d| t(0x04, d)).collect();
        seq(&[t(0x31, &infos), t(0x31, &ds)])
    }

    const ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
    const EC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    const P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];

    fn name(cn: &str) -> Vec<u8> {
        let atv = seq(&[t(0x06, &[0x55, 0x04, 0x03]), t(0x0c, cn.as_bytes())]);
        seq(&[t(0x31, &atv)])
    }

    /// The SubjectPublicKeyInfo of a P-256 point.
    pub fn spki(point: &[u8]) -> Vec<u8> {
        seq(&[
            seq(&[t(0x06, EC_KEY), t(0x06, P256)]),
            t(0x03, &[&[0u8][..], point].concat()),
        ])
    }

    /// The Extension elements of a CA certificate: basicConstraints cA
    /// TRUE and keyUsage keyCertSign, both critical.
    pub fn ca_exts() -> Vec<Vec<u8>> {
        vec![
            seq(&[
                t(0x06, &[0x55, 0x1d, 0x13]),
                t(0x01, &[0xff]),
                t(0x04, &seq(&[t(0x01, &[0xff])])),
            ]),
            seq(&[
                t(0x06, &[0x55, 0x1d, 0x0f]),
                t(0x01, &[0xff]),
                t(0x04, &t(0x03, &[0x02, 0x04])),
            ]),
        ]
    }

    /// A certificate's serial, validity and extensions.
    #[derive(Clone, Debug)]
    pub struct CertOpts {
        /// The serial INTEGER (a positive number, big endian).
        pub serial: Vec<u8>,
        /// notBefore and notAfter, whole DER Time elements.
        pub validity: (Vec<u8>, Vec<u8>),
        pub exts: Vec<Vec<u8>>,
    }

    impl CertOpts {
        /// `serial`, valid 1970 to 2048, with `exts`.
        pub fn new(serial: u64, exts: &[Vec<u8>]) -> CertOpts {
            CertOpts {
                serial: int(serial)[2..].to_vec(),
                validity: (t(0x17, b"700101000000Z"), t(0x18, b"20480101000000Z")),
                exts: exts.to_vec(),
            }
        }
    }

    /// A certificate for `point`, signed by `issuer`, with `exts` (whole
    /// Extension elements).
    pub fn cert(
        serial: u64,
        subject: &str,
        issuer_name: &str,
        point: &[u8],
        issuer: &EcdsaKeyPair,
        exts: &[Vec<u8>],
    ) -> Vec<u8> {
        cert_with(
            subject,
            issuer_name,
            point,
            issuer,
            &CertOpts::new(serial, exts),
        )
    }

    /// A certificate for `point`, signed by `issuer`, as `o` says.
    pub fn cert_with(
        subject: &str,
        issuer_name: &str,
        point: &[u8],
        issuer: &EcdsaKeyPair,
        o: &CertOpts,
    ) -> Vec<u8> {
        let exts = &o.exts;
        let alg = seq(&[t(0x06, ECDSA_SHA256)]);
        let validity = seq(&[o.validity.0.clone(), o.validity.1.clone()]);
        let mut tbs = vec![
            ctx(0, &int(2)),
            t(0x02, &o.serial),
            alg.clone(),
            name(issuer_name),
            validity,
            name(subject),
            spki(point),
        ];
        if !exts.is_empty() {
            tbs.push(ctx(3, &seq(exts)));
        }
        let tbs = seq(&tbs);
        let sig = issuer.sign(&SystemRandom::new(), &tbs).expect("sign");
        seq(&[tbs, alg, t(0x03, &[&[0u8][..], sig.as_ref()].concat())])
    }

    /// The attestation Extension element holding `kd`.
    pub fn attest_ext(kd: &[u8]) -> Vec<u8> {
        seq(&[t(0x06, super::OID_ATTEST), t(0x04, kd)])
    }

    /// A fresh random P-256 key pair.
    pub fn key() -> EcdsaKeyPair {
        let rng = SystemRandom::new();
        let p = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).expect("key");
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, p.as_ref(), &rng).expect("key")
    }

    /// A string that a build trusting the test root carries, so a release
    /// workflow can refuse such a binary.
    pub const TEST_ROOT_MARKER: &str = "saiife-test-attest-root-never-in-a-release";

    /// This process's test root key.
    pub fn root() -> &'static EcdsaKeyPair {
        static ROOT: OnceLock<EcdsaKeyPair> = OnceLock::new();
        ROOT.get_or_init(key)
    }

    /// This process's self-signed test root certificate (made once).
    pub fn root_cert() -> &'static [u8] {
        static CERT: OnceLock<Vec<u8>> = OnceLock::new();
        CERT.get_or_init(|| {
            let rp = root().public_key().as_ref();
            cert_with(
                "test root",
                "test root",
                rp,
                root(),
                &CertOpts::new(3, &ca_exts()),
            )
        })
    }

    /// SHA-256 of the test root's SubjectPublicKeyInfo.
    pub fn root_spki_sha256() -> [u8; 32] {
        Sha256::digest(spki(root().public_key().as_ref())).into()
    }

    /// leaf (for `key_pub`, with `o`'s KeyDescription) <- intermediate <-
    /// self-signed root `root`, all DER.
    pub fn chain_under(root: &EcdsaKeyPair, key_pub: &[u8; 65], o: &Opts) -> Vec<Vec<u8>> {
        chain_with(
            root,
            key_pub,
            o,
            [
                CertOpts::new(1, &[]),
                CertOpts::new(2, &ca_exts()),
                CertOpts::new(3, &ca_exts()),
            ],
        )
    }

    /// [`chain_under`] with each certificate's serial, validity and
    /// extensions (leaf, intermediate, root) from `c`; the leaf also gets
    /// the attestation extension.
    pub fn chain_with(
        root: &EcdsaKeyPair,
        key_pub: &[u8; 65],
        o: &Opts,
        c: [CertOpts; 3],
    ) -> Vec<Vec<u8>> {
        let [mut lc, ic, rc] = c;
        lc.exts.push(attest_ext(&key_description_der(o)));
        let mid = key();
        let rp = root.public_key().as_ref();
        let leaf = cert_with(
            "Android Keystore Key",
            "test intermediate",
            key_pub,
            &mid,
            &lc,
        );
        let inter = cert_with(
            "test intermediate",
            "test root",
            mid.public_key().as_ref(),
            root,
            &ic,
        );
        let r = cert_with("test root", "test root", rp, root, &rc);
        vec![leaf, inter, r]
    }

    /// A [`Trust`](super::Trust) of `roots` at the built-in snapshot's own
    /// date (so it is never stale), with no serial revoked.
    pub fn trust(roots: Vec<[u8; 32]>) -> super::Trust {
        let at = super::snapshot_fetched_at().expect("the snapshot has a date");
        super::Trust {
            roots,
            revoked: Default::default(),
            snapshot_at: Some(at),
            now: at,
            app_digests: vec![super::TEST_APP_DIGEST],
        }
    }

    /// [`chain_under`] the process's test root.
    pub fn chain(key_pub: &[u8; 65], o: &Opts) -> Vec<Vec<u8>> {
        chain_under(root(), key_pub, o)
    }

    /// [`chain`], base64url, as an `AppKey`'s `attestation`.
    pub fn chain_b64(key_pub: &[u8; 65], o: &Opts) -> Vec<String> {
        chain(key_pub, o)
            .iter()
            .map(|c| crate::b64::enc(c))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;
    use ring::signature::KeyPair;

    fn point(k: &ring::signature::EcdsaKeyPair) -> [u8; 65] {
        k.public_key().as_ref().try_into().unwrap()
    }

    /// A named change to [`Opts::good`].
    type Case = (&'static str, Box<dyn Fn(&mut Opts)>);

    fn setup() -> ([u8; 32], [u8; 65], Trust) {
        let dev = point(&key());
        let ch = attestation_challenge("AQIDBAUGBwg", &dev);
        (ch, point(&key()), trust(vec![root_spki_sha256()]))
    }

    #[test]
    fn good_chain_is_attested() {
        let (ch, kp, tr) = setup();
        let a = verify_chain(&chain(&kp, &Opts::good(&ch)), &ch, &kp, &tr).unwrap();
        assert_eq!(a.security, KeySecurity::Tee);
        assert!(a.user_auth);
        assert!(a.uv_bound());
        let mut o = Opts::good(&ch);
        (o.att_level, o.key_level) = (2, 2);
        o.user_auth_type = Some(3);
        o.auth_timeout = Some(0);
        let a = verify_chain(&chain(&kp, &o), &ch, &kp, &tr).unwrap();
        assert_eq!(a.security, KeySecurity::StrongBox);
        assert!(a.uv_bound());
    }

    #[test]
    fn not_pinned_root_is_refused() {
        let (ch, kp, tr) = setup();
        let c = chain(&kp, &Opts::good(&ch));
        assert!(verify_chain(&c, &ch, &kp, &trust(GOOGLE_ROOTS.to_vec())).is_err());
        let other = key();
        let c = chain_under(&other, &kp, &Opts::good(&ch));
        assert!(verify_chain(&c, &ch, &kp, &tr).is_err());
    }

    #[test]
    fn broken_signature_or_order_is_refused() {
        let (ch, kp, tr) = setup();
        let mut c = chain(&kp, &Opts::good(&ch));
        let n = c[0].len();
        c[0][n - 3] ^= 1;
        assert!(verify_chain(&c, &ch, &kp, &tr).is_err());
        let mut c = chain(&kp, &Opts::good(&ch));
        c.swap(0, 1);
        assert!(verify_chain(&c, &ch, &kp, &tr).is_err());
        let c = chain(&kp, &Opts::good(&ch));
        // the intermediate dropped: the leaf is not signed by the root
        assert!(verify_chain(&[c[0].clone(), c[2].clone()], &ch, &kp, &tr).is_err());
        assert!(verify_chain(&c[..1], &ch, &kp, &tr).is_err());
    }

    #[test]
    fn other_key_or_challenge_is_refused() {
        let (ch, kp, tr) = setup();
        let c = chain(&kp, &Opts::good(&ch));
        assert!(verify_chain(&c, &ch, &point(&key()), &tr).is_err());
        let mut other = ch;
        other[0] ^= 1;
        assert!(verify_chain(&c, &other, &kp, &tr).is_err());
    }

    #[test]
    fn software_or_wrong_key_kind_is_refused() {
        let (ch, kp, tr) = setup();
        let cases: Vec<Case> = vec![
            ("software attestation", Box::new(|o| o.att_level = 0)),
            ("software key", Box::new(|o| o.key_level = 0)),
            ("purpose attest", Box::new(|o| o.purposes = vec![2, 7])),
            ("no purpose", Box::new(|o| o.purposes = vec![])),
            ("rsa", Box::new(|o| o.algorithm = 1)),
            ("p384", Box::new(|o| o.curve = Some(2))),
            ("imported", Box::new(|o| o.origin = Some(2))),
            ("no origin", Box::new(|o| o.origin = None)),
            ("no root of trust", Box::new(|o| o.root_of_trust = None)),
            ("unlocked", Box::new(|o| o.root_of_trust = Some((false, 0)))),
            (
                "self-signed boot",
                Box::new(|o| o.root_of_trust = Some((true, 1))),
            ),
            (
                "unverified boot",
                Box::new(|o| o.root_of_trust = Some((true, 2))),
            ),
            (
                "failed boot",
                Box::new(|o| o.root_of_trust = Some((true, 3))),
            ),
        ];
        for (why, f) in cases {
            let mut o = Opts::good(&ch);
            f(&mut o);
            assert!(
                verify_chain(&chain(&kp, &o), &ch, &kp, &tr).is_err(),
                "{why}"
            );
        }
    }

    /// Only a key the saiife app made, signed by a known certificate, is
    /// attested: another app on a genuine phone makes keys just as good.
    #[test]
    fn only_the_saiife_app_is_attested() {
        let (ch, kp, tr) = setup();
        let ours = TEST_APP_DIGEST.to_vec();
        let app = |names: &[&str], digests: &[Vec<u8>]| {
            Some((
                names.iter().map(|n| n.to_string()).collect::<Vec<_>>(),
                digests.to_vec(),
            ))
        };
        let cases = [
            ("no application id", None),
            (
                "another app",
                app(&["com.example.fake"], std::slice::from_ref(&ours)),
            ),
            (
                "a lookalike name",
                app(&["com.saiife.app.x"], std::slice::from_ref(&ours)),
            ),
            ("no package", app(&[], std::slice::from_ref(&ours))),
            (
                "a shared user id",
                app(
                    &[APP_PACKAGE, "com.example.fake"],
                    std::slice::from_ref(&ours),
                ),
            ),
            ("another signer", app(&[APP_PACKAGE], &[vec![0x11; 32]])),
            (
                "an extra signer",
                app(&[APP_PACKAGE], &[ours.clone(), vec![0x11; 32]]),
            ),
            ("no signer", app(&[APP_PACKAGE], &[])),
            (
                "a short digest",
                app(&[APP_PACKAGE], &[ours[..31].to_vec()]),
            ),
        ];
        for (why, id) in cases {
            let mut o = Opts::good(&ch);
            o.app_id = id;
            assert!(
                verify_chain(&chain(&kp, &o), &ch, &kp, &tr).is_err(),
                "{why}"
            );
        }
        // The app itself, under two certificates that are both known (a
        // key rotation).
        let mut o = Opts::good(&ch);
        o.app_id = app(&[APP_PACKAGE], &[ours.clone(), vec![0x11; 32]]);
        let mut both = tr.clone();
        both.app_digests.push([0x11; 32]);
        assert!(verify_chain(&chain(&kp, &o), &ch, &kp, &both).is_ok());
        // A build that knows no certificate attests nothing.
        let mut none = tr.clone();
        none.app_digests.clear();
        assert_eq!(
            verify_chain(&chain(&kp, &Opts::good(&ch)), &ch, &kp, &none),
            Err(
                "this saiife knows no signing certificate of the saiife app; update saiife"
                    .to_string()
            )
        );
    }

    /// Every line of the digest file is a digest: a typo must not drop a
    /// certificate without a word.
    #[test]
    fn app_signing_snapshot_is_well_formed() {
        let lines = APP_SIGNING_SNAPSHOT
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .collect::<Vec<_>>();
        assert_eq!(app_signing_digests().len(), lines.len(), "{lines:?}");
        for l in lines {
            assert!(!l.bytes().any(|c| c.is_ascii_uppercase()), "{l}");
        }
        #[cfg(not(feature = "test-attest"))]
        assert_eq!(Trust::machine(0).app_digests, app_signing_digests());
    }

    /// The shipped list: the two Play App Signing certificates.
    #[test]
    fn app_signing_snapshot_has_the_play_certificates() {
        let d = app_signing_digests();
        assert_eq!(d.len(), 2, "{d:?}");
        assert_eq!(d[0][..2], [0xa2, 0xb6]);
        assert_eq!(d[1][..2], [0xbf, 0x88]);
        assert_ne!(d[0], d[1]);
    }

    #[test]
    fn hardware_key_without_user_auth_has_no_uv() {
        let (ch, kp, tr) = setup();
        let cases: Vec<Case> = vec![
            ("no auth required", Box::new(|o| o.no_auth_required = true)),
            (
                "sw no auth required",
                Box::new(|o| o.sw_no_auth_required = true),
            ),
            ("no auth type", Box::new(|o| o.user_auth_type = None)),
            ("auth type none", Box::new(|o| o.user_auth_type = Some(0))),
            (
                "auth type any",
                Box::new(|o| o.user_auth_type = Some(0xffff_ffff)),
            ),
            (
                "auth type other bit",
                Box::new(|o| o.user_auth_type = Some(4)),
            ),
            (
                "auth type bio plus other",
                Box::new(|o| o.user_auth_type = Some(6)),
            ),
            ("auth timeout", Box::new(|o| o.auth_timeout = Some(30))),
            (
                "sw auth timeout",
                Box::new(|o| o.sw_auth_timeout = Some(30)),
            ),
        ];
        for (why, f) in cases {
            let mut o = Opts::good(&ch);
            f(&mut o);
            let a = verify_chain(&chain(&kp, &o), &ch, &kp, &tr).unwrap();
            assert_eq!(a.security, KeySecurity::Tee, "{why}");
            assert!(!a.user_auth, "{why}");
            assert!(!a.uv_bound(), "{why}");
        }
    }

    #[test]
    fn attestation_extension_only_in_leaf() {
        let (ch, kp, tr) = setup();
        let mid = key();
        let kd = key_description_der(&Opts::good(&ch));
        let leaf = cert(1, "leaf", "mid", &kp, &mid, &[attest_ext(&kd)]);
        let inter = cert(
            2,
            "mid",
            "test root",
            mid.public_key().as_ref(),
            root(),
            &[ca_exts(), vec![attest_ext(&kd)]].concat(),
        );
        let r = cert(
            3,
            "test root",
            "test root",
            root().public_key().as_ref(),
            root(),
            &ca_exts(),
        );
        assert!(verify_chain(&[leaf.clone(), inter, r.clone()], &ch, &kp, &tr).is_err());
        // and the leaf must have it
        let leaf2 = cert(1, "leaf", "mid", &kp, &mid, &[]);
        let inter = cert(
            2,
            "mid",
            "test root",
            mid.public_key().as_ref(),
            root(),
            &ca_exts(),
        );
        assert!(verify_chain(&[leaf2, inter.clone(), r.clone()], &ch, &kp, &tr).is_err());
        assert!(verify_chain(&[leaf, inter, r], &ch, &kp, &tr).is_ok());
    }

    #[test]
    fn malformed_der_is_an_error_not_a_panic() {
        let (ch, kp, tr) = setup();
        let good = chain(&kp, &Opts::good(&ch));
        for cut in [0, 1, 2, 5, 40, good[0].len() - 1] {
            let mut c = good.clone();
            c[0].truncate(cut);
            assert!(verify_chain(&c, &ch, &kp, &tr).is_err(), "{cut}");
        }
        let mut c = good.clone();
        c[0].push(0);
        assert!(verify_chain(&c, &ch, &kp, &tr).is_err());
        // an indefinite length
        assert!(tlv(&[0x30, 0x80, 0x00, 0x00]).is_err());
        assert!(tlv(&[0x30, 0x84, 1, 0, 0, 0]).is_err());
        assert!(tlv(&[0x1f, 0xff, 0xff, 0xff, 0xff, 0x7f, 0x00]).is_err());
        let big = vec![0u8; MAX_CERT + 1];
        let mut c = good.clone();
        c[1] = big;
        assert!(verify_chain(&c, &ch, &kp, &tr).is_err());
        assert!(verify_chain(&vec![good[0].clone(); 9], &ch, &kp, &tr).is_err());
    }

    #[test]
    fn attest_or_none_labels_failures() {
        let (ch, kp, tr) = setup();
        let (a, why) = attest_or_none(&[], &ch, &kp, &tr);
        assert_eq!(
            (a, why.as_deref()),
            (AppKeyAttestation::NONE, Some("no attestation chain"))
        );
        let (a, why) = attest_or_none(&["%%".into(), "AA".into()], &ch, &kp, &tr);
        assert_eq!(a, AppKeyAttestation::NONE);
        assert!(why.is_some());
        let (a, why) = attest_or_none(&chain_b64(&kp, &Opts::good(&ch)), &ch, &kp, &tr);
        assert!(a.uv_bound());
        assert_eq!(why, None);
    }

    #[test]
    fn integers() {
        fn t(b: &[u8]) -> Tlv<'_> {
            Tlv {
                class: 0,
                constructed: false,
                tag: INT,
                body: b,
                raw: b,
            }
        }
        assert_eq!(
            uint(&t(&[0x00, 0xff, 0xff, 0xff, 0xff]), "x").unwrap(),
            0xffff_ffff
        );
        assert!(uint(&t(&[0x80]), "x").is_err());
        assert!(uint(&t(&[]), "x").is_err());
        assert!(uint(&t(&[1; 10]), "x").is_err());
        assert_eq!(int(0xffff_ffff), vec![0x02, 5, 0, 0xff, 0xff, 0xff, 0xff]);
    }

    /// Prints `vectors/app-key-attest-v1.json` (random test keys, never a
    /// real device's): `cargo test -p saiife-wire --lib -- --ignored
    /// print_attest_vectors --nocapture`, then paste the JSON over the file.
    #[test]
    #[ignore = "prints a fresh vector file; the frozen file is not regenerated by a normal run"]
    fn print_attest_vectors() {
        use serde_json::json;
        let b = |v: &[u8]| crate::b64::enc(v);
        let hx = |v: &[u8]| crate::b64::hex(v);
        let pair_id = "AQIDBAUGBwg";
        let dev = point(&key());
        let ch = attestation_challenge(pair_id, &dev);
        let kp = point(&key());
        let chain_of = |o: &Opts| -> Vec<String> { chain(&kp, o).iter().map(|c| b(c)).collect() };
        let mut strong = Opts::good(&ch);
        (strong.att_level, strong.key_level) = (2, 2);
        let mut no_auth = Opts::good(&ch);
        no_auth.no_auth_required = true;
        no_auth.user_auth_type = None;
        let mut soft = Opts::good(&ch);
        (soft.att_level, soft.key_level) = (0, 0);
        let mut other_ch = Opts::good(&ch);
        other_ch.challenge = vec![0u8; 32];
        let mut pin_or_bio = Opts::good(&ch);
        pin_or_bio.user_auth_type = Some(3);
        let mut unlocked = Opts::good(&ch);
        unlocked.root_of_trust = Some((false, 2));
        let mut other_app = Opts::good(&ch);
        other_app.app_id = Some((
            vec!["com.example.fake".into()],
            vec![TEST_APP_DIGEST.to_vec()],
        ));
        let mut other_signer = Opts::good(&ch);
        other_signer.app_id = Some((vec![APP_PACKAGE.into()], vec![vec![0x11; 32]]));
        let ok = |sec: &str, ua: bool| json!({"security": sec, "user_auth": ua});
        let cases = vec![
            json!({"name": "tee_biometric", "roots": "test", "chain": chain_of(&Opts::good(&ch)), "want": ok("tee", true),
                   "note": "A TEE key, generated for signing, biometric per use (no auth timeout), on a locked verified-boot phone: UV credible."}),
            json!({"name": "strongbox_biometric", "roots": "test", "chain": chain_of(&strong), "want": ok("strongbox", true),
                   "note": "The same in StrongBox."}),
            json!({"name": "tee_no_user_auth", "roots": "test", "chain": chain_of(&no_auth), "want": ok("tee", false),
                   "note": "Hardware, but noAuthRequired: hardware-backed, no UV."}),
            json!({"name": "software_level", "roots": "test", "chain": chain_of(&soft), "want": null,
                   "note": "Security level Software (an emulator's keystore): not attested."}),
            json!({"name": "other_challenge", "roots": "test", "chain": chain_of(&other_ch), "want": null,
                   "note": "Made for another pairing: not attested."}),
            json!({"name": "tee_pin_or_biometric", "roots": "test", "chain": chain_of(&pin_or_bio), "want": ok("tee", true),
                   "note": "userAuthType PASSWORD|FINGERPRINT: user verification by biometric or device PIN, UV credible."}),
            json!({"name": "unlocked_bootloader", "roots": "test", "chain": chain_of(&unlocked), "want": null,
                   "note": "rootOfTrust says the bootloader is unlocked (a rooted phone): not attested."}),
            json!({"name": "untrusted_root", "roots": "google", "chain": chain_of(&Opts::good(&ch)), "want": null,
                   "note": "A good chain under a root that is not pinned: not attested."}),
            json!({"name": "other_app", "roots": "test", "chain": chain_of(&other_app), "want": null,
                   "note": "Made by another app (package com.example.fake): not attested."}),
            json!({"name": "other_signer", "roots": "test", "chain": chain_of(&other_signer), "want": null,
                   "note": "Made by com.saiife.app signed with an unknown certificate: not attested."}),
        ];
        let v = json!({
            "note": "Android Key Attestation of the app touch key (M3). Every key here is a random test key; the chains end at a test root, never a Google one. roots = test: trust only test_root_spki_sha256; google: only the pinned Google roots. Every good chain's key was made by com.saiife.app signed by app_signing_sha256 (a test value): trust that digest. Every chain is in date 1970-2048 and no serial is revoked; check at the built-in revocation snapshot's date. want null: the machine stores the key as not attested (security software, no user auth) and labels it not_hardware.",
            "pair_id": pair_id,
            "device_pub": b(&dev),
            "challenge_hex": hx(&ch),
            "key_pub": b(&kp),
            "test_root_spki_sha256": hx(&root_spki_sha256()),
            "app_signing_sha256": hx(&TEST_APP_DIGEST),
            "cases": cases,
        });
        println!("{}", serde_json::to_string_pretty(&v).unwrap());
    }

    #[test]
    fn challenge_is_domain_pair_and_device() {
        let dev = [4u8; 65];
        let want: [u8; 32] =
            Sha256::digest([ATTEST_CHALLENGE_DOMAIN, b"AQIDBAUGBwg", &dev[..]].concat()).into();
        assert_eq!(attestation_challenge("AQIDBAUGBwg", &dev), want);
    }

    /// Exactly the PASSWORD (1) and FINGERPRINT (2) bits count as user
    /// verification: 1, 2 and 3; nothing with any other bit, and not 0.
    #[test]
    fn user_auth_type_bits_are_pinned() {
        let ok: Vec<u64> = (0..=64u64)
            .chain([0xffff_fffe, 0xffff_ffff, u64::MAX])
            .filter(|t| user_auth_type_is_uv(*t))
            .collect();
        assert_eq!(ok, vec![1, 2, 3]);
        let (ch, kp, tr) = setup();
        for (ty, uv) in [(1, true), (2, true), (3, true), (4, false), (5, false)] {
            let mut o = Opts::good(&ch);
            o.user_auth_type = Some(ty);
            let a = verify_chain(&chain(&kp, &o), &ch, &kp, &tr).unwrap();
            assert_eq!(a.uv_bound(), uv, "{ty}");
        }
    }

    /// The validity of `y1`-`y2` (GeneralizedTime years, 1 Jan).
    fn years(y1: u32, y2: u32) -> (Vec<u8>, Vec<u8>) {
        let g = |y: u32| t(0x18, format!("{y:04}0101000000Z").as_bytes());
        (g(y1), g(y2))
    }

    fn opts3() -> [CertOpts; 3] {
        [
            CertOpts::new(1, &[]),
            CertOpts::new(2, &ca_exts()),
            CertOpts::new(3, &ca_exts()),
        ]
    }

    #[test]
    fn certificate_dates_are_checked_except_the_root() {
        let (ch, kp, tr) = setup();
        let o = Opts::good(&ch);
        let now_year = 1970 + (tr.now / 31_557_600) as u32;
        for (i, why) in [(0, "leaf"), (1, "intermediate")] {
            let mut c = opts3();
            c[i].validity = years(1990, now_year - 1);
            let ch_ = chain_with(root(), &kp, &o, c);
            assert!(verify_chain(&ch_, &ch, &kp, &tr).is_err(), "expired {why}");
            let mut c = opts3();
            c[i].validity = years(now_year + 1, 2090);
            let ch_ = chain_with(root(), &kp, &o, c);
            assert!(verify_chain(&ch_, &ch, &kp, &tr).is_err(), "future {why}");
        }
        // An expired copy of the pinned root still anchors the chain.
        let mut c = opts3();
        c[2].validity = years(1990, now_year - 1);
        assert!(verify_chain(&chain_with(root(), &kp, &o, c), &ch, &kp, &tr).is_ok());
        // UTCTime, and a notBefore within the clock skew.
        let mut c = opts3();
        let soon = tr.now + 3600;
        let days = soon.div_euclid(86_400);
        let (y, m, d) = civil(days);
        c[0].validity = (
            t(
                0x17,
                format!(
                    "{:02}{m:02}{d:02}{:02}0000Z",
                    y % 100,
                    soon.rem_euclid(86_400) / 3600
                )
                .as_bytes(),
            ),
            t(0x17, b"491231235959Z"),
        );
        assert!(verify_chain(&chain_with(root(), &kp, &o, c), &ch, &kp, &tr).is_ok());
    }

    /// The civil date of a day number (inverse of days_from_civil).
    fn civil(z: i64) -> (i64, i64, i64) {
        let z = z + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z - era * 146_097;
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        (yoe + era * 400 + i64::from(m <= 2), m, d)
    }

    #[test]
    fn cert_times() {
        let u = |s: &[u8]| {
            cert_time(
                &Tlv {
                    class: 0,
                    constructed: false,
                    tag: UTC_TIME,
                    body: s,
                    raw: s,
                },
                "x",
            )
        };
        let g = |s: &[u8]| {
            cert_time(
                &Tlv {
                    class: 0,
                    constructed: false,
                    tag: GENERALIZED_TIME,
                    body: s,
                    raw: s,
                },
                "x",
            )
        };
        assert_eq!(u(b"700101000000Z"), Ok(0));
        assert_eq!(u(b"491231235959Z"), Ok(2_524_607_999));
        assert_eq!(g(b"21060207062815Z"), Ok(4_294_967_295));
        assert_eq!(g(b"99991231235959Z"), Ok(253_402_300_799));
        assert_eq!(g(b"20261203000000Z"), Ok(1_796_256_000));
        for bad in [
            &b"7001010000Z"[..],
            b"700101000000",
            b"701301000000Z",
            b"70010100000+Z",
            b"700101240000Z",
        ] {
            assert!(u(bad).is_err(), "{bad:?}");
        }
        assert!(g(b"700101000000Z").is_err());
    }

    #[test]
    fn issuing_certificates_must_be_cas_that_sign_certificates() {
        let (ch, kp, tr) = setup();
        let o = Opts::good(&ch);
        let bc_only = vec![ca_exts()[0].clone()];
        let ku_only = vec![ca_exts()[1].clone()];
        let not_ca = seq(&[t(0x06, &[0x55, 0x1d, 0x13]), t(0x04, &seq(&[]))]);
        let no_sign = seq(&[
            t(0x06, &[0x55, 0x1d, 0x0f]),
            t(0x04, &t(0x03, &[0x07, 0x80])),
        ]);
        for (i, exts, why) in [
            (1, vec![], "intermediate without extensions"),
            (1, bc_only.clone(), "intermediate without keyUsage"),
            (1, ku_only.clone(), "intermediate without basicConstraints"),
            (
                1,
                vec![not_ca.clone(), ca_exts()[1].clone()],
                "intermediate cA false",
            ),
            (
                1,
                vec![ca_exts()[0].clone(), no_sign.clone()],
                "intermediate digitalSignature only",
            ),
            (2, vec![], "root without extensions"),
            (2, bc_only, "root without keyUsage"),
        ] {
            let mut c = opts3();
            c[i].exts = exts;
            let ch_ = chain_with(root(), &kp, &o, c);
            assert!(verify_chain(&ch_, &ch, &kp, &tr).is_err(), "{why}");
        }
        let mut c = opts3();
        c[1].exts = [ca_exts(), ca_exts()[..1].to_vec()].concat();
        assert!(
            verify_chain(&chain_with(root(), &kp, &o, c), &ch, &kp, &tr).is_err(),
            "duplicate"
        );
    }

    #[test]
    fn revoked_serial_anywhere_in_the_chain_is_refused() {
        let (ch, kp, mut tr) = setup();
        let o = Opts::good(&ch);
        // A real entry of the built-in snapshot, as an intermediate's serial.
        let real = revoked_serials()
            .into_iter()
            .find(|s| s.len() == 32)
            .expect("a 128-bit serial in the snapshot");
        let bytes: Vec<u8> = (0..16)
            .map(|i| u8::from_str_radix(&real[2 * i..2 * i + 2], 16).unwrap())
            .collect();
        let with = |i: usize, serial: &[u8]| {
            let mut c = opts3();
            // DER INTEGER: a leading zero when the top bit is set.
            c[i].serial = if serial[0] & 0x80 != 0 {
                [&[0u8][..], serial].concat()
            } else {
                serial.to_vec()
            };
            chain_with(root(), &kp, &o, c)
        };
        assert!(verify_chain(&with(1, &bytes), &ch, &kp, &tr).is_ok());
        tr.revoked = revoked_serials();
        for i in 0..3 {
            let e = verify_chain(&with(i, &bytes), &ch, &kp, &tr).unwrap_err();
            assert!(e.contains("revoked"), "{i}: {e}");
        }
        assert!(verify_chain(&with(1, &[0x11; 16]), &ch, &kp, &tr).is_ok());
        assert_eq!(serial_hex(&[0, 0, 0x0a, 0xbc]), "abc");
        assert_eq!(serial_hex(&[0]), "0");
    }

    #[test]
    fn revoked_snapshot_is_well_formed() {
        let s = revoked_serials();
        assert!(s.len() >= 100, "{}", s.len());
        for x in &s {
            assert!(
                !x.starts_with('0')
                    && x.len() <= 64
                    && x.bytes()
                        .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
                "{x}"
            );
        }
        let at = snapshot_fetched_at().expect("a # fetched line");
        assert!(at >= days_from_civil(2026, 12, 3) * 86_400);
        let t = Trust::machine(at as u64);
        assert_eq!(t.revoked, s);
        assert_eq!(t.roots, trusted_roots());
        #[cfg(not(feature = "test-attest"))]
        assert_eq!(t.snapshot_at, Some(at));
    }

    #[test]
    fn stale_snapshot_attests_nothing() {
        let (ch, kp, mut tr) = setup();
        let c = chain(&kp, &Opts::good(&ch));
        let at = tr.snapshot_at.unwrap();
        tr.now = at + MAX_SNAPSHOT_AGE;
        assert!(verify_chain(&c, &ch, &kp, &tr).is_ok());
        tr.now = at + MAX_SNAPSHOT_AGE + 1;
        let e = verify_chain(&c, &ch, &kp, &tr).unwrap_err();
        assert!(e.contains("over 90 days old"), "{e}");
        let (a, why) = attest_or_none(&chain_b64(&kp, &Opts::good(&ch)), &ch, &kp, &tr);
        assert_eq!(a, AppKeyAttestation::NONE);
        assert!(why.unwrap().contains("90 days"));
        tr.now = at;
        tr.snapshot_at = None;
        assert!(verify_chain(&c, &ch, &kp, &tr).is_err());
    }
}
