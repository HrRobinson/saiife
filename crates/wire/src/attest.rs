//! Android Key Attestation of the phone app's touch key (M3).
//!
//! At pairing the app sends its touch key's attestation certificate chain
//! (leaf first, DER, base64url). The machine checks it against pinned Google
//! attestation roots and reads the leaf's KeyDescription: only a key that
//! lives in a TEE or StrongBox, was generated there for signing, is bound to
//! this pairing by the attestation challenge, and needs the user's biometric
//! for every signature gets an [`AppKeyAttestation`] that makes its UV bit
//! credible. Anything else (no chain, an emulator's software root, a
//! malformed or unknown chain) is [`AppKeyAttestation::NONE`]: the pairing
//! goes on, labelled "not hardware-backed", and the key cannot touch a class
//! that needs UV.
//!
//! The DER reader below is deliberately small: definite lengths only, every
//! element bounded by its parent, nothing read past the end. The signatures
//! are checked with `ring`. Certificate dates and Google's revocation list
//! are not checked (no clock or network in pairing); see the module tests.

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

const fn hex32(s: &str) -> [u8; 32] {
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
    v.push(testing::root_spki_sha256());
    v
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

type R<T> = Result<T, String>;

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

struct Cert<'a> {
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

fn parse_cert(der: &[u8]) -> R<Cert<'_>> {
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
    t.universal(INT, "serialNumber")?;
    let (inner_alg, _) = alg_id(&t.need("signature")?, "tbs signature")?;
    if inner_alg != sig_alg {
        return bad("the certificate's two signature algorithms differ");
    }
    t.universal(SEQ, "issuer")?;
    t.universal(SEQ, "validity")?;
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
    })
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

const PURPOSE_SIGN: u64 = 2;
const ALGORITHM_EC: u64 = 3;
const CURVE_P256: u64 = 1;
const ORIGIN_GENERATED: u64 = 0;
/// `HardwareAuthenticatorType::FINGERPRINT` (any strong biometric).
const AUTH_BIOMETRIC: u64 = 2;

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

/// Reads a KeyDescription: the key's security level and whether it needs
/// the user's biometric for every signature. Refuses one that is not a
/// hardware key generated for signing with this `challenge`.
fn key_description(der: &[u8], challenge: &[u8; 32]) -> R<AppKeyAttestation> {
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
    let user_auth = !hw.has(NO_AUTH_REQUIRED)
        && !sw.has(NO_AUTH_REQUIRED)
        && !hw.has(ALLOW_WHILE_ON_BODY)
        && !sw.has(ALLOW_WHILE_ON_BODY)
        && hw
            .int(USER_AUTH_TYPE)?
            .is_some_and(|t| t & AUTH_BIOMETRIC != 0)
        && hw.int(AUTH_TIMEOUT)?.is_none_or(|t| t == 0);
    Ok(AppKeyAttestation {
        security: key_level,
        user_auth,
    })
}

/// Checks a touch key's attestation `chain` (DER, leaf first) for
/// `key_pub` and `challenge` against `roots` (SPKI SHA-256 pins): every
/// certificate signed by the next, the last one's key pinned, the leaf's
/// key `key_pub`, and the attestation extension in the leaf only. Returns
/// what the leaf's KeyDescription says; an error says why the key is not
/// attested.
pub fn verify_chain(
    chain: &[Vec<u8>],
    challenge: &[u8; 32],
    key_pub: &[u8; 65],
    roots: &[[u8; 32]],
) -> R<AppKeyAttestation> {
    if !(2..=MAX_CHAIN).contains(&chain.len()) {
        return bad("the chain does not have 2 to 8 certificates");
    }
    if chain.iter().any(|c| c.len() > MAX_CERT) {
        return bad("a certificate is too large");
    }
    let certs = chain.iter().map(|c| parse_cert(c)).collect::<R<Vec<_>>>()?;
    let root = certs.last().expect("at least two");
    let pin: [u8; 32] = Sha256::digest(root.spki).into();
    if !roots.contains(&pin) {
        return bad("the chain does not end at a trusted attestation root");
    }
    for w in certs.windows(2) {
        if !signed_by(&w[0], &w[1]) {
            return bad("a certificate is not signed by the next one");
        }
    }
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
    key_description(kd, challenge)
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
    roots: &[[u8; 32]],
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
    match verify_chain(&chain, challenge, key_pub, roots) {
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
    /// for signing with biometric per use).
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

    fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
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
        let mut sw = vec![ctx(701, &int(1_764_000_000_000))];
        if o.sw_no_auth_required {
            sw.push(ctx(503, &[0x05, 0x00]));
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
        let alg = seq(&[t(0x06, ECDSA_SHA256)]);
        let validity = seq(&[t(0x17, b"700101000000Z"), t(0x18, b"20480101000000Z")]);
        let mut tbs = vec![
            ctx(0, &int(2)),
            int(serial),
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

    /// This process's test root key.
    pub fn root() -> &'static EcdsaKeyPair {
        static ROOT: OnceLock<EcdsaKeyPair> = OnceLock::new();
        ROOT.get_or_init(key)
    }

    /// SHA-256 of the test root's SubjectPublicKeyInfo.
    pub fn root_spki_sha256() -> [u8; 32] {
        Sha256::digest(spki(root().public_key().as_ref())).into()
    }

    /// leaf (for `key_pub`, with `o`'s KeyDescription) <- intermediate <-
    /// self-signed root `root`, all DER.
    pub fn chain_under(root: &EcdsaKeyPair, key_pub: &[u8; 65], o: &Opts) -> Vec<Vec<u8>> {
        let mid = key();
        let rp = root.public_key().as_ref();
        let leaf = cert(
            1,
            "Android Keystore Key",
            "test intermediate",
            key_pub,
            &mid,
            &[attest_ext(&key_description_der(o))],
        );
        let inter = cert(
            2,
            "test intermediate",
            "test root",
            mid.public_key().as_ref(),
            root,
            &[],
        );
        let r = cert(3, "test root", "test root", rp, root, &[]);
        vec![leaf, inter, r]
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

    fn setup() -> ([u8; 32], [u8; 65], Vec<[u8; 32]>) {
        let dev = point(&key());
        let ch = attestation_challenge("AQIDBAUGBwg", &dev);
        (ch, point(&key()), vec![root_spki_sha256()])
    }

    #[test]
    fn good_chain_is_attested() {
        let (ch, kp, roots) = setup();
        let a = verify_chain(&chain(&kp, &Opts::good(&ch)), &ch, &kp, &roots).unwrap();
        assert_eq!(a.security, KeySecurity::Tee);
        assert!(a.user_auth);
        assert!(a.uv_bound());
        let mut o = Opts::good(&ch);
        (o.att_level, o.key_level) = (2, 2);
        o.user_auth_type = Some(3);
        o.auth_timeout = Some(0);
        let a = verify_chain(&chain(&kp, &o), &ch, &kp, &roots).unwrap();
        assert_eq!(a.security, KeySecurity::StrongBox);
        assert!(a.uv_bound());
    }

    #[test]
    fn not_pinned_root_is_refused() {
        let (ch, kp, _) = setup();
        let c = chain(&kp, &Opts::good(&ch));
        assert!(verify_chain(&c, &ch, &kp, &GOOGLE_ROOTS).is_err());
        let other = key();
        let c = chain_under(&other, &kp, &Opts::good(&ch));
        assert!(verify_chain(&c, &ch, &kp, &[root_spki_sha256()]).is_err());
    }

    #[test]
    fn broken_signature_or_order_is_refused() {
        let (ch, kp, roots) = setup();
        let mut c = chain(&kp, &Opts::good(&ch));
        let n = c[0].len();
        c[0][n - 3] ^= 1;
        assert!(verify_chain(&c, &ch, &kp, &roots).is_err());
        let mut c = chain(&kp, &Opts::good(&ch));
        c.swap(0, 1);
        assert!(verify_chain(&c, &ch, &kp, &roots).is_err());
        let c = chain(&kp, &Opts::good(&ch));
        // the intermediate dropped: the leaf is not signed by the root
        assert!(verify_chain(&[c[0].clone(), c[2].clone()], &ch, &kp, &roots).is_err());
        assert!(verify_chain(&c[..1], &ch, &kp, &roots).is_err());
    }

    #[test]
    fn other_key_or_challenge_is_refused() {
        let (ch, kp, roots) = setup();
        let c = chain(&kp, &Opts::good(&ch));
        assert!(verify_chain(&c, &ch, &point(&key()), &roots).is_err());
        let mut other = ch;
        other[0] ^= 1;
        assert!(verify_chain(&c, &other, &kp, &roots).is_err());
    }

    #[test]
    fn software_or_wrong_key_kind_is_refused() {
        let (ch, kp, roots) = setup();
        let cases: Vec<Case> = vec![
            ("software attestation", Box::new(|o| o.att_level = 0)),
            ("software key", Box::new(|o| o.key_level = 0)),
            ("purpose attest", Box::new(|o| o.purposes = vec![2, 7])),
            ("no purpose", Box::new(|o| o.purposes = vec![])),
            ("rsa", Box::new(|o| o.algorithm = 1)),
            ("p384", Box::new(|o| o.curve = Some(2))),
            ("imported", Box::new(|o| o.origin = Some(2))),
            ("no origin", Box::new(|o| o.origin = None)),
        ];
        for (why, f) in cases {
            let mut o = Opts::good(&ch);
            f(&mut o);
            assert!(
                verify_chain(&chain(&kp, &o), &ch, &kp, &roots).is_err(),
                "{why}"
            );
        }
    }

    #[test]
    fn hardware_key_without_user_auth_has_no_uv() {
        let (ch, kp, roots) = setup();
        let cases: Vec<Case> = vec![
            ("no auth required", Box::new(|o| o.no_auth_required = true)),
            (
                "sw no auth required",
                Box::new(|o| o.sw_no_auth_required = true),
            ),
            ("no auth type", Box::new(|o| o.user_auth_type = None)),
            ("password only", Box::new(|o| o.user_auth_type = Some(1))),
            ("auth timeout", Box::new(|o| o.auth_timeout = Some(30))),
        ];
        for (why, f) in cases {
            let mut o = Opts::good(&ch);
            f(&mut o);
            let a = verify_chain(&chain(&kp, &o), &ch, &kp, &roots).unwrap();
            assert_eq!(a.security, KeySecurity::Tee, "{why}");
            assert!(!a.user_auth, "{why}");
            assert!(!a.uv_bound(), "{why}");
        }
    }

    #[test]
    fn attestation_extension_only_in_leaf() {
        let (ch, kp, roots) = setup();
        let mid = key();
        let kd = key_description_der(&Opts::good(&ch));
        let leaf = cert(1, "leaf", "mid", &kp, &mid, &[attest_ext(&kd)]);
        let inter = cert(
            2,
            "mid",
            "test root",
            mid.public_key().as_ref(),
            root(),
            &[attest_ext(&kd)],
        );
        let r = cert(
            3,
            "test root",
            "test root",
            root().public_key().as_ref(),
            root(),
            &[],
        );
        assert!(verify_chain(&[leaf.clone(), inter, r.clone()], &ch, &kp, &roots).is_err());
        // and the leaf must have it
        let leaf2 = cert(1, "leaf", "mid", &kp, &mid, &[]);
        let inter = cert(
            2,
            "mid",
            "test root",
            mid.public_key().as_ref(),
            root(),
            &[],
        );
        assert!(verify_chain(&[leaf2, inter.clone(), r.clone()], &ch, &kp, &roots).is_err());
        assert!(verify_chain(&[leaf, inter, r], &ch, &kp, &roots).is_ok());
    }

    #[test]
    fn malformed_der_is_an_error_not_a_panic() {
        let (ch, kp, roots) = setup();
        let good = chain(&kp, &Opts::good(&ch));
        for cut in [0, 1, 2, 5, 40, good[0].len() - 1] {
            let mut c = good.clone();
            c[0].truncate(cut);
            assert!(verify_chain(&c, &ch, &kp, &roots).is_err(), "{cut}");
        }
        let mut c = good.clone();
        c[0].push(0);
        assert!(verify_chain(&c, &ch, &kp, &roots).is_err());
        // an indefinite length
        assert!(tlv(&[0x30, 0x80, 0x00, 0x00]).is_err());
        assert!(tlv(&[0x30, 0x84, 1, 0, 0, 0]).is_err());
        assert!(tlv(&[0x1f, 0xff, 0xff, 0xff, 0xff, 0x7f, 0x00]).is_err());
        let big = vec![0u8; MAX_CERT + 1];
        let mut c = good.clone();
        c[1] = big;
        assert!(verify_chain(&c, &ch, &kp, &roots).is_err());
        assert!(verify_chain(&vec![good[0].clone(); 9], &ch, &kp, &roots).is_err());
    }

    #[test]
    fn attest_or_none_labels_failures() {
        let (ch, kp, roots) = setup();
        let (a, why) = attest_or_none(&[], &ch, &kp, &roots);
        assert_eq!(
            (a, why.as_deref()),
            (AppKeyAttestation::NONE, Some("no attestation chain"))
        );
        let (a, why) = attest_or_none(&["%%".into(), "AA".into()], &ch, &kp, &roots);
        assert_eq!(a, AppKeyAttestation::NONE);
        assert!(why.is_some());
        let (a, why) = attest_or_none(&chain_b64(&kp, &Opts::good(&ch)), &ch, &kp, &roots);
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
        let ok = |sec: &str, ua: bool| json!({"security": sec, "user_auth": ua});
        let cases = vec![
            json!({"name": "tee_biometric", "roots": "test", "chain": chain_of(&Opts::good(&ch)), "want": ok("tee", true),
                   "note": "A TEE key, generated for signing, biometric per use (no auth timeout): UV credible."}),
            json!({"name": "strongbox_biometric", "roots": "test", "chain": chain_of(&strong), "want": ok("strongbox", true),
                   "note": "The same in StrongBox."}),
            json!({"name": "tee_no_user_auth", "roots": "test", "chain": chain_of(&no_auth), "want": ok("tee", false),
                   "note": "Hardware, but noAuthRequired: hardware-backed, no UV."}),
            json!({"name": "software_level", "roots": "test", "chain": chain_of(&soft), "want": null,
                   "note": "Security level Software (an emulator's keystore): not attested."}),
            json!({"name": "other_challenge", "roots": "test", "chain": chain_of(&other_ch), "want": null,
                   "note": "Made for another pairing: not attested."}),
            json!({"name": "untrusted_root", "roots": "google", "chain": chain_of(&Opts::good(&ch)), "want": null,
                   "note": "A good chain under a root that is not pinned: not attested."}),
        ];
        let v = json!({
            "note": "Android Key Attestation of the app touch key (M3). Every key here is a random test key; the chains end at a test root, never a Google one. roots = test: trust only test_root_spki_sha256; google: only the pinned Google roots. want null: the machine stores the key as not attested (security software, no user auth) and labels it not_hardware.",
            "pair_id": pair_id,
            "device_pub": b(&dev),
            "challenge_hex": hx(&ch),
            "key_pub": b(&kp),
            "test_root_spki_sha256": hx(&root_spki_sha256()),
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
}
