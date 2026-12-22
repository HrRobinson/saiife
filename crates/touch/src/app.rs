//! The app key: a phone's touch key (user verification by biometric or
//! device PIN), enrolled as a WebAuthn
//! credential under the app's own relying party and origin.

use crate::action::sha256;
use crate::cose::CoseKey;
use crate::store::Credential;
use crate::TouchError;

/// The relying party id of app touches.
pub const APP_RP_ID: &str = "app.saiife.local";
/// The start of the origin an app assertion names.
pub const APP_ORIGIN_PREFIX: &str = "saiife-app:";

/// The origin of a device's assertions. `device_id` is the verified id of the
/// session's device, never anything the phone claims.
pub fn app_origin(device_id: &str) -> String {
    format!("{APP_ORIGIN_PREFIX}{device_id}")
}

/// The credential id: the first 16 bytes of SHA-256 of the 65-byte public key.
pub fn app_credential_id(touch_pub: &[u8; 65]) -> Vec<u8> {
    sha256(touch_pub)[..16].to_vec()
}

/// Where an app key lives, as the machine verified it at pairing (M3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeySecurity {
    /// No verified Android Key Attestation (no chain, an emulator, a
    /// software keystore, an unknown root): as far as the machine knows, a
    /// key in the app's memory.
    Software,
    /// A Trusted Execution Environment key.
    Tee,
    /// A StrongBox (secure element) key.
    #[serde(rename = "strongbox")]
    StrongBox,
    /// An iPhone key reported by an app that Apple App Attest showed to be
    /// the genuine saiife app on genuine Apple hardware. The app makes the
    /// key in the Secure Enclave with Face ID or the passcode per use, but
    /// Apple attests the app, not the key: a hooked app on a jailbroken
    /// phone passes. Its own class and label, so it stays distinguishable.
    AppAttested,
}

/// What the machine verified about an app key at pairing (M3): its
/// [`KeySecurity`], and whether the keystore makes every signature need
/// user verification, biometric or device PIN (`user_auth`). Only both
/// make the key's UV
/// credible ([`AppKeyAttestation::uv_bound`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppKeyAttestation {
    pub security: KeySecurity,
    pub user_auth: bool,
}

impl AppKeyAttestation {
    /// Not attested: a software key, no user authentication.
    pub const NONE: AppKeyAttestation = AppKeyAttestation {
        security: KeySecurity::Software,
        user_auth: false,
    };

    /// A key whose user verification the machine accepts: a hardware key
    /// (TEE or StrongBox) that needs user authentication for every
    /// signature, so its authData UV bit is the keystore's, not the app's;
    /// or an [`KeySecurity::AppAttested`] key whose app says so.
    pub fn uv_bound(&self) -> bool {
        self.security != KeySecurity::Software && self.user_auth
    }

    /// The label the machine shows for a paired phone's touch key:
    /// `hardware_uv` when [`uv_bound`](Self::uv_bound) (a hardware key that
    /// needs user verification, biometric or device PIN, for every
    /// signature), `hardware_no_uv` for a hardware key that does not,
    /// `app_attested_uv` / `app_attested_no_uv` for an
    /// [`KeySecurity::AppAttested`] key, and `not_hardware` for a key the
    /// machine could not attest. Only `hardware_uv` and `app_attested_uv`
    /// approve a class that needs user verification.
    pub fn label(&self) -> &'static str {
        match (self.security, self.uv_bound()) {
            (KeySecurity::AppAttested, true) => "app_attested_uv",
            (KeySecurity::AppAttested, false) => "app_attested_no_uv",
            (_, true) => "hardware_uv",
            (KeySecurity::Software, false) => "not_hardware",
            (_, false) => "hardware_no_uv",
        }
    }
}

/// Whether `cred`'s authData UV bit is credible. A browser or security key
/// credential: as before (its authenticator sets it). An app credential:
/// only with an attestation that is [`AppKeyAttestation::uv_bound`]; the
/// app builds its authData itself, so the bit alone proves nothing.
pub fn uv_credible(cred: &Credential) -> bool {
    cred.rp_id != APP_RP_ID || cred.app_attest.is_some_and(|a| a.uv_bound())
}

/// P-256 field prime, big endian.
const P256_P: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
];

/// The credential of an app touch key. Refuses anything but an uncompressed
/// point (`04 ‖ x ‖ y`) with both coordinates below the field prime.
pub fn app_credential(
    touch_pub: &[u8; 65],
    device_id: &str,
    label: &str,
    owner_uid: u32,
    now_ts: &str,
) -> Result<Credential, TouchError> {
    if touch_pub[0] != 0x04 {
        return Err(TouchError::Malformed);
    }
    let mut x = [0u8; 32];
    let mut y = [0u8; 32];
    x.copy_from_slice(&touch_pub[1..33]);
    y.copy_from_slice(&touch_pub[33..65]);
    for c in [&x, &y] {
        if *c >= P256_P || c.iter().all(|b| *b == 0) {
            return Err(TouchError::Malformed);
        }
    }
    Ok(Credential {
        id: app_credential_id(touch_pub),
        public_key: CoseKey::Es256 { x, y },
        kind: "webauthn".into(),
        rp_id: APP_RP_ID.into(),
        origins: vec![app_origin(device_id)],
        label: label.into(),
        owner_uid,
        owner_sid: None,
        sign_count: 0,
        created: now_ts.into(),
        aaguid: "0".repeat(32),
        app_attest: None,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::soft::SoftAuthenticator;

    pub(crate) fn point(s: &SoftAuthenticator) -> [u8; 65] {
        let CoseKey::Es256 { x, y } = s.public_key() else {
            panic!("an ES256 key")
        };
        let mut p = [0u8; 65];
        p[0] = 4;
        p[1..33].copy_from_slice(&x);
        p[33..].copy_from_slice(&y);
        p
    }

    /// The labels: only `hardware_uv` and `app_attested_uv` are keys whose UV is believed.
    #[test]
    fn attestation_labels() {
        let a = |security, user_auth| AppKeyAttestation {
            security,
            user_auth,
        };
        for (sec, ua, label, uv) in [
            (KeySecurity::Tee, true, "hardware_uv", true),
            (KeySecurity::StrongBox, true, "hardware_uv", true),
            (KeySecurity::Tee, false, "hardware_no_uv", false),
            (KeySecurity::StrongBox, false, "hardware_no_uv", false),
            (KeySecurity::AppAttested, true, "app_attested_uv", true),
            (KeySecurity::AppAttested, false, "app_attested_no_uv", false),
            (KeySecurity::Software, true, "not_hardware", false),
            (KeySecurity::Software, false, "not_hardware", false),
        ] {
            assert_eq!(a(sec, ua).label(), label, "{sec:?} {ua}");
            assert_eq!(a(sec, ua).uv_bound(), uv, "{sec:?} {ua}");
        }
        assert_eq!(AppKeyAttestation::NONE.label(), "not_hardware");
        assert_eq!(
            serde_json::to_value(KeySecurity::AppAttested).unwrap(),
            "app_attested"
        );
    }

    #[test]
    fn app_credential_fields() {
        let s = SoftAuthenticator::new_es256();
        let p = point(&s);
        let c = app_credential(&p, "dev1", "Pixel", 1000, "2026-12-01T00:00:00Z").unwrap();
        assert_eq!(c.rp_id, "app.saiife.local");
        assert_eq!(c.origins, vec!["saiife-app:dev1".to_string()]);
        assert_eq!(c.id, sha256(&p)[..16].to_vec());
        assert_eq!(c.id.len(), 16);
        assert_eq!(c.kind, "webauthn");
        assert_eq!(c.sign_count, 0);
        assert_eq!(c.aaguid, "0".repeat(32));
        assert_eq!(c.public_key, s.public_key());
        assert_eq!(c.owner_uid, 1000);
    }

    #[test]
    fn app_credential_rejects_non_point() {
        let mut p = point(&SoftAuthenticator::new_es256());
        p[0] = 0x02;
        assert_eq!(
            app_credential(&p, "d", "l", 1, "t").unwrap_err(),
            TouchError::Malformed
        );
        let mut p = point(&SoftAuthenticator::new_es256());
        p[1..33].fill(0xff);
        assert!(app_credential(&p, "d", "l", 1, "t").is_err());
        let mut p = [0u8; 65];
        p[0] = 4;
        assert!(app_credential(&p, "d", "l", 1, "t").is_err());
    }
}
