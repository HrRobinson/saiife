//! The phone app's touch key (CLI-T1): enrolled at pairing as a held
//! credential, stored only when the owner confirms the pairing.

use crate::ops::Ctx;
use crate::workspace_link::uid_of;
use crate::workspace_link::Refused;
use saiife_ipc::msg::ErrorCode;
use saiife_touch::{ActionRecord, Credential};
use saiife_wire::pair::{verify_app_key, AppKey, PairRequest};
use std::sync::Arc;

/// The checked credential of a pairing request's app key, with its
/// attestation (M3), and why the key is not attested when it is not. The
/// device id in its origin is derived from the device key the request is
/// signed by, never from anything the phone claims. A key whose chain does
/// not verify still pairs: its attestation is
/// [`AppKeyAttestation::NONE`](saiife_touch::AppKeyAttestation::NONE), so it
/// is labelled `not_hardware` and cannot touch a class that needs UV.
pub(crate) async fn app_key_credential(
    ctx: &Arc<Ctx>,
    pr: &PairRequest,
    k: &AppKey,
    now: u64,
) -> Result<(Credential, Option<String>), Refused> {
    let device_pub = saiife_wire::b64::dec_n::<65>(&pr.device_pub)
        .map_err(|e| Refused::new(ErrorCode::BadRequest, e.rule(), e.to_string()))?;
    let owner = ctx.workspace.offer_owner(&pr.pair_id, now).ok_or_else(|| {
        Refused::new(
            ErrorCode::Forbidden,
            "pair_expired",
            "this pairing has expired",
        )
    })?;
    let uid = uid_of(ctx, &owner).await.ok_or_else(|| {
        Refused::new(
            ErrorCode::Unavailable,
            "owner_unknown",
            "cannot resolve the user who began this pairing",
        )
    })?;
    saiife_touch::check_label(&pr.label)
        .map_err(|m| Refused::new(ErrorCode::BadRequest, "bad_request", m))?;
    let refuse = |m: String| Refused::new(ErrorCode::BadRequest, "app_key_refused", m);
    let touch_pub =
        verify_app_key(&pr.pair_id, &device_pub, k).map_err(|e| refuse(e.to_string()))?;
    let device_id = saiife_wire::sig::device_id_of(&device_pub);
    let mut cred = saiife_touch::app_credential(
        &touch_pub,
        &device_id,
        &pr.label,
        uid,
        &crate::ops::now_ts(),
    )
    .map_err(|e| refuse(e.to_string()))?;
    let (att, why) = saiife_wire::pair::attest_app_key(
        &pr.pair_id,
        &device_pub,
        k,
        &touch_pub,
        &saiife_wire::attest::Trust::machine(now),
        &saiife_wire::apple_attest::AppleTrust::machine(now),
    );
    cred.app_attest = Some(att);
    Ok((cred, why))
}

/// Whether `origin` (from a verified frame's touch, already accepted by
/// `workspace_touch::web_assertion`) is the app origin of `device_id`, the
/// frame's verified device: exact string equality, nothing the phone claims.
pub(crate) fn is_app_origin(origin: &str, device_id: &str) -> bool {
    origin == saiife_touch::app_origin(device_id)
}

/// The app key approves a land or an approval request, nothing else
/// (CLI-T3): a steer, revise, resume or spawn needs the browser's passkey.
pub(crate) fn check_app_action(action: &str) -> Result<(), Refused> {
    use saiife_wire::level::actions as a;
    if matches!(action, a::BOX_LAND | a::APPROVAL_APPROVE) {
        Ok(())
    } else {
        Err(Refused::new(
            ErrorCode::Forbidden,
            "touch_mismatch",
            "the app key approves lands and requests only",
        ))
    }
}

/// An app-key touch is for an action the app can show as it is bound
/// (CLI-T7): else it is refused, and the machine or (except for a
/// command) the web Workspace approves it.
pub(crate) fn check_app_signable(rec: &ActionRecord) -> Result<(), Refused> {
    if rec.signable() {
        Ok(())
    } else {
        Err(Refused::new(
            ErrorCode::Forbidden,
            "touch_not_signable",
            "this action has text the app cannot show; approve it on the machine (or, unless it is a command, in the web Workspace)",
        ))
    }
}
