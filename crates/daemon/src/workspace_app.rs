//! The phone app's touch key (CLI-T1): enrolled at pairing as a held
//! credential, stored only when the owner confirms the pairing.

use crate::ops::Ctx;
use crate::workspace_link::uid_of;
use crate::workspace_link::Refused;
use saiife_ipc::msg::ErrorCode;
use saiife_touch::Credential;
use saiife_wire::pair::{verify_app_key, AppKey, PairRequest};
use std::sync::Arc;

/// The checked credential of a pairing request's app key. The device id in
/// its origin is derived from the device key the request is signed by, never
/// from anything the phone claims.
pub(crate) async fn app_key_credential(
    ctx: &Arc<Ctx>,
    pr: &PairRequest,
    k: &AppKey,
    now: u64,
) -> Result<Credential, Refused> {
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
    saiife_touch::app_credential(
        &touch_pub,
        &device_id,
        &pr.label,
        uid,
        &crate::ops::now_ts(),
    )
    .map_err(|e| refuse(e.to_string()))
}
