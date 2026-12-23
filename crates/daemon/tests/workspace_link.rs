//! `link.sock` end to end in process (plan 29, Task 4): a daemon context on
//! temp dirs (the real audit writer, a Workspace on disk, the wire crate's
//! demo boxes), `server::serve_link` on a Unix socket, and a `TestDevice`
//! paired through the control ops and `workspace.pair.finish`. The tests
//! speak the daemon's frames over the socket by hand, so every answer's
//! `rule` is visible.
#![cfg(unix)]

use saiife_audit::{ChainWriter, WriterOptions};
use saiife_daemon::activity::{to_activity, Answer, Mapped, Pending};
use saiife_daemon::forwarder::{hub_state_path, Forwarders, Host, Setup, SystemClock};
use saiife_daemon::ops::{self, Ctx, CtxInit, Mode as DaemonMode};
use saiife_daemon::workspace::{dir_in, now_secs, Workspace};
use saiife_daemon::workspace_ops::{HANDLED, LATER};
use saiife_daemon::writer::{self, WriterConfig};
use saiife_ipc::frame::{body_len_max, encode_max, MAX_ANSWER_FRAME, MAX_FRAME};
use saiife_ipc::msg::{
    Request, LINK_OPS, LINK_SOCKET_NAME, OP_HELLO, OP_STATUS, OP_WORKSPACE_DEVICES,
    OP_WORKSPACE_FRAME, OP_WORKSPACE_HELLO, OP_WORKSPACE_HUB_CLAIM, OP_WORKSPACE_HUB_EVENTS,
    OP_WORKSPACE_HUB_OUTBOX, OP_WORKSPACE_HUB_RELEASED, OP_WORKSPACE_HUB_RULES,
    OP_WORKSPACE_PAIR_BEGIN, OP_WORKSPACE_PAIR_CONFIRM, OP_WORKSPACE_PAIR_FINISH,
    OP_WORKSPACE_REVOKE, OP_WORKSPACE_SIGN, OP_WORKSPACE_WAKE, PROTO,
};
use saiife_ipc::peer::PeerCred;
use saiife_policy::{Directory, Fsync, GroupEntry, UserEntry};
use saiife_wire::events::{canonical_items, events_msg_v2, EVENTS_DOMAIN_V2};
use saiife_wire::fake::{FakeBoxSource, FakeCall};
use saiife_wire::frame::{Frame, SignedFrame};
use saiife_wire::level::{Level, REMOTE};
use saiife_wire::seal::{MachineHandshake, SealBinding, TestBrowserEnd};
use saiife_wire::sig::TestDevice;
use saiife_wire::source::{BoxId, BoxSource, Start};
use saiife_wire::{b64, pair};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::oneshot;

const ME: &str = "me";

/// `user(name)` and `groups_of(name)` from tables the test can change (no
/// groups unless set).
#[derive(Default)]
struct Users(
    Mutex<HashMap<String, u32>>,
    Mutex<HashMap<String, Vec<String>>>,
);

impl Users {
    fn set(&self, name: &str, uid: u32) {
        self.0.lock().unwrap().insert(name.into(), uid);
    }

    fn set_groups(&self, name: &str, groups: &[&str]) {
        self.1.lock().unwrap().insert(
            name.into(),
            groups.iter().map(|g| (*g).to_string()).collect(),
        );
    }
}

struct Dir(Arc<Users>);

impl Directory for Dir {
    fn user(&self, name: &str) -> Option<UserEntry> {
        let uid = *self.0 .0.lock().unwrap().get(name)?;
        Some(UserEntry { uid, gid: uid })
    }
    fn name_of(&self, uid: u32) -> Option<String> {
        self.0
             .0
            .lock()
            .unwrap()
            .iter()
            .find(|(_, u)| **u == uid)
            .map(|(n, _)| n.clone())
    }
    fn group(&self, _name: &str) -> Option<GroupEntry> {
        None
    }
    fn groups_of(&self, user: &str) -> Vec<String> {
        self.0
             .1
            .lock()
            .unwrap()
            .get(user)
            .cloned()
            .unwrap_or_default()
    }
}

fn me() -> u32 {
    rustix::process::getuid().as_raw()
}

/// A scratch dir outside /tmp: `SAIIFE_TEST_TMP`, else cargo's target tmp.
fn scratch() -> tempfile::TempDir {
    let base = std::env::var_os("SAIIFE_TEST_TMP")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_TARGET_TMPDIR")));
    std::fs::create_dir_all(&base).unwrap();
    tempfile::tempdir_in(base).unwrap()
}

struct World {
    ctx: Arc<Ctx>,
    boxes: Arc<FakeBoxSource>,
    users: Arc<Users>,
    run: PathBuf,
    audit: PathBuf,
    state: PathBuf,
    /// The user's local security key, not enrolled until
    /// [`enrol_local_key`]: once the user has a touch credential, pairing
    /// another device needs its touch (personal mode).
    local: saiife_touch::soft::SoftAuthenticator,
    _tmp: tempfile::TempDir,
    _keep: Option<tempfile::TempDir>,
}

/// The personal broker of this test's uid (named `me`), its Workspace in
/// `state` (a fresh dir unless given), its audit chain in its own dir.
async fn world_in(state: Option<PathBuf>) -> World {
    let tmp = scratch();
    let state = state.unwrap_or_else(|| tmp.path().join("state"));
    let (ws, warning) = Workspace::open(dir_in(&state));
    assert!(warning.is_none(), "{warning:?}");
    build(tmp, state, ws).await
}

async fn build(tmp: tempfile::TempDir, state: PathBuf, ws: Workspace) -> World {
    build_as(tmp, state, ws, DaemonMode::Personal, me()).await
}

/// [`build`] with the daemon's mode and own uid.
async fn build_as(
    tmp: tempfile::TempDir,
    state: PathBuf,
    ws: Workspace,
    mode: DaemonMode,
    own: u32,
) -> World {
    let audit = tmp.path().join("audit");
    let run = tmp.path().join("run");
    std::fs::create_dir_all(&audit).unwrap();
    std::fs::create_dir_all(&run).unwrap();
    let cw = ChainWriter::open(
        &audit,
        WriterOptions {
            mode: "personal".into(),
            saiife: "test".into(),
            key: None,
        },
    )
    .unwrap();
    let cfg = WriterConfig {
        checkpoint_every: 1000,
        checkpoint_interval: Duration::from_secs(900),
        fsync: Fsync::Always,
    };
    let (handle, _join) = writer::spawn(cw, cfg, None).unwrap();
    let users = Arc::new(Users::default());
    users.set(ME, me());
    let boxes = Arc::new(FakeBoxSource::demo(now_secs()));
    let ctx = Arc::new(Ctx::new(CtxInit {
        mode,
        own_uid: own,
        own_user: ME.into(),
        audit_dir: audit.clone(),
        socket_dir: run.clone(),
        workspace: Arc::new(ws),
        boxes: boxes.clone() as Arc<dyn BoxSource>,
        approvals: saiife_daemon::approvals::Store::open(&saiife_daemon::approvals::dir_in(&state))
            .map_err(|e| e.to_string()),
        ..CtxInit::minimal(handle, cfg, Arc::new(Dir(Arc::clone(&users))), &state)
    }));
    let listener = UnixListener::bind(run.join(LINK_SOCKET_NAME)).unwrap();
    tokio::spawn(saiife_daemon::server::serve_link(
        listener,
        Arc::clone(&ctx),
    ));
    World {
        ctx,
        boxes,
        users,
        run,
        audit,
        state,
        local: saiife_touch::soft::SoftAuthenticator::new_es256(),
        _tmp: tmp,
        _keep: None,
    }
}

async fn world() -> World {
    world_in(None).await
}

fn peer() -> PeerCred {
    PeerCred {
        uid: me(),
        gid: me(),
        pid: std::process::id(),
        sid: None,
        group_sids: Vec::new(),
    }
}

/// A control-socket op, as this test's uid.
async fn control(w: &World, op: &str, args: Value) -> Value {
    let req = Request {
        id: 1,
        op: op.into(),
        args: args.as_object().unwrap().clone(),
    };
    ops::dispatch(&w.ctx, &peer(), req).await
}

/// Enrols the world's local security key for this test's uid, as the
/// user's first `touch enrol` (host access is the proof) would.
fn enrol_local_key(w: &World) {
    w.ctx
        .touch
        .add(
            w.local
                .credential(saiife_touch::LOCAL_RP_ID, me(), "security key"),
        )
        .unwrap();
}

/// Accepts the pairing `pair_id`, with a touch of the world's local key
/// when the daemon asks for one (`touch.begin {purpose: "pair"}`).
async fn accept_pair(w: &World, pair_id: &Value) -> Value {
    use saiife_touch::Touch as _;
    let t = control(
        w,
        saiife_ipc::msg::OP_TOUCH_BEGIN,
        json!({"purpose": "pair", "pair_id": pair_id}),
    )
    .await;
    assert_eq!(t["ok"], true, "{t}");
    let mut args = json!({"pair_id": pair_id, "accept": true});
    // As the CLI does once its user typed `phone`.
    if pair_status(w, &json!({"pair_id": pair_id})).await["kind"] == "phone" {
        args["accept_phone"] = json!(true);
    }
    if t["needed"] == true {
        let tr: saiife_touch::TouchRequest = serde_json::from_value(t).unwrap();
        args["touch"] = serde_json::to_value(w.local.request(&tr).unwrap()).unwrap();
    }
    control(w, OP_WORKSPACE_PAIR_CONFIRM, args).await
}

/// A raw client of `link.sock`.
struct Link {
    s: UnixStream,
    next: u64,
}

impl Link {
    async fn open(w: &World) -> Link {
        let s = UnixStream::connect(w.run.join(LINK_SOCKET_NAME))
            .await
            .unwrap();
        let mut l = Link { s, next: 1 };
        let h = l.call(OP_HELLO, json!({"proto": PROTO})).await;
        assert_eq!(h["ok"], true, "{h}");
        l
    }

    async fn call(&mut self, op: &str, args: Value) -> Value {
        let mut m = args.as_object().unwrap().clone();
        m.insert("id".into(), self.next.into());
        m.insert("op".into(), op.into());
        self.next += 1;
        let bytes = encode_max(&Value::Object(m), MAX_FRAME).unwrap();
        self.s.write_all(&bytes).await.unwrap();
        let mut h = [0u8; 4];
        self.s.read_exact(&mut h).await.unwrap();
        let n = body_len_max(h, MAX_ANSWER_FRAME).unwrap();
        let mut body = vec![0u8; n];
        self.s.read_exact(&mut body).await.unwrap();
        serde_json::from_slice(&body).unwrap()
    }
}

/// Pairs a new device through the control ops and `link.sock`.
async fn pair_device(w: &World, link: &mut Link) -> TestDevice {
    pair_device_over(w, link, None).await
}

/// [`pair_device`] over the hub pairing session `S-hub`, as link reports a
/// request that came over the hub: accepted through the op by the user who
/// began it, so this test's uid waits for the hub to confirm the claim.
async fn pair_device_via_hub(w: &World, link: &mut Link) -> TestDevice {
    pair_device_over(w, link, Some("S-hub")).await
}

async fn pair_device_over(w: &World, link: &mut Link, hub_session: Option<&str>) -> TestDevice {
    let b = control(w, OP_WORKSPACE_PAIR_BEGIN, json!({"label": "laptop"})).await;
    assert_eq!(b["ok"], true, "{b}");
    let (pair_id, secret, _, _) = pair::parse_fragment(b["fragment"].as_str().unwrap()).unwrap();
    let d = TestDevice::generate();
    let pubkey = d.public_raw();
    let mut args = json!({
        "pair_id": pair_id,
        "device_pub": b64::enc(&pubkey),
        "label": "phone",
        "proof": b64::enc(&pair::proof(&secret, &pair_id, &pubkey)),
    });
    if let Some(s) = hub_session {
        args["hub_session"] = s.into();
    }
    let f = link.call(OP_WORKSPACE_PAIR_FINISH, args).await;
    assert_eq!(f["ok"], true, "{f}");
    assert_eq!(f["device_id"], d.device_id());
    assert_eq!(f["short_code"].as_str().unwrap().len(), 7, "{f}");
    let c = accept_pair(w, &json!(pair_id)).await;
    assert_eq!(c["ok"], true, "{c}");
    d
}

/// 16 random bytes: no two frames of a test share a nonce.
fn nonce() -> String {
    let mut n = [0u8; 16];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut n).unwrap();
    b64::enc(&n)
}

fn frame_for(ws: &Workspace, d: &TestDevice, action: &str, args: Value) -> SignedFrame {
    let h = ws.hello();
    let now = ws.now();
    d.frame(&Frame {
        v: 1,
        machine_id: h["machine_id"].as_str().unwrap().into(),
        epoch: h["epoch"].as_str().unwrap().into(),
        device_id: d.device_id(),
        action: action.into(),
        args: args.as_object().unwrap().clone(),
        nonce: nonce(),
        issued_at: now,
        expires_at: now + 60,
    })
}

fn frame_args(sf: &SignedFrame) -> Value {
    json!({"body": sf.body, "sig": sf.sig, "via": "local"})
}

async fn send(w: &World, link: &mut Link, d: &TestDevice, action: &str, args: Value) -> Value {
    let sf = frame_for(&w.ctx.workspace, d, action, args);
    link.call(OP_WORKSPACE_FRAME, frame_args(&sf)).await
}

/// The `workspace` records so far, oldest first.
fn records(w: &World) -> Vec<Value> {
    fn walk(p: &Path, out: &mut Vec<Value>) {
        let mut entries: Vec<_> = std::fs::read_dir(p).unwrap().flatten().collect();
        entries.sort_by_key(|e| e.path());
        for e in entries {
            let p = e.path();
            if p.is_dir() {
                walk(&p, out);
            } else if let Ok(t) = std::fs::read_to_string(&p) {
                for line in t.lines() {
                    if let Ok(v) = serde_json::from_str::<Value>(line) {
                        if v["kind"] == "workspace" {
                            out.push(v);
                        }
                    }
                }
            }
        }
    }
    let mut out = Vec::new();
    walk(&w.audit, &mut out);
    out
}

/// The record's `extra` fields may sit at the top level or under `extra`.
fn field<'a>(r: &'a Value, k: &str) -> &'a Value {
    match &r[k] {
        Value::Null => &r["extra"][k],
        v => v,
    }
}

async fn paired() -> (World, Link, TestDevice) {
    let w = world().await;
    let mut link = Link::open(&w).await;
    let d = pair_device(&w, &mut link).await;
    (w, link, d)
}

/// The claim ids the hub gives in these tests.
const CLAIM: &str = "0123456789abcdef0123456789abcdef";
const CLAIM2: &str = "fedcba9876543210fedcba9876543210";

/// The claims the outbox hands this link.
async fn outbox_claims(link: &mut Link) -> Vec<Value> {
    let a = link
        .call(
            OP_WORKSPACE_HUB_OUTBOX,
            json!({"nonce": b64::enc(&[2u8; 32])}),
        )
        .await;
    assert_eq!(a["ok"], true, "{a}");
    a["claims"].as_array().unwrap().clone()
}

/// The args that report the hub's answer to the outbox's claim `c`: its
/// claim id, or null for a refusal.
fn claim_args(c: &Value, claim: Option<&str>) -> Value {
    json!({"pair_session": c["pair_session"], "pair_id": c["pair_id"],
           "device_id": c["device_id"], "claim": claim})
}

/// [`claim_args`] over the link. The answer says nothing.
async fn answer_claim(link: &mut Link, c: &Value, claim: Option<&str>) {
    let a = link
        .call(OP_WORKSPACE_HUB_CLAIM, claim_args(c, claim))
        .await;
    assert!(exact_keys(&a, &["id", "ok"]), "{a}");
    assert_eq!(a["ok"], true, "{a}");
}

/// How many `workspace` records of `action` there are.
fn count_records(w: &World, action: &str) -> usize {
    let r = records(w);
    r.iter().filter(|r| field(r, "action") == action).count()
}

/// [`paired`] over the hub, which confirmed the claim: this test's uid is
/// the activity owner.
async fn paired_via_hub() -> (World, Link, TestDevice) {
    let w = world().await;
    let mut link = Link::open(&w).await;
    let d = pair_device_via_hub(&w, &mut link).await;
    assert_eq!(w.ctx.workspace.activity_owner(), None);
    let claims = outbox_claims(&mut link).await;
    assert_eq!(claims.len(), 1, "{claims:?}");
    answer_claim(&mut link, &claims[0], Some(CLAIM)).await;
    let o = w.ctx.workspace.activity_owner().expect("an activity owner");
    assert_eq!((o.user.as_str(), o.uid), (ME, me()));
    (w, link, d)
}

/// [`paired`] for a user whose local key is enrolled first, so more
/// devices can be paired (each needs its touch once one is paired).
async fn paired_with_key() -> (World, Link, TestDevice) {
    let w = world().await;
    enrol_local_key(&w);
    let mut link = Link::open(&w).await;
    let d = pair_device(&w, &mut link).await;
    (w, link, d)
}

#[tokio::test]
async fn overview_over_link_sock() {
    let (w, mut link, d) = paired().await;
    // The ipc crate's own client reaches link.sock as Task 6 will.
    let run = w.run.clone();
    let hello = tokio::task::spawn_blocking(move || {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut c =
            saiife_ipc::client::Client::connect_named(&run, LINK_SOCKET_NAME, me(), deadline)
                .unwrap();
        c.call(OP_WORKSPACE_HELLO, Map::new(), deadline).unwrap()
    })
    .await
    .unwrap();
    assert_eq!(hello["machine_id"], w.ctx.workspace.machine_id());
    assert_eq!(hello["frame_version"], 1);
    let a = send(&w, &mut link, &d, "box.overview", json!({})).await;
    assert_eq!(a["ok"], true, "{a}");
    assert_eq!(
        a["result"],
        serde_json::to_value(w.boxes.overview()).unwrap()
    );
    assert_eq!(a["result"]["boxes"].as_array().unwrap().len(), 4);
}

/// Every `OP_*` value in crates/ipc/src/msg.rs, as wire's
/// `every_ipc_op_is_classified` scans them.
fn all_ops() -> Vec<String> {
    let src = include_str!("../../ipc/src/msg.rs");
    let mut found = Vec::new();
    for line in src.lines() {
        let line = line.trim_start();
        if !line.starts_with("pub const OP_") {
            continue;
        }
        let Some(i) = line.find(": &str = \"") else {
            continue;
        };
        let rest = &line[i + ": &str = \"".len()..];
        let Some(j) = rest.find('"') else { continue };
        found.push(rest[..j].to_string());
    }
    found
}

#[tokio::test]
async fn link_socket_refuses_every_other_op() {
    let (w, mut link, d) = paired().await;
    let ops = all_ops();
    assert!(ops.len() >= 40, "found {}", ops.len());
    for op in LINK_OPS {
        assert!(ops.iter().any(|o| o == op), "{op} not scanned");
    }
    let before = records(&w).len();
    let mut refused = 0;
    for op in ops.iter().filter(|o| !LINK_OPS.contains(&o.as_str())) {
        // Args a handler would act on, were one reached.
        let a = link
            .call(
                op,
                json!({"on": true, "pair_id": "x", "accept": true,
                       "device_id": d.device_id(), "label": "x"}),
            )
            .await;
        assert_eq!(a["error"], "unknown_op", "{op}: {a}");
        refused += 1;
    }
    assert!(refused >= 35, "{refused}");
    // Names that are no op at all, too.
    for op in ["lockdown.off", "", "workspace.frame ", "WORKSPACE.FRAME"] {
        let a = link.call(op, json!({})).await;
        assert_eq!(a["error"], "unknown_op", "{op:?}: {a}");
    }
    // No handler ran: nothing recorded, lockdown off, the device still active.
    assert_eq!(records(&w).len(), before);
    assert!(w.ctx.lockdown.get().is_none());
    assert_eq!(
        w.ctx.workspace.device(&d.device_id()).unwrap().state,
        saiife_wire::device::DeviceState::Active
    );
    // The connection is still in step.
    let a = send(&w, &mut link, &d, "box.list", json!({})).await;
    assert_eq!(a["ok"], true, "{a}");
}

#[tokio::test]
async fn frame_from_other_uid_is_refused() {
    let (w, mut link, d) = paired().await;
    // The owner `me` is now another uid than this process.
    w.users.set(ME, me().wrapping_add(1));
    let a = send(&w, &mut link, &d, "box.stop", json!({"id": "b-run"})).await;
    assert_eq!(a["error"], "forbidden", "{a}");
    assert_eq!(a["rule"], "wrong_owner", "{a}");
    assert!(w.boxes.calls().is_empty());
    let r = records(&w);
    let last = r.last().unwrap();
    assert_eq!(last["decision"], "deny", "{last}");
    assert_eq!(last["rule"], "wrong_owner", "{last}");
}

#[tokio::test]
async fn stop_is_recorded_with_device() {
    let (w, mut link, d) = paired().await;
    let before = records(&w).len();
    let a = send(&w, &mut link, &d, "box.stop", json!({"id": "b-run"})).await;
    assert_eq!(a["ok"], true, "{a}");
    assert_eq!(a["result"], json!({}));
    assert_eq!(
        w.boxes.calls(),
        vec![FakeCall::Stop(BoxId::parse("b-run").unwrap())]
    );
    let r = records(&w);
    assert_eq!(r.len(), before + 1);
    let rec = r.last().unwrap();
    assert_eq!(rec["decision"], "allow", "{rec}");
    assert_eq!(field(rec, "action"), "box.stop", "{rec}");
    assert_eq!(field(rec, "device"), d.device_id().as_str(), "{rec}");
    assert_eq!(field(rec, "label"), "phone", "{rec}");
    assert_eq!(field(rec, "via"), "local", "{rec}");
    assert_eq!(field(rec, "level"), "signed", "{rec}");
    assert_eq!(field(rec, "box"), "b-run", "{rec}");
    assert_eq!(rec["uid"], me(), "{rec}");
}

#[tokio::test]
async fn reads_are_not_recorded() {
    let (w, mut link, d) = paired().await;
    let before = records(&w).len();
    for (action, args) in [
        ("box.overview", json!({})),
        ("box.list", json!({})),
        ("box.templates", json!({})),
        ("box.diff", json!({"id": "b-done"})),
        ("box.term.read", json!({"id": "b-run", "after": 1})),
        ("box.term.read", json!({"id": "b-run"})),
        ("box.inbox", json!({})),
        ("workspace.whoami", json!({})),
        // A source error on a read is an answer, not a refusal.
        ("box.diff", json!({"id": "b-nope"})),
    ] {
        let a = send(&w, &mut link, &d, action, args).await;
        if action == "box.diff" && a["ok"] == false {
            assert_eq!(a["rule"], "not_found", "{a}");
            continue;
        }
        assert_eq!(a["ok"], true, "{action}: {a}");
    }
    assert_eq!(records(&w).len(), before);
    let who = send(&w, &mut link, &d, "workspace.whoami", json!({})).await;
    assert_eq!(
        who["result"],
        json!({"device_id": d.device_id(), "label": "phone", "owner_user": ME, "passkeys": [], "touch_key": null,
            "touch_instance": hex16(&w.ctx.touch.instance_id())})
    );
    let inbox = send(&w, &mut link, &d, "box.inbox", json!({})).await;
    let items = inbox["result"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{inbox}");
    assert_eq!(items[0]["class"], "land");
    let t = send(
        &w,
        &mut link,
        &d,
        "box.term.read",
        json!({"id": "b-run", "after": 1}),
    )
    .await;
    assert_eq!(t["result"]["next"], 3, "{t}");
}

#[tokio::test]
async fn unsigned_junk_is_not_recorded() {
    let (w, mut link, d) = paired().await;
    let before = records(&w).len();
    let stranger = TestDevice::generate();
    let mut rules = std::collections::BTreeSet::new();
    for i in 0..100u32 {
        let mut sf = frame_for(&w.ctx.workspace, &d, "box.stop", json!({"id": "b-run"}));
        match i % 5 {
            0 => sf.sig = b64::enc(&[7u8; 64]),
            1 => sf.sig = "not b64!".into(),
            2 => sf.sig = d.sign_body("another body"),
            // Signed by another key in d's name.
            3 => sf.sig = TestDevice::generate().sign_body(&sf.body),
            // A device this machine never paired, signing for itself.
            _ => {
                sf = frame_for(
                    &w.ctx.workspace,
                    &stranger,
                    "box.stop",
                    json!({"id": "b-run"}),
                )
            }
        }
        let a = link.call(OP_WORKSPACE_FRAME, frame_args(&sf)).await;
        assert_eq!(a["ok"], false, "{a}");
        rules.insert(a["rule"].as_str().unwrap().to_string());
        assert!(
            ["bad_signature", "bad_frame", "unknown_device"].contains(&a["rule"].as_str().unwrap()),
            "{a}"
        );
    }
    assert_eq!(rules.len(), 3, "{rules:?}");
    assert_eq!(records(&w).len(), before);
    assert!(w.boxes.calls().is_empty());
    let s = control(&w, OP_STATUS, json!({})).await;
    assert_eq!(s["workspace"]["refused_unsigned"], 100, "{s}");
}

#[tokio::test]
async fn touch_action_is_refused_touch_required() {
    let (w, mut link, d) = paired().await;
    for action in ["box.land", "approval.approve", "box.steer"] {
        let a = send(&w, &mut link, &d, action, json!({"id": "b-done"})).await;
        assert_eq!(a["error"], "forbidden", "{action}: {a}");
        assert_eq!(a["rule"], "touch_required", "{action}: {a}");
    }
    assert!(w.boxes.calls().is_empty());
    let r = records(&w);
    let last = r.last().unwrap();
    assert_eq!(last["decision"], "deny", "{last}");
    assert_eq!(last["rule"], "touch_required");
    assert_eq!(field(last, "level"), "touch");
    // box.push and box.pr are unavailable by design (plan 39).
    for action in ["box.push", "box.pr"] {
        let a = send(&w, &mut link, &d, action, json!({"id": "b-done"})).await;
        assert_eq!(a["error"], "unavailable", "{action}: {a}");
        assert_eq!(a["rule"], "unavailable", "{action}: {a}");
    }
}

#[tokio::test]
async fn touch_action_with_a_junk_touch_proof_is_refused() {
    let (w, mut link, d) = paired().await;
    let sf = frame_for(&w.ctx.workspace, &d, "box.land", json!({"id": "b-done"}));
    let mut args = frame_args(&sf);
    args["touch"] = json!({
        "request_id": "1",
        "credential_id": b64::enc(&[1u8; 16]),
        "authenticator_data": b64::enc(&[2u8; 37]),
        "client_data_json": b64::enc(br#"{"type":"webauthn.get"}"#),
        "signature": b64::enc(&[3u8; 70]),
    });
    let a = link.call(OP_WORKSPACE_FRAME, args).await;
    assert_eq!(a["error"], "forbidden", "{a}");
    assert_eq!(a["rule"], "touch_failed", "{a}");
    assert!(w.boxes.calls().is_empty());
}

#[tokio::test]
async fn spawn_with_secret_template_needs_touch() {
    let (w, mut link, d) = paired().await;
    let a = send(
        &w,
        &mut link,
        &d,
        "box.spawn",
        json!({"template": "claude-gh", "repo": "erp", "task": "push it", "start": "now"}),
    )
    .await;
    assert_eq!(a["error"], "forbidden", "{a}");
    assert_eq!(a["rule"], "touch_required", "{a}");
    assert!(w.boxes.calls().is_empty());
    let r = records(&w);
    let last = r.last().unwrap();
    assert_eq!(last["decision"], "deny");
    assert_eq!(field(last, "level"), "touch", "{last}");
}

#[tokio::test]
async fn spawn_plain_template_runs() {
    let (w, mut link, d) = paired().await;
    let a = send(
        &w,
        &mut link,
        &d,
        "box.spawn",
        json!({"template": "claude", "repo": "web", "task": "write tests", "start": "queue"}),
    )
    .await;
    assert_eq!(a["ok"], true, "{a}");
    let id = a["result"]["id"].as_str().unwrap().to_string();
    match w.boxes.calls().as_slice() {
        [FakeCall::Spawn(req)] => {
            assert_eq!(req.template, "claude");
            assert_eq!(req.repo, "web");
            assert_eq!(req.task, "write tests");
            assert_eq!(req.start, Start::Queue);
        }
        other => panic!("{other:?}"),
    }
    assert!(w.boxes.list().iter().any(|b| b.id.as_str() == id));
    let r = records(&w);
    let last = r.last().unwrap();
    assert_eq!(field(last, "action"), "box.spawn");
    assert_eq!(last["decision"], "allow");
    // Bad args are refused before the source sees them.
    for args in [
        json!({"template": "claude", "repo": "web", "task": "x\u{1b}y", "start": "now"}),
        json!({"template": "claude", "repo": "web", "task": "x", "start": "later"}),
        json!({"template": "nope", "repo": "web", "task": "x", "start": "now"}),
        json!({"template": "claude", "repo": "web", "task": "x", "start": "now", "admin": true}),
    ] {
        let a = send(&w, &mut link, &d, "box.spawn", args.clone()).await;
        assert_eq!(a["error"], "bad_request", "{args}: {a}");
        assert_eq!(a["rule"], "invalid", "{args}: {a}");
    }
    assert_eq!(w.boxes.calls().len(), 1);
}

#[tokio::test]
async fn lockdown_on_from_remote() {
    let (w, mut link, d) = paired().await;
    let a = send(
        &w,
        &mut link,
        &d,
        "lockdown.on",
        json!({"reason": "lost laptop"}),
    )
    .await;
    assert_eq!(a["ok"], true, "{a}");
    assert_eq!(a["result"]["lockdown"]["scope"], "all", "{a}");
    let l = w.ctx.lockdown.get().unwrap();
    assert_eq!(l.by_uid, me());
    assert!(l.reason.contains("lost laptop"), "{}", l.reason);
    assert!(l.reason.contains(&d.device_id()), "{}", l.reason);
    let since = l.since.clone();
    let lockdowns = || {
        w.ctx
            .notifier
            .queued_events()
            .into_iter()
            .filter(|e| e.event == saiife_policy::Event::Lockdown)
            .collect::<Vec<_>>()
    };
    let n = lockdowns();
    assert_eq!(n.len(), 1, "{n:?}");
    assert!(
        n[0].summary
            .starts_with("lockdown on (all) by Workspace device phone ("),
        "{n:?}"
    );
    assert!(n[0].summary.contains(&d.device_id()), "{n:?}");
    assert!(n[0].summary.contains("lost laptop"), "{n:?}");
    assert_eq!(n[0].uid, Some(me()));
    // Already `all`: a no-op that still answers ok, and says nothing.
    let a = send(&w, &mut link, &d, "lockdown.on", json!({})).await;
    assert_eq!(a["ok"], true, "{a}");
    assert_eq!(lockdowns().len(), 1);
    let l2 = w.ctx.lockdown.get().unwrap();
    assert_eq!(l2.since, since);
    assert!(l2.reason.contains("lost laptop"));
    let r = records(&w);
    let ons: Vec<_> = r
        .iter()
        .filter(|x| field(x, "action") == "lockdown.on")
        .collect();
    assert_eq!(ons.len(), 2);
    assert!(ons.iter().all(|x| x["decision"] == "allow"));
}

#[tokio::test]
async fn lockdown_on_widens_connectors() {
    let (w, mut link, d) = paired().await;
    w.ctx
        .lockdown
        .set(Some(saiife_broker::pipeline::Lockdown {
            scope: saiife_broker::pipeline::LockScope::Connectors,
            reason: "drill".into(),
            by_uid: 0,
            since: "2026-11-11T00:00:00Z".into(),
        }))
        .unwrap();
    let a = send(&w, &mut link, &d, "lockdown.on", json!({})).await;
    assert_eq!(a["ok"], true, "{a}");
    assert_eq!(
        w.ctx.lockdown.get().unwrap().scope,
        saiife_broker::pipeline::LockScope::All
    );
}

#[tokio::test]
async fn machine_only_action_is_refused_after_signature() {
    let (w, mut link, d) = paired().await;
    let before = records(&w).len();
    w.ctx
        .lockdown
        .set(Some(saiife_broker::pipeline::Lockdown {
            scope: saiife_broker::pipeline::LockScope::All,
            reason: "on".into(),
            by_uid: 0,
            since: "2026-11-11T00:00:00Z".into(),
        }))
        .unwrap();
    for action in [
        "lockdown.off",
        "workspace.revoke",
        "policy.reload",
        "lockdown.set",
    ] {
        let a = send(&w, &mut link, &d, action, json!({"on": false})).await;
        assert_eq!(a["error"], "forbidden", "{action}: {a}");
        assert_eq!(a["rule"], "machine_only", "{action}: {a}");
    }
    assert!(w.ctx.lockdown.get().is_some(), "lockdown stays on");
    let r = records(&w);
    assert_eq!(r.len(), before + 4);
    let rec = &r[before];
    assert_eq!(rec["decision"], "deny", "{rec}");
    assert_eq!(rec["rule"], "machine_only");
    assert_eq!(field(rec, "action"), "lockdown.off");
    assert_eq!(field(rec, "level"), "machine_only", "{rec}");
    assert_eq!(field(rec, "device"), d.device_id().as_str());
    // An action no table names: refused too, after the signature.
    let a = send(&w, &mut link, &d, "box.reboot", json!({})).await;
    assert_eq!(a["rule"], "unknown_action", "{a}");
    let last = records(&w).last().cloned().unwrap();
    assert_eq!(field(&last, "level"), "unknown", "{last}");
}

#[tokio::test]
async fn revoked_device_is_refused_next_frame() {
    let (w, mut link, d) = paired().await;
    let a = send(&w, &mut link, &d, "box.list", json!({})).await;
    assert_eq!(a["ok"], true, "{a}");
    let r = control(&w, OP_WORKSPACE_REVOKE, json!({"device_id": d.device_id()})).await;
    assert_eq!(r["ok"], true, "{r}");
    let a = send(&w, &mut link, &d, "box.stop", json!({"id": "b-run"})).await;
    assert_eq!(a["error"], "forbidden", "{a}");
    assert_eq!(a["rule"], "unknown_device", "{a}");
    assert!(w.boxes.calls().is_empty());
}

#[tokio::test]
async fn restart_changes_epoch() {
    let (w, link, d) = paired().await;
    let old = frame_for(&w.ctx.workspace, &d, "box.list", json!({}));
    // The daemon restarts on the same state dir: same key, same devices,
    // a new epoch.
    let w2 = world_in(Some(w.state.clone())).await;
    assert_eq!(w2.ctx.workspace.machine_id(), w.ctx.workspace.machine_id());
    assert_ne!(
        w2.ctx.workspace.hello()["epoch"],
        w.ctx.workspace.hello()["epoch"]
    );
    let mut link2 = Link::open(&w2).await;
    let a = link2.call(OP_WORKSPACE_FRAME, frame_args(&old)).await;
    assert_eq!(a["error"], "forbidden", "{a}");
    assert_eq!(a["rule"], "stale_epoch", "{a}");
    // A signed frame: the refusal is recorded.
    let last = records(&w2).last().cloned().unwrap();
    assert_eq!(last["rule"], "stale_epoch", "{last}");
    assert_eq!(field(&last, "level"), "signed", "{last}");
    // A fresh frame for the new epoch works.
    let a = send(&w2, &mut link2, &d, "box.list", json!({})).await;
    assert_eq!(a["ok"], true, "{a}");
    drop(link);
}

#[tokio::test]
async fn every_signed_action_is_handled_or_later() {
    for (name, lvl) in REMOTE {
        if *lvl == Level::Signed {
            assert!(
                HANDLED.contains(name) || LATER.contains(name),
                "{name} is Signed but has no handler and is not LATER"
            );
        }
    }
    for n in HANDLED {
        assert!(!LATER.contains(n), "{n} is handled and LATER");
        assert_eq!(saiife_wire::level_for(n), Some(Level::Signed), "{n}");
    }
    // And over the socket: no Signed action reaches the "unhandled" arm.
    let (w, mut link, d) = paired().await;
    for (name, lvl) in REMOTE {
        let a = send(&w, &mut link, &d, name, json!({})).await;
        assert_ne!(a["rule"], "unhandled", "{name}: {a}");
        assert_ne!(a["error"], "internal", "{name}: {a}");
        if *lvl == Level::Signed && LATER.contains(name) {
            assert_eq!(a["error"], "unavailable", "{name}: {a}");
        }
    }
}

#[tokio::test]
async fn hostile_diff_passes_through_as_data() {
    let (w, mut link, d) = paired().await;
    let a = send(&w, &mut link, &d, "box.diff", json!({"id": "b-done"})).await;
    assert_eq!(a["ok"], true);
    let want = w.boxes.diff(&BoxId::parse("b-done").unwrap()).unwrap();
    assert_eq!(a["result"], serde_json::to_value(&want).unwrap());
    let unified = a["result"]["unified"].as_str().unwrap();
    assert_eq!(unified.as_bytes(), want.unified.as_bytes());
    assert!(unified.contains("\u{1b}]52;c;"));
    assert!(unified.contains("<img src=x onerror=alert(1)>"));
    assert_eq!(a["result"]["truncated"], true);
}

#[tokio::test]
async fn box_diff_max_bytes_cuts_at_line_end() {
    let (w, mut link, d) = paired().await;
    let full = send(&w, &mut link, &d, "box.diff", json!({"id": "b-done"})).await;
    let full_text = full["result"]["unified"].as_str().unwrap().to_string();
    assert!(full_text.len() > 1000);
    for max in [100usize, 101, 1000] {
        let a = send(
            &w,
            &mut link,
            &d,
            "box.diff",
            json!({"id": "b-done", "max_bytes": max}),
        )
        .await;
        assert_eq!(a["ok"], true, "{a}");
        let u = a["result"]["unified"].as_str().unwrap();
        assert!(
            u.len() <= max && u.ends_with('\n'),
            "{max}: {} bytes",
            u.len()
        );
        assert!(full_text.starts_with(u));
        // Nothing more fits: the next line would pass `max`.
        let next = full_text[u.len()..].find('\n').unwrap() + 1;
        assert!(u.len() + next > max, "{max}");
        assert_eq!(a["result"]["truncated"], true);
        assert_eq!(a["result"]["diff_sha256"], full["result"]["diff_sha256"]);
    }
    // No line end fits: empty, still truncated.
    let a = send(
        &w,
        &mut link,
        &d,
        "box.diff",
        json!({"id": "b-done", "max_bytes": 10}),
    )
    .await;
    assert_eq!(a["result"]["unified"], "", "{a}");
    assert_eq!(a["result"]["truncated"], true);
    // Bigger than the diff: untouched.
    let a = send(
        &w,
        &mut link,
        &d,
        "box.diff",
        json!({"id": "b-done", "max_bytes": saiife_wire::source::MAX_DIFF_BYTES}),
    )
    .await;
    assert_eq!(a["result"]["unified"].as_str().unwrap(), full_text);
}

#[tokio::test]
async fn box_diff_max_bytes_out_of_range() {
    let (w, mut link, d) = paired().await;
    for bad in [
        json!(0),
        json!(saiife_wire::source::MAX_DIFF_BYTES + 1),
        json!(-1),
        json!(1.5),
        json!("100"),
        json!(null),
        json!(true),
    ] {
        let a = send(
            &w,
            &mut link,
            &d,
            "box.diff",
            json!({"id": "b-done", "max_bytes": bad}),
        )
        .await;
        assert_eq!(a["ok"], false, "{bad}: {a}");
        assert_eq!(a["error"], "bad_request", "{bad}: {a}");
        assert_eq!(a["rule"], "invalid", "{bad}: {a}");
    }
}

#[tokio::test]
async fn frame_envelope_is_strict() {
    let (w, mut link, d) = paired().await;
    let sf = frame_for(&w.ctx.workspace, &d, "box.list", json!({}));
    for args in [
        json!({"body": sf.body, "sig": sf.sig}),
        json!({"body": sf.body, "sig": sf.sig, "via": "carrier pigeon"}),
        json!({"body": sf.body, "sig": sf.sig, "via": "hub"}),
        json!({"body": sf.body, "sig": sf.sig, "via": "local", "channel_device": d.device_id()}),
        json!({"body": sf.body, "sig": sf.sig, "via": "local", "admin": true}),
        json!({"body": 5, "sig": sf.sig, "via": "local"}),
        json!({"body": sf.body, "sig": sf.sig, "via": "local", "touch": {"x": 1}}),
    ] {
        let a = link.call(OP_WORKSPACE_FRAME, args.clone()).await;
        assert_eq!(a["error"], "bad_request", "{args}: {a}");
    }
    let s = control(&w, OP_STATUS, json!({})).await;
    assert_eq!(s["workspace"]["refused_unsigned"], 7, "{s}");
    // The nonce was never burned: the frame still works.
    let a = link.call(OP_WORKSPACE_FRAME, frame_args(&sf)).await;
    assert_eq!(a["ok"], true, "{a}");
    // A replay of it is refused, after the signature.
    let a = link.call(OP_WORKSPACE_FRAME, frame_args(&sf)).await;
    assert_eq!(a["rule"], "replayed", "{a}");
}

#[tokio::test]
async fn hub_frame_for_another_device_is_refused() {
    let (w, mut link, d) = paired_with_key().await;
    let other = pair_device(&w, &mut link).await;
    let sf = frame_for(&w.ctx.workspace, &d, "box.stop", json!({"id": "b-run"}));
    let a = link
        .call(
            OP_WORKSPACE_FRAME,
            json!({"body": sf.body, "sig": sf.sig, "via": "hub",
                   "channel_device": other.device_id()}),
        )
        .await;
    assert_eq!(a["error"], "forbidden", "{a}");
    assert_eq!(a["rule"], "wrong_device", "{a}");
    assert!(w.boxes.calls().is_empty());
    let last = records(&w).last().cloned().unwrap();
    assert_eq!(last["decision"], "deny");
    assert_eq!(last["rule"], "wrong_device");
    assert_eq!(field(&last, "via"), "hub");
    // The right channel works.
    let sf = frame_for(&w.ctx.workspace, &d, "box.stop", json!({"id": "b-run"}));
    let a = link
        .call(
            OP_WORKSPACE_FRAME,
            json!({"body": sf.body, "sig": sf.sig, "via": "hub",
                   "channel_device": d.device_id()}),
        )
        .await;
    assert_eq!(a["ok"], true, "{a}");
}

/// A real machine handshake and its 81 signed bytes (session_id ‖ eph).
fn handshake() -> (MachineHandshake, Vec<u8>) {
    let mh = MachineHandshake::new(&ring::rand::SystemRandom::new()).unwrap();
    let mut v = mh.session_id().to_vec();
    v.extend_from_slice(&mh.eph_pub());
    (mh, v)
}

fn seal_data() -> Vec<u8> {
    handshake().1
}

fn machine_pub(w: &World) -> [u8; 65] {
    b64::dec_n::<65>(w.ctx.workspace.hello()["machine_pub"].as_str().unwrap()).unwrap()
}

/// Whether a browser expecting `expect` accepts the daemon's seal answer.
fn browser_accepts(w: &World, mh: &MachineHandshake, a: &Value, expect: &SealBinding) -> bool {
    let sig = b64::dec_n::<64>(a["sig"].as_str().unwrap()).unwrap();
    TestBrowserEnd::new(None)
        .finish(
            &mh.eph_pub(),
            &mh.session_id(),
            &sig,
            &machine_pub(w),
            expect,
        )
        .is_ok()
}

async fn sign(link: &mut Link, args: Value) -> Value {
    link.call(OP_WORKSPACE_SIGN, args).await
}

fn hub_hello_data(w: &World) -> Vec<u8> {
    let mut hh = vec![1u8; 32];
    hh.extend_from_slice(w.ctx.workspace.machine_id().as_bytes());
    hh
}

fn hub_hello_verifies(w: &World, hh: &[u8], a: &Value) -> bool {
    let sig = b64::dec_n::<64>(a["sig"].as_str().unwrap()).unwrap();
    saiife_wire::sig::verify_p256_domain(
        &machine_pub(w),
        saiife_wire::seal::HUB_HELLO_DOMAIN,
        hh,
        &sig,
    )
}

/// An admin (the personal broker's own user) gets a hub hello with no
/// device yet: the first phone pairs over the hub. A seal for a device
/// still needs that device.
#[tokio::test]
async fn admin_without_a_device_gets_a_hub_hello() {
    let w = world().await;
    let mut link = Link::open(&w).await;
    let hh = hub_hello_data(&w);
    let a = sign(
        &mut link,
        json!({"purpose": "hub_hello", "data": b64::enc(&hh)}),
    )
    .await;
    assert_eq!(a["ok"], true, "{a}");
    assert!(hub_hello_verifies(&w, &hh, &a));
    let (_, data) = handshake();
    let a = sign(
        &mut link,
        json!({"purpose": "seal", "data": b64::enc(&data), "device_id": "d-none"}),
    )
    .await;
    assert_eq!(a["rule"], "no_active_device", "{a}");
}

#[tokio::test]
async fn sign_needs_an_active_device() {
    let w = world().await;
    let mut link = Link::open(&w).await;
    let d = pair_device(&w, &mut link).await;
    let (mh, data) = handshake();
    let a = sign(
        &mut link,
        json!({"purpose": "seal", "data": b64::enc(&data), "device_id": d.device_id()}),
    )
    .await;
    assert_eq!(a["ok"], true, "{a}");
    assert!(browser_accepts(
        &w,
        &mh,
        &a,
        &SealBinding::Device(d.device_id())
    ));
    // Revoked: no Active device left for a device seal.
    control(&w, OP_WORKSPACE_REVOKE, json!({"device_id": d.device_id()})).await;
    let (_, data) = handshake();
    let a = sign(
        &mut link,
        json!({"purpose": "seal", "data": b64::enc(&data), "device_id": d.device_id()}),
    )
    .await;
    assert_eq!(a["rule"], "no_active_device", "{a}");
}

/// A locked daemon of another uid with no `[admin] groups` and no
/// approvers: this process is neither admin nor approver. It gets a hub
/// hello only while it owns an Active device.
#[tokio::test]
async fn non_approver_needs_a_device_for_a_hub_hello() {
    if me() == 0 {
        return; // root is always an admin
    }
    let tmp = scratch();
    let state = tmp.path().join("state");
    let (ws, _) = Workspace::open(dir_in(&state));
    let w = build_as(tmp, state, ws, DaemonMode::Locked, me().wrapping_add(1)).await;
    let mut link = Link::open(&w).await;
    let hh = hub_hello_data(&w);
    let hello = json!({"purpose": "hub_hello", "data": b64::enc(&hh)});
    let a = sign(&mut link, hello.clone()).await;
    assert_eq!(a["error"], "forbidden", "{a}");
    assert_eq!(a["rule"], "no_active_device", "{a}");

    // A device of this process's user (paired on the Workspace itself: the
    // control ops would refuse a non-approver).
    let ws = &w.ctx.workspace;
    let now = ws.now();
    let offer = ws.begin_pair(ME, None, now).unwrap();
    let d = TestDevice::generate();
    let pubkey = d.public_raw();
    let req = pair::PairRequest {
        pair_id: offer.pair_id.clone(),
        device_pub: b64::enc(&pubkey),
        label: "phone".into(),
        proof: b64::enc(&pair::proof(&offer.secret, &offer.pair_id, &pubkey)),
        passkey: None,
        app_key: None,
        read_key: None,
    };
    ws.finish_pair(&req, now).unwrap();
    assert!(ws
        .confirm_pair(&offer.pair_id, true, now)
        .unwrap()
        .is_some());
    let a = sign(&mut link, hello.clone()).await;
    assert_eq!(a["ok"], true, "{a}");
    assert!(hub_hello_verifies(&w, &hh, &a));
    ws.revoke(&d.device_id()).unwrap();
    let a = sign(&mut link, hello).await;
    assert_eq!(a["rule"], "no_active_device", "{a}");
}

/// `workspace.wake` (content-free hub wake-ups): how many Workspace events
/// were raised and whether `[workspace] push` is on; nothing else. Strict
/// args, never recorded.
#[tokio::test]
async fn wake_counts_events_and_reports_push() {
    let w = world().await;
    let mut link = Link::open(&w).await;
    let before = records(&w).len();
    let a = link.call(OP_WORKSPACE_WAKE, json!({})).await;
    assert_eq!(a["ok"], true, "{a}");
    let mut keys: Vec<&str> = a.as_object().unwrap().keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["id", "ok", "push", "seq"], "{a}");
    assert_eq!(
        (a["push"].clone(), a["seq"].clone()),
        (json!(false), json!(0))
    );

    // A land waiting in the inbox raises one.
    let pa = pending_land(&w);
    saiife_daemon::workspace_touch::notify_pending(&w.ctx, &pa);
    w.ctx.workspace.note_wake();
    let a = link.call(OP_WORKSPACE_WAKE, json!({})).await;
    assert_eq!(
        (a["push"].clone(), a["seq"].clone()),
        (json!(false), json!(2))
    );

    // The owner opts in.
    let cfg: saiife_policy::SystemConfig =
        toml::from_str("version = 2\n[workspace]\npush = true\n").unwrap();
    w.ctx.policy.lock().unwrap().system = Some(Arc::new(cfg));
    let a = link.call(OP_WORKSPACE_WAKE, json!({})).await;
    assert_eq!(
        (a["push"].clone(), a["seq"].clone()),
        (json!(true), json!(2))
    );

    // It takes nothing.
    let a = link.call(OP_WORKSPACE_WAKE, json!({"box": "b-done"})).await;
    assert_eq!(a["error"], "bad_request", "{a}");
    assert_eq!(records(&w).len(), before);
}

/// Only a user who may hold the hub link (an Active device, or one who may
/// pair) learns the count.
#[tokio::test]
async fn wake_needs_a_device_or_pairing_right() {
    if me() == 0 {
        return; // root is always an admin
    }
    let tmp = scratch();
    let state = tmp.path().join("state");
    let (ws, _) = Workspace::open(dir_in(&state));
    let w = build_as(tmp, state, ws, DaemonMode::Locked, me().wrapping_add(1)).await;
    let mut link = Link::open(&w).await;
    let a = link.call(OP_WORKSPACE_WAKE, json!({})).await;
    assert_eq!(a["error"], "forbidden", "{a}");
    assert_eq!(a["rule"], "no_active_device", "{a}");
}

#[tokio::test]
async fn seal_signature_is_bound_to_its_device() {
    let (w, mut link, a_dev) = paired_with_key().await;
    let b_dev = pair_device(&w, &mut link).await;
    let (mh, data) = handshake();
    let a = sign(
        &mut link,
        json!({"purpose": "seal", "data": b64::enc(&data), "device_id": a_dev.device_id()}),
    )
    .await;
    assert_eq!(a["ok"], true, "{a}");
    assert!(browser_accepts(
        &w,
        &mh,
        &a,
        &SealBinding::Device(a_dev.device_id())
    ));
    assert!(!browser_accepts(
        &w,
        &mh,
        &a,
        &SealBinding::Device(b_dev.device_id())
    ));
    assert!(!browser_accepts(
        &w,
        &mh,
        &a,
        &SealBinding::Pair(a_dev.device_id())
    ));
}

#[tokio::test]
async fn seal_needs_exactly_one_binding() {
    let (w, mut link, d) = paired().await;
    let o = w.ctx.workspace.begin_pair(ME, None, now_secs()).unwrap();
    for args in [
        json!({"purpose": "seal", "data": b64::enc(&seal_data())}),
        json!({"purpose": "seal", "data": b64::enc(&seal_data()), "device_id": null, "pair_id": null}),
        json!({"purpose": "seal", "data": b64::enc(&seal_data()),
               "device_id": d.device_id(), "pair_id": o.pair_id}),
        json!({"purpose": "seal", "data": b64::enc(&seal_data()), "device_id": 5}),
    ] {
        let a = sign(&mut link, args.clone()).await;
        assert_eq!(a["error"], "bad_request", "{args}: {a}");
    }
}

#[tokio::test]
async fn seal_refuses_revoked_and_pending_devices() {
    let (w, mut link, d) = paired_with_key().await;
    // A second device stays pending: finished, never confirmed.
    let b = control(&w, OP_WORKSPACE_PAIR_BEGIN, json!({})).await;
    let (pair_id, secret, _, _) = pair::parse_fragment(b["fragment"].as_str().unwrap()).unwrap();
    let pending = TestDevice::generate();
    let pk = pending.public_raw();
    let f = link
        .call(
            OP_WORKSPACE_PAIR_FINISH,
            json!({"pair_id": pair_id, "device_pub": b64::enc(&pk), "label": "tab",
                   "proof": b64::enc(&pair::proof(&secret, &pair_id, &pk))}),
        )
        .await;
    assert_eq!(f["ok"], true, "{f}");
    let a = sign(
        &mut link,
        json!({"purpose": "seal", "data": b64::enc(&seal_data()), "device_id": pending.device_id()}),
    )
    .await;
    assert_eq!(a["error"], "forbidden", "{a}");
    assert!(
        ["unknown_device", "device_pending"].contains(&a["rule"].as_str().unwrap()),
        "{a}"
    );
    // A revoked device, while another Active device keeps the peer's gate open.
    let other = pair_device(&w, &mut link).await;
    control(&w, OP_WORKSPACE_REVOKE, json!({"device_id": d.device_id()})).await;
    let a = sign(
        &mut link,
        json!({"purpose": "seal", "data": b64::enc(&seal_data()), "device_id": d.device_id()}),
    )
    .await;
    assert_eq!(a["error"], "forbidden", "{a}");
    assert_eq!(a["rule"], "unknown_device", "{a}");
    let a = sign(
        &mut link,
        json!({"purpose": "seal", "data": b64::enc(&seal_data()), "device_id": other.device_id()}),
    )
    .await;
    assert_eq!(a["ok"], true, "{a}");
}

#[tokio::test]
async fn seal_refuses_an_invalid_point() {
    let (_w, mut link, d) = paired().await;
    let mut data = seal_data();
    data[16] = 0x04;
    for b in &mut data[17..] {
        *b = 0x5a;
    }
    let a = sign(
        &mut link,
        json!({"purpose": "seal", "data": b64::enc(&data), "device_id": d.device_id()}),
    )
    .await;
    assert_eq!(a["error"], "bad_request", "{a}");
}

#[tokio::test]
async fn seal_for_a_pairing_offer() {
    // No device at all: an offer of the peer's own user is enough.
    let w = world().await;
    let mut link = Link::open(&w).await;
    let o = w.ctx.workspace.begin_pair(ME, None, now_secs()).unwrap();
    let (mh, data) = handshake();
    let a = sign(
        &mut link,
        json!({"purpose": "seal", "data": b64::enc(&data), "pair_id": o.pair_id}),
    )
    .await;
    assert_eq!(a["ok"], true, "{a}");
    assert!(a.get("device_pub").is_none(), "{a}");
    assert!(browser_accepts(
        &w,
        &mh,
        &a,
        &SealBinding::Pair(o.pair_id.clone())
    ));
    assert!(!browser_accepts(
        &w,
        &mh,
        &a,
        &SealBinding::Pair("p-other".into())
    ));
    // Another user's offer.
    w.users.set("bob", me().wrapping_add(7));
    let ob = w.ctx.workspace.begin_pair("bob", None, now_secs()).unwrap();
    let a = sign(
        &mut link,
        json!({"purpose": "seal", "data": b64::enc(&seal_data()), "pair_id": ob.pair_id}),
    )
    .await;
    assert_eq!(a["error"], "forbidden", "{a}");
    assert_eq!(a["rule"], "wrong_owner", "{a}");
    // No such offer.
    let a = sign(
        &mut link,
        json!({"purpose": "seal", "data": b64::enc(&seal_data()), "pair_id": "p-nope"}),
    )
    .await;
    assert_eq!(a["rule"], "pair_expired", "{a}");
}

/// Once a device's request holds the offer, no further pairing session is
/// sealed for it (review of the M1 fix): someone who knows only the
/// pair_id cannot open sessions while the owner decides and push the real
/// device's session out of the hub's bounded list of pairing sessions.
#[tokio::test]
async fn no_seal_for_an_offer_that_holds_a_request() {
    let w = world().await;
    let mut link = Link::open(&w).await;
    let ws = &w.ctx.workspace;
    let now = ws.now();
    let o = ws.begin_pair(ME, None, now).unwrap();
    let seal = json!({"purpose": "seal", "data": b64::enc(&seal_data()), "pair_id": o.pair_id});
    assert_eq!(sign(&mut link, seal.clone()).await["ok"], true);
    let d = TestDevice::generate();
    let pubkey = d.public_raw();
    let req = pair::PairRequest {
        pair_id: o.pair_id.clone(),
        device_pub: b64::enc(&pubkey),
        label: "phone".into(),
        proof: b64::enc(&pair::proof(&o.secret, &o.pair_id, &pubkey)),
        passkey: None,
        app_key: None,
        read_key: None,
    };
    ws.finish_pair(&req, now).unwrap();
    let a = sign(&mut link, seal).await;
    assert_eq!(a["error"], "forbidden", "{a}");
    assert_eq!(a["rule"], "pair_requested", "{a}");
}

/// A pending hub release goes only to the link of the admin who asked for
/// it, and `workspace.hub.released` counts only from that uid and only
/// with the id of that release (coordinator review of the M1 fix): another
/// local user can neither fetch the signed release nor fake or cancel its
/// confirmation, and a stale confirmation does not count.
#[tokio::test]
async fn hub_release_is_bound_to_the_requester_and_its_id() {
    let w = world().await;
    let mut link = Link::open(&w).await;
    let nonce = b64::enc(&[1u8; 32]);
    let ws = &w.ctx.workspace;
    // Asked for by another uid: this link gets nothing to send.
    ws.request_hub_release(ws.now(), me().wrapping_add(5));
    let a = link
        .call(OP_WORKSPACE_HUB_OUTBOX, json!({"nonce": nonce}))
        .await;
    assert_eq!(a["release"], Value::Null, "{a}");
    assert_eq!(a["release_id"], Value::Null, "{a}");
    // Asked for by this uid: the release and its id.
    let before = ws.request_hub_release(ws.now(), me());
    let a = link
        .call(OP_WORKSPACE_HUB_OUTBOX, json!({"nonce": nonce}))
        .await;
    assert!(a["release"].is_string(), "{a}");
    let id = a["release_id"].as_str().unwrap().to_string();
    // A confirmation without the id, or with another one: refused or ignored.
    let a = link.call(OP_WORKSPACE_HUB_RELEASED, json!({})).await;
    assert_eq!(a["error"], "bad_request", "{a}");
    let a = link
        .call(
            OP_WORKSPACE_HUB_RELEASED,
            json!({"release": "AAAAAAAAAAAAAAAAAAAAAA"}),
        )
        .await;
    assert_eq!(a["ok"], true, "{a}");
    assert_eq!(ws.hub_releases(), before);
    assert!(ws.hub_release_pending(ws.now()));
    let a = link
        .call(OP_WORKSPACE_HUB_RELEASED, json!({"release": id}))
        .await;
    assert_eq!(a["ok"], true, "{a}");
    assert_eq!(ws.hub_releases(), before + 1);
}

#[tokio::test]
async fn sign_refuses_arbitrary_data() {
    let (w, mut link, d) = paired().await;
    let mid = w.ctx.workspace.machine_id();
    let with_mid = |n: usize| {
        let mut v = vec![1u8; n];
        v.extend_from_slice(mid.as_bytes());
        v
    };
    let mut not_a_point = seal_data();
    not_a_point[16] = 0x02;
    let mut other_machine = vec![1u8; 32];
    other_machine.extend_from_slice(b"m-someone-else");
    for (purpose, data) in [
        ("seal", b"a frame body".to_vec()),
        ("seal", seal_data()[..80].to_vec()),
        ("seal", [seal_data(), vec![0]].concat()),
        ("seal", not_a_point),
        ("hub_hello", with_mid(15)),
        ("hub_hello", with_mid(65)),
        ("hub_hello", vec![1u8; 32]),
        ("hub_hello", other_machine),
        ("hub_hello", seal_data()),
    ] {
        let mut args = json!({"purpose": purpose, "data": b64::enc(&data)});
        if purpose == "seal" {
            args["device_id"] = d.device_id().into();
        }
        let a = sign(&mut link, args).await;
        assert_eq!(a["error"], "bad_request", "{purpose} {}: {a}", data.len());
    }
    for args in [
        json!({"purpose": "frame", "data": b64::enc(&seal_data())}),
        json!({"purpose": "seal", "data": "not b64!", "device_id": d.device_id()}),
        json!({"purpose": "seal", "data": b64::enc(&seal_data()), "device_id": d.device_id(), "extra": 1}),
        json!({"purpose": "hub_hello", "data": b64::enc(&with_mid(16)), "device_id": d.device_id()}),
        json!({"purpose": "hub_hello", "data": b64::enc(&with_mid(16)), "pair_id": "p-1"}),
    ] {
        let a = sign(&mut link, args.clone()).await;
        assert_eq!(a["error"], "bad_request", "{args}: {a}");
    }
    // The edges of the nonce length are fine.
    for n in [16, 64] {
        let a = sign(
            &mut link,
            json!({"purpose": "hub_hello", "data": b64::enc(&with_mid(n))}),
        )
        .await;
        assert_eq!(a["ok"], true, "{n}: {a}");
    }
}

#[tokio::test]
async fn sign_returns_device_pub_for_own_device() {
    let (_w, mut link, d) = paired().await;
    let a = sign(
        &mut link,
        json!({"purpose": "seal", "data": b64::enc(&seal_data()), "device_id": d.device_id()}),
    )
    .await;
    assert_eq!(a["ok"], true, "{a}");
    assert_eq!(a["device_pub"], b64::enc(&d.public_raw()));
    let a = sign(
        &mut link,
        json!({"purpose": "seal", "data": b64::enc(&seal_data()), "device_id": "d-0000000000000000"}),
    )
    .await;
    assert_eq!(a["error"], "forbidden", "{a}");
    assert_eq!(a["rule"], "unknown_device", "{a}");
}

#[tokio::test]
async fn sign_refuses_other_owners_device() {
    let (w, mut link, d) = paired_with_key().await;
    // A second device whose owner is another account.
    let other = pair_device(&w, &mut link).await;
    let path = dir_in(&w.state).join(saiife_daemon::workspace::DEVICES_FILE);
    let mut list: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    for dev in list["devices"].as_array_mut().unwrap() {
        if dev["id"] == other.device_id() {
            dev["owner_user"] = "bob".into();
        }
    }
    std::fs::write(&path, serde_json::to_vec(&list).unwrap()).unwrap();
    let w2 = world_in(Some(w.state.clone())).await;
    w2.users.set("bob", me().wrapping_add(7));
    let mut link2 = Link::open(&w2).await;
    let a = sign(
        &mut link2,
        json!({"purpose": "seal", "data": b64::enc(&seal_data()), "device_id": other.device_id()}),
    )
    .await;
    assert_eq!(a["error"], "forbidden", "{a}");
    assert_eq!(a["rule"], "wrong_owner", "{a}");
    // Our own device still signs.
    let a = sign(
        &mut link2,
        json!({"purpose": "seal", "data": b64::enc(&seal_data()), "device_id": d.device_id()}),
    )
    .await;
    assert_eq!(a["ok"], true, "{a}");
}

#[tokio::test]
async fn a_locked_workspace_refuses_hello_sign_and_pair() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = scratch();
    let state = tmp.path().join("state");
    let wdir = dir_in(&state);
    std::fs::create_dir_all(&wdir).unwrap();
    let key = wdir.join(saiife_daemon::workspace::KEY_FILE);
    std::fs::write(&key, b"not a key").unwrap();
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    let (ws, warning) = Workspace::open(wdir);
    assert!(warning.is_some() && ws.locked());
    let w = build(tmp, state, ws).await;
    let mut link = Link::open(&w).await;
    for (op, args) in [
        (OP_WORKSPACE_HELLO, json!({})),
        (
            OP_WORKSPACE_SIGN,
            json!({"purpose": "seal", "data": b64::enc(&seal_data())}),
        ),
        (
            OP_WORKSPACE_PAIR_FINISH,
            json!({"pair_id": "p", "device_pub": "x", "label": "l", "proof": "y"}),
        ),
    ] {
        let a = link.call(op, args).await;
        assert_eq!(a["error"], "unavailable", "{op}: {a}");
        assert_eq!(a["rule"], "workspace_locked", "{op}: {a}");
    }
}

// ---- workspace.touch.begin (plan 31, Task 4) ----

const ORIGIN: &str = "http://localhost:47810";

/// Pairs a device with a soft passkey made for `localhost`, as the browser
/// does: a create-side authData, a clientDataJSON for this pairing's
/// challenge, and the device key's signature over both. Returns the
/// credential id.
async fn pair_with_passkey(w: &World, link: &mut Link) -> (TestDevice, Vec<u8>) {
    let (d, auth) = pair_with_soft(w, link).await;
    let cid = auth.credential_id();
    (d, cid)
}

/// [`pair_with_passkey`], keeping the soft authenticator to sign with.
async fn pair_with_soft(
    w: &World,
    link: &mut Link,
) -> (TestDevice, saiife_touch::soft::SoftAuthenticator) {
    use saiife_touch::{EnrolRequest, Touch};
    let b = control(w, OP_WORKSPACE_PAIR_BEGIN, json!({"label": "laptop"})).await;
    assert_eq!(b["ok"], true, "{b}");
    let (pair_id, secret, _, _) = pair::parse_fragment(b["fragment"].as_str().unwrap()).unwrap();
    let d = TestDevice::generate();
    let pubkey = d.public_raw();
    let auth = saiife_touch::soft::SoftAuthenticator::new_es256();
    let ad = auth
        .enrol(&EnrolRequest {
            rp_id: "localhost".into(),
            rp_name: "saiife".into(),
            user_id: vec![1],
            user_name: "phone".into(),
            challenge: [0; 32],
            exclude: vec![],
        })
        .unwrap();
    let challenge = b64::enc(&pair::passkey_challenge(&pair_id, &pubkey));
    let cdj = format!(
        "{{\"type\":\"webauthn.create\",\"challenge\":\"{challenge}\",\"origin\":\"{ORIGIN}\",\"crossOrigin\":false}}"
    );
    let mut att = pair::PasskeyAttestation {
        credential_id: b64::enc(&auth.credential_id()),
        authenticator_data: b64::enc(&ad),
        client_data_json: b64::enc(cdj.as_bytes()),
        device_sig: String::new(),
    };
    let msg = pair::passkey_sig_msg(&pair_id, &att).unwrap();
    att.device_sig = b64::enc(&d.sign_domain(pair::PASSKEY_DOMAIN, &msg));
    let f = link
        .call(
            OP_WORKSPACE_PAIR_FINISH,
            json!({
                "pair_id": pair_id,
                "device_pub": b64::enc(&pubkey),
                "label": "phone",
                "proof": b64::enc(&pair::proof(&secret, &pair_id, &pubkey)),
                "passkey": att,
            }),
        )
        .await;
    assert_eq!(f["ok"], true, "{f}");
    let c = accept_pair(w, &json!(pair_id)).await;
    assert_eq!(c["ok"], true, "{c}");
    assert_eq!(c["passkey"], b64::enc(&auth.credential_id()), "{c}");
    (d, auth)
}

async fn paired_with_passkey() -> (World, Link, TestDevice, Vec<u8>) {
    let w = world().await;
    let mut link = Link::open(&w).await;
    let (d, cid) = pair_with_passkey(&w, &mut link).await;
    (w, link, d, cid)
}

/// The page learns from the daemon, not from its own claim, whether this
/// browser has a passkey: `whoami` lists the ids the device and the owner's
/// touch store both hold (what `begin` would allow); none without one.
#[tokio::test]
async fn whoami_lists_the_passkeys_the_daemon_holds() {
    let (w, mut link, d, cid) = paired_with_passkey().await;
    let who = send(&w, &mut link, &d, "workspace.whoami", json!({})).await;
    assert_eq!(who["result"]["passkeys"], json!([b64::enc(&cid)]), "{who}");
    // Removed from the touch store: no longer listed (fail closed).
    w.ctx.touch.remove(&cid).unwrap();
    let who = send(&w, &mut link, &d, "workspace.whoami", json!({})).await;
    assert_eq!(who["result"]["passkeys"], json!([]), "{who}");
}

fn hex16(b: &[u8; 16]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The phone learns which touch store it is talking to: `whoami` names the
/// touch instance, the one its action records carry.
#[tokio::test]
async fn whoami_names_the_touch_instance() {
    let (w, mut link, d) = paired().await;
    let who = send(&w, &mut link, &d, "workspace.whoami", json!({})).await;
    let got = who["result"]["touch_instance"]
        .as_str()
        .unwrap_or_else(|| panic!("{who}"));
    assert_eq!(got, hex16(&w.ctx.touch.instance_id()), "{who}");
    assert_eq!(got.len(), 32);
    assert!(got.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
}

/// An unreadable touch store makes its instance id a random one: not
/// named (fail closed).
#[tokio::test]
async fn whoami_leaves_out_an_unreliable_instance() {
    let (w, link, d) = paired().await;
    drop(link);
    let touch_dir = w.state.join("state").join("touch");
    std::fs::remove_dir_all(&touch_dir).unwrap();
    std::fs::write(&touch_dir, b"not a directory").unwrap();
    let w2 = world_in(Some(w.state.clone())).await;
    assert!(w2.ctx.touch.is_unreadable());
    let mut link2 = Link::open(&w2).await;
    let who = send(&w2, &mut link2, &d, "workspace.whoami", json!({})).await;
    assert_eq!(who["ok"], true, "{who}");
    assert!(who["result"].get("touch_instance").is_none(), "{who}");
    assert_eq!(who["result"]["owner_user"], ME, "{who}");
}

fn begin_args(action: &str, args: Value) -> Value {
    json!({"action": action, "args": args})
}

fn touch_request(a: &Value) -> saiife_touch::TouchRequest {
    assert_eq!(a["ok"], true, "{a}");
    serde_json::from_value(a["result"].clone()).unwrap()
}

/// The challenge entry the daemon issued for web request `rid`.
fn issued(w: &World, d: &TestDevice, rid: u64) -> saiife_daemon::touch::Issued {
    w.ctx
        .touch
        .take(
            &saiife_daemon::touch::IssueKey::Web {
                device: d.device_id(),
                request_id: rid,
            },
            me(),
        )
        .unwrap()
}

fn fields(pairs: &[(&str, &str)]) -> std::collections::BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

#[tokio::test]
async fn begin_for_steer_answers_a_touch_request() {
    let (w, mut link, d, cid) = paired_with_passkey().await;
    let a = send(
        &w,
        &mut link,
        &d,
        "workspace.touch.begin",
        begin_args("box.steer", json!({"id": "b-run"})),
    )
    .await;
    let tr = touch_request(&a);
    assert_eq!(tr.rp_id, "localhost");
    assert_eq!(tr.allow, vec![cid]);
    assert!(tr.uv);
    assert_eq!(tr.short_code, saiife_touch::short_code(&tr.challenge));
    assert_eq!(tr.summary, "box.steer box b-run");
    assert_eq!(a["result"]["request_id"], "1");
    assert_eq!(a["result"]["class"], "steer");
    assert!(a["result"]["expires_at"].as_u64().unwrap() > now_secs());
    // No box action ran.
    assert!(w.boxes.calls().is_empty());
}

/// Task 5 (b): one device holds at most 4 live touch challenges, inside
/// its owner's 8. A fifth begin from that device is refused (`busy`, the
/// uid cap's shape) with its own reason in the record; another device of
/// the same owner still begins up to the owner's 8, and the uid cap fires
/// there.
#[tokio::test]
async fn begin_caps_per_device_inside_the_owner_cap() {
    // Pairing more than one device needs the user's local key (personal mode).
    let w = world().await;
    enrol_local_key(&w);
    let mut link = Link::open(&w).await;
    let (a, _) = pair_with_passkey(&w, &mut link).await;
    let (b, _) = pair_with_passkey(&w, &mut link).await;
    let (c, _) = pair_with_passkey(&w, &mut link).await;
    let begin = |d: &TestDevice| {
        let sf = frame_for(
            &w.ctx.workspace,
            d,
            "workspace.touch.begin",
            begin_args("box.steer", json!({"id": "b-run"})),
        );
        json!({"body": sf.body, "sig": sf.sig, "via": "local"})
    };
    for _ in 0..4 {
        let r = link.call(OP_WORKSPACE_FRAME, begin(&a)).await;
        touch_request(&r);
    }
    let r = link.call(OP_WORKSPACE_FRAME, begin(&a)).await;
    assert_eq!(r["ok"], false, "{r}");
    assert_eq!(r["error"], "busy", "{r}");
    assert_eq!(r["rule"], "busy", "{r}");
    let dev_reason = "too many touches in progress on this device";
    assert_eq!(r["message"], dev_reason, "{r}");
    // Another device of the same owner: up to the owner's 8.
    for _ in 0..4 {
        let r = link.call(OP_WORKSPACE_FRAME, begin(&b)).await;
        touch_request(&r);
    }
    // A third device has room of its own, but the owner is at 8.
    let r = link.call(OP_WORKSPACE_FRAME, begin(&c)).await;
    assert_eq!(r["error"], "busy", "{r}");
    assert_eq!(r["rule"], "busy", "{r}");
    let uid_reason = "too many touches in progress";
    assert_eq!(r["message"], uid_reason, "{r}");
    // Each refusal is recorded, and the record says which cap fired.
    let denied: Vec<(Value, Value)> = records(&w)
        .into_iter()
        .filter(|r| field(r, "action") == "workspace.touch.begin" && r["decision"] == "deny")
        .map(|r| (field(&r, "device").clone(), r["reason"].clone()))
        .collect();
    assert_eq!(
        denied,
        vec![
            (json!(a.device_id()), json!(dev_reason)),
            (json!(c.device_id()), json!(uid_reason)),
        ],
    );
    // No box action ran.
    assert!(w.boxes.calls().is_empty());
}

#[tokio::test]
async fn begin_binds_daemon_fields() {
    let (w, mut link, d, _) = paired_with_passkey().await;
    for args in [
        json!({"id": "b-run", "fields": {"action": "box.stop"}}),
        json!({"id": "b-run", "msg": "hello"}),
        json!({}),
    ] {
        let a = send(
            &w,
            &mut link,
            &d,
            "workspace.touch.begin",
            begin_args("box.steer", args.clone()),
        )
        .await;
        assert_eq!(a["error"], "bad_request", "{args}: {a}");
        assert_eq!(a["rule"], "invalid", "{args}: {a}");
    }
    // A box that does not exist is refused, not bound.
    let a = send(
        &w,
        &mut link,
        &d,
        "workspace.touch.begin",
        begin_args("box.steer", json!({"id": "b-nope"})),
    )
    .await;
    assert_eq!(a["rule"], "not_found", "{a}");
    // The envelope takes only action and args.
    let a = send(
        &w,
        &mut link,
        &d,
        "workspace.touch.begin",
        json!({"action": "box.steer", "args": {"id": "b-run"}, "fields": {}}),
    )
    .await;
    assert_eq!(a["rule"], "invalid", "{a}");
    let a = send(
        &w,
        &mut link,
        &d,
        "workspace.touch.begin",
        begin_args("box.revise", json!({"id": "b-run"})),
    )
    .await;
    let tr = touch_request(&a);
    let rid: u64 = a["result"]["request_id"].as_str().unwrap().parse().unwrap();
    let i = issued(&w, &d, rid);
    assert_eq!(
        i.fields,
        fields(&[("action", "box.revise"), ("box", "b-run")])
    );
    assert_eq!(i.class, saiife_touch::TouchClass::Steer);
    let rec = saiife_touch::ActionRecord {
        instance_id: w.ctx.touch.instance_id(),
        request_id: rid,
        class: i.class,
        summary: i.summary.clone(),
        fields: i.fields.clone(),
        nonce: i.nonce,
        expires_at: i.expires_at,
    };
    assert_eq!(tr.challenge, saiife_touch::challenge(&rec));
}

#[tokio::test]
async fn begin_for_spawn_binds_the_task_hash() {
    use sha2::{Digest, Sha256};
    let (w, mut link, d, _) = paired_with_passkey().await;
    let a = send(
        &w,
        &mut link,
        &d,
        "workspace.touch.begin",
        begin_args(
            "box.spawn",
            json!({"template": "claude-gh", "repo": "erp", "task": "push it", "start": "now"}),
        ),
    )
    .await;
    let tr = touch_request(&a);
    assert_eq!(tr.summary, "spawn claude-gh on erp");
    let i = issued(&w, &d, 1);
    let digest: String = Sha256::digest(b"push it")
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(
        i.fields,
        fields(&[
            ("action", "box.spawn"),
            ("template", "claude-gh"),
            ("repo", "erp"),
            ("task_sha256", &digest),
            ("start", "now"),
        ])
    );
    assert!(w.boxes.calls().is_empty());
}

#[tokio::test]
async fn begin_for_land_is_refused() {
    let (w, mut link, d, _) = paired_with_passkey().await;
    let a = send(
        &w,
        &mut link,
        &d,
        "workspace.touch.begin",
        begin_args("box.land", json!({"id": "b-done"})),
    )
    .await;
    assert_eq!(a["error"], "bad_request", "{a}");
    assert_eq!(a["rule"], "invalid", "{a}");
    assert!(a["message"].as_str().unwrap().contains("inbox"), "{a}");
}

fn new_connector(touch_class: Option<&str>) -> saiife_daemon::approvals::NewRequest {
    saiife_daemon::approvals::NewRequest {
        uid: me(),
        sid: None,
        user: ME.into(),
        session: None,
        agent: "agent".into(),
        project: "erp".into(),
        kind: saiife_daemon::approvals::ApprovalType::Connector,
        service: Some("stripe".into()),
        operation: Some("refund".into()),
        capability: None,
        params: Default::default(),
        input: None,
        grant_key: None,
        scope: None,
        ask_rule: None,
        touch_class: touch_class.map(String::from),
        tool: None,
        host: None,
        // As the daemon stores a request whose display masking left alone.
        send: saiife_daemon::approvals::SendDisplay {
            faithful: true,
            target: Some("POST https://api.stripe.com/v1/refunds".into()),
            ..Default::default()
        },
    }
}

/// A parked command request of `me()`, as the personal broker stores one
/// once the user has a touch credential (`touch_class` `egress:external`).
fn new_command(touch_class: Option<&str>) -> saiife_daemon::approvals::NewRequest {
    saiife_daemon::approvals::NewRequest {
        uid: me(),
        sid: None,
        user: ME.into(),
        session: None,
        agent: "claude".into(),
        project: "/w".into(),
        kind: saiife_daemon::approvals::ApprovalType::Command,
        service: None,
        operation: None,
        capability: None,
        params: Default::default(),
        input: Some("git push --force origin main".into()),
        grant_key: Some("11".repeat(32)),
        scope: Some("/w".into()),
        ask_rule: None,
        touch_class: touch_class.map(String::from),
        tool: Some("Bash".into()),
        host: Some("laptop".into()),
        send: Default::default(),
    }
}

fn make_command(w: &World, touch_class: Option<&str>) -> saiife_daemon::approvals::Request {
    w.ctx
        .approvals
        .as_ref()
        .unwrap()
        .create(
            new_command(touch_class),
            |_| Ok(None),
            Duration::from_secs(600),
            std::time::SystemTime::now(),
        )
        .unwrap()
}

fn make_request(w: &World, touch_class: Option<&str>) -> saiife_daemon::approvals::Request {
    w.ctx
        .approvals
        .as_ref()
        .unwrap()
        .create(
            new_connector(touch_class),
            |_| Ok(None),
            Duration::from_secs(600),
            std::time::SystemTime::now(),
        )
        .unwrap()
}

#[tokio::test]
async fn begin_for_approval_binds_the_stored_request() {
    let (w, mut link, d, _) = paired_with_passkey().await;
    let r = make_request(&w, Some("deploy"));
    let a = send(
        &w,
        &mut link,
        &d,
        "workspace.touch.begin",
        begin_args("approval.approve", json!({"id": r.id})),
    )
    .await;
    let tr = touch_request(&a);
    assert_eq!(a["result"]["class"], "deploy", "{a}");
    let i = issued(&w, &d, 1);
    let rec = saiife_daemon::approvals::action_record(
        &r,
        saiife_touch::TouchClass::Deploy,
        w.ctx.touch.instance_id(),
        i.nonce,
        i.expires_at,
    );
    assert_eq!(tr.challenge, saiife_touch::challenge(&rec));
    assert_eq!(tr.summary, rec.summary);
    // Each refusal has its own rule.
    let decided = make_request(&w, Some("deploy"));
    w.ctx
        .approvals
        .as_ref()
        .unwrap()
        .transition(
            decided.id,
            &[saiife_daemon::approvals::State::Pending],
            saiife_daemon::approvals::State::Rejected,
            Some(me()),
            None,
            std::time::SystemTime::now(),
        )
        .unwrap();
    for (args, rule) in [
        (json!({"id": decided.id}), "invalid"),
        (json!({"id": 999}), "not_found"),
        (json!({"id": r.id, "class": "land"}), "invalid"),
        (json!({"id": r.id.to_string()}), "invalid"),
    ] {
        let a = send(
            &w,
            &mut link,
            &d,
            "workspace.touch.begin",
            begin_args("approval.approve", args.clone()),
        )
        .await;
        assert_eq!(a["ok"], false, "{args}: {a}");
        assert_eq!(a["rule"], rule, "{args}: {a}");
    }
    // The not-pending one says so.
    let a = send(
        &w,
        &mut link,
        &d,
        "workspace.touch.begin",
        begin_args("approval.approve", json!({"id": decided.id})),
    )
    .await;
    assert!(
        a["message"].as_str().unwrap().contains("not pending"),
        "{a}"
    );
}

/// A request shown cut cannot be approved from the browser: the begin is
/// refused before any touch is issued (none is spent on a doomed approval).
#[tokio::test]
async fn begin_for_a_truncated_approval_is_refused_before_the_touch() {
    let (w, mut link, d, _) = paired_with_passkey().await;
    let mut new = new_connector(Some("deploy"));
    new.send.body_truncated = true;
    let cut = w
        .ctx
        .approvals
        .as_ref()
        .unwrap()
        .create(
            new,
            |_| Ok(None),
            Duration::from_secs(600),
            std::time::SystemTime::now(),
        )
        .unwrap();
    assert!(cut.body_truncated);
    let a = send(
        &w,
        &mut link,
        &d,
        "workspace.touch.begin",
        begin_args("approval.approve", json!({"id": cut.id})),
    )
    .await;
    assert_eq!(a["ok"], false, "{a}");
    assert_eq!(a["error"], "forbidden", "{a}");
    assert_eq!(a["rule"], "truncated_not_acknowledged", "{a}");
    assert!(
        a["message"]
            .as_str()
            .unwrap()
            .contains("--accept-truncated"),
        "{a}"
    );
    // Nothing was issued: the next begin gets the first web request id.
    let r = make_request(&w, Some("deploy"));
    let a = send(
        &w,
        &mut link,
        &d,
        "workspace.touch.begin",
        begin_args("approval.approve", json!({"id": r.id})),
    )
    .await;
    assert_eq!(a["result"]["request_id"], "1", "{a}");
    issued(&w, &d, 1);
}

/// The daemon's own uid is not the device owner's: the owner is a requester
/// but no approver, so a begin for their own pending request is refused.
#[tokio::test]
async fn begin_for_approval_needs_an_approver() {
    // Paired (with a passkey) in a personal broker, then the same state
    // dir served by a locked daemon of another uid with no approvers.
    let (w0, link0, d, _) = paired_with_passkey().await;
    drop(link0);
    let state = w0.state.clone();
    let (ws, warning) = Workspace::open(dir_in(&state));
    assert!(warning.is_none(), "{warning:?}");
    let w = build_as(scratch(), state, ws, DaemonMode::Locked, me() + 1).await;
    let mut link = Link::open(&w).await;
    let r = make_request(&w, Some("deploy"));
    let a = send(
        &w,
        &mut link,
        &d,
        "workspace.touch.begin",
        begin_args("approval.approve", json!({"id": r.id})),
    )
    .await;
    assert_eq!(a["error"], "forbidden", "{a}");
    assert_eq!(a["rule"], "not_approver", "{a}");
    assert_eq!(w.ctx.touch.credentials_of(me()).len(), 1);
}

#[tokio::test]
async fn begin_for_signed_action_is_refused() {
    let (w, mut link, d, _) = paired_with_passkey().await;
    for action in [
        "box.stop",
        "box.pause",
        "box.push",
        "lockdown.on",
        "workspace.touch.begin",
        "nonsense",
    ] {
        let a = send(
            &w,
            &mut link,
            &d,
            "workspace.touch.begin",
            begin_args(action, json!({"id": "b-run"})),
        )
        .await;
        assert_eq!(a["error"], "bad_request", "{action}: {a}");
        assert_eq!(a["rule"], "invalid", "{action}: {a}");
    }
}

#[tokio::test]
async fn begin_for_plain_spawn_is_refused() {
    let (w, mut link, d, _) = paired_with_passkey().await;
    let a = send(
        &w,
        &mut link,
        &d,
        "workspace.touch.begin",
        begin_args(
            "box.spawn",
            json!({"template": "claude", "repo": "web", "task": "x", "start": "now"}),
        ),
    )
    .await;
    assert_eq!(a["error"], "bad_request", "{a}");
    assert_eq!(a["rule"], "invalid", "{a}");
    assert!(w.boxes.calls().is_empty());
}

#[tokio::test]
async fn begin_without_passkey_is_unavailable() {
    let (w, mut link, d) = paired().await;
    let a = send(
        &w,
        &mut link,
        &d,
        "workspace.touch.begin",
        begin_args("box.steer", json!({"id": "b-run"})),
    )
    .await;
    assert_eq!(a["error"], "unavailable", "{a}");
    assert_eq!(a["rule"], "touch_unavailable", "{a}");
    assert!(a["message"].as_str().unwrap().contains("pair it again"));
}

#[tokio::test]
async fn ninth_open_touch_is_busy() {
    // Pairing more than one device needs the user's local key (personal mode).
    let w = world().await;
    enrol_local_key(&w);
    let mut link = Link::open(&w).await;
    let (d, _) = pair_with_passkey(&w, &mut link).await;
    // Two browsers of the owner, 4 each (the per-device cap, Task 5 (b)).
    let (e, _) = pair_with_passkey(&w, &mut link).await;
    // Paired before the 8 are open: the pairing's own touch counts too.
    let (f, _) = pair_with_passkey(&w, &mut link).await;
    for n in 0..8 {
        let a = send(
            &w,
            &mut link,
            if n % 2 == 0 { &d } else { &e },
            "workspace.touch.begin",
            begin_args("box.steer", json!({"id": "b-run"})),
        )
        .await;
        assert_eq!(a["ok"], true, "begin {n}: {a}");
    }
    let a = send(
        &w,
        &mut link,
        &f,
        "workspace.touch.begin",
        begin_args("box.steer", json!({"id": "b-run"})),
    )
    .await;
    assert_eq!(a["error"], "busy", "{a}");
    assert_eq!(a["rule"], "busy", "{a}");
}

#[tokio::test]
async fn begin_is_recorded() {
    let (w, mut link, d, _) = paired_with_passkey().await;
    let a = send(
        &w,
        &mut link,
        &d,
        "workspace.touch.begin",
        begin_args("box.resume", json!({"id": "b-run"})),
    )
    .await;
    assert_eq!(a["ok"], true, "{a}");
    let r = records(&w);
    let last = r.last().unwrap();
    assert_eq!(field(last, "action"), "workspace.touch.begin", "{last}");
    assert_eq!(last["decision"], "allow", "{last}");
    assert_eq!(field(last, "touch_begin")["request_id"], "1", "{last}");
    assert_eq!(field(last, "touch_begin")["class"], "steer", "{last}");
    assert_eq!(field(last, "touch_begin")["action"], "box.resume", "{last}");
    assert_eq!(field(last, "touch_begin")["box"], "b-run", "{last}");
    // The audit detail is not part of the answer.
    assert!(a["result"].get("touch_begin").is_none(), "{a}");
}

// ---- verify Touch frames (plan 31, Task 5) ----

use saiife_touch::soft::SoftAuthenticator;
use saiife_touch::{challenge, Assertion};
use saiife_wire::frame::TouchProof;

/// The proof a browser would send for `asr` as touch request `rid`.
fn proof_json(rid: u64, asr: &Assertion) -> Value {
    match asr {
        Assertion::WebAuthn {
            credential_id,
            auth_data,
            signature,
            client_data_json,
            ..
        } => json!({
            "request_id": rid.to_string(),
            "credential_id": b64::enc(credential_id),
            "authenticator_data": b64::enc(auth_data),
            "client_data_json": b64::enc(client_data_json),
            "signature": b64::enc(signature),
        }),
        other => panic!("not a web assertion: {other:?}"),
    }
}

fn sign_for(soft: &SoftAuthenticator, rid: u64, ch: &[u8; 32]) -> Value {
    proof_json(rid, &soft.assert_webauthn("localhost", ORIGIN, ch))
}

/// A frame with a touch proof, sent over the link.
async fn send_touch(
    w: &World,
    link: &mut Link,
    d: &TestDevice,
    action: &str,
    args: Value,
    proof: Value,
) -> Value {
    let sf = frame_for(&w.ctx.workspace, d, action, args);
    let mut a = frame_args(&sf);
    a["touch"] = proof;
    link.call(OP_WORKSPACE_FRAME, a).await
}

/// `workspace.touch.begin` for `action`: the request id and the challenge.
async fn begin_touch(
    w: &World,
    link: &mut Link,
    d: &TestDevice,
    action: &str,
    args: Value,
) -> (u64, [u8; 32]) {
    let a = send(
        w,
        link,
        d,
        "workspace.touch.begin",
        begin_args(action, args),
    )
    .await;
    let tr = touch_request(&a);
    (
        a["result"]["request_id"].as_str().unwrap().parse().unwrap(),
        tr.challenge,
    )
}

/// The pending `land` of `b-done` in the demo fake.
fn pending_land(w: &World) -> saiife_wire::source::PendingAction {
    let p = w.boxes.pending_actions();
    assert_eq!(p.len(), 1, "{p:?}");
    p.into_iter().next().unwrap()
}

fn land_args(pa: &saiife_wire::source::PendingAction) -> Value {
    json!({"id": "b-done", "diff_sha256": pa.record.fields["diff_sha256"]})
}

fn completes(w: &World) -> usize {
    w.boxes
        .calls()
        .iter()
        .filter(|c| matches!(c, FakeCall::Complete(..)))
        .count()
}

async fn paired_soft() -> (World, Link, TestDevice, SoftAuthenticator) {
    let w = world().await;
    let mut link = Link::open(&w).await;
    let (d, soft) = pair_with_soft(&w, &mut link).await;
    (w, link, d, soft)
}

#[tokio::test]
async fn land_with_touch_completes() {
    let (w, mut link, d, soft) = paired_soft().await;
    let pa = pending_land(&w);
    let proof = sign_for(&soft, pa.request_id, &challenge(&pa.record));
    let a = send_touch(&w, &mut link, &d, "box.land", land_args(&pa), proof).await;
    assert_eq!(a["ok"], true, "{a}");
    assert_eq!(a["result"], json!({}), "{a}");
    assert_eq!(
        w.boxes.calls(),
        vec![FakeCall::Complete(
            pa.request_id,
            saiife_wire::source::Decision::Approve,
            true
        )]
    );
    assert!(w.boxes.pending_actions().is_empty());
    let r = records(&w);
    let last = r.last().unwrap();
    assert_eq!(field(last, "action"), "box.land", "{last}");
    assert_eq!(last["decision"], "allow", "{last}");
    assert_eq!(field(last, "box"), "b-done", "{last}");
    assert_eq!(field(last, "touch")["kind"], "webauthn", "{last}");
    assert_eq!(field(last, "touch")["via"], "web", "{last}");
    assert_eq!(field(last, "touch")["uv"], true, "{last}");
    assert_eq!(
        field(last, "touch")["challenge"],
        challenge(&pa.record)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
        "{last}"
    );
}

#[tokio::test]
async fn touch_for_other_box_is_mismatch() {
    let (w, mut link, d, soft) = paired_soft().await;
    let (rid, ch) = begin_touch(&w, &mut link, &d, "box.steer", json!({"id": "b-run"})).await;
    let proof = sign_for(&soft, rid, &ch);
    // Box A's touch on box B.
    let a = send_touch(
        &w,
        &mut link,
        &d,
        "box.steer",
        json!({"id": "b-q1", "msg": "hi"}),
        proof.clone(),
    )
    .await;
    assert_eq!(a["error"], "forbidden", "{a}");
    assert_eq!(a["rule"], "touch_mismatch", "{a}");
    // The entry is burned: the right frame with the same proof is refused too.
    let a = send_touch(
        &w,
        &mut link,
        &d,
        "box.steer",
        json!({"id": "b-run", "msg": "hi"}),
        proof,
    )
    .await;
    assert_eq!(a["rule"], "touch_failed", "{a}");
    assert!(a["message"].as_str().unwrap().contains("no live"), "{a}");
    assert!(w.boxes.calls().is_empty());
}

#[tokio::test]
async fn land_proof_on_revise_is_mismatch() {
    let (w, mut link, d, soft) = paired_soft().await;
    let pa = pending_land(&w);
    let rid = pa.request_id;
    let proof = sign_for(&soft, rid, &challenge(&pa.record));
    // R-P1: a live Web entry for this device under the land's request id,
    // bound to a revise: the refusal is the challenge compare.
    let fields = fields(&[("action", "box.revise"), ("box", "b-run")]);
    w.ctx
        .touch
        .issue(
            saiife_daemon::touch::IssueKey::Web {
                device: d.device_id(),
                request_id: rid,
            },
            me(),
            saiife_touch::TouchClass::Steer,
            "box.revise box b-run".into(),
            fields,
            saiife_daemon::touch::unix_now(),
        )
        .unwrap();
    let a = send_touch(
        &w,
        &mut link,
        &d,
        "box.revise",
        json!({"id": "b-run", "comment": "go"}),
        proof.clone(),
    )
    .await;
    assert_eq!(a["error"], "forbidden", "{a}");
    assert_eq!(a["rule"], "touch_mismatch", "{a}");
    // No entry (it was burned): the same proof is Expired, touch_failed.
    let a = send_touch(
        &w,
        &mut link,
        &d,
        "box.revise",
        json!({"id": "b-run", "comment": "go"}),
        proof,
    )
    .await;
    assert_eq!(a["rule"], "touch_failed", "{a}");
    // Nothing ran, and the pending land is untouched.
    assert!(w.boxes.calls().is_empty(), "{:?}", w.boxes.calls());
    assert_eq!(w.boxes.pending_actions().len(), 1);
}

#[tokio::test]
async fn assertion_reuse_is_refused() {
    let (w, mut link, d, soft) = paired_soft().await;
    // A web touch: verified once (the action is not available yet), then
    // the same frame body re-signed with a new nonce and the same proof.
    let (rid, ch) = begin_touch(&w, &mut link, &d, "box.resume", json!({"id": "b-run"})).await;
    let proof = sign_for(&soft, rid, &ch);
    let first = send_touch(
        &w,
        &mut link,
        &d,
        "box.resume",
        json!({"id": "b-run"}),
        proof.clone(),
    )
    .await;
    // Verified and run: b-run is not paused, so the box source refuses.
    assert_eq!(first["rule"], "wrong_state", "{first}");
    let again = send_touch(
        &w,
        &mut link,
        &d,
        "box.resume",
        json!({"id": "b-run"}),
        proof,
    )
    .await;
    assert_eq!(again["error"], "forbidden", "{again}");
    assert_eq!(again["rule"], "touch_failed", "{again}");
    // A land: the pending action goes with the first completion; the same
    // proof again finds none.
    let pa = pending_land(&w);
    let proof = sign_for(&soft, pa.request_id, &challenge(&pa.record));
    let a = send_touch(&w, &mut link, &d, "box.land", land_args(&pa), proof.clone()).await;
    assert_eq!(a["ok"], true, "{a}");
    let a = send_touch(&w, &mut link, &d, "box.land", land_args(&pa), proof).await;
    assert_eq!(a["rule"], "touch_failed", "{a}");
    assert!(a["message"].as_str().unwrap().contains("no pending"), "{a}");
    assert_eq!(completes(&w), 1);
}

#[tokio::test]
async fn a_replayed_counter_is_refused() {
    let (w, mut link, d, mut soft) = paired_soft().await;
    let (rid, ch) = begin_touch(&w, &mut link, &d, "box.resume", json!({"id": "b-run"})).await;
    let ok = send_touch(
        &w,
        &mut link,
        &d,
        "box.resume",
        json!({"id": "b-run"}),
        sign_for(&soft, rid, &ch),
    )
    .await;
    assert_eq!(ok["rule"], "wrong_state", "{ok}");
    // A counter that does not advance past the stored one.
    soft.counter_step = 0;
    let (rid, ch) = begin_touch(&w, &mut link, &d, "box.resume", json!({"id": "b-run"})).await;
    let a = send_touch(
        &w,
        &mut link,
        &d,
        "box.resume",
        json!({"id": "b-run"}),
        sign_for(&soft, rid, &ch),
    )
    .await;
    assert_eq!(a["rule"], "touch_failed", "{a}");
    assert!(
        a["message"].as_str().unwrap().contains("used before"),
        "{a}"
    );
}

/// A frame as the daemon would hand `verify_frame`, for direct calls.
fn verified(w: &World, d: &TestDevice, action: &str, args: Value) -> saiife_wire::verify::Verified {
    let h = w.ctx.workspace.hello();
    let now = w.ctx.workspace.now();
    saiife_wire::verify::Verified {
        frame: Frame {
            v: 1,
            machine_id: h["machine_id"].as_str().unwrap().into(),
            epoch: h["epoch"].as_str().unwrap().into(),
            device_id: d.device_id(),
            action: action.into(),
            args: args.as_object().unwrap().clone(),
            nonce: nonce(),
            issued_at: now,
            expires_at: now + 60,
        },
        device_id: d.device_id(),
        owner_user: ME.into(),
        level: Level::Touch,
    }
}

fn proof_of(v: &Value) -> TouchProof {
    serde_json::from_value(v.clone()).unwrap()
}

#[tokio::test]
async fn a_second_valid_assertion_for_a_spent_land_is_refused() {
    use saiife_daemon::workspace_touch::{verify_frame, Proven};
    let (w, _link, d, soft) = paired_soft().await;
    let pa = pending_land(&w);
    let ch = challenge(&pa.record);
    let v = verified(&w, &d, "box.land", land_args(&pa));
    let src = Arc::clone(&w.ctx.boxes);
    // Two different valid assertions (the counter advances) for one challenge:
    // the first verifies, the second finds the challenge spent.
    let p1 = proof_of(&sign_for(&soft, pa.request_id, &ch));
    let p2 = proof_of(&sign_for(&soft, pa.request_id, &ch));
    let first = verify_frame(&w.ctx, &v, me(), &src, &p1).await;
    assert!(matches!(first, Ok(Proven::Pending(..))));
    let second = verify_frame(&w.ctx, &v, me(), &src, &p2)
        .await
        .err()
        .unwrap();
    assert_eq!(second.rule, "touch_failed");
    assert!(second.message.contains("used before"), "{second:?}");
}

#[tokio::test]
async fn uv_clear_is_refused() {
    let (w, mut link, d, mut soft) = paired_soft().await;
    soft.uv = false;
    let pa = pending_land(&w);
    let proof = sign_for(&soft, pa.request_id, &challenge(&pa.record));
    let a = send_touch(&w, &mut link, &d, "box.land", land_args(&pa), proof).await;
    assert_eq!(a["error"], "forbidden", "{a}");
    assert_eq!(a["rule"], "touch_failed", "{a}");
    assert!(
        a["message"].as_str().unwrap().contains("user verification"),
        "{a}"
    );
    // The pending land can still be touched (a bad proof burns nothing).
    soft.uv = true;
    let proof = sign_for(&soft, pa.request_id, &challenge(&pa.record));
    let a = send_touch(&w, &mut link, &d, "box.land", land_args(&pa), proof).await;
    assert_eq!(a["ok"], true, "{a}");
    // A steer touch without UV is refused the same way.
    soft.uv = false;
    let (rid, ch) = begin_touch(&w, &mut link, &d, "box.steer", json!({"id": "b-run"})).await;
    let a = send_touch(
        &w,
        &mut link,
        &d,
        "box.steer",
        json!({"id": "b-run", "msg": "x"}),
        sign_for(&soft, rid, &ch),
    )
    .await;
    assert_eq!(a["rule"], "touch_failed", "{a}");
    assert!(
        a["message"].as_str().unwrap().contains("user verification"),
        "{a}"
    );
}

#[tokio::test]
async fn foreign_origin_is_refused() {
    let (w, mut link, d, soft) = paired_soft().await;
    let pa = pending_land(&w);
    let asr = soft.assert_webauthn(
        "localhost",
        "https://app.saiife.com",
        &challenge(&pa.record),
    );
    let a = send_touch(
        &w,
        &mut link,
        &d,
        "box.land",
        land_args(&pa),
        proof_json(pa.request_id, &asr),
    )
    .await;
    assert_eq!(a["error"], "forbidden", "{a}");
    assert_eq!(a["rule"], "touch_mismatch", "{a}");
    assert_eq!(completes(&w), 0);
}

#[tokio::test]
async fn listed_origin_not_enrolled_for_the_credential_is_refused() {
    let (w, mut link, d, soft) = paired_soft().await;
    // A second origin is listed, but the passkey was enrolled for ORIGIN only.
    let other = "https://other.example.com";
    let cfg: saiife_policy::SystemConfig = toml::from_str(&format!(
        "version = 2\n[workspace]\norigins = [\"{ORIGIN}\", \"{other}\"]\n"
    ))
    .unwrap();
    w.ctx.policy.lock().unwrap().system = Some(Arc::new(cfg));
    let pa = pending_land(&w);
    let asr = soft.assert_webauthn("localhost", other, &challenge(&pa.record));
    let a = send_touch(
        &w,
        &mut link,
        &d,
        "box.land",
        land_args(&pa),
        proof_json(pa.request_id, &asr),
    )
    .await;
    assert_eq!(a["error"], "forbidden", "{a}");
    assert_eq!(a["rule"], "touch_mismatch", "{a}");
    assert_eq!(completes(&w), 0);
    // The enrolled origin still works.
    let proof = sign_for(&soft, pa.request_id, &challenge(&pa.record));
    let a = send_touch(&w, &mut link, &d, "box.land", land_args(&pa), proof).await;
    assert_eq!(a["ok"], true, "{a}");
    assert_eq!(completes(&w), 1);
}

#[tokio::test]
async fn rp_id_of_other_host_is_refused() {
    let (w, mut link, d, mut soft) = paired_soft().await;
    soft.rp_override = Some("soft.rs".into());
    let pa = pending_land(&w);
    let proof = sign_for(&soft, pa.request_id, &challenge(&pa.record));
    let a = send_touch(&w, &mut link, &d, "box.land", land_args(&pa), proof).await;
    assert_eq!(a["rule"], "touch_mismatch", "{a}");
    assert_eq!(completes(&w), 0);
}

#[tokio::test]
async fn other_devices_passkey_is_refused() {
    // Pairing more than one device needs the user's local key (personal mode).
    let w = world().await;
    enrol_local_key(&w);
    let mut link = Link::open(&w).await;
    let (a_dev, _soft_a) = pair_with_soft(&w, &mut link).await;
    let (_b_dev, soft_b) = pair_with_soft(&w, &mut link).await;
    // Both belong to the same user and both credentials are in the store;
    // B's passkey on A's frame is still refused.
    let passkeys = w.ctx.touch.credentials_of(me());
    assert_eq!(passkeys.iter().filter(|c| c.kind == "webauthn").count(), 2);
    let pa = pending_land(&w);
    let proof = sign_for(&soft_b, pa.request_id, &challenge(&pa.record));
    let a = send_touch(&w, &mut link, &a_dev, "box.land", land_args(&pa), proof).await;
    assert_eq!(a["error"], "forbidden", "{a}");
    assert_eq!(a["rule"], "touch_mismatch", "{a}");
    assert_eq!(completes(&w), 0);
    // Through begin too: A's request lists only A's passkey.
    let a = send(
        &w,
        &mut link,
        &a_dev,
        "workspace.touch.begin",
        begin_args("box.steer", json!({"id": "b-run"})),
    )
    .await;
    assert_eq!(touch_request(&a).allow.len(), 1);
}

#[tokio::test]
async fn revoked_devices_credential_is_refused() {
    use saiife_daemon::workspace_touch::verify_frame;
    use std::os::unix::fs::PermissionsExt;
    if rustix::process::geteuid().as_raw() == 0 {
        return; // root writes through a read-only directory
    }
    let (w, mut link, d, soft) = paired_soft().await;
    let pa = pending_land(&w);
    let proof = proof_of(&sign_for(&soft, pa.request_id, &challenge(&pa.record)));
    // Revoke with the credential removal failing: the credential stays in
    // the touch store.
    let touch_dir = w.state.join("state").join("touch");
    std::fs::set_permissions(&touch_dir, std::fs::Permissions::from_mode(0o500)).unwrap();
    let r = control(&w, OP_WORKSPACE_REVOKE, json!({"device_id": d.device_id()})).await;
    std::fs::set_permissions(&touch_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(w.ctx.touch.credentials_of(me()).len(), 1);
    // The frame never gets that far...
    let sf = frame_for(&w.ctx.workspace, &d, "box.land", land_args(&pa));
    let mut args = frame_args(&sf);
    args["touch"] = serde_json::to_value(&proof).unwrap();
    let a = link.call(OP_WORKSPACE_FRAME, args).await;
    assert_eq!(a["ok"], false, "{a}");
    assert_eq!(completes(&w), 0);
    // ...and if it did, the gate holds on its own (R-T3b).
    let v = verified(&w, &d, "box.land", land_args(&pa));
    let src = Arc::clone(&w.ctx.boxes);
    let e = verify_frame(&w.ctx, &v, me(), &src, &proof)
        .await
        .err()
        .unwrap();
    assert_eq!(e.rule, "touch_mismatch", "{e:?}");
    assert_eq!(w.boxes.pending_actions().len(), 1);
}

#[tokio::test]
async fn expired_challenge_is_refused() {
    use std::sync::atomic::{AtomicU64, Ordering};
    let tmp = scratch();
    let state = tmp.path().join("state");
    let skew = Arc::new(AtomicU64::new(0));
    let s2 = Arc::clone(&skew);
    let (ws, warning) = Workspace::open(dir_in(&state));
    assert!(warning.is_none(), "{warning:?}");
    let ws = ws.with_clock(Arc::new(move || now_secs() + s2.load(Ordering::SeqCst)));
    let w = build(tmp, state, ws).await;
    let mut link = Link::open(&w).await;
    let (d, soft) = pair_with_soft(&w, &mut link).await;
    let (rid, ch) = begin_touch(&w, &mut link, &d, "box.steer", json!({"id": "b-run"})).await;
    let proof = sign_for(&soft, rid, &ch);
    skew.store(301, Ordering::SeqCst);
    let a = send_touch(
        &w,
        &mut link,
        &d,
        "box.steer",
        json!({"id": "b-run", "msg": "x"}),
        proof,
    )
    .await;
    assert_eq!(a["error"], "forbidden", "{a}");
    assert_eq!(a["rule"], "touch_failed", "{a}");
    assert!(a["message"].as_str().unwrap().contains("no live"), "{a}");
}

#[tokio::test]
async fn diff_hash_mismatch_is_refused() {
    let (w, mut link, d, soft) = paired_soft().await;
    let pa = pending_land(&w);
    let proof = sign_for(&soft, pa.request_id, &challenge(&pa.record));
    let other = "0".repeat(64);
    let a = send_touch(
        &w,
        &mut link,
        &d,
        "box.land",
        json!({"id": "b-done", "diff_sha256": other}),
        proof.clone(),
    )
    .await;
    assert_eq!(a["rule"], "touch_mismatch", "{a}");
    // Another box than the pending action's.
    let a = send_touch(
        &w,
        &mut link,
        &d,
        "box.land",
        json!({"id": "b-run", "diff_sha256": pa.record.fields["diff_sha256"]}),
        proof.clone(),
    )
    .await;
    assert_eq!(a["rule"], "touch_mismatch", "{a}");
    // The frame's args are exactly id and diff_sha256.
    let a = send_touch(
        &w,
        &mut link,
        &d,
        "box.land",
        json!({"id": "b-done", "diff_sha256": pa.record.fields["diff_sha256"], "x": 1}),
        proof.clone(),
    )
    .await;
    assert_eq!(a["rule"], "invalid", "{a}");
    assert_eq!(completes(&w), 0);
    // Nothing was spent: the right frame still lands.
    let a = send_touch(&w, &mut link, &d, "box.land", land_args(&pa), proof).await;
    assert_eq!(a["ok"], true, "{a}");
}

#[tokio::test]
async fn land_without_a_pending_action_is_refused() {
    let (w, mut link, d, soft) = paired_soft().await;
    let pa = pending_land(&w);
    let proof = sign_for(&soft, pa.request_id + 100, &challenge(&pa.record));
    let a = send_touch(&w, &mut link, &d, "box.land", land_args(&pa), proof).await;
    assert_eq!(a["rule"], "touch_failed", "{a}");
    assert!(
        a["message"]
            .as_str()
            .unwrap()
            .contains("expired or was decided"),
        "{a}"
    );
}

#[tokio::test]
async fn a_bad_proof_envelope_is_refused() {
    let (w, mut link, d, soft) = paired_soft().await;
    let pa = pending_land(&w);
    let good = sign_for(&soft, pa.request_id, &challenge(&pa.record));
    for rid in ["", "x1", "+1", "-1", "1.0", "99999999999999999999999"] {
        let mut p = good.clone();
        p["request_id"] = json!(rid);
        let a = send_touch(&w, &mut link, &d, "box.land", land_args(&pa), p).await;
        assert_eq!(a["error"], "bad_request", "{rid}: {a}");
        assert_eq!(a["rule"], "invalid", "{rid}: {a}");
    }
    // The origin comes from the signed client data; junk there is Malformed.
    let mut p = good.clone();
    p["client_data_json"] = json!(b64::enc(b"{}"));
    let a = send_touch(&w, &mut link, &d, "box.land", land_args(&pa), p).await;
    assert_eq!(a["rule"], "touch_failed", "{a}");
    // A touch on a Signed action is ignored, not acted on as a land.
    assert_eq!(completes(&w), 0);
}

#[tokio::test]
async fn approval_proof_verifies_for_its_request_only() {
    use saiife_daemon::workspace_touch::{verify_frame, Proven};
    let (w, mut link, d, soft) = paired_soft().await;
    let r1 = make_request(&w, Some("deploy"));
    let r2 = make_request(&w, Some("deploy"));
    let src = Arc::clone(&w.ctx.boxes);
    // A touch begun for r1, shown for r2: its challenge is not r2's.
    let (rid, ch) = begin_touch(&w, &mut link, &d, "approval.approve", json!({"id": r1.id})).await;
    let p = proof_of(&sign_for(&soft, rid, &ch));
    let v2 = verified(&w, &d, "approval.approve", json!({"id": r2.id}));
    let e = verify_frame(&w.ctx, &v2, me(), &src, &p)
        .await
        .err()
        .unwrap();
    assert_eq!(e.rule, "touch_mismatch", "{e:?}");
    // Burned: the right frame with a fresh signature has no live entry.
    let p = proof_of(&sign_for(&soft, rid, &ch));
    let v1 = verified(&w, &d, "approval.approve", json!({"id": r1.id}));
    let e = verify_frame(&w.ctx, &v1, me(), &src, &p)
        .await
        .err()
        .unwrap();
    assert_eq!(e.rule, "touch_failed", "{e:?}");
    // A fresh begin and the right frame verifies.
    let (rid, ch) = begin_touch(&w, &mut link, &d, "approval.approve", json!({"id": r1.id})).await;
    let p = proof_of(&sign_for(&soft, rid, &ch));
    match verify_frame(&w.ctx, &v1, me(), &src, &p).await {
        Ok(Proven::Approval(ev, id)) => {
            assert_eq!(id, r1.id);
            assert_eq!(ev.via, "web");
        }
        other => panic!("not an approval proof: {:?}", other.err()),
    }
    // A steer touch cannot approve a request.
    let (rid, ch) = begin_touch(&w, &mut link, &d, "box.steer", json!({"id": "b-run"})).await;
    let p = proof_of(&sign_for(&soft, rid, &ch));
    let e = verify_frame(&w.ctx, &v1, me(), &src, &p)
        .await
        .err()
        .unwrap();
    assert_eq!(e.rule, "touch_mismatch", "{e:?}");
    // Over the link the approval is verified and decided; the evidence
    // is recorded.
    let cfg: saiife_policy::SystemConfig = toml::from_str("version = 2\n").unwrap();
    w.ctx.policy.lock().unwrap().system = Some(Arc::new(cfg));
    let (rid, ch) = begin_touch(&w, &mut link, &d, "approval.approve", json!({"id": r1.id})).await;
    let a = send_touch(
        &w,
        &mut link,
        &d,
        "approval.approve",
        json!({"id": r1.id}),
        sign_for(&soft, rid, &ch),
    )
    .await;
    assert_eq!(a["result"]["state"], "approved", "{a}");
    let rs = records(&w);
    assert_eq!(field(rs.last().unwrap(), "touch")["kind"], "webauthn");
}

#[tokio::test]
async fn refusal_records_the_rule() {
    let (w, mut link, d, mut soft) = paired_soft().await;
    soft.uv = false;
    let pa = pending_land(&w);
    let proof = sign_for(&soft, pa.request_id, &challenge(&pa.record));
    let sig = proof["signature"].as_str().unwrap().to_string();
    let a = send_touch(&w, &mut link, &d, "box.land", land_args(&pa), proof).await;
    assert_eq!(a["rule"], "touch_failed", "{a}");
    let r = records(&w);
    let last = r.last().unwrap();
    assert_eq!(field(last, "action"), "box.land", "{last}");
    assert_eq!(last["decision"], "deny", "{last}");
    assert_eq!(last["rule"], "touch_failed", "{last}");
    assert_eq!(field(last, "level"), "touch", "{last}");
    // The proof's bytes are not in the record.
    assert!(field(last, "touch").is_null(), "{last}");
    assert!(!last.to_string().contains(&sig), "{last}");
    // A malformed proof records its rule too, with no assertion bytes.
    let mut p = sign_for(&soft, pa.request_id, &challenge(&pa.record));
    p["client_data_json"] = json!(b64::enc(b"nope"));
    let junk = p["authenticator_data"].as_str().unwrap().to_string();
    let a = send_touch(&w, &mut link, &d, "box.land", land_args(&pa), p).await;
    assert_eq!(a["rule"], "touch_failed", "{a}");
    let r = records(&w);
    let last = r.last().unwrap();
    assert_eq!(last["rule"], "touch_failed", "{last}");
    assert!(field(last, "touch").is_null(), "{last}");
    assert!(!last.to_string().contains(&junk), "{last}");
}

// ---------------------------------------------------------------- Task 6

/// A touch for `action` on `args`, then the frame carrying it.
async fn touched_frame(
    w: &World,
    link: &mut Link,
    d: &TestDevice,
    soft: &SoftAuthenticator,
    action: &str,
    args: Value,
) -> Value {
    let bound = match action {
        "box.steer" | "box.revise" | "box.resume" | "approval.approve" => json!({"id": args["id"]}),
        _ => args.clone(),
    };
    let (rid, ch) = begin_touch(w, link, d, action, bound).await;
    send_touch(w, link, d, action, args, sign_for(soft, rid, &ch)).await
}

/// A world whose Workspace clock can be moved forward.
async fn skewed() -> (
    World,
    Link,
    TestDevice,
    SoftAuthenticator,
    Arc<std::sync::atomic::AtomicU64>,
) {
    skewed_in(false).await
}

/// [`skewed`]; `key`: the local key is enrolled first, so more devices
/// can be paired.
async fn skewed_in(
    key: bool,
) -> (
    World,
    Link,
    TestDevice,
    SoftAuthenticator,
    Arc<std::sync::atomic::AtomicU64>,
) {
    use std::sync::atomic::{AtomicU64, Ordering};
    let tmp = scratch();
    let state = tmp.path().join("state");
    let skew = Arc::new(AtomicU64::new(0));
    let s2 = Arc::clone(&skew);
    let (ws, warning) = Workspace::open(dir_in(&state));
    assert!(warning.is_none(), "{warning:?}");
    let ws = ws.with_clock(Arc::new(move || now_secs() + s2.load(Ordering::SeqCst)));
    let w = build(tmp, state, ws).await;
    if key {
        enrol_local_key(&w);
    }
    let mut link = Link::open(&w).await;
    let (d, soft) = pair_with_soft(&w, &mut link).await;
    (w, link, d, soft, skew)
}

#[tokio::test]
async fn steer_window_is_per_box_and_expires() {
    use std::sync::atomic::Ordering;
    let (w, mut link, d, soft, skew) = skewed().await;
    // No touch, no window.
    let a = send(
        &w,
        &mut link,
        &d,
        "box.steer",
        json!({"id": "b-run", "msg": "hi"}),
    )
    .await;
    assert_eq!(a["rule"], "touch_required", "{a}");
    // A touch on b-run runs and opens b-run's window.
    let a = touched_frame(
        &w,
        &mut link,
        &d,
        &soft,
        "box.steer",
        json!({"id": "b-run", "msg": "first"}),
    )
    .await;
    assert_eq!(a["ok"], true, "{a}");
    // A plain frame on b-run runs; on another box it needs a touch.
    let a = send(
        &w,
        &mut link,
        &d,
        "box.steer",
        json!({"id": "b-run", "msg": "second"}),
    )
    .await;
    assert_eq!(a["ok"], true, "{a}");
    let a = send(
        &w,
        &mut link,
        &d,
        "box.steer",
        json!({"id": "b-q1", "msg": "third"}),
    )
    .await;
    assert_eq!(a["rule"], "touch_required", "{a}");
    let steers: Vec<_> = w
        .boxes
        .calls()
        .into_iter()
        .filter(|c| matches!(c, FakeCall::Steer(..)))
        .collect();
    assert_eq!(steers.len(), 2, "{steers:?}");
    // Inside the window still; past 600 s it is closed.
    skew.store(500, Ordering::SeqCst);
    let a = send(
        &w,
        &mut link,
        &d,
        "box.steer",
        json!({"id": "b-run", "msg": "late"}),
    )
    .await;
    assert_eq!(a["ok"], true, "{a}");
    skew.store(601, Ordering::SeqCst);
    let a = send(
        &w,
        &mut link,
        &d,
        "box.steer",
        json!({"id": "b-run", "msg": "later"}),
    )
    .await;
    assert_eq!(a["rule"], "touch_required", "{a}");
}

#[tokio::test]
async fn revoke_closes_windows() {
    let (w, mut link, d, soft) = paired_soft().await;
    let a = touched_frame(
        &w,
        &mut link,
        &d,
        &soft,
        "box.steer",
        json!({"id": "b-run", "msg": "x"}),
    )
    .await;
    assert_eq!(a["ok"], true, "{a}");
    let id = BoxId::parse("b-run").unwrap();
    let now = w.ctx.workspace.now();
    assert!(w.ctx.web_touch.window_open(&d.device_id(), &id, now));
    let r = control(&w, OP_WORKSPACE_REVOKE, json!({"device_id": d.device_id()})).await;
    assert_eq!(r["ok"], true, "{r}");
    assert!(!w.ctx.web_touch.window_open(&d.device_id(), &id, now));
}

#[tokio::test]
async fn window_frames_are_marked() {
    let (w, mut link, d, soft) = paired_soft().await;
    let a = touched_frame(
        &w,
        &mut link,
        &d,
        &soft,
        "box.steer",
        json!({"id": "b-run", "msg": "one"}),
    )
    .await;
    assert_eq!(a["ok"], true, "{a}");
    let r = records(&w);
    let last = r.last().unwrap();
    assert_eq!(field(last, "action"), "box.steer", "{last}");
    assert_eq!(field(last, "touch")["via"], "web", "{last}");
    assert!(field(last, "window").is_null(), "{last}");
    let a = send(
        &w,
        &mut link,
        &d,
        "box.steer",
        json!({"id": "b-run", "msg": "two"}),
    )
    .await;
    assert_eq!(a["ok"], true, "{a}");
    let r = records(&w);
    let last = r.last().unwrap();
    assert_eq!(field(last, "action"), "box.steer", "{last}");
    assert_eq!(field(last, "window"), true, "{last}");
    assert!(field(last, "touch").is_null(), "{last}");
    assert_eq!(field(last, "box"), "b-run", "{last}");
}

/// R25/N1: a revise on a box that held a prompt unsent (sent ahead of the
/// comment) says so in its frame record's reason; the answer carries
/// nothing more.
#[tokio::test]
async fn a_revise_frame_record_names_a_held_prompt_sent_first() {
    let (w, mut link, d, soft) = paired_soft().await;
    w.boxes.hold_prompt(&BoxId::parse("b-done").unwrap());
    let a = touched_frame(
        &w,
        &mut link,
        &d,
        &soft,
        "box.revise",
        json!({"id": "b-done", "comment": "again"}),
    )
    .await;
    assert_eq!(a["ok"], true, "{a}");
    assert_eq!(a["result"], json!({}), "{a}");
    let r = records(&w);
    let last = r.last().unwrap();
    assert_eq!(field(last, "action"), "box.revise", "{last}");
    assert_eq!(
        field(last, "reason"),
        saiife_wire::source::HELD_PROMPT_SENT_FIRST,
        "{last}"
    );
}

#[tokio::test]
async fn resume_and_revise_use_the_window() {
    let (w, mut link, d, soft) = paired_soft().await;
    // Pause b-run (signed), then resume it under a touch.
    let a = send(&w, &mut link, &d, "box.pause", json!({"id": "b-run"})).await;
    assert_eq!(a["ok"], true, "{a}");
    let a = send(&w, &mut link, &d, "box.resume", json!({"id": "b-run"})).await;
    assert_eq!(a["rule"], "touch_required", "{a}");
    let a = touched_frame(
        &w,
        &mut link,
        &d,
        &soft,
        "box.resume",
        json!({"id": "b-run"}),
    )
    .await;
    assert_eq!(a["ok"], true, "{a}");
    // The window of b-run covers a steer, but not b-done's revise.
    let a = send(
        &w,
        &mut link,
        &d,
        "box.revise",
        json!({"id": "b-done", "comment": "again"}),
    )
    .await;
    assert_eq!(a["rule"], "touch_required", "{a}");
    let a = touched_frame(
        &w,
        &mut link,
        &d,
        &soft,
        "box.revise",
        json!({"id": "b-done", "comment": "again"}),
    )
    .await;
    assert_eq!(a["ok"], true, "{a}");
    // b-done runs again; the touch's window now covers a steer.
    let a = send(
        &w,
        &mut link,
        &d,
        "box.steer",
        json!({"id": "b-done", "msg": "and more"}),
    )
    .await;
    assert_eq!(a["ok"], true, "{a}");
    let calls = w.boxes.calls();
    assert!(calls
        .iter()
        .any(|c| matches!(c, FakeCall::Revise(i, t) if i.as_str() == "b-done" && t == "again")));
    assert!(calls
        .iter()
        .any(|c| matches!(c, FakeCall::Resume(i) if i.as_str() == "b-run")));
    // Bad text is refused before the touch is spent.
    let (rid, ch) = begin_touch(&w, &mut link, &d, "box.revise", json!({"id": "b-run"})).await;
    let a = send_touch(
        &w,
        &mut link,
        &d,
        "box.revise",
        json!({"id": "b-run", "comment": "x\u{1b}y"}),
        sign_for(&soft, rid, &ch),
    )
    .await;
    assert_eq!(a["rule"], "invalid", "{a}");
    let a = send_touch(
        &w,
        &mut link,
        &d,
        "box.revise",
        json!({"id": "b-run", "comment": "fine"}),
        sign_for(&soft, rid, &ch),
    )
    .await;
    // The touch was kept: it verifies and runs, and b-run (Running) is no
    // box to revise.
    assert_eq!(a["rule"], "wrong_state", "{a}");
}

#[tokio::test]
async fn lockdown_refuses_steer_even_in_window() {
    let (w, mut link, d, soft) = paired_soft().await;
    let a = touched_frame(
        &w,
        &mut link,
        &d,
        &soft,
        "box.steer",
        json!({"id": "b-run", "msg": "x"}),
    )
    .await;
    assert_eq!(a["ok"], true, "{a}");
    let l = send(&w, &mut link, &d, "lockdown.on", json!({})).await;
    assert_eq!(l["ok"], true, "{l}");
    let before = w.boxes.calls().len();
    for (action, args) in [
        ("box.steer", json!({"id": "b-run", "msg": "y"})),
        ("box.resume", json!({"id": "b-run"})),
        ("box.revise", json!({"id": "b-done", "comment": "y"})),
    ] {
        let a = send(&w, &mut link, &d, action, args.clone()).await;
        assert_eq!(a["error"], "lockdown", "{action}: {a}");
        // A touch does not lift it either, and is not spent.
        let a = touched_frame(&w, &mut link, &d, &soft, action, args).await;
        assert_eq!(a["error"], "lockdown", "{action}: {a}");
    }
    assert_eq!(w.boxes.calls().len(), before);
}

#[tokio::test]
async fn spawn_secret_template_with_touch_spawns() {
    let (w, mut link, d, soft) = paired_soft().await;
    let args = json!({"template": "claude-gh", "repo": "erp", "task": "push it", "start": "now"});
    let a = touched_frame(&w, &mut link, &d, &soft, "box.spawn", args.clone()).await;
    assert_eq!(a["ok"], true, "{a}");
    let id = a["result"]["id"].as_str().unwrap().to_string();
    match w.boxes.calls().as_slice() {
        [FakeCall::Spawn(req)] => {
            assert_eq!(req.template, "claude-gh");
            assert_eq!(req.repo, "erp");
            assert_eq!(req.task, "push it");
            assert_eq!(req.start, Start::Now);
        }
        other => panic!("{other:?}"),
    }
    assert!(w.boxes.list().iter().any(|b| b.id.as_str() == id));
    let r = records(&w);
    let last = r.last().unwrap();
    assert_eq!(field(last, "action"), "box.spawn", "{last}");
    assert_eq!(last["decision"], "allow", "{last}");
    assert_eq!(field(last, "touch")["via"], "web", "{last}");
    // A touch for another task cannot spawn this one.
    let (rid, ch) = begin_touch(&w, &mut link, &d, "box.spawn", args.clone()).await;
    let mut other = args.clone();
    other["task"] = json!("push something else");
    let a = send_touch(
        &w,
        &mut link,
        &d,
        "box.spawn",
        other,
        sign_for(&soft, rid, &ch),
    )
    .await;
    assert_eq!(a["rule"], "touch_mismatch", "{a}");
    assert_eq!(w.boxes.calls().len(), 1);
}

#[tokio::test]
async fn push_and_pr_stay_unavailable() {
    let (w, mut link, d, soft) = paired_soft().await;
    for action in ["box.push", "box.pr"] {
        let a = send(&w, &mut link, &d, action, json!({"id": "b-done"})).await;
        assert_eq!(a["error"], "unavailable", "{action}: {a}");
        assert_eq!(a["rule"], "unavailable", "{action}: {a}");
        // Even with a (junk-free) touch the answer is the same.
        let a = send_touch(
            &w,
            &mut link,
            &d,
            action,
            json!({"id": "b-done"}),
            sign_for(&soft, 1, &[0; 32]),
        )
        .await;
        assert_eq!(a["rule"], "unavailable", "{action}: {a}");
    }
    assert!(w.boxes.calls().is_empty());
}

/// The `approval` records so far, oldest first.
fn approval_records(w: &World) -> Vec<Value> {
    fn walk(p: &Path, out: &mut Vec<Value>) {
        let mut entries: Vec<_> = std::fs::read_dir(p).unwrap().flatten().collect();
        entries.sort_by_key(|e| e.path());
        for e in entries {
            let p = e.path();
            if p.is_dir() {
                walk(&p, out);
            } else if let Ok(t) = std::fs::read_to_string(&p) {
                for line in t.lines() {
                    if let Ok(v) = serde_json::from_str::<Value>(line) {
                        if v["kind"] == "approval" {
                            out.push(v);
                        }
                    }
                }
            }
        }
    }
    let mut out = Vec::new();
    walk(&w.audit, &mut out);
    out
}

/// The paired device of [`paired_soft`], served by a locked daemon of
/// another uid whose policy is `policy`.
async fn paired_locked(policy: &str) -> (World, Link, TestDevice, SoftAuthenticator) {
    let (w0, link0, d, soft) = paired_soft().await;
    drop(link0);
    let state = w0.state.clone();
    // The state dir lives as long as the new world.
    let keep = w0._tmp;
    let (ws, warning) = Workspace::open(dir_in(&state));
    assert!(warning.is_none(), "{warning:?}");
    let mut w = build_as(scratch(), state, ws, DaemonMode::Locked, me() + 1).await;
    w._keep = Some(keep);
    let cfg: saiife_policy::SystemConfig = toml::from_str(policy).unwrap();
    w.ctx.policy.lock().unwrap().system = Some(Arc::new(cfg));
    let link = Link::open(&w).await;
    (w, link, d, soft)
}

fn request_of(w: &World, uid: u32, user: &str) -> saiife_daemon::approvals::Request {
    let mut n = new_connector(Some("deploy"));
    n.uid = uid;
    n.user = user.into();
    w.ctx
        .approvals
        .as_ref()
        .unwrap()
        .create(
            n,
            |_| Ok(None),
            Duration::from_secs(600),
            std::time::SystemTime::now(),
        )
        .unwrap()
}

const APPROVER_POLICY: &str =
    "version = 2\nlocked = true\n[approval]\napprovers = [\"me\"]\nsame_user = \"deny\"\n";

#[tokio::test]
async fn approval_list_is_for_approvers() {
    // A non-approver (a locked daemon with no approvers) gets nothing.
    let (w, mut link, d, _) = paired_locked("version = 2\nlocked = true\n").await;
    let r = request_of(&w, 4242, "other");
    let a = send(&w, &mut link, &d, "approval.list", json!({})).await;
    assert_eq!(a["ok"], true, "{a}");
    assert_eq!(a["result"], json!({"items": []}), "{a}");
    drop(r);
    // An approver sees the pending requests, with their touch class.
    let (w, mut link, d, _) = paired_locked(APPROVER_POLICY).await;
    let r = request_of(&w, 4242, "other");
    let decided = request_of(&w, 4242, "other");
    w.ctx
        .approvals
        .as_ref()
        .unwrap()
        .transition(
            decided.id,
            &[saiife_daemon::approvals::State::Pending],
            saiife_daemon::approvals::State::Rejected,
            Some(me()),
            None,
            std::time::SystemTime::now(),
        )
        .unwrap();
    let a = send(&w, &mut link, &d, "approval.list", json!({})).await;
    assert_eq!(a["ok"], true, "{a}");
    let items = a["result"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{a}");
    assert_eq!(items[0]["id"], r.id, "{a}");
    assert_eq!(items[0]["touch_class"], "deploy", "{a}");
    assert!(items[0].get("request_sealed").is_none(), "{a}");
    assert!(items[0].get("grant_key").is_none(), "{a}");
    // List takes no arguments.
    let a = send(&w, &mut link, &d, "approval.list", json!({"x": 1})).await;
    assert_eq!(a["rule"], "invalid", "{a}");
}

#[tokio::test]
async fn approval_approve_needs_touch_and_approver() {
    // Personal broker: its own user approves.
    let (w, mut link, d, soft) = paired_soft().await;
    let cfg: saiife_policy::SystemConfig = toml::from_str("version = 2\n").unwrap();
    w.ctx.policy.lock().unwrap().system = Some(Arc::new(cfg));
    let r = make_request(&w, Some("deploy"));
    let a = send(&w, &mut link, &d, "approval.approve", json!({"id": r.id})).await;
    assert_eq!(a["rule"], "touch_required", "{a}");
    let a = touched_frame(
        &w,
        &mut link,
        &d,
        &soft,
        "approval.approve",
        json!({"id": r.id}),
    )
    .await;
    assert_eq!(a["ok"], true, "{a}");
    assert_eq!(a["result"]["state"], "approved", "{a}");
    let rs = approval_records(&w);
    let rec = rs
        .iter()
        .rev()
        .find(|v| field(v, "action") == "approved")
        .unwrap_or_else(|| panic!("{rs:?}"));
    assert_eq!(field(rec, "id"), r.id, "{rec}");
    assert_eq!(field(rec, "touch")["via"], "web", "{rec}");
    assert_eq!(field(rec, "workspace")["device"], d.device_id(), "{rec}");
    assert_eq!(field(rec, "workspace")["label"], "phone", "{rec}");
    assert_eq!(field(rec, "by_uid"), me(), "{rec}");
    // An approved connector request is sent by a task spawned with the
    // answer, which may already have moved it on to Sent or SendFailed
    // (here: the test vault cannot seal its result). Both are reached only
    // from Approved, so any of the three proves the approval took.
    let s = w.ctx.approvals.as_ref().unwrap().get(r.id).unwrap();
    {
        use saiife_daemon::approvals::State;
        assert!(
            matches!(s.state, State::Approved | State::Sent | State::SendFailed),
            "{:?}",
            s.state
        );
    }
    // Approved once: a second decision finds it decided.
    let a = send(
        &w,
        &mut link,
        &d,
        "workspace.touch.begin",
        begin_args("approval.approve", json!({"id": r.id})),
    )
    .await;
    assert_eq!(a["rule"], "invalid", "{a}");

    // Another requester's request, an approver of a locked daemon.
    let (w, mut link, d, soft) = paired_locked(APPROVER_POLICY).await;
    let r = request_of(&w, 4242, "other");
    let a = touched_frame(
        &w,
        &mut link,
        &d,
        &soft,
        "approval.approve",
        json!({"id": r.id, "note": "ok by me"}),
    )
    .await;
    assert_eq!(a["ok"], true, "{a}");
    assert_eq!(a["result"]["state"], "approved", "{a}");
    let s = w.ctx.approvals.as_ref().unwrap().get(r.id).unwrap();
    assert_eq!(s.note.as_deref(), Some("ok by me"));

    // The device owner is no approver: forbidden, nothing decided.
    // (Their own request, so they may see it, but not decide it.)
    let (w, mut link, d, soft) = paired_locked("version = 2\nlocked = true\n").await;
    let r = request_of(&w, me(), ME);
    let a = send_touch(
        &w,
        &mut link,
        &d,
        "approval.approve",
        json!({"id": r.id}),
        sign_for(&soft, 1, &[0; 32]),
    )
    .await;
    assert_eq!(a["error"], "forbidden", "{a}");
    assert_eq!(a["rule"], "not_approver", "{a}");
    let s = w.ctx.approvals.as_ref().unwrap().get(r.id).unwrap();
    assert_eq!(s.state, saiife_daemon::approvals::State::Pending);
}

#[tokio::test]
async fn requester_cannot_approve_own_request() {
    let (w, mut link, d, soft) = paired_locked(APPROVER_POLICY).await;
    let r = request_of(&w, me(), ME);
    // Refused before any touch is issued (so none is spent), and recorded.
    let a = send(
        &w,
        &mut link,
        &d,
        "workspace.touch.begin",
        begin_args("approval.approve", json!({"id": r.id})),
    )
    .await;
    assert_eq!(a["error"], "forbidden", "{a}");
    assert_eq!(a["rule"], "same_user", "{a}");
    assert!(w
        .ctx
        .touch
        .take(
            &saiife_daemon::touch::IssueKey::Web {
                device: d.device_id(),
                request_id: 1,
            },
            me()
        )
        .is_err());
    let a = send_touch(
        &w,
        &mut link,
        &d,
        "approval.approve",
        json!({"id": r.id}),
        sign_for(&soft, 1, &[0; 32]),
    )
    .await;
    assert_eq!(a["rule"], "same_user", "{a}");
    let s = w.ctx.approvals.as_ref().unwrap().get(r.id).unwrap();
    assert_eq!(s.state, saiife_daemon::approvals::State::Pending);
    let rs = records(&w);
    assert_eq!(rs.last().unwrap()["rule"], "same_user", "{rs:?}");
    assert_eq!(rs.last().unwrap()["decision"], "deny");
    // The requester's own pending request is not listed for them either.
    let a = send(&w, &mut link, &d, "approval.list", json!({})).await;
    assert_eq!(a["result"], json!({"items": []}), "{a}");
    // [approval] same_user = "reauth": the web touch is the re-authentication.
    let (w, mut link, d, soft) = paired_locked(
        "version = 2\nlocked = true\n[approval]\napprovers = [\"me\"]\nsame_user = \"reauth\"\n",
    )
    .await;
    let r = request_of(&w, me(), ME);
    let a = touched_frame(
        &w,
        &mut link,
        &d,
        &soft,
        "approval.approve",
        json!({"id": r.id}),
    )
    .await;
    assert_eq!(a["ok"], true, "{a}");
}

#[tokio::test]
async fn approval_reject_is_signed() {
    let (w, mut link, d, _) = paired_locked(APPROVER_POLICY).await;
    let r = request_of(&w, 4242, "other");
    // No touch needed; the note is kept.
    let a = send(
        &w,
        &mut link,
        &d,
        "approval.reject",
        json!({"id": r.id, "note": "not now"}),
    )
    .await;
    assert_eq!(a["ok"], true, "{a}");
    assert_eq!(a["result"]["state"], "rejected", "{a}");
    let s = w.ctx.approvals.as_ref().unwrap().get(r.id).unwrap();
    assert_eq!(s.state, saiife_daemon::approvals::State::Rejected);
    let rs = approval_records(&w);
    let rec = rs
        .iter()
        .rev()
        .find(|v| field(v, "action") == "rejected")
        .unwrap_or_else(|| panic!("{rs:?}"));
    assert_eq!(field(rec, "workspace")["device"], d.device_id(), "{rec}");
    assert!(field(rec, "touch").is_null(), "{rec}");
    // Decided already; unknown; bad arguments.
    for (args, rule) in [
        (json!({"id": r.id}), "invalid"),
        (json!({"id": 999}), "not_found"),
        (json!({"id": "x"}), "invalid"),
        (json!({"id": r.id, "extra": 1}), "invalid"),
        (json!({"id": r.id, "note": "x\u{1b}"}), "invalid"),
    ] {
        let a = send(&w, &mut link, &d, "approval.reject", args.clone()).await;
        assert_eq!(a["ok"], false, "{args}: {a}");
        assert_eq!(a["rule"], rule, "{args}: {a}");
    }
    // A non-approver cannot reject another user's request.
    let (w, mut link, d, _) = paired_locked("version = 2\nlocked = true\n").await;
    let r = request_of(&w, 4242, "other");
    let a = send(&w, &mut link, &d, "approval.reject", json!({"id": r.id})).await;
    assert_eq!(a["error"], "bad_request", "{a}");
    assert_eq!(a["rule"], "not_found", "{a}");
    // The requester may withdraw their own request.
    let r = request_of(&w, me(), ME);
    let a = send(&w, &mut link, &d, "approval.reject", json!({"id": r.id})).await;
    assert_eq!(a["ok"], true, "{a}");
    let s = w.ctx.approvals.as_ref().unwrap().get(r.id).unwrap();
    assert_eq!(s.state, saiife_daemon::approvals::State::Rejected);
}

#[tokio::test]
async fn later_list_matches_remote() {
    assert_eq!(LATER, ["box.push", "box.pr"]);
    for (name, lvl) in REMOTE {
        if *lvl == Level::Signed {
            assert!(
                HANDLED.contains(name) || LATER.contains(name),
                "{name} is Signed and neither handled nor LATER"
            );
        }
        if LATER.contains(name) {
            assert!(!HANDLED.contains(name), "{name}");
        }
    }
    for n in ["approval.list", "approval.reject"] {
        assert!(HANDLED.contains(&n), "{n}");
    }
}

// ---- the app touch key at pairing (CLI-T1, CLI-T4, CLI-T6) ----

#[path = "common/app_key.rs"]
mod app_key;
use app_key::{app_key_for, app_key_with, app_proof, app_proof_flags};

/// A pair offer and the finish args for a fresh device, with `extra` merged in.
async fn app_pair_args(
    w: &World,
    extra: impl FnOnce(&str, &TestDevice) -> Value,
) -> (Value, Value, TestDevice) {
    let b = control(w, OP_WORKSPACE_PAIR_BEGIN, json!({"label": "laptop"})).await;
    assert_eq!(b["ok"], true, "{b}");
    let (pair_id, secret, _, _) = pair::parse_fragment(b["fragment"].as_str().unwrap()).unwrap();
    let d = TestDevice::generate();
    let pubkey = d.public_raw();
    let mut args = json!({
        "pair_id": pair_id,
        "device_pub": b64::enc(&pubkey),
        "label": "phone",
        "proof": b64::enc(&pair::proof(&secret, &pair_id, &pubkey)),
    });
    for (k, v) in extra(&pair_id, &d).as_object().unwrap() {
        args[k] = v.clone();
    }
    (b, args, d)
}

/// Pairs a device with an app key and confirms; returns what a test needs.
async fn paired_with_app_key() -> (World, Link, TestDevice, [u8; 65]) {
    let w = world().await;
    let mut link = Link::open(&w).await;
    let mut tp = [0u8; 65];
    let (b, args, d) = app_pair_args(&w, |pid, d| {
        let (k, p, _) = app_key_for(pid, d);
        tp = p;
        json!({"app_key": k})
    })
    .await;
    let f = link.call(OP_WORKSPACE_PAIR_FINISH, args).await;
    assert_eq!(f["ok"], true, "{f}");
    let c = accept_pair(&w, &b["pair_id"]).await;
    assert_eq!(c["ok"], true, "{c}");
    (w, link, d, tp)
}

async fn pair_status(w: &World, b: &Value) -> Value {
    control(
        w,
        saiife_ipc::msg::OP_WORKSPACE_PAIR_STATUS,
        json!({"pair_id": b["pair_id"]}),
    )
    .await
}

#[tokio::test]
async fn pair_with_app_key_then_confirm_stores_credential() {
    let (w, _link, d, tp) = paired_with_app_key().await;
    let cid = saiife_touch::app_credential_id(&tp);
    let devs = w.ctx.workspace.devices();
    assert_eq!(devs[0].touch_credentials, vec![b64::enc(&cid)]);
    // The id is the first 16 bytes of SHA-256 of the key.
    use sha2::{Digest, Sha256};
    assert_eq!(cid, Sha256::digest(tp)[..16].to_vec());
    let creds = w.ctx.touch.credentials_of(me());
    assert_eq!(creds.len(), 1);
    assert_eq!(creds[0].id, cid);
    assert_eq!(creds[0].rp_id, "app.saiife.local");
    assert_eq!(
        creds[0].origins,
        vec![format!("saiife-app:{}", d.device_id())]
    );
    assert_eq!(creds[0].kind, "webauthn");
    let recs = records(&w);
    let r = recs
        .iter()
        .find(|r| field(r, "action") == "pair_request")
        .unwrap();
    assert_eq!(field(r, "app_key"), &json!(true), "{r}");
}

/// M3: an attested app key (a TEE key needing user verification per use)
/// is stored with its attestation; the device and the record say
/// "hardware_uv".
#[tokio::test]
async fn pair_with_attested_app_key_records_hardware() {
    let (w, _link, _d, _tp) = paired_with_app_key().await;
    let creds = w.ctx.touch.credentials_of(me());
    let a = creds[0].app_attest.expect("attested");
    assert_eq!(a.security, saiife_touch::KeySecurity::Tee);
    assert!(a.user_auth);
    assert_eq!(
        w.ctx.workspace.devices()[0].touch_key.as_deref(),
        Some("hardware_uv")
    );
    let recs = records(&w);
    let r = recs
        .iter()
        .find(|r| field(r, "action") == "pair_request")
        .unwrap();
    assert_eq!(field(r, "app_key_security"), "tee", "{r}");
    assert_eq!(field(r, "app_key_user_auth"), &json!(true), "{r}");
    let d = control(&w, saiife_ipc::msg::OP_WORKSPACE_DEVICES, json!({})).await;
    assert_eq!(d["devices"][0]["touch_key"], "hardware_uv", "{d}");
}

/// An iPhone's touch key with an App Attest of the saiife app (under the
/// test root and test App ID a `test-attest` build trusts) is stored as a
/// app-attested key; the device says "app_attested_uv", the record
/// "app_attested".
#[tokio::test]
async fn pair_with_apple_attested_app_key_records_app_attested() {
    use saiife_wire::apple_attest::{apple_client_data_hash, testing as aa};
    let w = world().await;
    let mut link = Link::open(&w).await;
    approvals_on(&w);
    let (b, args, _d) = app_pair_args(&w, |pid, d| {
        let (mut k, tp, _) = app_key_for(pid, d);
        k.attestation.clear();
        let h = apple_client_data_hash(pid, &d.public_raw(), &tp);
        let o = aa::object(&aa::ObjOpts::good(&h));
        k.apple_attest = Some(pair::AppleAttest {
            key_id: b64::enc(&o.key_id),
            object: b64::enc(&o.object),
        });
        json!({"app_key": k})
    })
    .await;
    let f = link.call(OP_WORKSPACE_PAIR_FINISH, args).await;
    assert_eq!(f["ok"], true, "{f}");
    let c = control(
        &w,
        OP_WORKSPACE_PAIR_CONFIRM,
        json!({"pair_id": b["pair_id"], "accept": true, "accept_phone": true}),
    )
    .await;
    assert_eq!(c["ok"], true, "{c}");
    let creds = w.ctx.touch.credentials_of(me());
    let a = creds[0].app_attest.expect("attested");
    assert_eq!(a.security, saiife_touch::KeySecurity::AppAttested);
    assert!(a.user_auth);
    assert!(a.uv_bound());
    assert_eq!(
        w.ctx.workspace.devices()[0].touch_key.as_deref(),
        Some("app_attested_uv")
    );
    let recs = records(&w);
    let r = recs
        .iter()
        .find(|r| field(r, "action") == "pair_request")
        .unwrap();
    assert_eq!(field(r, "app_key_security"), "app_attested", "{r}");
    assert_eq!(field(r, "app_key_user_auth"), &json!(true), "{r}");
}

/// An App Attest the machine refuses (here an unknown authData extension)
/// still pairs, labelled "not_hardware"; the reason reaches the pairing
/// status the owner is asked with and the `pair_request` record.
#[tokio::test]
async fn apple_attest_refusal_reason_reaches_status_and_audit() {
    use saiife_wire::apple_attest::{apple_client_data_hash, testing as aa};
    let w = world().await;
    let mut link = Link::open(&w).await;
    approvals_on(&w);
    let (b, args, _d) = app_pair_args(&w, |pid, d| {
        let (mut k, tp, _) = app_key_for(pid, d);
        k.attestation.clear();
        let h = apple_client_data_hash(pid, &d.public_raw(), &tp);
        let mut o = aa::ObjOpts::good(&h);
        o.extensions = Some(aa::cb_map(&[(aa::cb_text("other"), aa::cb_text("x"))]));
        let o = aa::object(&o);
        k.apple_attest = Some(pair::AppleAttest {
            key_id: b64::enc(&o.key_id),
            object: b64::enc(&o.object),
        });
        json!({"app_key": k})
    })
    .await;
    let f = link.call(OP_WORKSPACE_PAIR_FINISH, args).await;
    assert_eq!(f["ok"], true, "{f}");
    let why = "the authData extensions hold an unknown or repeated entry";
    let st = control(
        &w,
        saiife_ipc::msg::OP_WORKSPACE_PAIR_STATUS,
        json!({"pair_id": b["pair_id"]}),
    )
    .await;
    assert_eq!(st["ok"], true, "{st}");
    assert_eq!(st["can_approve_commands"], false, "{st}");
    assert_eq!(st["attest_note"], why, "{st}");
    let recs = records(&w);
    let r = recs
        .iter()
        .find(|r| field(r, "action") == "pair_request")
        .unwrap();
    assert_eq!(field(r, "app_key_security"), "software", "{r}");
    assert_eq!(field(r, "app_key_attest_error"), why, "{r}");
    let c = control(
        &w,
        OP_WORKSPACE_PAIR_CONFIRM,
        json!({"pair_id": b["pair_id"], "accept": true, "accept_phone": true}),
    )
    .await;
    assert_eq!(c["ok"], true, "{c}");
    assert_eq!(
        w.ctx.workspace.devices()[0].touch_key.as_deref(),
        Some("not_hardware")
    );
}

/// An iPhone pairing whose App Attest was made for another pairing still
/// pairs, labelled "not_hardware".
#[tokio::test]
async fn apple_attest_for_another_pairing_is_not_hardware() {
    use saiife_wire::apple_attest::{apple_client_data_hash, testing as aa};
    let w = world().await;
    let mut link = Link::open(&w).await;
    approvals_on(&w);
    let (b, args, _d) = app_pair_args(&w, |pid, d| {
        let (mut k, tp, _) = app_key_for(pid, d);
        k.attestation.clear();
        let h = apple_client_data_hash("another-pairing", &d.public_raw(), &tp);
        let o = aa::object(&aa::ObjOpts::good(&h));
        k.apple_attest = Some(pair::AppleAttest {
            key_id: b64::enc(&o.key_id),
            object: b64::enc(&o.object),
        });
        json!({"app_key": k})
    })
    .await;
    let f = link.call(OP_WORKSPACE_PAIR_FINISH, args).await;
    assert_eq!(f["ok"], true, "{f}");
    let c = control(
        &w,
        OP_WORKSPACE_PAIR_CONFIRM,
        json!({"pair_id": b["pair_id"], "accept": true, "accept_phone": true}),
    )
    .await;
    assert_eq!(c["ok"], true, "{c}");
    let creds = w.ctx.touch.credentials_of(me());
    assert_eq!(
        creds[0].app_attest,
        Some(saiife_touch::AppKeyAttestation::NONE)
    );
    assert_eq!(
        w.ctx.workspace.devices()[0].touch_key.as_deref(),
        Some("not_hardware")
    );
}

/// M3: an app key without a chain that verifies (an emulator, a software
/// keystore) still pairs, labelled "not_hardware", and its touches cannot
/// approve a class that needs UV, whatever its authData says.
#[tokio::test]
async fn unattested_app_key_pairs_without_uv() {
    let w = world().await;
    let mut link = Link::open(&w).await;
    approvals_on(&w);
    let mut kp = None;
    let (b, args, d) = app_pair_args(&w, |pid, d| {
        let (mut k, _, p) = app_key_for(pid, d);
        k.attestation.clear();
        kp = Some(p);
        json!({"app_key": k})
    })
    .await;
    let f = link.call(OP_WORKSPACE_PAIR_FINISH, args).await;
    assert_eq!(f["ok"], true, "{f}");
    let c = control(
        &w,
        OP_WORKSPACE_PAIR_CONFIRM,
        json!({"pair_id": b["pair_id"], "accept": true, "accept_phone": true}),
    )
    .await;
    assert_eq!(c["ok"], true, "{c}");
    let creds = w.ctx.touch.credentials_of(me());
    assert_eq!(
        creds[0].app_attest,
        Some(saiife_touch::AppKeyAttestation::NONE)
    );
    assert_eq!(
        w.ctx.workspace.devices()[0].touch_key.as_deref(),
        Some("not_hardware")
    );
    let recs = records(&w);
    let r = recs
        .iter()
        .find(|r| field(r, "action") == "pair_request")
        .unwrap();
    assert_eq!(field(r, "app_key_security"), "software", "{r}");
    assert_eq!(
        field(r, "app_key_attest_error"),
        "no attestation chain",
        "{r}"
    );
    let ph = AppPhone { d, kp: kp.unwrap() };
    let req = make_request(&w, Some("deploy"));
    let (rid, ch) = begin_touch(
        &w,
        &mut link,
        &ph.d,
        "approval.approve",
        json!({"id": req.id}),
    )
    .await;
    let a = send_touch(
        &w,
        &mut link,
        &ph.d,
        "approval.approve",
        json!({"id": req.id}),
        ph.proof(rid, &ch),
    )
    .await;
    assert_eq!(a["ok"], false, "{a}");
    // Refused for the rule itself: its UV is not credible (NotVerified).
    assert_eq!(a["error"], "forbidden", "{a}");
    assert_eq!(a["rule"], "touch_failed", "{a}");
    assert!(
        a["message"]
            .as_str()
            .unwrap_or_default()
            .contains("user verification"),
        "{a}"
    );
    assert_eq!(
        approval_state(&w, req.id),
        saiife_daemon::approvals::State::Pending
    );
}

/// Pairs a phone whose app key has no attestation chain (`not_hardware`).
async fn pair_unattested_app(w: &World, link: &mut Link) -> AppPhone {
    let mut kp = None;
    let (b, args, d) = app_pair_args(w, |pid, d| {
        let (mut k, _, p) = app_key_for(pid, d);
        k.attestation.clear();
        kp = Some(p);
        json!({"app_key": k})
    })
    .await;
    let f = link.call(OP_WORKSPACE_PAIR_FINISH, args).await;
    assert_eq!(f["ok"], true, "{f}");
    let c = control(
        w,
        OP_WORKSPACE_PAIR_CONFIRM,
        json!({"pair_id": b["pair_id"], "accept": true, "accept_phone": true}),
    )
    .await;
    assert_eq!(c["ok"], true, "{c}");
    AppPhone { d, kp: kp.unwrap() }
}

/// M3: an unattested app key still approves a class that does not need UV
/// (egress:external), and the audit records `uv: false` though its
/// authData claims UV.
#[tokio::test]
async fn unattested_app_key_approves_a_non_uv_class_without_uv() {
    let w = world().await;
    let mut link = Link::open(&w).await;
    approvals_on(&w);
    let ph = pair_unattested_app(&w, &mut link).await;
    assert_eq!(
        w.ctx.workspace.devices()[0].touch_key.as_deref(),
        Some("not_hardware")
    );
    let who = send(&w, &mut link, &ph.d, "workspace.whoami", json!({})).await;
    assert_eq!(who["result"]["touch_key"], "not_hardware", "{who}");
    let req = make_request(&w, Some("egress:external"));
    let (rid, ch) = begin_touch(
        &w,
        &mut link,
        &ph.d,
        "approval.approve",
        json!({"id": req.id}),
    )
    .await;
    let a = send_touch(
        &w,
        &mut link,
        &ph.d,
        "approval.approve",
        json!({"id": req.id}),
        ph.proof(rid, &ch),
    )
    .await;
    assert_eq!(a["ok"], true, "{a}");
    assert_eq!(
        state_after_send(&w, req.id).await,
        saiife_daemon::approvals::State::SendFailed
    );
    let rs = approval_records(&w);
    let rec = rs
        .iter()
        .rev()
        .find(|v| field(v, "action") == "approved")
        .unwrap_or_else(|| panic!("{rs:?}"));
    assert_eq!(field(rec, "touch")["via"], "app", "{rec}");
    assert_eq!(field(rec, "touch")["uv"], false, "{rec}");
}

// ------------------------------- a plain `ask` approved remotely (2026-12-04)

/// Owner decision 2026-12-04: a plain `ask` connector request (no touch
/// class from the policy) is approved from the app or the browser with a
/// touch of class `ask`. The list offers it as such, and the begin binds
/// the stored request under that class.
#[tokio::test]
async fn plain_ask_is_listed_and_begun_as_class_ask() {
    let (w, mut link, d, _) = paired_soft().await;
    approvals_on(&w);
    let plain = make_request(&w, None);
    assert_eq!(plain.touch_class, None);
    let a = send(&w, &mut link, &d, "approval.list", json!({})).await;
    let items = a["result"]["items"].as_array().unwrap();
    let it = items.iter().find(|i| i["id"] == plain.id).unwrap();
    assert_eq!(it["touch_class"], "ask", "{a}");
    let a = send(
        &w,
        &mut link,
        &d,
        "workspace.touch.begin",
        begin_args("approval.approve", json!({"id": plain.id})),
    )
    .await;
    assert_eq!(a["ok"], true, "{a}");
    assert_eq!(a["result"]["class"], "ask", "{a}");
    let tr = touch_request(&a);
    assert!(tr.uv, "an ask touch needs user verification");
    let i = issued(&w, &d, 1);
    let rec = saiife_daemon::approvals::action_record(
        &plain,
        saiife_touch::TouchClass::Ask,
        w.ctx.touch.instance_id(),
        i.nonce,
        i.expires_at,
    );
    assert_eq!(tr.challenge, saiife_touch::challenge(&rec));
    assert!(rec.canonical_action().starts_with("{\"class\":\"ask\","));
}

/// A browser passkey approves a plain ask only with user verification;
/// without it the touch is refused and the request stays pending.
#[tokio::test]
async fn passkey_with_uv_approves_a_plain_ask() {
    let (w, mut link, d, mut soft) = paired_soft().await;
    approvals_on(&w);
    let plain = make_request(&w, None);
    soft.uv = false;
    let (rid, ch) = begin_touch(
        &w,
        &mut link,
        &d,
        "approval.approve",
        json!({"id": plain.id}),
    )
    .await;
    let a = send_touch(
        &w,
        &mut link,
        &d,
        "approval.approve",
        json!({"id": plain.id}),
        sign_for(&soft, rid, &ch),
    )
    .await;
    assert_eq!(a["error"], "forbidden", "{a}");
    assert_eq!(a["rule"], "touch_failed", "{a}");
    assert!(
        a["message"].as_str().unwrap().contains("user verification"),
        "{a}"
    );
    assert_eq!(
        approval_state(&w, plain.id),
        saiife_daemon::approvals::State::Pending
    );
    soft.uv = true;
    let (rid, ch) = begin_touch(
        &w,
        &mut link,
        &d,
        "approval.approve",
        json!({"id": plain.id}),
    )
    .await;
    let a = send_touch(
        &w,
        &mut link,
        &d,
        "approval.approve",
        json!({"id": plain.id}),
        sign_for(&soft, rid, &ch),
    )
    .await;
    assert_eq!(a["ok"], true, "{a}");
    assert_eq!(a["result"]["state"], "approved", "{a}");
    let rs = approval_records(&w);
    let rec = rs
        .iter()
        .rev()
        .find(|v| field(v, "action") == "approved")
        .unwrap_or_else(|| panic!("{rs:?}"));
    assert_eq!(field(rec, "touch")["kind"], "webauthn", "{rec}");
    assert_eq!(field(rec, "touch")["uv"], true, "{rec}");
}

/// M3 holds for `ask`: an app key without a uv-bound attestation cannot
/// approve a plain ask (NotVerified), whatever its authData says.
#[tokio::test]
async fn unattested_app_key_cannot_approve_a_plain_ask() {
    let w = world().await;
    let mut link = Link::open(&w).await;
    approvals_on(&w);
    let ph = pair_unattested_app(&w, &mut link).await;
    let plain = make_request(&w, None);
    let (rid, ch) = begin_touch(
        &w,
        &mut link,
        &ph.d,
        "approval.approve",
        json!({"id": plain.id}),
    )
    .await;
    let a = send_touch(
        &w,
        &mut link,
        &ph.d,
        "approval.approve",
        json!({"id": plain.id}),
        ph.proof(rid, &ch),
    )
    .await;
    assert_eq!(a["ok"], false, "{a}");
    assert_eq!(a["error"], "forbidden", "{a}");
    assert_eq!(a["rule"], "touch_failed", "{a}");
    assert!(
        a["message"]
            .as_str()
            .unwrap_or_default()
            .contains("needs user verification"),
        "{a}"
    );
    assert_eq!(
        approval_state(&w, plain.id),
        saiife_daemon::approvals::State::Pending
    );
}

/// An attested app key (TEE, user verification per use) approves a plain
/// ask; the record says it came from the app with UV.
#[tokio::test]
async fn attested_app_key_approves_a_plain_ask() {
    let (w, mut link, ph) = app_world().await;
    let plain = make_request(&w, None);
    let (rid, ch) = begin_touch(
        &w,
        &mut link,
        &ph.d,
        "approval.approve",
        json!({"id": plain.id}),
    )
    .await;
    let a = send_touch(
        &w,
        &mut link,
        &ph.d,
        "approval.approve",
        json!({"id": plain.id}),
        ph.proof(rid, &ch),
    )
    .await;
    assert_eq!(a["ok"], true, "{a}");
    assert_eq!(
        state_after_send(&w, plain.id).await,
        saiife_daemon::approvals::State::SendFailed
    );
    let rs = approval_records(&w);
    let rec = rs
        .iter()
        .rev()
        .find(|v| field(v, "action") == "approved")
        .unwrap_or_else(|| panic!("{rs:?}"));
    assert_eq!(field(rec, "touch")["via"], "app", "{rec}");
    assert_eq!(field(rec, "touch")["uv"], true, "{rec}");
}

// ------------------------- a command approved remotely: app key with UV only

/// A challenge for approving `r` issued straight into the touch store, as
/// `workspace.touch.begin` would issue it (class `ask`, the remote floor of
/// a command), for a client that skips the begin: the touch request id and
/// the challenge.
fn issue_approval_directly(
    w: &World,
    d: &TestDevice,
    r: &saiife_daemon::approvals::Request,
) -> (u64, [u8; 32]) {
    let class = saiife_touch::TouchClass::Ask;
    let rid = 9_000;
    let probe = saiife_daemon::approvals::action_record(r, class, [0; 16], [0; 32], 0);
    let i = w
        .ctx
        .touch
        .issue(
            saiife_daemon::touch::IssueKey::Web {
                device: d.device_id(),
                request_id: rid,
            },
            me(),
            class,
            probe.summary,
            probe.fields,
            saiife_daemon::touch::unix_now(),
        )
        .unwrap();
    let rec = saiife_daemon::approvals::action_record(
        r,
        class,
        w.ctx.touch.instance_id(),
        i.nonce,
        i.expires_at,
    );
    (rid, challenge(&rec))
}

/// The `approval` records of request `id` with `action`.
fn command_records(w: &World, id: u64, action: &str) -> Vec<Value> {
    approval_records(w)
        .into_iter()
        .filter(|v| field(v, "id") == id && field(v, "action") == action)
        .collect()
}

/// An attested app key with user verification approves a command: begun
/// as class `ask` (never weaker than UV), approved, the grant kept, and
/// the record names the app with UV.
#[tokio::test]
async fn attested_app_key_approves_a_command_with_uv() {
    let (w, mut link, ph) = app_world().await;
    let r = make_command(&w, Some("egress:external"));
    let a = send(
        &w,
        &mut link,
        &ph.d,
        "workspace.touch.begin",
        begin_args("approval.approve", json!({"id": r.id})),
    )
    .await;
    assert_eq!(a["result"]["class"], "ask", "{a}");
    let tr = touch_request(&a);
    assert!(tr.uv, "{a}");
    let rid: u64 = a["result"]["request_id"].as_str().unwrap().parse().unwrap();
    let a = send_touch(
        &w,
        &mut link,
        &ph.d,
        "approval.approve",
        json!({"id": r.id}),
        ph.proof(rid, &tr.challenge),
    )
    .await;
    assert_eq!(a["ok"], true, "{a}");
    assert_eq!(a["result"]["state"], "approved", "{a}");
    // The grant was kept before the answer: the request is `sent`.
    assert_eq!(
        approval_state(&w, r.id),
        saiife_daemon::approvals::State::Sent
    );
    let rec = command_records(&w, r.id, "approved");
    assert_eq!(rec.len(), 1, "{rec:?}");
    assert_eq!(field(&rec[0], "touch")["via"], "app", "{rec:?}");
    assert_eq!(field(&rec[0], "touch")["uv"], true, "{rec:?}");
}

/// An app key without a uv-bound attestation cannot approve a command:
/// `begin` issues no challenge (`command_needs_app`), and a touch on a
/// challenge issued anyway is refused (its UV is not credible).
#[tokio::test]
async fn unattested_app_key_cannot_approve_a_command() {
    let w = world().await;
    let mut link = Link::open(&w).await;
    approvals_on(&w);
    let ph = pair_unattested_app(&w, &mut link).await;
    let r = make_command(&w, Some("egress:external"));
    let a = send(
        &w,
        &mut link,
        &ph.d,
        "workspace.touch.begin",
        begin_args("approval.approve", json!({"id": r.id})),
    )
    .await;
    assert_eq!(a["error"], "forbidden", "{a}");
    assert_eq!(a["rule"], "command_needs_app", "{a}");
    let (rid, ch) = issue_approval_directly(&w, &ph.d, &r);
    let a = send_touch(
        &w,
        &mut link,
        &ph.d,
        "approval.approve",
        json!({"id": r.id}),
        ph.proof(rid, &ch),
    )
    .await;
    assert_eq!(a["ok"], false, "{a}");
    assert_eq!(a["error"], "forbidden", "{a}");
    assert_eq!(a["rule"], "touch_failed", "{a}");
    assert_eq!(
        approval_state(&w, r.id),
        saiife_daemon::approvals::State::Pending
    );
    assert!(command_records(&w, r.id, "approved").is_empty());
}

/// A browser passkey with user verification cannot approve a command:
/// `begin` refuses it (`command_needs_app`), and a valid UV touch on a
/// challenge issued anyway is refused by the decision itself (recorded);
/// the request stays pending. Rejecting it from the browser still works.
#[tokio::test]
async fn passkey_cannot_approve_a_command() {
    let (w, mut link, d, soft) = paired_soft().await;
    approvals_on(&w);
    assert!(soft.uv);
    let r = make_command(&w, Some("egress:external"));
    let a = send(
        &w,
        &mut link,
        &d,
        "workspace.touch.begin",
        begin_args("approval.approve", json!({"id": r.id})),
    )
    .await;
    assert_eq!(a["error"], "forbidden", "{a}");
    assert_eq!(a["rule"], "command_needs_app", "{a}");
    assert!(
        a["message"].as_str().unwrap().contains("browser passkeys"),
        "{a}"
    );
    let (rid, ch) = issue_approval_directly(&w, &d, &r);
    let a = send_touch(
        &w,
        &mut link,
        &d,
        "approval.approve",
        json!({"id": r.id}),
        sign_for(&soft, rid, &ch),
    )
    .await;
    assert_eq!(a["error"], "forbidden", "{a}");
    assert_eq!(a["rule"], "command_needs_app", "{a}");
    assert_eq!(
        approval_state(&w, r.id),
        saiife_daemon::approvals::State::Pending
    );
    assert!(command_records(&w, r.id, "approved").is_empty());
    let refused = command_records(&w, r.id, "refused");
    assert_eq!(refused.len(), 1, "{refused:?}");
    assert_eq!(field(&refused[0], "rule"), "command_needs_app");
    let a = send(&w, &mut link, &d, "approval.reject", json!({"id": r.id})).await;
    assert_eq!(a["ok"], true, "{a}");
    assert_eq!(
        approval_state(&w, r.id),
        saiife_daemon::approvals::State::Rejected
    );
}

/// A command request made before any key existed carries no class. Once
/// an attested app key is paired it is approvable from the app (personal
/// mode): begun as class `ask` with UV, approved, the grant kept.
#[tokio::test]
async fn personal_command_made_before_any_key_is_app_approvable() {
    let w = world().await;
    let mut link = Link::open(&w).await;
    approvals_on(&w);
    let r = make_command(&w, None);
    assert_eq!(r.touch_class, None);
    let ph = pair_app(&w, &mut link).await;
    let a = send(
        &w,
        &mut link,
        &ph.d,
        "workspace.touch.begin",
        begin_args("approval.approve", json!({"id": r.id})),
    )
    .await;
    assert_eq!(a["result"]["class"], "ask", "{a}");
    let tr = touch_request(&a);
    assert!(tr.uv, "{a}");
    let rid: u64 = a["result"]["request_id"].as_str().unwrap().parse().unwrap();
    let a = send_touch(
        &w,
        &mut link,
        &ph.d,
        "approval.approve",
        json!({"id": r.id}),
        ph.proof(rid, &tr.challenge),
    )
    .await;
    assert_eq!(a["ok"], true, "{a}");
    assert_eq!(a["result"]["state"], "approved", "{a}");
    assert_eq!(
        approval_state(&w, r.id),
        saiife_daemon::approvals::State::Sent
    );
    let rec = command_records(&w, r.id, "approved");
    assert_eq!(rec.len(), 1, "{rec:?}");
    assert_eq!(field(&rec[0], "touch")["via"], "app", "{rec:?}");
    assert_eq!(field(&rec[0], "touch")["uv"], true, "{rec:?}");
}

/// Without a stored class a personal command is still not approvable by a
/// browser passkey or an unattested app key: `command_needs_app`, and the
/// request stays pending.
#[tokio::test]
async fn personal_command_without_class_refuses_passkey_and_unattested_key() {
    let (w, mut link, d, _soft) = paired_soft().await;
    approvals_on(&w);
    let r = make_command(&w, None);
    let a = send(
        &w,
        &mut link,
        &d,
        "workspace.touch.begin",
        begin_args("approval.approve", json!({"id": r.id})),
    )
    .await;
    assert_eq!(a["error"], "forbidden", "{a}");
    assert_eq!(a["rule"], "command_needs_app", "{a}");
    assert_eq!(
        approval_state(&w, r.id),
        saiife_daemon::approvals::State::Pending
    );
    assert!(command_records(&w, r.id, "approved").is_empty());
    let w = world().await;
    let mut link = Link::open(&w).await;
    approvals_on(&w);
    let ph = pair_unattested_app(&w, &mut link).await;
    let r = make_command(&w, None);
    let a = send(
        &w,
        &mut link,
        &ph.d,
        "workspace.touch.begin",
        begin_args("approval.approve", json!({"id": r.id})),
    )
    .await;
    assert_eq!(a["error"], "forbidden", "{a}");
    assert_eq!(a["rule"], "command_needs_app", "{a}");
    assert_eq!(
        approval_state(&w, r.id),
        saiife_daemon::approvals::State::Pending
    );
    assert!(command_records(&w, r.id, "approved").is_empty());
}

/// Locked mode is unchanged: an approver's attested app key still cannot
/// approve a command request that carries no class (it needs no touch, so
/// it is not remotely approvable), and the request stays pending.
#[tokio::test]
async fn locked_command_without_class_is_not_remotely_approvable() {
    let (w0, link0, ph) = app_world().await;
    drop(link0);
    let state = w0.state.clone();
    let keep = w0._tmp;
    let (ws, warning) = Workspace::open(dir_in(&state));
    assert!(warning.is_none(), "{warning:?}");
    let mut w = build_as(scratch(), state, ws, DaemonMode::Locked, me() + 1).await;
    w._keep = Some(keep);
    let cfg: saiife_policy::SystemConfig = toml::from_str(
        "version = 2\nlocked = true\n[approval]\napprovers = [\"me\"]\nsame_user = \"reauth\"\n",
    )
    .unwrap();
    w.ctx.policy.lock().unwrap().system = Some(Arc::new(cfg));
    let mut link = Link::open(&w).await;
    let mut n = new_command(None);
    n.uid = 4242;
    n.user = "other".into();
    let r = w
        .ctx
        .approvals
        .as_ref()
        .unwrap()
        .create(
            n,
            |_| Ok(None),
            Duration::from_secs(600),
            std::time::SystemTime::now(),
        )
        .unwrap();
    let a = send(
        &w,
        &mut link,
        &ph.d,
        "workspace.touch.begin",
        begin_args("approval.approve", json!({"id": r.id})),
    )
    .await;
    assert_eq!(a["error"], "bad_request", "{a}");
    assert!(
        a["message"]
            .as_str()
            .unwrap()
            .contains(&format!("request #{} needs no touch", r.id)),
        "{a}"
    );
    assert_eq!(
        approval_state(&w, r.id),
        saiife_daemon::approvals::State::Pending
    );
    assert!(command_records(&w, r.id, "approved").is_empty());
}

/// An attested app key whose authData lacks the UV bit cannot approve a
/// command: the remote class needs UV, so the touch is not verified.
#[tokio::test]
async fn attested_app_key_without_uv_bit_cannot_approve_a_command() {
    let (w, mut link, ph) = app_world().await;
    let r = make_command(&w, Some("egress:external"));
    let (rid, ch) = begin_touch(
        &w,
        &mut link,
        &ph.d,
        "approval.approve",
        json!({"id": r.id}),
    )
    .await;
    let a = send_touch(
        &w,
        &mut link,
        &ph.d,
        "approval.approve",
        json!({"id": r.id}),
        app_proof_flags(&ph.kp, &ph.origin(), &rid.to_string(), &ch, 0x01),
    )
    .await;
    assert_eq!(a["ok"], false, "{a}");
    assert_eq!(a["error"], "forbidden", "{a}");
    assert_eq!(a["rule"], "touch_failed", "{a}");
    assert_eq!(
        approval_state(&w, r.id),
        saiife_daemon::approvals::State::Pending
    );
    assert!(command_records(&w, r.id, "approved").is_empty());
}

#[tokio::test]
async fn pair_with_app_key_reject_stores_nothing() {
    let w = world().await;
    let mut link = Link::open(&w).await;
    let (b, args, _d) = app_pair_args(&w, |pid, d| json!({"app_key": app_key_for(pid, d).0})).await;
    let f = link.call(OP_WORKSPACE_PAIR_FINISH, args).await;
    assert_eq!(f["ok"], true, "{f}");
    let c = control(
        &w,
        OP_WORKSPACE_PAIR_CONFIRM,
        json!({"pair_id": b["pair_id"], "accept": false}),
    )
    .await;
    assert_eq!(c["ok"], true, "{c}");
    assert!(w.ctx.touch.credentials_of(me()).is_empty());
    assert!(w.ctx.touch.all().is_empty());
}

#[tokio::test]
async fn pair_with_bad_app_key_holds_nothing() {
    let w = world().await;
    let mut link = Link::open(&w).await;
    // device_sig by another key; pop_sig over another pair id; touch key == device key.
    type Bad = fn(&str, &TestDevice) -> pair::AppKey;
    let cases: [(&str, Bad); 3] = [
        ("device_sig", |pid, d| {
            let mut k = app_key_for(pid, d).0;
            k.device_sig = app_key_for(pid, &TestDevice::generate()).0.device_sig;
            k
        }),
        ("pop_sig", |pid, d| {
            let mut k = app_key_for(pid, d).0;
            k.pop_sig = app_key_for("AAAAAAAAAAA", d).0.pop_sig;
            k
        }),
        ("device_key", |pid, d| {
            let mut k = app_key_for(pid, d).0;
            k.public_key = b64::enc(&d.public_raw());
            k.credential_id = b64::enc(&saiife_touch::app_credential_id(&d.public_raw()));
            k
        }),
    ];
    for (name, bad) in cases {
        let (b, args, _d) = app_pair_args(&w, |pid, d| json!({"app_key": bad(pid, d)})).await;
        let f = link.call(OP_WORKSPACE_PAIR_FINISH, args).await;
        assert_eq!(f["ok"], false, "{name}: {f}");
        assert_eq!(f["rule"], "app_key_refused", "{name}: {f}");
        let s = pair_status(&w, &b).await;
        assert_eq!(s["state"], "waiting", "{name}: {s}");
        assert!(w.ctx.workspace.devices().is_empty(), "{name}");
        assert!(w.ctx.touch.credentials_of(me()).is_empty(), "{name}");
    }
}

#[tokio::test]
async fn pair_with_passkey_and_app_key_refused() {
    let w = world().await;
    let mut link = Link::open(&w).await;
    let (b, args, _d) = app_pair_args(&w, |pid, d| {
        json!({
            "app_key": app_key_for(pid, d).0,
            "passkey": {"credential_id": "AA", "authenticator_data": "AA",
                        "client_data_json": "AA", "device_sig": "AA"},
        })
    })
    .await;
    let f = link.call(OP_WORKSPACE_PAIR_FINISH, args).await;
    assert_eq!(f["ok"], false, "{f}");
    assert_eq!(f["rule"], "bad_request", "{f}");
    assert_eq!(pair_status(&w, &b).await["state"], "waiting");
    assert!(w.ctx.touch.credentials_of(me()).is_empty());
}

#[tokio::test]
async fn revoke_removes_app_key() {
    let (w, _link, d, _tp) = paired_with_app_key().await;
    assert_eq!(w.ctx.touch.credentials_of(me()).len(), 1);
    let r = control(&w, OP_WORKSPACE_REVOKE, json!({"device_id": d.device_id()})).await;
    assert_eq!(r["ok"], true, "{r}");
    assert!(w.ctx.touch.credentials_of(me()).is_empty());
    assert!(w.ctx.touch.all().is_empty());
}

/// One credential id, one device: the same touch key enrolled for a second
/// device pairs that device without a touch key (`passkey: "not_saved"`),
/// and the first device keeps the credential.
#[tokio::test]
async fn same_app_key_second_device_not_saved() {
    // Pairing more than one device needs the user's local key (personal mode).
    let w = world().await;
    enrol_local_key(&w);
    let mut link = Link::open(&w).await;
    let rng = ring::rand::SystemRandom::new();
    let alg = &ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING;
    let pkcs8 = ring::signature::EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
    let kp = ring::signature::EcdsaKeyPair::from_pkcs8(alg, pkcs8.as_ref(), &rng).unwrap();
    let mut firsts = Vec::new();
    for _ in 0..2 {
        let mut tp = [0u8; 65];
        let (b, args, d) = app_pair_args(&w, |pid, d| {
            let (k, p) = app_key_with(pid, d, &kp);
            tp = p;
            json!({"app_key": k})
        })
        .await;
        let f = link.call(OP_WORKSPACE_PAIR_FINISH, args).await;
        assert_eq!(f["ok"], true, "{f}");
        let c = accept_pair(&w, &b["pair_id"]).await;
        assert_eq!(c["ok"], true, "{c}");
        assert_eq!(c["state"], "active", "{c}");
        firsts.push((c, d, tp));
    }
    let cid = b64::enc(&saiife_touch::app_credential_id(&firsts[0].2));
    assert_eq!(firsts[0].2, firsts[1].2);
    assert_eq!(firsts[0].0["passkey"], cid, "{}", firsts[0].0);
    let c2 = &firsts[1].0;
    assert_eq!(c2["passkey"], "not_saved", "{c2}");
    assert!(c2["passkey_reason"].as_str().is_some(), "{c2}");
    let d1 = w.ctx.workspace.device(&firsts[0].1.device_id()).unwrap();
    let d2 = w.ctx.workspace.device(&firsts[1].1.device_id()).unwrap();
    assert_eq!(d1.touch_credentials, vec![cid]);
    assert!(d2.touch_credentials.is_empty());
    // The one stored credential is the first device's (its origin).
    let creds: Vec<_> = w
        .ctx
        .touch
        .credentials_of(me())
        .into_iter()
        .filter(|c| c.id != w.local.credential_id())
        .collect();
    assert_eq!(creds.len(), 1);
    assert_eq!(
        creds[0].origins,
        vec![saiife_touch::app_origin(&firsts[0].1.device_id())]
    );
}

#[tokio::test]
async fn whoami_lists_app_credential() {
    let (w, mut link, d, tp) = paired_with_app_key().await;
    let cid = saiife_touch::app_credential_id(&tp);
    let who = send(&w, &mut link, &d, "workspace.whoami", json!({})).await;
    assert_eq!(who["result"]["passkeys"], json!([b64::enc(&cid)]), "{who}");
    // M3: the phone reads the machine's verdict on its touch key here.
    assert_eq!(who["result"]["touch_key"], "hardware_uv", "{who}");
}

// ---- touches signed by the app key (CLI-T2, CLI-T3, CLI-T7) ----

/// A phone paired with the app touch key: its device key and touch key.
struct AppPhone {
    d: TestDevice,
    kp: ring::signature::EcdsaKeyPair,
}

impl AppPhone {
    /// `saiife-app:<this phone's device id>`.
    fn origin(&self) -> String {
        saiife_touch::app_origin(&self.d.device_id())
    }

    /// The app's assertion over `ch` as touch request `rid`.
    fn proof(&self, rid: u64, ch: &[u8; 32]) -> Value {
        app_proof(&self.kp, &self.origin(), &rid.to_string(), ch)
    }

    fn cred_id(&self) -> String {
        use ring::signature::KeyPair;
        let mut tp = [0u8; 65];
        tp.copy_from_slice(self.kp.public_key().as_ref());
        b64::enc(&saiife_touch::app_credential_id(&tp))
    }
}

/// Pairs one more phone with an app key on `w` and confirms it.
async fn pair_app(w: &World, link: &mut Link) -> AppPhone {
    let mut kp = None;
    let (b, args, d) = app_pair_args(w, |pid, d| {
        let (k, _, p) = app_key_for(pid, d);
        kp = Some(p);
        json!({"app_key": k})
    })
    .await;
    let f = link.call(OP_WORKSPACE_PAIR_FINISH, args).await;
    assert_eq!(f["ok"], true, "{f}");
    let c = accept_pair(w, &b["pair_id"]).await;
    assert_eq!(c["ok"], true, "{c}");
    AppPhone { d, kp: kp.unwrap() }
}

/// A world with one app phone, whose personal broker decides approvals.
async fn app_world() -> (World, Link, AppPhone) {
    let w = world().await;
    let mut link = Link::open(&w).await;
    let ph = pair_app(&w, &mut link).await;
    approvals_on(&w);
    (w, link, ph)
}

fn approvals_on(w: &World) {
    let cfg: saiife_policy::SystemConfig = toml::from_str("version = 2\n").unwrap();
    w.ctx.policy.lock().unwrap().system = Some(Arc::new(cfg));
}

fn approval_state(w: &World, id: u64) -> saiife_daemon::approvals::State {
    w.ctx.approvals.as_ref().unwrap().get(id).unwrap().state
}

/// The state of approved connector request `id` once its send has run.
/// The daemon sends an approved connector request from a task it spawns
/// with the answer, so reading the state right after the answer races that
/// task (seen as `SendFailed` instead of `Approved` in CI). The tests'
/// requests have no sealed copy in the vault, so that send always ends in
/// `SendFailed`, a state reached only from `Approved`: wait for it to leave
/// `Approved` and let the caller check the exact end state.
async fn state_after_send(w: &World, id: u64) -> saiife_daemon::approvals::State {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let s = approval_state(w, id);
        if s != saiife_daemon::approvals::State::Approved || tokio::time::Instant::now() >= deadline
        {
            return s;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// A connector request whose operation (so its summary and a field) is `op`.
fn request_with_op(w: &World, op: &str) -> saiife_daemon::approvals::Request {
    let mut n = new_connector(Some("deploy"));
    n.operation = Some(op.into());
    w.ctx
        .approvals
        .as_ref()
        .unwrap()
        .create(
            n,
            |_| Ok(None),
            Duration::from_secs(600),
            std::time::SystemTime::now(),
        )
        .unwrap()
}

/// The 111-byte challenge preimage rebuilt from what the app is sent.
fn preimage_of(sa: &saiife_touch::SignedAction) -> Vec<u8> {
    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|k| u8::from_str_radix(&s[k..k + 2], 16).unwrap())
            .collect()
    }
    let digest = ring::digest::digest(&ring::digest::SHA256, sa.canonical.as_bytes());
    let mut v = b"saiife-touch-v1".to_vec();
    v.extend(unhex(&sa.instance_id));
    v.extend(sa.request_id.parse::<u64>().unwrap().to_be_bytes());
    v.extend(unhex(&sa.nonce));
    v.extend(sa.expires_at.to_be_bytes());
    v.extend_from_slice(digest.as_ref());
    v
}

#[tokio::test]
async fn app_approval_touch_approves() {
    let (w, mut link, ph) = app_world().await;
    let r = make_request(&w, Some("deploy"));
    let (rid, ch) = begin_touch(
        &w,
        &mut link,
        &ph.d,
        "approval.approve",
        json!({"id": r.id}),
    )
    .await;
    let a = send_touch(
        &w,
        &mut link,
        &ph.d,
        "approval.approve",
        json!({"id": r.id}),
        ph.proof(rid, &ch),
    )
    .await;
    assert_eq!(a["ok"], true, "{a}");
    assert_eq!(a["result"]["state"], "approved", "{a}");
    assert_eq!(
        state_after_send(&w, r.id).await,
        saiife_daemon::approvals::State::SendFailed
    );
    let rs = approval_records(&w);
    let rec = rs
        .iter()
        .rev()
        .find(|v| field(v, "action") == "approved")
        .unwrap_or_else(|| panic!("{rs:?}"));
    assert_eq!(field(rec, "touch")["cred_id"], ph.cred_id(), "{rec}");
    // The touch evidence names the app (a browser's says "web").
    assert_eq!(field(rec, "touch")["via"], "app", "{rec}");
    // An attested key's UV is believed (M3).
    assert_eq!(field(rec, "touch")["uv"], true, "{rec}");
    assert_eq!(field(rec, "workspace")["device"], ph.d.device_id(), "{rec}");
}

#[tokio::test]
async fn app_approval_replay_refused() {
    let (w, mut link, ph) = app_world().await;
    let r = make_request(&w, Some("deploy"));
    let (rid, ch) = begin_touch(
        &w,
        &mut link,
        &ph.d,
        "approval.approve",
        json!({"id": r.id}),
    )
    .await;
    let proof = ph.proof(rid, &ch);
    let a = send_touch(
        &w,
        &mut link,
        &ph.d,
        "approval.approve",
        json!({"id": r.id}),
        proof.clone(),
    )
    .await;
    assert_eq!(a["ok"], true, "{a}");
    // The same proof (its counter is 0 both times) again: refused.
    let again = send_touch(
        &w,
        &mut link,
        &ph.d,
        "approval.approve",
        json!({"id": r.id}),
        proof.clone(),
    )
    .await;
    assert_eq!(again["ok"], false, "{again}");
    assert_eq!(again["rule"], "invalid", "{again}");
    // On a request still pending (a second one), the spent challenge of
    // the first is not live: the replayed request id finds no entry.
    let r2 = make_request(&w, Some("deploy"));
    let mut p2 = proof;
    p2["request_id"] = json!(rid.to_string());
    let a = send_touch(
        &w,
        &mut link,
        &ph.d,
        "approval.approve",
        json!({"id": r2.id}),
        p2,
    )
    .await;
    assert_eq!(a["error"], "forbidden", "{a}");
    assert_eq!(a["rule"], "touch_failed", "{a}");
    assert_eq!(
        approval_state(&w, r2.id),
        saiife_daemon::approvals::State::Pending
    );
    let approved = approval_records(&w)
        .into_iter()
        .filter(|v| field(v, "action") == "approved")
        .count();
    assert_eq!(approved, 1);
}

#[tokio::test]
async fn app_origin_of_other_device_refused() {
    // Pairing more than one device needs the user's local key (personal mode).
    let w = world().await;
    enrol_local_key(&w);
    let mut link = Link::open(&w).await;
    let a_ph = pair_app(&w, &mut link).await;
    let b_ph = pair_app(&w, &mut link).await;
    let pa = pending_land(&w);
    let ch = challenge(&pa.record);
    // A's key, but the origin names B's device: over A's session, refused.
    let p = app_proof(&a_ph.kp, &b_ph.origin(), &pa.request_id.to_string(), &ch);
    let a = send_touch(&w, &mut link, &a_ph.d, "box.land", land_args(&pa), p).await;
    assert_eq!(a["error"], "forbidden", "{a}");
    assert_eq!(a["rule"], "touch_mismatch", "{a}");
    // B's whole proof over A's session: refused too.
    let a = send_touch(
        &w,
        &mut link,
        &a_ph.d,
        "box.land",
        land_args(&pa),
        b_ph.proof(pa.request_id, &ch),
    )
    .await;
    assert_eq!(a["rule"], "touch_mismatch", "{a}");
    // A prefix-only or look-alike origin is not A's either.
    for o in [
        "saiife-app:".to_string(),
        format!("{} ", a_ph.origin()),
        a_ph.origin().to_uppercase(),
    ] {
        let p = app_proof(&a_ph.kp, &o, &pa.request_id.to_string(), &ch);
        let a = send_touch(&w, &mut link, &a_ph.d, "box.land", land_args(&pa), p).await;
        assert_eq!(a["rule"], "touch_mismatch", "{o}: {a}");
    }
    assert_eq!(completes(&w), 0);
    // Nothing was spent: A's own proof lands.
    let a = send_touch(
        &w,
        &mut link,
        &a_ph.d,
        "box.land",
        land_args(&pa),
        a_ph.proof(pa.request_id, &ch),
    )
    .await;
    assert_eq!(a["ok"], true, "{a}");
    assert_eq!(completes(&w), 1);
}

#[tokio::test]
async fn app_proof_on_steer_refused() {
    let (w, mut link, ph) = app_world().await;
    let (rid, ch) = begin_touch(&w, &mut link, &ph.d, "box.steer", json!({"id": "b-run"})).await;
    let a = send_touch(
        &w,
        &mut link,
        &ph.d,
        "box.steer",
        json!({"id": "b-run", "msg": "hi"}),
        ph.proof(rid, &ch),
    )
    .await;
    assert_eq!(a["error"], "forbidden", "{a}");
    assert_eq!(a["rule"], "touch_mismatch", "{a}");
    assert_eq!(
        a["message"], "the app key approves lands and requests only",
        "{a}"
    );
    assert!(
        !w.boxes
            .calls()
            .iter()
            .any(|c| matches!(c, FakeCall::Steer(..))),
        "{:?}",
        w.boxes.calls()
    );
}

/// The counter-0 replay guard for lands: with the action still pending (its
/// `complete` failed after the touch verified), the very same app proof is
/// refused by the daemon's spent challenge, not by a missing action.
#[tokio::test]
async fn app_land_resent_after_failed_complete_is_spent() {
    let (w, mut link, ph) = app_world().await;
    let pa = pending_land(&w);
    let ch = challenge(&pa.record);
    let proof = ph.proof(pa.request_id, &ch);
    w.boxes.fail_next_complete();
    let a = send_touch(
        &w,
        &mut link,
        &ph.d,
        "box.land",
        land_args(&pa),
        proof.clone(),
    )
    .await;
    assert_eq!(a["ok"], false, "{a}");
    assert_eq!(a["rule"], "unavailable", "{a}");
    assert_eq!(completes(&w), 1);
    // Still pending: the resend reaches `verify_counted` (counter 0 passes
    // again) and stops at the spend.
    assert_eq!(pending_land(&w).request_id, pa.request_id);
    for p in [proof, ph.proof(pa.request_id, &ch)] {
        let again = send_touch(&w, &mut link, &ph.d, "box.land", land_args(&pa), p).await;
        assert_eq!(again["error"], "forbidden", "{again}");
        assert_eq!(again["rule"], "touch_failed", "{again}");
        assert_eq!(again["message"], "the touch was used before", "{again}");
    }
    assert_eq!(completes(&w), 1);
    assert_eq!(w.boxes.pending_actions().len(), 1);
}

/// M1 cross case: the app key under a configured browser origin. On a
/// steer it is refused by the key's own limit (the credential's rp id is
/// the app's), on a land by the credential's origins; nothing is done or
/// spent.
#[tokio::test]
async fn app_key_with_browser_origin_refused() {
    let (w, mut link, ph) = app_world().await;
    let (rid, ch) = begin_touch(&w, &mut link, &ph.d, "box.steer", json!({"id": "b-run"})).await;
    let p = app_proof(&ph.kp, ORIGIN, &rid.to_string(), &ch);
    let a = send_touch(
        &w,
        &mut link,
        &ph.d,
        "box.steer",
        json!({"id": "b-run", "msg": "hi"}),
        p,
    )
    .await;
    assert_eq!(a["error"], "forbidden", "{a}");
    assert_eq!(a["rule"], "touch_mismatch", "{a}");
    assert_eq!(
        a["message"], "the app key approves lands and requests only",
        "{a}"
    );
    assert!(!w
        .boxes
        .calls()
        .iter()
        .any(|c| matches!(c, FakeCall::Steer(..))));
    let pa = pending_land(&w);
    let ch = challenge(&pa.record);
    let p = app_proof(&ph.kp, ORIGIN, &pa.request_id.to_string(), &ch);
    let a = send_touch(&w, &mut link, &ph.d, "box.land", land_args(&pa), p).await;
    assert_eq!(a["error"], "forbidden", "{a}");
    assert_eq!(a["rule"], "touch_mismatch", "{a}");
    assert_eq!(completes(&w), 0);
    // Nothing was spent: the app's own proof lands.
    let a = send_touch(
        &w,
        &mut link,
        &ph.d,
        "box.land",
        land_args(&pa),
        ph.proof(pa.request_id, &ch),
    )
    .await;
    assert_eq!(a["ok"], true, "{a}");
    assert_eq!(completes(&w), 1);
}

/// M1 cross case: a browser passkey under its own device's app origin
/// `saiife-app:<device>`: refused on a steer (the app origin's limit) and on
/// a land (the passkey's origins); nothing is done or spent.
#[tokio::test]
async fn browser_passkey_with_app_origin_refused() {
    let (w, mut link, bd, soft) = paired_soft().await;
    let origin = saiife_touch::app_origin(&bd.device_id());
    let (rid, ch) = begin_touch(&w, &mut link, &bd, "box.steer", json!({"id": "b-run"})).await;
    let p = proof_json(rid, &soft.assert_webauthn("localhost", &origin, &ch));
    let a = send_touch(
        &w,
        &mut link,
        &bd,
        "box.steer",
        json!({"id": "b-run", "msg": "hi"}),
        p,
    )
    .await;
    assert_eq!(a["error"], "forbidden", "{a}");
    assert_eq!(a["rule"], "touch_mismatch", "{a}");
    assert!(!w
        .boxes
        .calls()
        .iter()
        .any(|c| matches!(c, FakeCall::Steer(..))));
    let pa = pending_land(&w);
    let ch = challenge(&pa.record);
    let p = proof_json(
        pa.request_id,
        &soft.assert_webauthn("localhost", &origin, &ch),
    );
    let a = send_touch(&w, &mut link, &bd, "box.land", land_args(&pa), p).await;
    assert_eq!(a["error"], "forbidden", "{a}");
    assert_eq!(a["rule"], "touch_mismatch", "{a}");
    assert_eq!(completes(&w), 0);
    // Nothing was spent: the browser's own proof lands.
    let a = send_touch(
        &w,
        &mut link,
        &bd,
        "box.land",
        land_args(&pa),
        sign_for(&soft, pa.request_id, &ch),
    )
    .await;
    assert_eq!(a["ok"], true, "{a}");
    assert_eq!(completes(&w), 1);
}

/// M5: `app_signable` is true only for what the app key may touch: a
/// steer's begin answer says false, for the phone and for a browser.
#[tokio::test]
async fn begin_app_signable_only_for_app_actions() {
    // Pairing more than one device needs the user's local key (personal mode).
    let w = world().await;
    enrol_local_key(&w);
    let mut link = Link::open(&w).await;
    let ph = pair_app(&w, &mut link).await;
    approvals_on(&w);
    let (bd, _soft) = pair_with_soft(&w, &mut link).await;
    for d in [&ph.d, &bd] {
        for action in ["box.steer", "box.resume"] {
            let a = send(
                &w,
                &mut link,
                d,
                "workspace.touch.begin",
                begin_args(action, json!({"id": "b-run"})),
            )
            .await;
            assert_eq!(a["ok"], true, "{action}: {a}");
            assert_eq!(a["result"]["app_signable"], false, "{action}: {a}");
        }
    }
    let r = make_request(&w, Some("deploy"));
    let a = send(
        &w,
        &mut link,
        &bd,
        "workspace.touch.begin",
        begin_args("approval.approve", json!({"id": r.id})),
    )
    .await;
    assert_eq!(a["result"]["app_signable"], true, "{a}");
}

#[tokio::test]
async fn app_land_not_signable_refused() {
    // Pairing more than one device needs the user's local key (personal mode).
    let w = world().await;
    enrol_local_key(&w);
    let mut link = Link::open(&w).await;
    let ph = pair_app(&w, &mut link).await;
    let (bd, soft) = pair_with_soft(&w, &mut link).await;
    let pa = pending_land(&w);
    assert!(w
        .boxes
        .set_pending_summary(pa.request_id, "land b-done \u{202E}exe.txt"));
    let pa = pending_land(&w);
    assert!(!pa.record.signable());
    let ch = challenge(&pa.record);
    let a = send_touch(
        &w,
        &mut link,
        &ph.d,
        "box.land",
        land_args(&pa),
        ph.proof(pa.request_id, &ch),
    )
    .await;
    assert_eq!(a["error"], "forbidden", "{a}");
    assert_eq!(a["rule"], "touch_not_signable", "{a}");
    assert_eq!(
        a["message"],
        "this action has text the app cannot show; approve it on the machine (or, unless it is a command, in the web Workspace)",
        "{a}"
    );
    assert_eq!(completes(&w), 0);
    assert_eq!(w.boxes.pending_actions().len(), 1);
    // The browser's passkey approves the same record.
    let a = send_touch(
        &w,
        &mut link,
        &bd,
        "box.land",
        land_args(&pa),
        sign_for(&soft, pa.request_id, &ch),
    )
    .await;
    assert_eq!(a["ok"], true, "{a}");
    assert_eq!(completes(&w), 1);
}

#[tokio::test]
async fn begin_answer_carries_signed_action() {
    let (w, mut link, ph) = app_world().await;
    let r = make_request(&w, Some("deploy"));
    let a = send(
        &w,
        &mut link,
        &ph.d,
        "workspace.touch.begin",
        begin_args("approval.approve", json!({"id": r.id})),
    )
    .await;
    let tr = touch_request(&a);
    assert_eq!(tr.rp_id, "app.saiife.local", "{a}");
    assert_eq!(a["result"]["app_signable"], true, "{a}");
    let sa: saiife_touch::SignedAction =
        serde_json::from_value(a["result"]["action"].clone()).unwrap();
    let pre = preimage_of(&sa);
    assert_eq!(pre.len(), 111);
    assert_eq!(
        ring::digest::digest(&ring::digest::SHA256, &pre).as_ref(),
        tr.challenge.as_slice()
    );
    let rid: u64 = a["result"]["request_id"].as_str().unwrap().parse().unwrap();
    let i = issued(&w, &ph.d, rid);
    let rec = saiife_daemon::approvals::action_record(
        &r,
        saiife_touch::TouchClass::Deploy,
        w.ctx.touch.instance_id(),
        i.nonce,
        i.expires_at,
    );
    assert_eq!(sa.canonical, rec.canonical_action());
    assert_eq!(sa, rec.signed_action());
}

#[tokio::test]
async fn inbox_items_carry_signed_action() {
    let (w, mut link, ph) = app_world().await;
    let pa = pending_land(&w);
    let a = send(&w, &mut link, &ph.d, "box.inbox", json!({})).await;
    assert_eq!(a["ok"], true, "{a}");
    let items = a["result"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{a}");
    assert_eq!(
        items[0]["action"],
        serde_json::to_value(pa.record.signed_action()).unwrap(),
        "{a}"
    );
    assert_eq!(items[0]["app_signable"], true, "{a}");
    let sa: saiife_touch::SignedAction =
        serde_json::from_value(items[0]["action"].clone()).unwrap();
    assert_eq!(
        ring::digest::digest(&ring::digest::SHA256, &preimage_of(&sa)).as_ref(),
        challenge(&pa.record).as_slice()
    );
}

#[tokio::test]
async fn app_signable_false_for_arrow_summary() {
    // Pairing more than one device needs the user's local key (personal mode).
    let w = world().await;
    enrol_local_key(&w);
    let mut link = Link::open(&w).await;
    let ph = pair_app(&w, &mut link).await;
    approvals_on(&w);
    let (bd, soft) = pair_with_soft(&w, &mut link).await;
    let r = request_with_op(&w, "refund \u{2192} all");
    // The begin answer: the action is there, flagged not signable.
    let a = send(
        &w,
        &mut link,
        &ph.d,
        "workspace.touch.begin",
        begin_args("approval.approve", json!({"id": r.id})),
    )
    .await;
    assert_eq!(a["ok"], true, "{a}");
    assert_eq!(a["result"]["app_signable"], false, "{a}");
    assert!(a["result"]["action"]["canonical"]
        .as_str()
        .unwrap()
        .contains('\u{2192}'));
    // The app's proof for it is refused, and the request stays pending.
    let rid: u64 = a["result"]["request_id"].as_str().unwrap().parse().unwrap();
    let ch = touch_request(&a).challenge;
    let t = send_touch(
        &w,
        &mut link,
        &ph.d,
        "approval.approve",
        json!({"id": r.id}),
        ph.proof(rid, &ch),
    )
    .await;
    assert_eq!(t["error"], "forbidden", "{t}");
    assert_eq!(t["rule"], "touch_not_signable", "{t}");
    // L20: refused before the challenge is spent: the same begin answers
    // `touch_not_signable` again, not "used before" or "expired".
    let t = send_touch(
        &w,
        &mut link,
        &ph.d,
        "approval.approve",
        json!({"id": r.id}),
        ph.proof(rid, &ch),
    )
    .await;
    assert_eq!(t["rule"], "touch_not_signable", "{t}");
    assert_eq!(
        approval_state(&w, r.id),
        saiife_daemon::approvals::State::Pending
    );
    // The inbox flags a land with an arrow in its summary.
    let pa = pending_land(&w);
    assert!(w
        .boxes
        .set_pending_summary(pa.request_id, "land b-done \u{2192} main"));
    let i = send(&w, &mut link, &ph.d, "box.inbox", json!({})).await;
    assert_eq!(i["result"]["items"][0]["app_signable"], false, "{i}");
    assert!(i["result"]["items"][0]["action"].is_object(), "{i}");
    // The browser still approves the request.
    let a = touched_frame(
        &w,
        &mut link,
        &bd,
        &soft,
        "approval.approve",
        json!({"id": r.id}),
    )
    .await;
    assert_eq!(a["ok"], true, "{a}");
    assert_eq!(
        state_after_send(&w, r.id).await,
        saiife_daemon::approvals::State::SendFailed
    );
}

/// A connector request that sends `body` (shown as it is) to a target.
fn request_with_body(w: &World, body: &str) -> saiife_daemon::approvals::Request {
    use sha2::Digest as _;
    let mut n = new_connector(Some("deploy"));
    n.send.body_display = Some(body.into());
    n.send.body_sha256 = Some(saiife_wire::b64::hex(&sha2::Sha256::digest(
        body.as_bytes(),
    )));
    n.send.target = Some("POST https://api.stripe.com/v1/refunds".into());
    w.ctx
        .approvals
        .as_ref()
        .unwrap()
        .create(
            n,
            |_| Ok(None),
            Duration::from_secs(600),
            std::time::SystemTime::now(),
        )
        .unwrap()
}

/// WYSIWYS: the action the app signs for a guard approval shows the
/// connector, its target and its body, and binds the body's hash.
#[tokio::test]
async fn app_approval_signs_the_body() {
    let (w, mut link, ph) = app_world().await;
    let body = r#"{"amount":1250,"charge":"ch_1"}"#;
    let r = request_with_body(&w, body);
    let a = send(
        &w,
        &mut link,
        &ph.d,
        "workspace.touch.begin",
        begin_args("approval.approve", json!({"id": r.id})),
    )
    .await;
    assert_eq!(a["result"]["app_signable"], true, "{a}");
    let sa: saiife_touch::SignedAction =
        serde_json::from_value(a["result"]["action"].clone()).unwrap();
    let c: Value = serde_json::from_str(&sa.canonical).unwrap();
    let f = &c["fields"];
    assert_eq!(f["service"], "stripe", "{c}");
    assert_eq!(f["operation"], "refund", "{c}");
    assert_eq!(f["target"], "POST https://api.stripe.com/v1/refunds", "{c}");
    assert_eq!(f["body"], body, "{c}");
    assert_eq!(
        f["body_sha256"],
        r.body_sha256.clone().unwrap().as_str(),
        "{c}"
    );
    assert_eq!(f["shown"], "all", "{c}");
    let (rid, ch) = (
        a["result"]["request_id"]
            .as_str()
            .unwrap()
            .parse::<u64>()
            .unwrap(),
        touch_request(&a).challenge,
    );
    let t = send_touch(
        &w,
        &mut link,
        &ph.d,
        "approval.approve",
        json!({"id": r.id}),
        ph.proof(rid, &ch),
    )
    .await;
    assert_eq!(t["ok"], true, "{t}");
}

/// A body changed after the touch (the request now sends other bytes):
/// the daemon rebuilds the action from what it would execute, the
/// signature does not verify, and the request stays pending.
#[tokio::test]
async fn app_approval_body_changed_after_touch_refused() {
    use sha2::Digest as _;
    let (w, mut link, ph) = app_world().await;
    let r = request_with_body(&w, r#"{"amount":1250}"#);
    let (rid, ch) = begin_touch(
        &w,
        &mut link,
        &ph.d,
        "approval.approve",
        json!({"id": r.id}),
    )
    .await;
    // The stored request now sends another body.
    let path = saiife_daemon::approvals::dir_in(&w.state).join(format!("{}.json", r.id));
    let mut v: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let other = r#"{"amount":999999}"#;
    v["body_display"] = json!(other);
    v["body_sha256"] = json!(saiife_wire::b64::hex(&sha2::Sha256::digest(
        other.as_bytes()
    )));
    std::fs::write(&path, serde_json::to_vec(&v).unwrap()).unwrap();
    let t = send_touch(
        &w,
        &mut link,
        &ph.d,
        "approval.approve",
        json!({"id": r.id}),
        ph.proof(rid, &ch),
    )
    .await;
    assert_eq!(t["ok"], false, "{t}");
    assert_eq!(t["error"], "forbidden", "{t}");
    assert_eq!(
        approval_state(&w, r.id),
        saiife_daemon::approvals::State::Pending
    );
    assert_eq!(
        approval_records(&w)
            .iter()
            .filter(|v| field(v, "action") == "approved")
            .count(),
        0
    );
}

/// A body the app cannot show whole (too long for one field): the signed
/// action carries its hash and a cut summary, `shown = part`, so the begin
/// says `app_signable: false` and the app's proof is refused; the request
/// stays pending for the web or the machine.
#[tokio::test]
async fn app_approval_unsignable_body_refused() {
    let (w, mut link, ph) = app_world().await;
    let body = format!(r#"{{"memo":"{}"}}"#, "x".repeat(600));
    let r = request_with_body(&w, &body);
    let a = send(
        &w,
        &mut link,
        &ph.d,
        "workspace.touch.begin",
        begin_args("approval.approve", json!({"id": r.id})),
    )
    .await;
    assert_eq!(a["ok"], true, "{a}");
    assert_eq!(a["result"]["app_signable"], false, "{a}");
    let sa: saiife_touch::SignedAction =
        serde_json::from_value(a["result"]["action"].clone()).unwrap();
    let c: Value = serde_json::from_str(&sa.canonical).unwrap();
    assert_eq!(c["fields"]["shown"], "part", "{c}");
    assert!(c["fields"].get("body").is_none(), "{c}");
    assert!(
        c["fields"]["body_summary"]
            .as_str()
            .unwrap()
            .ends_with("..."),
        "{c}"
    );
    assert_eq!(
        c["fields"]["body_sha256"],
        r.body_sha256.clone().unwrap().as_str()
    );
    let rid: u64 = a["result"]["request_id"].as_str().unwrap().parse().unwrap();
    let t = send_touch(
        &w,
        &mut link,
        &ph.d,
        "approval.approve",
        json!({"id": r.id}),
        ph.proof(rid, &touch_request(&a).challenge),
    )
    .await;
    assert_eq!(t["rule"], "touch_not_signable", "{t}");
    assert_eq!(
        approval_state(&w, r.id),
        saiife_daemon::approvals::State::Pending
    );
}

#[tokio::test]
async fn expired_app_touch_refused() {
    use std::sync::atomic::Ordering;
    // Pairing more than one device needs the user's local key (personal mode).
    let (w, mut link, _bd, _soft, skew) = skewed_in(true).await;
    let ph = pair_app(&w, &mut link).await;
    approvals_on(&w);
    let r = make_request(&w, Some("deploy"));
    let (rid, ch) = begin_touch(
        &w,
        &mut link,
        &ph.d,
        "approval.approve",
        json!({"id": r.id}),
    )
    .await;
    skew.store(saiife_touch::CHALLENGE_TTL_SECS + 1, Ordering::SeqCst);
    let a = send_touch(
        &w,
        &mut link,
        &ph.d,
        "approval.approve",
        json!({"id": r.id}),
        ph.proof(rid, &ch),
    )
    .await;
    assert_eq!(a["error"], "forbidden", "{a}");
    assert_eq!(a["rule"], "touch_failed", "{a}");
    assert_eq!(
        approval_state(&w, r.id),
        saiife_daemon::approvals::State::Pending
    );
}

/// `workspace.hub.outbox` (security review 2026-12-01, M1): strict args, a
/// 16..=64 byte nonce, nothing to send on a fresh machine, never recorded;
/// and `workspace.sign` cannot be asked for a claim or a release, so link
/// gets a claim only for a pairing the owner accepted.
#[tokio::test]
async fn hub_outbox_is_strict_and_sign_makes_no_claims() {
    let w = world().await;
    let mut link = Link::open(&w).await;
    let before = records(&w).len();
    let nonce = b64::enc(&[1u8; 32]);
    let a = link
        .call(OP_WORKSPACE_HUB_OUTBOX, json!({"nonce": nonce}))
        .await;
    assert_eq!(a["ok"], true, "{a}");
    assert_eq!(a["claims"], json!([]), "{a}");
    assert_eq!(a["release"], Value::Null, "{a}");
    assert_eq!(a["release_id"], Value::Null, "{a}");
    for bad in [
        json!({}),
        json!({"nonce": b64::enc(&[1u8; 15])}),
        json!({"nonce": b64::enc(&[1u8; 65])}),
        json!({"nonce": nonce, "x": 1}),
    ] {
        let a = link.call(OP_WORKSPACE_HUB_OUTBOX, bad.clone()).await;
        assert_eq!(a["error"], "bad_request", "{bad} {a}");
    }
    for purpose in ["hub_claim", "hub_release"] {
        let a = link
            .call(
                OP_WORKSPACE_SIGN,
                json!({"purpose": purpose, "data": b64::enc(&[1u8; 64])}),
            )
            .await;
        assert_eq!(a["error"], "bad_request", "{purpose} {a}");
    }
    let a = link
        .call(OP_WORKSPACE_HUB_RELEASED, json!({"release": "x", "x": 1}))
        .await;
    assert_eq!(a["error"], "bad_request", "{a}");
    assert_eq!(records(&w).len(), before);
}

/// The answer to a claim counts only once the outbox gave that claim to the
/// link: the outbox marks what it hands out.
#[tokio::test]
async fn a_claim_answer_counts_only_after_the_outbox_handed_it_out() {
    use saiife_daemon::workspace::{ClaimAnswer, ClaimNoted};
    let w = world().await;
    let mut link = Link::open(&w).await;
    pair_device_via_hub(&w, &mut link).await;
    let ws = &w.ctx.workspace;
    let c = ws.hub_claims(ws.now()).remove(0);
    let claim = "0123456789abcdef0123456789abcdef";
    let note = || {
        ws.note_hub_claim(
            me(),
            None,
            &c.pair_session,
            &c.pair_id,
            &c.device_id,
            ClaimAnswer::Ok(claim),
            ws.now(),
        )
    };
    assert_eq!(note(), ClaimNoted::Unknown);
    let nonce = json!({"nonce": b64::enc(&[1u8; 32])});
    let a = link.call(OP_WORKSPACE_HUB_OUTBOX, nonce.clone()).await;
    assert_eq!(a["claims"].as_array().unwrap().len(), 1, "{a}");
    assert_eq!(a["claims"][0]["pair_session"], "S-hub", "{a}");
    assert_eq!(ws.activity_owner(), None);
    assert_eq!(note(), ClaimNoted::Confirmed);
    assert_eq!(ws.activity_owner().map(|o| o.uid), Some(me()));
    // Answered: not handed out again.
    let a = link.call(OP_WORKSPACE_HUB_OUTBOX, nonce).await;
    assert_eq!(a["claims"], json!([]), "{a}");
}

/// A user who accepted a hub pairing but has no answer from the hub yet owns
/// nothing: no batch in the outbox and none acked, before and after the
/// claim was handed out, and after a refusal.
#[tokio::test]
async fn nothing_is_served_before_the_claim_answer() {
    let w = world().await;
    enrol_local_key(&w);
    let mut link = Link::open(&w).await;
    pair_device_via_hub(&w, &mut link).await;
    no_batch_for(&w, &mut link).await;
    let claims = outbox_claims(&mut link).await;
    assert_eq!(claims.len(), 1, "{claims:?}");
    no_batch_for(&w, &mut link).await;
    answer_claim(&mut link, &claims[0], None).await;
    no_batch_for(&w, &mut link).await;
    // Confirmed: from now on the batches are this user's.
    pair_device_via_hub(&w, &mut link).await;
    let claims = outbox_claims(&mut link).await;
    answer_claim(&mut link, &claims[0], Some(CLAIM)).await;
    let (p, _rx) = put_batch(
        &w,
        &[activity_line(
            json!({"seq": 2, "kind": "lockdown", "action": "on"}),
        )],
    );
    let a = link
        .call(
            OP_WORKSPACE_HUB_OUTBOX,
            json!({"nonce": b64::enc(&[10u8; 32])}),
        )
        .await;
    assert_eq!(a["events"]["id"], p.id, "{a}");
}

/// `workspace.hub.claim` with a claim id makes the activity owner, with
/// another one replaces it, and with null ends that claim only. Each answer
/// that counted is recorded; one that fits no claim is not, and the link is
/// told nothing in any case.
#[tokio::test]
async fn claim_answer_op_confirms_the_owner() {
    let w = world().await;
    enrol_local_key(&w);
    let mut link = Link::open(&w).await;
    let ws = &w.ctx.workspace;
    let d = pair_device_via_hub(&w, &mut link).await;
    // The answer to a claim the outbox did not hand out yet.
    let queued = ws.hub_claims(ws.now()).remove(0);
    let early = json!({"pair_session": queued.pair_session, "pair_id": queued.pair_id,
                       "device_id": queued.device_id});
    let before = records(&w).len();
    answer_claim(&mut link, &early, Some(CLAIM)).await;
    assert_eq!(ws.activity_owner(), None);
    assert_eq!(records(&w).len(), before);
    let claims = outbox_claims(&mut link).await;
    assert_eq!(claims.len(), 1, "{claims:?}");
    answer_claim(&mut link, &claims[0], Some(CLAIM)).await;
    let o = ws.activity_owner().expect("an activity owner");
    assert_eq!((o.user.as_str(), o.uid, &*o.claim), (ME, me(), CLAIM));
    let all = records(&w);
    assert_eq!(all.len(), before + 1);
    let r = all.last().unwrap();
    assert_eq!(field(r, "action"), "activity_owner_confirmed", "{r}");
    assert_eq!(field(r, "device"), d.device_id().as_str(), "{r}");
    assert_eq!(field(r, "owner"), ME, "{r}");
    assert_eq!(r["uid"], me(), "{r}");
    // Answered once: the claim is gone, and the same answers again (also
    // another one) change and record nothing.
    assert!(outbox_claims(&mut link).await.is_empty());
    for again in [Some(CLAIM), Some(CLAIM2), None] {
        answer_claim(&mut link, &claims[0], again).await;
    }
    assert_eq!(ws.activity_owner(), Some(o.clone()));
    assert_eq!(records(&w).len(), before + 1);
    // Another claim id for a further pairing: the owner is replaced.
    pair_device_over(&w, &mut link, Some("S-2")).await;
    let claims = outbox_claims(&mut link).await;
    answer_claim(&mut link, &claims[0], Some(CLAIM2)).await;
    assert_eq!(ws.activity_owner().unwrap().claim, CLAIM2);
    assert_eq!(count_records(&w, "activity_owner_confirmed"), 2);
    // Refused: recorded, and the owner stays.
    pair_device_over(&w, &mut link, Some("S-3")).await;
    let claims = outbox_claims(&mut link).await;
    answer_claim(&mut link, &claims[0], None).await;
    assert_eq!(ws.activity_owner().unwrap().claim, CLAIM2);
    assert!(outbox_claims(&mut link).await.is_empty());
    assert_eq!(count_records(&w, "hub_claim_refused"), 1);
    assert_eq!(count_records(&w, "activity_owner_confirmed"), 2);
}

/// Another local user's link, even one who may hold the hub link, can
/// neither confirm nor refuse a user's claim, and is not told.
#[tokio::test]
async fn claim_answer_from_another_uid_changes_nothing() {
    let w = world().await;
    let mut link = Link::open(&w).await;
    pair_device_via_hub(&w, &mut link).await;
    let claims = outbox_claims(&mut link).await;
    let other = me().wrapping_add(1);
    // No right to the hub link at all: refused.
    let a = link_as(
        &w,
        other,
        OP_WORKSPACE_HUB_CLAIM,
        claim_args(&claims[0], Some(CLAIM)),
    )
    .await;
    assert_eq!(a["error"], "forbidden", "{a}");
    w.users.set(ALICE, other);
    pair_on_machine(&w, ALICE);
    let before = records(&w).len();
    for claim in [Some(CLAIM), None] {
        let args = claim_args(&claims[0], claim);
        let a = link_as(&w, other, OP_WORKSPACE_HUB_CLAIM, args).await;
        assert!(exact_keys(&a, &["id", "ok"]) && a["ok"] == true, "{a}");
        assert_eq!(w.ctx.workspace.activity_owner(), None);
    }
    assert_eq!(records(&w).len(), before);
    // The claim still waits for the answer its own link reports.
    assert_eq!(outbox_claims(&mut link).await.len(), 1);
    answer_claim(&mut link, &claims[0], Some(CLAIM)).await;
    assert_eq!(w.ctx.workspace.activity_owner().unwrap().uid, me());
}

/// Exactly the four keys, with ids of the right form; a refusal of the
/// request changes nothing and does not repeat what it got.
#[tokio::test]
async fn claim_answer_has_exact_args() {
    let w = world().await;
    let mut link = Link::open(&w).await;
    pair_device_via_hub(&w, &mut link).await;
    let claims = outbox_claims(&mut link).await;
    let good = claim_args(&claims[0], Some(CLAIM));
    let before = records(&w).len();
    let with = |k: &str, v: Value| {
        let mut a = good.clone();
        a[k] = v;
        a
    };
    let mut bad = vec![
        json!({}),
        with("x", 1.into()),
        with("release", "x".into()),
        with(CLAIM2, 1.into()),
    ];
    for k in ["pair_session", "pair_id", "device_id", "claim"] {
        let mut a = good.clone();
        a.as_object_mut().unwrap().remove(k);
        bad.push(a);
        for v in [json!(""), json!(1), json!([CLAIM]), json!(true)] {
            bad.push(with(k, v));
        }
    }
    for k in ["pair_session", "pair_id", "device_id"] {
        bad.push(with(k, Value::Null));
        bad.push(with(k, "a b".into()));
        bad.push(with(k, "x".repeat(256).into()));
    }
    for id in [
        CLAIM.to_uppercase(),
        CLAIM[1..].to_string(),
        format!("{CLAIM}0"),
        format!("{}g", &CLAIM[1..]),
    ] {
        bad.push(with("claim", id.into()));
    }
    for args in bad {
        let a = link.call(OP_WORKSPACE_HUB_CLAIM, args.clone()).await;
        assert_eq!(a["error"], "bad_request", "{args} {a}");
        let text = a.to_string().to_lowercase();
        assert!(!text.contains(&CLAIM[1..]) && !text.contains(CLAIM2), "{a}");
    }
    assert_eq!(w.ctx.workspace.activity_owner(), None);
    assert_eq!(records(&w).len(), before);
    let a = link.call(OP_WORKSPACE_HUB_CLAIM, good).await;
    assert!(exact_keys(&a, &["id", "ok"]), "{a}");
    assert_eq!(w.ctx.workspace.activity_owner().unwrap().uid, me());
}

/// Every file of the audit chain, as text.
fn audit_text(w: &World) -> String {
    fn walk(p: &Path, out: &mut String) {
        for e in std::fs::read_dir(p).unwrap().flatten() {
            if e.path().is_dir() {
                walk(&e.path(), out);
            } else {
                out.push_str(&String::from_utf8_lossy(&std::fs::read(e.path()).unwrap()));
            }
        }
    }
    let mut s = String::new();
    walk(&w.audit, &mut s);
    s
}

/// The claim id stays in the daemon: no record and no answer to the owner,
/// to the link or to another user has it.
#[tokio::test]
async fn claim_id_is_in_no_record_and_no_answer() {
    let w = world().await;
    enrol_local_key(&w);
    let mut link = Link::open(&w).await;
    let nonce = json!({"nonce": b64::enc(&[1u8; 32])});
    let mut said = Vec::new();
    for (session, claim) in [
        ("S-1", Some(CLAIM)),
        ("S-2", Some(CLAIM)),
        ("S-3", Some(CLAIM2)),
        ("S-4", None),
    ] {
        pair_device_over(&w, &mut link, Some(session)).await;
        let claims = outbox_claims(&mut link).await;
        for _ in 0..2 {
            let args = claim_args(&claims[0], claim);
            said.push(link.call(OP_WORKSPACE_HUB_CLAIM, args).await);
        }
        said.push(link.call(OP_WORKSPACE_HUB_OUTBOX, nonce.clone()).await);
        said.push(control(&w, OP_STATUS, json!({})).await);
        said.push(status_as(&w, me().wrapping_add(1)).await);
        said.push(control(&w, OP_WORKSPACE_DEVICES, json!({})).await);
    }
    assert_eq!(w.ctx.workspace.activity_owner().unwrap().claim, CLAIM2);
    let text = format!("{}{}", Value::Array(said), audit_text(&w));
    assert!(text.contains("activity_owner_confirmed"), "{text}");
    assert!(!text.contains(CLAIM) && !text.contains(CLAIM2), "{text}");
}

/// The control socket's `status` as `uid` gets it.
async fn status_as(w: &World, uid: u32) -> Value {
    let peer = PeerCred {
        uid,
        gid: uid,
        ..peer()
    };
    let req = Request {
        id: 1,
        op: OP_STATUS.into(),
        args: Map::new(),
    };
    let a = ops::dispatch(&w.ctx, &peer, req).await;
    assert_eq!(a["ok"], true, "{a}");
    a
}

/// `status` shows where the activity owner stands: the name only to that
/// user (and to admins), the rest to everybody.
#[tokio::test]
async fn status_says_waiting_then_confirmed_then_not_confirmed() {
    use std::sync::atomic::{AtomicU64, Ordering};
    let tmp = scratch();
    let state = tmp.path().join("state");
    let skew = Arc::new(AtomicU64::new(0));
    let s2 = Arc::clone(&skew);
    let (ws, _) = Workspace::open(dir_in(&state));
    let ws = ws.with_clock(Arc::new(move || now_secs() + s2.load(Ordering::SeqCst)));
    let w = build(tmp, state, ws).await;
    enrol_local_key(&w);
    let mut link = Link::open(&w).await;
    let other = me().wrapping_add(1);
    let shown = |mine: Value, others: Value| {
        let w = &w;
        async move {
            // A slow machine's lookup may take longer than `status` waits
            // for it, and the name is then left out: only that is repeated.
            let end = Instant::now() + Duration::from_secs(60);
            let s = loop {
                let s = status_as(w, me()).await;
                let a = &s["workspace"]["activity"];
                if *a == mine || *a != json!({"state": "on"}) || Instant::now() > end {
                    break s;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            };
            assert_eq!(s["workspace"]["activity"], mine, "{s}");
            assert!(s["workspace"]["refused_unsigned"].is_u64(), "{s}");
            let s = status_as(w, other).await;
            assert_eq!(s["workspace"]["activity"], others, "{s}");
        }
    };
    let same = |state: &str| (json!({"state": state}), json!({"state": state}));
    let (a, b) = same("none");
    shown(a, b).await;
    pair_device_via_hub(&w, &mut link).await;
    let (a, b) = same("waiting");
    shown(a, b).await;
    let claims = outbox_claims(&mut link).await;
    answer_claim(&mut link, &claims[0], Some(CLAIM)).await;
    shown(json!({"state": "on", "user": ME}), json!({"state": "on"})).await;
    // Released, paired again and refused.
    let ws = &w.ctx.workspace;
    ws.request_hub_release(ws.now(), me());
    let id = ws.hub_release_for(me(), ws.now()).unwrap();
    let a = link
        .call(OP_WORKSPACE_HUB_RELEASED, json!({"release": id}))
        .await;
    assert_eq!(a["ok"], true, "{a}");
    let (a, b) = same("none");
    shown(a, b).await;
    pair_device_over(&w, &mut link, Some("S-2")).await;
    let claims = outbox_claims(&mut link).await;
    answer_claim(&mut link, &claims[0], None).await;
    let (a, b) = same("not_confirmed");
    shown(a, b).await;
    // Paired again, and the hub never answers.
    pair_device_over(&w, &mut link, Some("S-3")).await;
    let (a, b) = same("waiting");
    shown(a, b).await;
    skew.store(
        saiife_daemon::workspace::HUB_CLAIM_TTL_SECS,
        Ordering::SeqCst,
    );
    let (a, b) = same("not_confirmed");
    shown(a, b).await;
}

/// Only a user who may hold the hub link reads the outbox.
#[tokio::test]
async fn hub_outbox_needs_a_device_or_pairing_right() {
    if me() == 0 {
        return; // root is always an admin
    }
    let tmp = scratch();
    let state = tmp.path().join("state");
    let (ws, _) = Workspace::open(dir_in(&state));
    let w = build_as(tmp, state, ws, DaemonMode::Locked, me().wrapping_add(1)).await;
    let mut link = Link::open(&w).await;
    let a = link
        .call(
            OP_WORKSPACE_HUB_OUTBOX,
            json!({"nonce": b64::enc(&[1u8; 32])}),
        )
        .await;
    assert_eq!(a["error"], "forbidden", "{a}");
    let a = link
        .call(OP_WORKSPACE_HUB_RELEASED, json!({"release": "x"}))
        .await;
    assert_eq!(a["error"], "forbidden", "{a}");
    let a = link
        .call(
            OP_WORKSPACE_HUB_CLAIM,
            json!({"pair_session": "S", "pair_id": b64::enc(&[1u8; 8]),
                   "device_id": "d-0123456789abcdef", "claim": null}),
        )
        .await;
    assert_eq!(a["error"], "forbidden", "{a}");
    let a = link
        .call(
            OP_WORKSPACE_HUB_RULES,
            json!({"msg": r#"{"t":"rules_ack_ok","chain":"x","seq":1}"#}),
        )
        .await;
    assert_eq!(a["error"], "forbidden", "{a}");
}

// ---- activity batches over the hub link (plan T-R1 Task 5) ----

/// core.git's `force-push` pattern: what a guard record's `rule` holds
/// (its id is in `rule_id`).
const FORCE_PUSH: &str = r"^git\s+push\b.*(?:--force\b|(?:^|\s)-f(?:\s|$))";

/// An audit line: `v` over a base record whose strings would all leak,
/// written now (after the activity owner was set).
fn activity_line(v: Value) -> bytes::Bytes {
    let mut base = json!({
        "v": 2, "ts": ops::now_ts(), "uid": me(), "agent": "claude",
        "project": "/home/u/zqproj", "tool": "Bash", "input": "zqcmd --token zqtok",
        "decision": "allow", "saiife": "1.0.0",
    });
    for (k, x) in v.as_object().unwrap() {
        base[k] = x.clone();
    }
    bytes::Bytes::from(serde_json::to_vec(&base).unwrap())
}

/// The epoch of the batches the tests make.
const EPOCH: &str = "00112233aabbccdd";

/// The args of `workspace.hub.events` for an `events_ok` for `p`.
fn ok_for(p: &Pending) -> Value {
    json!({"batch": p.id, "epoch": p.epoch, "n": p.n})
}

fn done(p: &Pending) -> Answer {
    Answer::Ok {
        epoch: p.epoch.clone(),
        n: p.n,
    }
}

/// The items of `lines` for `owner`, one for each event record.
fn items_of(lines: &[bytes::Bytes], owner: &saiife_daemon::workspace::ActivityOwner) -> Value {
    let item = |l: &bytes::Bytes| {
        let rec: saiife_audit::Record = serde_json::from_slice(l).unwrap();
        match to_activity(&rec, "hub", Some(owner)) {
            Mapped::Item(i) => Some(i.to_json()),
            Mapped::NotEvent => None,
            Mapped::Dropped => panic!("a dropped record: {l:?}"),
        }
    };
    let items = Value::Array(lines.iter().filter_map(item).collect());
    let now = saiife_daemon::workspace::now_secs();
    assert_eq!(saiife_wire::events::validate_items(&items, now), Ok(()));
    items
}

/// Makes a batch of `lines` for the current owner the pending one; with no
/// owner, one that another owner's worker left there.
fn put_batch(w: &World, lines: &[bytes::Bytes]) -> (Pending, oneshot::Receiver<Answer>) {
    let owner = w.ctx.workspace.activity_owner();
    let any = saiife_daemon::workspace::ActivityOwner {
        v: 2,
        user: ME.into(),
        uid: me(),
        sid: None,
        since: 0,
        claim: CLAIM.into(),
    };
    let items = items_of(lines, owner.as_ref().unwrap_or(&any));
    let p = Pending {
        id: w.ctx.activity.next_id(),
        epoch: EPOCH.into(),
        n: 42,
        claim: owner.as_ref().unwrap_or(&any).claim.clone(),
        canonical: canonical_items(&items).unwrap(),
        items,
        owner,
    };
    let rx = w.ctx.activity.put(p.clone());
    (p, rx)
}

fn exact_keys(v: &Value, keys: &[&str]) -> bool {
    let m = v.as_object().unwrap();
    m.len() == keys.len() && keys.iter().all(|k| m.contains_key(*k))
}

/// The outbox hands the link the pending batch as the contract's `events`
/// text, signed by the machine key under `EVENTS_DOMAIN_V2` over this
/// connection's nonce; `workspace.sign` cannot sign one. Never recorded.
#[tokio::test]
async fn hub_outbox_signs_events_over_nonce() {
    let (w, mut link, _d) = paired_via_hub().await;
    let before = records(&w).len();
    let raw = [3u8; 32];
    let nonce = b64::enc(&raw);
    let a = link
        .call(OP_WORKSPACE_HUB_OUTBOX, json!({"nonce": nonce}))
        .await;
    assert_eq!(a["events"], Value::Null, "{a}");
    let (p, _rx) = put_batch(
        &w,
        &[
            activity_line(
                json!({"seq": 7, "decision": "deny", "pack": "core.git", "rule": FORCE_PUSH, "rule_id": "force-push"}),
            ),
            activity_line(json!({"seq": 9, "kind": "lockdown", "action": "on"})),
        ],
    );
    let a = link
        .call(OP_WORKSPACE_HUB_OUTBOX, json!({"nonce": nonce}))
        .await;
    assert_eq!(a["ok"], true, "{a}");
    assert!(exact_keys(&a["events"], &["id", "msg"]), "{a}");
    assert_eq!(a["events"]["id"], p.id);
    let text = a["events"]["msg"].as_str().unwrap();
    let m: Value = serde_json::from_str(text).unwrap();
    assert!(
        exact_keys(&m, &["t", "v", "claim", "epoch", "n", "items", "sig"]),
        "{m}"
    );
    assert_eq!(m["t"], "events");
    assert!(m["v"].is_u64() && m["v"] == 2, "{m}");
    assert_eq!((&m["claim"], &m["epoch"]), (&json!(CLAIM), &json!(EPOCH)));
    assert_eq!(m["n"].as_u64(), Some(42));
    assert_eq!(m["items"], p.items);
    assert_eq!(m["items"].as_array().unwrap().len(), 2);
    let guard = m["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["kind"] == "guard_denied")
        .unwrap();
    assert_eq!(guard["attrs"]["rule"], "core.git/force-push", "{m}");
    // `items` is sent as the very bytes that were hashed.
    let canon = std::str::from_utf8(&p.canonical).unwrap();
    assert!(text.contains(&format!("\"items\":{canon},")), "{text}");
    let canonical = canonical_items(&m["items"]).unwrap();
    assert_eq!(canonical, p.canonical);
    let sig = b64::dec_n::<64>(m["sig"].as_str().unwrap()).unwrap();
    let mid = w.ctx.workspace.machine_id();
    let msg = events_msg_v2(&raw, &mid, &canonical, EPOCH, 42, CLAIM).unwrap();
    let key = machine_pub(&w);
    assert!(saiife_wire::sig::verify_p256_domain(
        &key,
        EVENTS_DOMAIN_V2,
        &msg,
        &sig
    ));
    let other = events_msg_v2(&[4u8; 32], &mid, &canonical, EPOCH, 42, CLAIM).unwrap();
    assert!(!saiife_wire::sig::verify_p256_domain(
        &key,
        EVENTS_DOMAIN_V2,
        &other,
        &sig
    ));
    assert!(!saiife_wire::sig::verify_p256_domain(
        &key,
        saiife_wire::seal::HUB_CLAIM_DOMAIN,
        &msg,
        &sig
    ));
    for purpose in ["hub_events", "events"] {
        let a = link
            .call(
                OP_WORKSPACE_SIGN,
                json!({"purpose": purpose, "data": b64::enc(&msg)}),
            )
            .await;
        assert_eq!(a["error"], "bad_request", "{purpose} {a}");
    }
    assert_eq!(records(&w).len(), before);
}

/// End to end: records full of free text go through the hub target's
/// worker, the outbox and the answer op; the message the link sends holds
/// only vocabulary, and no `seq`; the hub's `events_ok` moves the cursor.
#[tokio::test]
async fn events_message_carries_no_free_text() {
    let (w, mut link, _d) = paired_via_hub().await;
    let markers = [
        "zqcmd",
        "zqtok",
        "zqproj",
        "zqservice",
        "zqop",
        "zqnote",
        "zquser",
        "zqsess",
        "zqreason",
        "zqlabel",
        "zqdevice",
        "zqpack",
        "zqrule",
        "zqtarget",
        "zqdataset",
        "zqcolumn",
        "zqhost",
        "AKIAZZZZZZZZZZZZZZZZ",
    ];
    let mut lines = Vec::new();
    let mut seq = 77_700_000_000u64;
    let mut add = |v: Value| {
        seq += 1;
        let mut v = v;
        v["seq"] = seq.into();
        for k in [
            "user",
            "session",
            "reason",
            "service",
            "operation",
            "note",
            "host",
        ] {
            if v.get(k).is_none() {
                v[k] = format!("zq{k}").into();
            }
        }
        lines.push(activity_line(v));
    };
    add(
        json!({"decision": "deny", "pack": "zqpack", "rule": "zqrule", "rule_id": "zqrule",
        "reason": "zqreason AKIAZZZZZZZZZZZZZZZZ"}),
    );
    add(
        json!({"decision": "deny", "pack": "core.git", "rule": FORCE_PUSH, "rule_id": "force-push"}),
    );
    add(json!({"decision": "deny", "pack": "acct.zqpack", "rule": "zqrule", "rule_id": "zqrule"}));
    add(
        json!({"kind": "approval", "action": "created", "decision": "ask", "id": 7,
        "approval": 7, "type": "connector", "service": "zqservice",
        "operation": "zqop", "note": "zqnote"}),
    );
    add(
        json!({"kind": "approval", "action": "approved", "decision": "approved", "id": 7,
        "approval": 7, "type": "connector", "touch": {"via": "app", "label": "zqlabel",
        "kind": "zqdevice"}, "workspace": {"device": "zqdevice", "label": "zqlabel"}}),
    );
    add(json!({"kind": "box", "action": "land", "via": "web", "request": "zqop"}));
    add(json!({"kind": "lockdown", "action": "on"}));
    add(json!({"kind": "forward", "event": "failing", "target": "zqtarget"}));
    add(json!({"kind": "blind_reveal", "dataset": "zqdataset", "column": "zqcolumn"}));
    add(
        json!({"decision": "deny", "ts": "zqts", "pack": "core.git", "rule": FORCE_PUSH, "rule_id": "force-push"}),
    );
    // A hub target of its own, on a log of its own.
    let tmp = scratch();
    let (audit, state) = (tmp.path().join("log"), tmp.path().join("root"));
    std::fs::create_dir_all(&audit).unwrap();
    let ctx_host: Arc<dyn Host> = w.ctx.clone();
    let (appended, rx) = tokio::sync::watch::channel(0u64);
    let fw = Forwarders::default();
    fw.configure(Setup {
        audit_dir: audit.clone(),
        state_dir: state.clone(),
        appended: rx,
        clock: Arc::new(SystemClock::default()),
        host: Arc::downgrade(&ctx_host),
        make: Arc::new(|_, _| Err("no transport".into())),
        activity: Arc::clone(&w.ctx.activity),
        send_timeout: Duration::from_secs(1),
    });
    let cfg = saiife_policy::ForwardCfg::Hub {
        level: Default::default(),
    };
    fw.apply(&[("hub".to_string(), cfg)].into_iter().collect())
        .await;
    let end = Instant::now() + Duration::from_secs(20);
    let wait = |what: &'static str| {
        assert!(Instant::now() < end, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(5))
    };
    // Its first state: from here on every line is read.
    let file = hub_state_path(&state, "hub");
    while !file.exists() {
        wait("the state file").await;
    }
    let mut log = Vec::new();
    for l in &lines {
        log.extend_from_slice(l);
        log.push(b'\n');
    }
    std::fs::write(audit.join("2000-01.jsonl"), log).unwrap();
    appended.send_modify(|n| *n += 1);
    let p = loop {
        match w.ctx.activity.pending() {
            Some(p) => break p,
            None => wait("a batch").await,
        }
    };
    let a = link
        .call(
            OP_WORKSPACE_HUB_OUTBOX,
            json!({"nonce": b64::enc(&[5u8; 32])}),
        )
        .await;
    assert_eq!(a["events"]["id"], p.id, "{a}");
    let text = a["events"]["msg"].as_str().unwrap().to_string();
    // The signature is random and may hold a short marker by chance: the
    // checks run over the message without exactly its value.
    let text = {
        let m: Value = serde_json::from_str(&text).unwrap();
        let sig = m["sig"].as_str().unwrap();
        let b64u = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_');
        assert!(sig.len() == 86 && sig.bytes().all(b64u), "{text}");
        let quoted = format!("\"sig\":\"{sig}\"");
        assert_eq!(text.matches(&quoted).count(), 1, "{text}");
        text.replace(&quoted, "\"sig\":\"\"")
    };
    assert!(!text.contains("77700000"), "a seq in {text}");
    let a = link.call(OP_WORKSPACE_HUB_EVENTS, ok_for(&p)).await;
    assert_eq!(a["ok"], true, "{a}");
    loop {
        let s: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        if s["in_flight"].is_null() && s["cursor"]["seq"] == seq {
            break;
        }
        wait("the cursor").await;
    }
    fw.stop_all().await;
    assert_eq!(w.ctx.activity.pending(), None);
    for m in markers {
        assert!(!text.contains(m), "{m} in {text}");
    }
    assert!(!text.contains("zq"), "{text}");
    let mut m: Value = serde_json::from_str(&text).unwrap();
    m.as_object_mut().unwrap().remove("sig");
    fn strings(v: &Value, out: &mut Vec<String>) {
        match v {
            Value::String(s) => out.push(s.clone()),
            Value::Array(a) => a.iter().for_each(|x| strings(x, out)),
            Value::Object(o) => o.iter().for_each(|(k, x)| {
                out.push(k.clone());
                strings(x, out)
            }),
            _ => {}
        }
    }
    let mut all = Vec::new();
    strings(&m, &mut all);
    for s in all {
        assert!(
            s.bytes().all(|c| matches!(c,
                b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b':' | b'/' | b'-')),
            "{s:?} in {text}"
        );
    }
    let kinds: Vec<&str> = m["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["kind"].as_str().unwrap())
        .collect();
    for k in [
        "guard_denied",
        "approval_parked",
        "approval_decided",
        "box_landed",
        "lockdown",
        "forward_failing",
    ] {
        assert!(kinds.contains(&k), "{k} missing from {kinds:?}");
    }
    let mut rules: Vec<&str> = m["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|i| i["kind"] == "guard_denied")
        .map(|i| i["attrs"]["rule"].as_str().unwrap())
        .collect();
    rules.sort();
    rules.dedup();
    assert_eq!(rules, ["acct", "core.git/force-push", "user"], "{text}");
}

/// `workspace.hub.events`: exactly `{batch, epoch, n}` or `{batch, after}`;
/// only for the pending batch (and its `epoch` and `n`); only from the
/// activity owner's link.
#[tokio::test]
async fn hub_events_op_refuses_extra_keys_and_non_link_peer() {
    let (w, mut link, _d) = paired_via_hub().await;
    let before = records(&w).len();
    let (p, mut rx) = put_batch(
        &w,
        &[activity_line(
            json!({"seq": 5, "decision": "deny", "pack": "core.git", "rule": FORCE_PUSH, "rule_id": "force-push"}),
        )],
    );
    let id = p.id;
    for bad in [
        json!({}),
        json!({"batch": id}),
        json!({"epoch": EPOCH, "n": 42}),
        json!({"after": 5}),
        json!({"batch": id, "epoch": EPOCH}),
        json!({"batch": id, "n": 42}),
        json!({"batch": id, "to": 5}),
        json!({"batch": id, "epoch": EPOCH, "n": 42, "after": 3}),
        json!({"batch": id, "n": 42, "after": 3}),
        json!({"batch": id, "epoch": EPOCH, "n": 42, "to": 5}),
        json!({"batch": id, "epoch": EPOCH, "n": 42, "release": "x"}),
        json!({"batch": id, "epoch": EPOCH, "n": 42, "claim": CLAIM}),
        json!({"batch": id.to_string(), "epoch": EPOCH, "n": 42}),
        json!({"batch": id, "epoch": EPOCH, "n": -1}),
        json!({"batch": id, "epoch": EPOCH, "n": 0}),
        json!({"batch": id, "epoch": EPOCH, "n": 1u64 << 53}),
        json!({"batch": id, "epoch": EPOCH, "n": 42.0}),
        json!({"batch": id, "epoch": EPOCH, "n": Value::Null}),
        json!({"batch": id, "epoch": EPOCH.to_uppercase(), "n": 42}),
        json!({"batch": id, "epoch": "0011", "n": 42}),
        json!({"batch": id, "epoch": 11, "n": 42}),
        json!({"batch": id, "after": "3"}),
        json!({"batch": id, "after": Value::Null}),
    ] {
        let a = link.call(OP_WORKSPACE_HUB_EVENTS, bad.clone()).await;
        assert_eq!(a["error"], "bad_request", "{bad} {a}");
        assert!(!a.to_string().contains(CLAIM), "{a}");
    }
    assert_eq!(w.ctx.activity.pending(), Some(p.clone()));
    // Another batch, epoch or number: ignored, still `{}`.
    for other in [
        json!({"batch": id + 1, "epoch": EPOCH, "n": 42}),
        json!({"batch": id, "epoch": EPOCH, "n": 41}),
        json!({"batch": id, "epoch": "00112233aabbccde", "n": 42}),
    ] {
        let a = link.call(OP_WORKSPACE_HUB_EVENTS, other.clone()).await;
        assert!(exact_keys(&a, &["id", "ok"]), "{other} {a}");
        assert_eq!(a["ok"], true, "{other} {a}");
    }
    assert_eq!(w.ctx.activity.pending(), Some(p.clone()));
    let a = link
        .call(OP_WORKSPACE_HUB_EVENTS, json!({"batch": id, "after": 30}))
        .await;
    assert_eq!(a["ok"], true, "{a}");
    assert_eq!(rx.try_recv(), Ok(Answer::Later(30)));
    assert_eq!(w.ctx.activity.pending(), None);
    assert_eq!(records(&w).len(), before);

    if me() == 0 {
        return; // root is always an admin
    }
    let tmp = scratch();
    let state = tmp.path().join("state");
    let (ws, _) = Workspace::open(dir_in(&state));
    let w = build_as(tmp, state, ws, DaemonMode::Locked, me().wrapping_add(1)).await;
    let mut link = Link::open(&w).await;
    let (p, _rx) = put_batch(
        &w,
        &[activity_line(
            json!({"seq": 5, "decision": "deny", "pack": "core.git", "rule": FORCE_PUSH, "rule_id": "force-push"}),
        )],
    );
    let a = link.call(OP_WORKSPACE_HUB_EVENTS, ok_for(&p)).await;
    assert_eq!(a["error"], "forbidden", "{a}");
    assert_eq!(a["rule"], "not_activity_owner", "{a}");
    assert_eq!(w.ctx.activity.pending(), Some(p));
}

/// Security review of 92841e79: only the owner of an active paired device
/// (who is also the activity owner) gets the activity batch
/// and may answer it. A local user who may pair
/// (here the broker's own admin uid once the device's owner names another
/// uid) gets `events: null` and cannot ack the batch away.
#[tokio::test]
async fn activity_batch_only_for_the_device_owner() {
    let (w, mut link, _d) = paired_via_hub().await;
    let (p, mut rx) = put_batch(
        &w,
        &[activity_line(
            json!({"seq": 5, "decision": "deny", "pack": "core.git", "rule": FORCE_PUSH, "rule_id": "force-push"}),
        )],
    );
    let nonce = json!({"nonce": b64::enc(&[6u8; 32])});
    // The device's owner is now another uid; this peer still may pair.
    w.users.set(ME, me().wrapping_add(7));
    let a = link.call(OP_WORKSPACE_HUB_OUTBOX, nonce.clone()).await;
    assert_eq!(a["ok"], true, "{a}");
    assert_eq!(a["events"], Value::Null, "{a}");
    for ack in [ok_for(&p), json!({"batch": p.id, "after": 1})] {
        let a = link.call(OP_WORKSPACE_HUB_EVENTS, ack.clone()).await;
        assert_eq!(a["error"], "forbidden", "{ack} {a}");
        assert_eq!(a["rule"], "not_activity_owner", "{ack} {a}");
    }
    assert_eq!(w.ctx.activity.pending(), Some(p.clone()));
    assert!(rx.try_recv().is_err());
    // A user with no device at all who may pair: the same.
    let w2 = world().await;
    let mut l2 = Link::open(&w2).await;
    let (p2, _rx2) = put_batch(
        &w2,
        &[activity_line(
            json!({"seq": 1, "kind": "lockdown", "action": "on"}),
        )],
    );
    let a = l2.call(OP_WORKSPACE_HUB_OUTBOX, nonce.clone()).await;
    assert_eq!(a["ok"], true, "{a}");
    assert_eq!(a["events"], Value::Null, "{a}");
    let a = l2.call(OP_WORKSPACE_HUB_EVENTS, ok_for(&p2)).await;
    assert_eq!(a["error"], "forbidden", "{a}");
    assert_eq!(a["rule"], "not_activity_owner", "{a}");
    assert_eq!(w2.ctx.activity.pending(), Some(p2));
    // The owner gets the batch and acks it.
    w.users.set(ME, me());
    let a = link.call(OP_WORKSPACE_HUB_OUTBOX, nonce).await;
    assert_eq!(a["events"]["id"], p.id, "{a}");
    let a = link.call(OP_WORKSPACE_HUB_EVENTS, ok_for(&p)).await;
    assert_eq!(a["ok"], true, "{a}");
    assert_eq!(rx.try_recv(), Ok(done(&p)));
    assert_eq!(w.ctx.activity.pending(), None);
}

/// A link connection of another local uid (a peer this process cannot be
/// on the socket), straight into the link dispatcher.
async fn link_as(w: &World, uid: u32, op: &str, args: Value) -> Value {
    let conn = ops::Conn::new(
        PeerCred {
            uid,
            gid: uid,
            pid: std::process::id(),
            sid: None,
            group_sids: Vec::new(),
        },
        None,
    );
    let req = Request {
        id: 1,
        op: op.into(),
        args: args.as_object().unwrap().clone(),
    };
    saiife_daemon::workspace_ops::dispatch_link(&w.ctx, &conn, req).await
}

/// An active device of `user`, paired on the machine (no hub session).
fn pair_on_machine(w: &World, user: &str) {
    let ws = &w.ctx.workspace;
    let d = TestDevice::generate();
    let now = ws.now();
    let o = ws.begin_pair(user, None, now).unwrap();
    let pubkey = d.public_raw();
    let req = saiife_wire::pair::PairRequest {
        pair_id: o.pair_id.clone(),
        device_pub: b64::enc(&pubkey),
        label: "phone".into(),
        proof: b64::enc(&pair::proof(&o.secret, &o.pair_id, &pubkey)),
        passkey: None,
        app_key: None,
        read_key: None,
    };
    ws.finish_pair(&req, now).unwrap();
    let dev = ws.confirm_pair(&o.pair_id, true, now).unwrap().unwrap();
    assert_eq!(dev.owner_user, user);
}

/// Another local uid's `audit.append` guard denies never become activity,
/// even when the record claims the owner's uid (the daemon stamps the
/// peer's): 50 forged denies and one of the owner's give one item, count 1.
#[tokio::test]
async fn audit_append_from_other_uid_never_reaches_a_batch() {
    let (w, _link, _d) = paired_via_hub().await;
    let other = me().wrapping_add(1);
    let rec = json!({"v": 2, "uid": me(), "agent": "claude", "project": "/p", "tool": "Bash",
        "input": "git push -f", "decision": "deny", "pack": "core.git", "rule": "x",
        "rule_id": "force-push", "saiife": "1.0.0"});
    let append = |uid: u32| {
        let peer = PeerCred {
            uid,
            gid: uid,
            pid: std::process::id(),
            sid: None,
            group_sids: Vec::new(),
        };
        let req = Request {
            id: 1,
            op: saiife_ipc::msg::OP_AUDIT_APPEND.into(),
            args: json!({"rec": rec.clone()}).as_object().unwrap().clone(),
        };
        let ctx = Arc::clone(&w.ctx);
        async move { ops::dispatch(&ctx, &peer, req).await }
    };
    for _ in 0..50 {
        let a = append(other).await;
        assert_eq!(a["ok"], true, "{a}");
    }
    let a = append(me()).await;
    assert_eq!(a["ok"], true, "{a}");
    let all = saiife_audit::store::read_all(&w.audit).records;
    let guards: Vec<_> = all.iter().filter(|r| r.kind() == "guard").collect();
    assert_eq!(guards.len(), 51);
    assert_eq!(guards.iter().filter(|r| r.uid == Some(other)).count(), 50);
    let lines: Vec<bytes::Bytes> = all
        .iter()
        .map(|r| bytes::Bytes::from(serde_json::to_vec(r).unwrap()))
        .collect();
    let host: &dyn Host = w.ctx.as_ref();
    let owner = host.activity_owner().expect("an activity owner");
    assert_eq!(owner.uid, me());
    let items = items_of(&lines, &owner);
    let denied: Vec<&Value> = items
        .as_array()
        .unwrap()
        .iter()
        .filter(|i| i["kind"] == "guard_denied")
        .collect();
    assert_eq!(denied.len(), 1, "{items}");
    assert_eq!(denied[0]["count"], 1, "{items}");
    assert_eq!(denied[0]["attrs"]["rule"], "core.git/force-push");
}

/// The link of this test's uid is given no batch and cannot ack it; the
/// batch stays pending.
async fn no_batch_for(w: &World, link: &mut Link) {
    let (p, mut rx) = put_batch(
        w,
        &[activity_line(
            json!({"seq": 1, "kind": "lockdown", "action": "on"}),
        )],
    );
    let a = link
        .call(
            OP_WORKSPACE_HUB_OUTBOX,
            json!({"nonce": b64::enc(&[10u8; 32])}),
        )
        .await;
    assert_eq!(a["ok"], true, "{a}");
    assert_eq!(a["events"], Value::Null, "{a}");
    for ack in [ok_for(&p), json!({"batch": p.id, "after": 1})] {
        let a = link.call(OP_WORKSPACE_HUB_EVENTS, ack.clone()).await;
        assert_eq!(a["error"], "forbidden", "{ack} {a}");
        assert_eq!(a["rule"], "not_activity_owner", "{ack} {a}");
    }
    assert_eq!(w.ctx.activity.pending(), Some(p));
    assert!(rx.try_recv().is_err());
}

/// The marker's uid and SID match the peer, and the peer owns an active
/// device, but the marker's user name now resolves to another uid (the uid
/// was reused under another name): no activity.
#[tokio::test]
async fn activity_owner_whose_name_moved_to_another_uid_gets_nothing() {
    let (w, mut link, _d) = paired_via_hub().await;
    w.users.set(ME, me().wrapping_add(7));
    w.users.set(ALICE, me());
    pair_on_machine(&w, ALICE);
    let o = w.ctx.workspace.activity_owner().unwrap();
    assert_eq!((o.user.as_str(), o.uid), (ME, me()));
    no_batch_for(&w, &mut link).await;
}

/// A valid marker whose user no longer owns an active device (it was
/// revoked): no activity.
#[tokio::test]
async fn activity_owner_without_an_active_device_gets_nothing() {
    let (w, mut link, d) = paired_via_hub().await;
    assert!(w.ctx.workspace.revoke(&d.device_id()).unwrap());
    assert_eq!(w.ctx.workspace.activity_owner().unwrap().uid, me());
    no_batch_for(&w, &mut link).await;
}

/// Owning an active device is not enough.
/// The owner hub-paired, so the activity is theirs; another local user who
/// may pair pairs a device of their own (not over the hub) and so owns an
/// active device too. That user's link gets `events: null`, cannot ack the
/// batch, and the batch stays for the owner, whose link then gets and acks it.
#[tokio::test]
async fn approver_who_pairs_a_device_gets_no_activity() {
    let (w, mut link, _d) = paired_via_hub().await;
    let other = me().wrapping_add(1);
    w.users.set(ALICE, other);
    // alice's own device, paired on the machine (no hub session).
    pair_on_machine(&w, ALICE);
    assert_eq!(w.ctx.workspace.activity_owner().unwrap().uid, me());
    let (p, mut rx) = put_batch(
        &w,
        &[activity_line(
            json!({"seq": 5, "decision": "deny", "pack": "core.git", "rule": FORCE_PUSH, "rule_id": "force-push"}),
        )],
    );
    let nonce = json!({"nonce": b64::enc(&[8u8; 32])});
    let a = link_as(&w, other, OP_WORKSPACE_HUB_OUTBOX, nonce.clone()).await;
    assert_eq!(a["ok"], true, "{a}");
    assert_eq!(a["events"], Value::Null, "{a}");
    for ack in [ok_for(&p), json!({"batch": p.id, "after": 1})] {
        let a = link_as(&w, other, OP_WORKSPACE_HUB_EVENTS, ack.clone()).await;
        assert_eq!(a["error"], "forbidden", "{ack} {a}");
        assert_eq!(a["rule"], "not_activity_owner", "{ack} {a}");
    }
    assert_eq!(w.ctx.activity.pending(), Some(p.clone()));
    assert!(rx.try_recv().is_err());
    // The owner's link gets the batch and acks it.
    let a = link.call(OP_WORKSPACE_HUB_OUTBOX, nonce).await;
    assert_eq!(a["events"]["id"], p.id, "{a}");
    let a = link.call(OP_WORKSPACE_HUB_EVENTS, ok_for(&p)).await;
    assert_eq!(a["ok"], true, "{a}");
    assert_eq!(rx.try_recv(), Ok(done(&p)));
    assert_eq!(w.ctx.activity.pending(), None);
}

/// No activity owner (a device paired on the machine, never over the hub):
/// the device's owner gets `events: null` and cannot ack (fail closed).
#[tokio::test]
async fn no_marker_no_activity() {
    let (w, mut link, _d) = paired().await;
    assert_eq!(w.ctx.workspace.activity_owner(), None);
    let (p, mut rx) = put_batch(
        &w,
        &[activity_line(
            json!({"seq": 1, "kind": "lockdown", "action": "on"}),
        )],
    );
    let a = link
        .call(
            OP_WORKSPACE_HUB_OUTBOX,
            json!({"nonce": b64::enc(&[9u8; 32])}),
        )
        .await;
    assert_eq!(a["ok"], true, "{a}");
    assert_eq!(a["events"], Value::Null, "{a}");
    let a = link.call(OP_WORKSPACE_HUB_EVENTS, ok_for(&p)).await;
    assert_eq!(a["error"], "forbidden", "{a}");
    assert_eq!(a["rule"], "not_activity_owner", "{a}");
    assert_eq!(w.ctx.activity.pending(), Some(p));
    assert!(rx.try_recv().is_err());
}

/// A batch built for another activity owner than the current one (here:
/// the same user, but owner since another time) is never served or acked
/// by the current owner's link: it is dropped and its worker told so. The
/// same for another claim confirmed in the same second.
#[tokio::test]
async fn a_batch_of_another_owner_is_neither_served_nor_acked() {
    let (w, mut link, _d) = paired_via_hub().await;
    let lines = [activity_line(
        json!({"seq": 5, "decision": "deny", "pack": "core.git", "rule": FORCE_PUSH, "rule_id": "force-push"}),
    )];
    let by_claim = std::cell::Cell::new(false);
    let stale = |w: &World| {
        let (mut p, _) = put_batch(w, &lines);
        let mut o = w.ctx.workspace.activity_owner().unwrap();
        if by_claim.get() {
            o.claim = CLAIM2.into();
            p.claim = CLAIM2.into();
        } else {
            o.since = o.since.saturating_sub(1);
        }
        p.owner = Some(o);
        let rx = w.ctx.activity.put(p.clone());
        (p, rx)
    };
    let nonce = json!({"nonce": b64::enc(&[11u8; 32])});
    for claim in [false, true] {
        by_claim.set(claim);
        let (_p, mut rx) = stale(&w);
        let a = link.call(OP_WORKSPACE_HUB_OUTBOX, nonce.clone()).await;
        assert_eq!(a["ok"], true, "{a}");
        assert_eq!(a["events"], Value::Null, "{a}");
        assert_eq!(rx.try_recv(), Ok(Answer::Rebuild));
        assert_eq!(w.ctx.activity.pending(), None);
        for ack in [json!({"epoch": EPOCH, "n": 42}), json!({"after": 1})] {
            let (p, mut rx) = stale(&w);
            let mut args = ack.clone();
            args["batch"] = p.id.into();
            let a = link.call(OP_WORKSPACE_HUB_EVENTS, args).await;
            assert_eq!(a["ok"], true, "{ack} {a}");
            assert_eq!(rx.try_recv(), Ok(Answer::Rebuild), "{ack}");
            assert_eq!(w.ctx.activity.pending(), None, "{ack}");
        }
    }
    // Built for the current owner: served and acked.
    let (p, mut rx) = put_batch(&w, &lines);
    let a = link.call(OP_WORKSPACE_HUB_OUTBOX, nonce).await;
    assert_eq!(a["events"]["id"], p.id, "{a}");
    let a = link.call(OP_WORKSPACE_HUB_EVENTS, ok_for(&p)).await;
    assert_eq!(a["ok"], true, "{a}");
    assert_eq!(rx.try_recv(), Ok(done(&p)));
}

// ---- account rules over the hub link ----

use saiife_daemon::account_rules::engine::{self as rules_engine, Input as RulesInput, Outcome};
use saiife_daemon::account_rules::store::Store as RulesStore;
use saiife_org::personal::{genesis, next_policy};
use saiife_org::verify::{verify_genesis, RP_CLI};
use saiife_org::{Chain, OrgSig, SignedStatement, Statement};
use saiife_policy::account::{bundle_sha256, canonical_bytes, Bundle, Item, ItemKind};
use saiife_wire::rules::{rules_ack_msg, RULES_ACK_DOMAIN};

const RULES_ORG: &str = "acct_0123456789abcdef0123456789abcdef";

/// The account as the hub holds it: its key and its chain's head.
struct Acct {
    soft: SoftAuthenticator,
    head: Statement,
    chain: String,
}

/// A statement signed by `soft` (one CLI touch), as the hub serves it.
fn sign_stmt(st: Statement, soft: &SoftAuthenticator) -> Vec<u8> {
    let ch = st.challenge().unwrap();
    serde_json::to_vec(&SignedStatement {
        statement: st,
        sigs: vec![OrgSig::Touch {
            member: "owner".into(),
            assertion: soft.assert_ctap(RP_CLI, &ch),
        }],
    })
    .unwrap()
}

/// One page item: statement, bundle, the hub's refusal.
type PageItem = (Vec<u8>, Option<Vec<u8>>, Option<&'static str>);

impl Acct {
    /// The next policy statement (`b`'s rules; `None`: none), signed.
    fn next(&mut self, b: Option<&Bundle>) -> PageItem {
        let bytes = b.map(canonical_bytes);
        let st = next_policy(&self.head, bytes.as_deref().map(bundle_sha256), now_secs());
        self.head = st.clone();
        (sign_stmt(st, &self.soft), bytes, None)
    }

    fn page(&self, items: &[PageItem], head: u64) -> String {
        json!({
            "t": "rules", "org": RULES_ORG, "chain": self.chain, "head": head,
            "statements": items.iter().map(|i| b64::enc(&i.0)).collect::<Vec<_>>(),
            "bundles": items.iter().map(|i| i.1.as_deref().map(b64::enc)).collect::<Vec<_>>(),
            "refused": items.iter().map(|i| i.2).collect::<Vec<_>>(),
        })
        .to_string()
    }
}

fn rules_dir(w: &World) -> PathBuf {
    w.state.join("account-rules")
}

/// A personal broker whose config follows a freshly pinned chain
/// (`[account_rules]` with `loosen`, `chain.json` at the genesis), its
/// account rules opened as the start does, and a link of the owner of a
/// paired device (only that link passes account-rules messages).
async fn rules_world(loosen: &str) -> (World, Acct, Link, TestDevice) {
    use std::os::unix::fs::PermissionsExt;
    let w = world().await;
    std::fs::set_permissions(&w.state, std::fs::Permissions::from_mode(0o700)).unwrap();
    let soft = SoftAuthenticator::new_es256();
    let mut rpub = vec![7u8; 65];
    rpub[0] = 0x04;
    let now = now_secs();
    let g = genesis(
        RULES_ORG,
        soft.credential(RP_CLI, 0, "k"),
        b64::enc(&rpub),
        now,
    );
    let signed: SignedStatement = serde_json::from_slice(&sign_stmt(g, &soft)).unwrap();
    let head = verify_genesis(&signed, now).unwrap();
    let config = w.state.join("config.toml");
    std::fs::write(
        &config,
        format!(
            "version = 2\n\n[account_rules]\nchain = \"{}\"\nhead = \"{}\"\nloosen = \"{loosen}\"\n",
            head.org_id, head.hash
        ),
    )
    .unwrap();
    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o600)).unwrap();
    let mut store = RulesStore::open(rules_dir(&w), false).unwrap();
    store.save_chain(&Chain::new(head.clone())).unwrap();
    w.ctx.account_rules.open(&w.ctx).await.unwrap();
    assert!(w.ctx.account_rules.enabled());
    let a = Acct {
        soft,
        head: head.statement,
        chain: head.org_id,
    };
    let mut link = Link::open(&w).await;
    let d = pair_device(&w, &mut link).await;
    (w, a, link, d)
}

/// The outbox's `rules` for the connection of `nonce`: (id, parsed msg).
async fn rules_out(link: &mut Link, nonce: &[u8]) -> Vec<(u64, Value)> {
    let a = link
        .call(OP_WORKSPACE_HUB_OUTBOX, json!({"nonce": b64::enc(nonce)}))
        .await;
    assert_eq!(a["ok"], true, "{a}");
    a["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            assert!(exact_keys(r, &["id", "msg"]), "{r}");
            let m = serde_json::from_str(r["msg"].as_str().unwrap()).unwrap();
            (r["id"].as_u64().unwrap(), m)
        })
        .collect()
}

async fn hub_says(link: &mut Link, text: &str) {
    let a = link
        .call(OP_WORKSPACE_HUB_RULES, json!({"msg": text}))
        .await;
    assert_eq!(a["ok"], true, "{a}");
}

/// The one `rules_ack` of `out`, checked: exact keys, the machine's
/// signature under `RULES_ACK_DOMAIN` over `nonce` (and not over `other`).
fn the_ack(w: &World, out: &[(u64, Value)], nonce: &[u8], other: &[u8]) -> (u64, Value) {
    let acks: Vec<_> = out.iter().filter(|(_, m)| m["t"] == "rules_ack").collect();
    assert_eq!(acks.len(), 1, "{out:?}");
    let (id, m) = acks[0].clone();
    assert!(
        exact_keys(
            &m,
            &[
                "t",
                "chain",
                "seq",
                "outcome",
                "pending_loosen",
                "reason",
                "sig"
            ]
        ),
        "{m}"
    );
    let mid = w.ctx.workspace.machine_id();
    let msg = |n: &[u8]| {
        rules_ack_msg(
            n,
            &mid,
            m["chain"].as_str().unwrap(),
            m["seq"].as_u64().unwrap(),
            m["outcome"].as_str().unwrap(),
            m["pending_loosen"].as_u64().unwrap() as u32,
            m["reason"].as_str(),
        )
        .unwrap()
    };
    let sig = b64::dec_n::<64>(m["sig"].as_str().unwrap()).unwrap();
    let key = machine_pub(w);
    assert!(saiife_wire::sig::verify_p256_domain(
        &key,
        RULES_ACK_DOMAIN,
        &msg(nonce),
        &sig
    ));
    assert!(!saiife_wire::sig::verify_p256_domain(
        &key,
        RULES_ACK_DOMAIN,
        &msg(other),
        &sig
    ));
    (id, m)
}

fn wants(out: &[(u64, Value)]) -> Vec<Value> {
    out.iter()
        .filter(|(_, m)| m["t"] == "rules_want")
        .map(|(_, m)| m.clone())
        .collect()
}

/// The `account_rules` records so far, oldest first.
fn rules_records(w: &World) -> Vec<Value> {
    let mut out = Vec::new();
    let mut stack = vec![w.audit.clone()];
    while let Some(p) = stack.pop() {
        let mut entries: Vec<_> = std::fs::read_dir(&p).unwrap().flatten().collect();
        entries.sort_by_key(|e| e.path());
        for e in entries {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else if let Ok(t) = std::fs::read_to_string(&p) {
                out.extend(
                    t.lines()
                        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
                        .filter(|v| v["kind"] == "account_rules"),
                );
            }
        }
    }
    out
}

fn timeout(t: Option<u64>) -> Bundle {
    let mut b = Bundle::empty();
    b.timeout = t;
    b
}

/// A pinned chain: the first poll of a connection asks for what follows the
/// head; a tightening statement is written to `current.json`, the policy
/// reloads with it, and the hub gets an ack signed over the connection's
/// nonce, again (fresh id) on a new connection until it answers
/// `rules_ack_ok`. One `account_rules` record per statement.
#[tokio::test]
async fn account_rules_want_apply_and_signed_ack() {
    let (w, mut a, mut link, _d) = rules_world("signed").await;
    let (n1, n2) = ([1u8; 32], [2u8; 32]);
    let out = rules_out(&mut link, &n1).await;
    assert_eq!(
        wants(&out),
        [json!({"t": "rules_want", "chain": a.chain, "have": 0})]
    );
    assert_eq!(out.len(), 1, "{out:?}");
    // The same connection: the same id.
    assert_eq!(rules_out(&mut link, &n1).await[0].0, out[0].0);
    assert_eq!(w.ctx.policy().hash, None);

    let s1 = a.next(Some(&timeout(Some(600))));
    hub_says(&mut link, &a.page(&[s1], 1)).await;
    let store = RulesStore::open(rules_dir(&w), false).unwrap();
    assert_eq!(
        store.applied(&a.chain).unwrap(),
        Some((1, timeout(Some(600))))
    );
    assert_eq!(store.chain.as_ref().unwrap().head.statement.seq, 1);
    let h1 = w.ctx.policy().hash.clone();
    assert!(h1.is_some(), "the policy reloaded with the account layer");
    let out = rules_out(&mut link, &n1).await;
    // Answered: no want on this connection now.
    assert!(wants(&out).is_empty(), "{out:?}");
    let (_, ack) = the_ack(&w, &out, &n1, &n2);
    assert_eq!(
        (&ack["chain"], &ack["seq"], &ack["outcome"]),
        (&json!(a.chain), &json!(1), &json!("applied"))
    );
    assert_eq!(
        (&ack["pending_loosen"], &ack["reason"]),
        (&json!(0), &Value::Null)
    );

    // A second tightening moves the hash again.
    let s2 = a.next(Some(&timeout(Some(300))));
    hub_says(&mut link, &a.page(&[s2], 2)).await;
    let h2 = w.ctx.policy().hash.clone();
    assert!(h2.is_some() && h2 != h1);
    let (id2, ack) = the_ack(&w, &rules_out(&mut link, &n1).await, &n1, &n2);
    assert_eq!(ack["seq"], 2);

    // The link reconnects before the hub answered: a want from the held
    // head and the ack again, signed over the new nonce, under a new id.
    let out = rules_out(&mut link, &n2).await;
    assert_eq!(
        wants(&out),
        [json!({"t": "rules_want", "chain": a.chain, "have": 2})]
    );
    let (id3, ack) = the_ack(&w, &out, &n2, &n1);
    assert_ne!(id3, id2);
    assert_eq!(ack["seq"], 2);

    // The hub confirms another seq: nothing; this one: the ack is done.
    let ok1 = json!({"t": "rules_ack_ok", "chain": a.chain, "seq": 1}).to_string();
    hub_says(&mut link, &ok1).await;
    assert_eq!(
        rules_out(&mut link, &n2)
            .await
            .iter()
            .filter(|(_, m)| m["t"] == "rules_ack")
            .count(),
        1
    );
    let ok2 = json!({"t": "rules_ack_ok", "chain": a.chain, "seq": 2}).to_string();
    hub_says(&mut link, &ok2).await;
    let out = rules_out(&mut link, &[3u8; 32]).await;
    assert!(out.iter().all(|(_, m)| m["t"] != "rules_ack"), "{out:?}");
    let store = RulesStore::open(rules_dir(&w), false).unwrap();
    assert!(store.state.ack_ok);
    assert_eq!(store.state.org.as_deref(), Some(RULES_ORG));

    // One record per statement, with nothing of the rules in it.
    let recs = rules_records(&w);
    assert_eq!(recs.len(), 2, "{recs:?}");
    for (r, seq) in recs.iter().zip([1u64, 2]) {
        assert_eq!(r["action"], "apply", "{r}");
        assert_eq!(r["rules_seq"], seq, "{r}");
        assert_eq!(r["rules_chain"], json!(a.chain), "{r}");
        assert_eq!(r["outcome"], "applied", "{r}");
        assert_eq!((&r["tighten"], &r["loosen"]), (&json!(1), &json!(0)), "{r}");
        assert_eq!(r["reason"], Value::Null, "{r}");
    }
}

/// A statement that fails verification, a replay of the head, a hub-refused
/// one: no rules change, the ack says why and names the head.
#[tokio::test]
async fn account_rules_bad_statements_change_nothing() {
    let (w, mut a, mut link, _d) = rules_world("signed").await;
    let n = [5u8; 32];
    let chain_before = std::fs::read(rules_dir(&w).join("chain.json")).unwrap();
    // Signed by a key the chain does not hold.
    let other = SoftAuthenticator::new_es256();
    let b = timeout(Some(600));
    let bytes = canonical_bytes(&b);
    let st = next_policy(&a.head, Some(bundle_sha256(&bytes)), now_secs());
    let forged = (sign_stmt(st, &other), Some(bytes), None);
    hub_says(&mut link, &a.page(&[forged], 1)).await;
    assert!(!rules_dir(&w).join("current.json").exists());
    assert_eq!(
        std::fs::read(rules_dir(&w).join("chain.json")).unwrap(),
        chain_before
    );
    assert_eq!(w.ctx.policy().hash, None);
    let (_, ack) = the_ack(&w, &rules_out(&mut link, &n).await, &n, &[6u8; 32]);
    assert_eq!(
        (
            &ack["seq"],
            &ack["outcome"],
            &ack["reason"],
            &ack["pending_loosen"]
        ),
        (
            &json!(0),
            &json!("rejected"),
            &json!("bad_signature"),
            &json!(0)
        )
    );

    // The real one applies; its replay changes nothing.
    let s1 = a.next(Some(&b));
    hub_says(&mut link, &a.page(std::slice::from_ref(&s1), 1)).await;
    let current = std::fs::read(rules_dir(&w).join("current.json")).unwrap();
    let h1 = w.ctx.policy().hash.clone();
    hub_says(&mut link, &a.page(&[s1], 1)).await;
    assert_eq!(
        std::fs::read(rules_dir(&w).join("current.json")).unwrap(),
        current
    );

    // Refused by the hub: the head moves, the rules do not.
    let refused_b = canonical_bytes(&timeout(Some(60)));
    let st = next_policy(&a.head, Some(bundle_sha256(&refused_b)), now_secs());
    a.head = st.clone();
    let r2 = (sign_stmt(st, &a.soft), None, Some("pro_required"));
    hub_says(&mut link, &a.page(&[r2], 2)).await;
    assert_eq!(
        std::fs::read(rules_dir(&w).join("current.json")).unwrap(),
        current
    );
    assert_eq!(w.ctx.policy().hash, h1);
    let (_, ack) = the_ack(&w, &rules_out(&mut link, &n).await, &n, &[6u8; 32]);
    assert_eq!(
        (&ack["seq"], &ack["outcome"], &ack["reason"]),
        (&json!(2), &json!("rejected"), &json!("hub_refused"))
    );
    let store = RulesStore::open(rules_dir(&w), false).unwrap();
    assert_eq!(store.chain.as_ref().unwrap().head.statement.seq, 2);

    let actions: Vec<Value> = rules_records(&w)
        .iter()
        .map(|r| json!([r["action"], r["rules_seq"], r["reason"]]))
        .collect();
    assert_eq!(
        actions,
        [
            json!(["reject", 1, "bad_signature"]),
            json!(["apply", 1, null]),
            json!(["reject", 2, "hub_refused"]),
        ]
    );
}

/// A gap (the page starts after the head + 1) is not judged: the daemon
/// asks again from its head (a fresh id: the link sends it again on the
/// same connection). A `rules_refused` is recorded once.
#[tokio::test]
async fn account_rules_gap_asks_again_and_refusal_is_recorded_once() {
    let (w, mut a, mut link, _d) = rules_world("signed").await;
    let n = [7u8; 32];
    let first = rules_out(&mut link, &n).await;
    let _s1 = a.next(Some(&timeout(Some(600))));
    let s2 = a.next(Some(&timeout(Some(300))));
    hub_says(&mut link, &a.page(&[s2], 2)).await;
    assert!(!rules_dir(&w).join("current.json").exists());
    let out = rules_out(&mut link, &n).await;
    assert_eq!(
        wants(&out),
        [json!({"t": "rules_want", "chain": a.chain, "have": 0})]
    );
    assert_ne!(out[0].0, first[0].0, "a fresh id: the link sends it again");
    assert!(out.iter().all(|(_, m)| m["t"] != "rules_ack"));
    let refused =
        json!({"t": "rules_refused", "op": "want", "reason": "rate_limited", "head": null})
            .to_string();
    hub_says(&mut link, &refused).await;
    hub_says(&mut link, &refused).await;
    let recs = rules_records(&w);
    assert_eq!(recs.len(), 1, "{recs:?}");
    assert_eq!(recs[0]["action"], "hub_refused");
    assert_eq!(recs[0]["reason"], "rate_limited");
}

/// `workspace.hub.rules` is strict, and account rules that are off ignore
/// even a well-formed page.
#[tokio::test]
async fn hub_rules_is_strict_and_ignored_while_off() {
    let (w, mut link, _d) = paired().await;
    for bad in [
        json!({}),
        json!({"msg": 1}),
        json!({"msg": "{}", "x": 1}),
        json!({"msg": r#"{"t":"rules_ack_ok","chain":"x","seq":1}"#}),
        json!({"msg": r#"{"t":"rules_x"}"#}),
    ] {
        let a = link.call(OP_WORKSPACE_HUB_RULES, bad.clone()).await;
        assert_eq!(a["error"], "bad_request", "{bad} {a}");
    }
    let page = json!({"t": "rules", "org": RULES_ORG, "chain": null, "head": null,
        "statements": [], "bundles": [], "refused": []})
    .to_string();
    hub_says(&mut link, &page).await;
    assert!(!w.state.join("account-rules").exists());
    let a = link
        .call(
            OP_WORKSPACE_HUB_OUTBOX,
            json!({"nonce": b64::enc(&[1u8; 32])}),
        )
        .await;
    assert_eq!(a["rules"], json!([]), "{a}");
    assert!(rules_records(&w).is_empty());
}

/// A restart and the superseded grant: a partial apply with its
/// loosening item pending survives a restart (want from the persisted head,
/// the unanswered ack signed over the new nonce); a later refused policy
/// supersedes that target on disk, so after another restart the old
/// statement's accept grant applies nothing.
#[tokio::test]
async fn account_rules_survive_a_restart_and_a_superseded_grant_applies_nothing() {
    let (w, mut a, mut link, _d) = rules_world("local").await;
    let s1 = a.next(Some(&timeout(Some(600))));
    // Unset timeout: a loosening item, held back under `local`.
    let s2 = a.next(Some(&Bundle::empty()));
    hub_says(&mut link, &a.page(&[s1, s2], 2)).await;
    let store = RulesStore::open(rules_dir(&w), false).unwrap();
    assert_eq!(
        store.applied(&a.chain).unwrap(),
        Some((2, timeout(Some(600))))
    );
    assert_eq!(store.target, Some((2, Bundle::empty())));
    assert_eq!(store.pending.as_ref().unwrap().0, 2);
    assert_eq!(store.pending.as_ref().unwrap().1.len(), 1);
    let pending_item: Item = store.pending.as_ref().unwrap().1[0].clone();
    assert_eq!(pending_item.kind, ItemKind::Timeout);

    // Restart: a new daemon over the same state and config.
    let w2 = world_in(Some(w.state.clone())).await;
    w2.ctx.account_rules.open(&w2.ctx).await.unwrap();
    let mut link2 = Link::open(&w2).await;
    let n = [8u8; 32];
    let out = rules_out(&mut link2, &n).await;
    assert_eq!(
        wants(&out),
        [json!({"t": "rules_want", "chain": a.chain, "have": 2})]
    );
    let (_, ack) = the_ack(&w2, &out, &n, &[9u8; 32]);
    assert_eq!(
        (&ack["seq"], &ack["outcome"], &ack["pending_loosen"]),
        (&json!(2), &json!("partial"), &json!(1))
    );

    // A newer policy the hub refused: the old target is superseded.
    let other = canonical_bytes(&timeout(Some(60)));
    let st = next_policy(&a.head, Some(bundle_sha256(&other)), now_secs());
    a.head = st.clone();
    let s3 = (sign_stmt(st, &a.soft), None, Some("pro_required"));
    hub_says(&mut link2, &a.page(&[s3], 3)).await;

    // Restart again: what is on disk is the superseded target.
    let store = RulesStore::open(rules_dir(&w), false).unwrap();
    assert_eq!(store.target, Some((3, timeout(Some(600)))));
    assert_eq!(store.pending, Some((3, Vec::new())));
    // An accept with the grant of seq 2's loosening item applies nothing.
    let (applied_seq, applied) = store.applied(&a.chain).unwrap().unwrap();
    let mut inp = RulesInput {
        chain: store.chain.clone().unwrap(),
        applied,
        applied_seq,
        target: store.target.clone(),
        loosen: saiife_policy::Loosen::Local,
        local: toml::from_str("version = 2\n").unwrap(),
        default_on: Default::default(),
        accepted: Some((2, vec![pending_item.hash()])),
    };
    let step = rules_engine::reapply(&mut inp, true, "99.0.0", &|_, _| Ok(()));
    assert_eq!(step.write, None);
    assert_eq!(step.outcome, Outcome::Applied);
    assert!(step.pending.is_empty());
}

/// Only the link of a paired device's owner passes account-rules messages
/// or sees the `rules` outbox: with the device revoked, the same user (who
/// may still pair) is refused and nothing changes.
#[tokio::test]
async fn account_rules_need_the_owner_of_a_paired_device() {
    let (w, mut a, mut link, d) = rules_world("signed").await;
    let s1 = a.next(Some(&timeout(Some(600))));
    hub_says(&mut link, &a.page(&[s1], 1)).await;
    let n = [4u8; 32];
    assert!(!rules_out(&mut link, &n).await.is_empty());
    let state = std::fs::read(rules_dir(&w).join("state.json")).unwrap();
    let r = control(&w, OP_WORKSPACE_REVOKE, json!({"device_id": d.device_id()})).await;
    assert_eq!(r["ok"], true, "{r}");
    let empty = json!({"t": "rules", "org": RULES_ORG, "chain": a.chain, "head": 1,
        "statements": [], "bundles": [], "refused": []})
    .to_string();
    let ok = json!({"t": "rules_ack_ok", "chain": a.chain, "seq": 1}).to_string();
    for text in [ok, empty] {
        let r = link
            .call(OP_WORKSPACE_HUB_RULES, json!({"msg": text}))
            .await;
        assert_eq!(r["error"], "forbidden", "{r}");
    }
    assert!(rules_out(&mut link, &[5u8; 32]).await.is_empty());
    assert_eq!(
        std::fs::read(rules_dir(&w).join("state.json")).unwrap(),
        state
    );
}

/// `ack` without its `sig`.
fn unsigned(ack: &Value) -> Value {
    let mut a = ack.clone();
    a.as_object_mut().unwrap().remove("sig");
    a
}

/// Statements at or below the head are skipped silently: a page sent
/// again, a chunk sent again, an overlapping page. No ack change, no
/// record, no `last_rules_at` refresh; what follows the head is applied.
#[tokio::test]
async fn account_rules_redelivered_statements_are_skipped() {
    let (w, mut a, mut link, _d) = rules_world("signed").await;
    let n = [6u8; 32];
    let s1 = a.next(Some(&timeout(Some(600))));
    let s2 = a.next(Some(&timeout(Some(300))));
    hub_says(&mut link, &a.page(&[s1.clone(), s2.clone()], 2)).await;
    let (id, ack) = the_ack(&w, &rules_out(&mut link, &n).await, &n, &[0u8; 32]);
    assert_eq!(
        (&ack["seq"], &ack["outcome"]),
        (&json!(2), &json!("applied"))
    );
    let state = std::fs::read(rules_dir(&w).join("state.json")).unwrap();
    let current = std::fs::read(rules_dir(&w).join("current.json")).unwrap();
    hub_says(&mut link, &a.page(&[s1.clone(), s2.clone()], 2)).await;
    hub_says(&mut link, &a.page(std::slice::from_ref(&s2), 2)).await;
    hub_says(&mut link, &a.page(std::slice::from_ref(&s1), 2)).await;
    let (id2, ack2) = the_ack(&w, &rules_out(&mut link, &n).await, &n, &[0u8; 32]);
    // The same ack (ECDSA signatures differ each time).
    assert_eq!((id2, unsigned(&ack2)), (id, unsigned(&ack)));
    assert_eq!(
        std::fs::read(rules_dir(&w).join("state.json")).unwrap(),
        state
    );
    assert_eq!(
        std::fs::read(rules_dir(&w).join("current.json")).unwrap(),
        current
    );
    assert_eq!(rules_records(&w).len(), 2);
    // An overlapping page: only the new statement counts.
    let s3 = a.next(Some(&timeout(Some(120))));
    hub_says(&mut link, &a.page(&[s2, s3], 3)).await;
    let (_, ack3) = the_ack(&w, &rules_out(&mut link, &n).await, &n, &[0u8; 32]);
    assert_eq!(
        (&ack3["seq"], &ack3["outcome"]),
        (&json!(3), &json!("applied"))
    );
    let seqs: Vec<Value> = rules_records(&w)
        .iter()
        .map(|r| r["rules_seq"].clone())
        .collect();
    assert_eq!(seqs, [json!(1), json!(2), json!(3)]);
    // A chunked page (head 5 in two chunks): chunk 1 queues a want, the
    // hub's answer to it repeats chunk 2. No bad_seq on the way.
    let s4 = a.next(Some(&timeout(Some(100))));
    let s5 = a.next(Some(&timeout(Some(90))));
    hub_says(&mut link, &a.page(std::slice::from_ref(&s4), 5)).await;
    hub_says(&mut link, &a.page(std::slice::from_ref(&s5), 5)).await;
    let (id5, ack5) = the_ack(&w, &rules_out(&mut link, &n).await, &n, &[0u8; 32]);
    assert_eq!(
        (&ack5["seq"], &ack5["outcome"]),
        (&json!(5), &json!("applied"))
    );
    hub_says(&mut link, &a.page(&[s4, s5], 5)).await;
    let (id5b, ack5b) = the_ack(&w, &rules_out(&mut link, &n).await, &n, &[0u8; 32]);
    assert_eq!((id5b, unsigned(&ack5b)), (id5, unsigned(&ack5)));
    let recs = rules_records(&w);
    assert!(recs.iter().all(|r| r["reason"] != "bad_seq"), "{recs:?}");
    let seqs: Vec<Value> = recs.iter().map(|r| r["rules_seq"].clone()).collect();
    assert_eq!(seqs, [json!(1), json!(2), json!(3), json!(4), json!(5)]);
    // A page of another chain is dropped whole.
    let s6 = a.next(Some(&timeout(Some(60))));
    let mut other: Value = serde_json::from_str(&a.page(&[s6], 6)).unwrap();
    other["chain"] = json!(format!("sha256:{}", "cd".repeat(32)));
    hub_says(&mut link, &other.to_string()).await;
    assert_eq!(rules_records(&w).len(), 5);
}

/// An `acct.*` pack text as the guard loads it.
fn acct_pack(id: &str, rules: usize, pattern: &str) -> String {
    let mut t = format!("[pack]\nid = \"{id}\"\ntriggers = [\"zz\"]\n");
    for i in 0..rules {
        t.push_str(&format!(
            "[[deny]]\nid = \"d{i}\"\npattern = '{pattern}'\nreason = \"r\"\n"
        ));
    }
    t
}

/// The real compile check (`start::check_candidate`): a bundle that loads
/// but does not compile is `compile_failed`; `current.json` and the policy
/// stay as they were. A good `acct.*` pack then applies.
#[tokio::test]
async fn account_rules_bundles_that_do_not_compile_are_refused() {
    let (w, mut a, mut link, _d) = rules_world("signed").await;
    let n = [7u8; 32];
    let s1 = a.next(Some(&timeout(Some(600))));
    hub_says(&mut link, &a.page(&[s1], 1)).await;
    let current = std::fs::read(rules_dir(&w).join("current.json")).unwrap();
    let h1 = w.ctx.policy().hash.clone();
    assert!(h1.is_some());
    let good = acct_pack("acct.ok", 1, "^zz$");
    let mut unknown = timeout(Some(600));
    unknown.packs.insert("core.nope".into());
    let mut bad_regex = timeout(Some(600));
    bad_regex
        .acct_packs
        .insert("acct.bad".into(), acct_pack("acct.bad", 1, "(["));
    let mut missing_rule = timeout(Some(600));
    missing_rule
        .acct_packs
        .insert("acct.ok".into(), good.clone());
    missing_rule.ask.insert("acct.ok/nope".into());
    let mut too_many = timeout(Some(600));
    too_many
        .acct_packs
        .insert("acct.big".into(), acct_pack("acct.big", 129, "^zz$"));
    for (i, b) in [unknown, bad_regex, missing_rule, too_many]
        .iter()
        .enumerate()
    {
        let seq = i as u64 + 2;
        let s = a.next(Some(b));
        hub_says(&mut link, &a.page(&[s], seq)).await;
        let (_, ack) = the_ack(&w, &rules_out(&mut link, &n).await, &n, &[0u8; 32]);
        assert_eq!(
            (&ack["seq"], &ack["outcome"], &ack["reason"]),
            (&json!(seq), &json!("rejected"), &json!("compile_failed")),
            "case {i}"
        );
        assert_eq!(
            std::fs::read(rules_dir(&w).join("current.json")).unwrap(),
            current,
            "case {i}"
        );
        assert!(
            !rules_dir(&w).join("current.prev.json").exists(),
            "case {i}"
        );
        assert_eq!(w.ctx.policy().hash, h1, "case {i}");
        // The refused bundle is never the target: the applied rules are,
        // at the new seq, with nothing pending.
        let store = RulesStore::open(rules_dir(&w), false).unwrap();
        assert_eq!(store.target, Some((seq, timeout(Some(600)))), "case {i}");
        assert_eq!(store.pending, Some((seq, Vec::new())), "case {i}");
    }
    let mut fine = timeout(Some(600));
    fine.acct_packs.insert("acct.ok".into(), good);
    let s = a.next(Some(&fine));
    hub_says(&mut link, &a.page(&[s], 6)).await;
    let (_, ack) = the_ack(&w, &rules_out(&mut link, &n).await, &n, &[0u8; 32]);
    assert_eq!(
        (&ack["seq"], &ack["outcome"]),
        (&json!(6), &json!("applied"))
    );
    assert_ne!(w.ctx.policy().hash, h1);
}

/// A policy reload that fails after `current.json` was written puts the
/// old one back (no backup left), keeps the policy, acks `compile_failed`
/// and leaves the engine at the old applied rules.
#[tokio::test]
async fn account_rules_reload_failure_rolls_back() {
    let (w, mut a, mut link, _d) = rules_world("signed").await;
    let n = [8u8; 32];
    let s1 = a.next(Some(&timeout(Some(600))));
    hub_says(&mut link, &a.page(&[s1], 1)).await;
    let current = std::fs::read(rules_dir(&w).join("current.json")).unwrap();
    let h1 = w.ctx.policy().hash.clone();
    w.ctx.account_rules.fail_next_reload();
    let s2 = a.next(Some(&timeout(Some(300))));
    hub_says(&mut link, &a.page(&[s2], 2)).await;
    assert_eq!(
        std::fs::read(rules_dir(&w).join("current.json")).unwrap(),
        current
    );
    assert!(!rules_dir(&w).join("current.prev.json").exists());
    assert_eq!(w.ctx.policy().hash, h1);
    let (_, ack) = the_ack(&w, &rules_out(&mut link, &n).await, &n, &[0u8; 32]);
    assert_eq!(
        (&ack["seq"], &ack["outcome"], &ack["reason"]),
        (&json!(2), &json!("rejected"), &json!("compile_failed"))
    );
    let store = RulesStore::open(rules_dir(&w), false).unwrap();
    assert_eq!(store.target, Some((2, timeout(Some(600)))));
    assert_eq!(store.pending, Some((2, Vec::new())));
    assert_eq!(store.chain.as_ref().unwrap().head.statement.seq, 2);
    // The engine is at the old rules: the next one is one tightening.
    let s3 = a.next(Some(&timeout(Some(300))));
    hub_says(&mut link, &a.page(&[s3], 3)).await;
    let recs = rules_records(&w);
    let last = recs.last().unwrap();
    assert_eq!(
        json!([
            last["action"],
            last["rules_seq"],
            last["tighten"],
            last["loosen"]
        ]),
        json!(["apply", 3, 1, 0])
    );
    assert_eq!(
        RulesStore::open(rules_dir(&w), false)
            .unwrap()
            .applied(&a.chain)
            .unwrap(),
        Some((3, timeout(Some(300))))
    );
}

/// Start (`prepare`, here through `Rules::open`): an unconfirmed
/// `current.json` goes back to the backup; a target the applied rules lag
/// is applied again (touch = false) and loaded.
#[tokio::test]
async fn account_rules_start_restores_and_reapplies() {
    let (w, mut a, mut link, _d) = rules_world("signed").await;
    let s1 = a.next(Some(&timeout(Some(600))));
    hub_says(&mut link, &a.page(&[s1], 1)).await;
    let dir = rules_dir(&w);
    let current = std::fs::read(dir.join("current.json")).unwrap();
    let h1 = w.ctx.policy().hash.clone();
    // A crash between the write and the reload.
    let mut store = RulesStore::open(dir.clone(), false).unwrap();
    store.backup_current().unwrap();
    store
        .write_current(&a.chain, 2, &timeout(Some(60)))
        .unwrap();
    let unconfirmed = std::fs::read(dir.join("current.json")).unwrap();
    assert_ne!(unconfirmed, current);
    // The start of a new daemon over the same files: no policy loaded yet,
    // so the policy it ends with is the one the restored file gives (a
    // reload of the same files gives the same hash).
    let w2 = world_in(Some(w.state.clone())).await;
    assert_eq!(w2.ctx.policy().hash, None);
    w2.ctx.account_rules.open(&w2.ctx).await.unwrap();
    assert_eq!(std::fs::read(dir.join("current.json")).unwrap(), current);
    assert!(!dir.join("current.prev.json").exists());
    let h2 = w2.ctx.policy().hash.clone();
    assert!(h2.is_some());
    assert_eq!(reload_hash(&w2).await, h2);
    w.ctx.account_rules.open(&w.ctx).await.unwrap();
    assert_eq!(w.ctx.policy().hash, h1);
    // A crash after target.json but before current.json caught up.
    store.save_target(2, &timeout(Some(300))).unwrap();
    w.ctx.account_rules.open(&w.ctx).await.unwrap();
    let store = RulesStore::open(dir.clone(), false).unwrap();
    assert_eq!(
        store.applied(&a.chain).unwrap(),
        Some((2, timeout(Some(300))))
    );
    assert!(!dir.join("current.prev.json").exists());
    assert_ne!(w.ctx.policy().hash, h1);
}

/// A reload that fails after `open`
/// re-applied a lagging target puts back `current.json`, `target.json` and
/// `pending.json` as they were.
#[tokio::test]
async fn account_rules_open_reload_failure_puts_the_files_back() {
    let (w, mut a, mut link, _d) = rules_world("signed").await;
    let s1 = a.next(Some(&timeout(Some(600))));
    hub_says(&mut link, &a.page(&[s1], 1)).await;
    let dir = rules_dir(&w);
    let h1 = w.ctx.policy().hash.clone();
    let mut store = RulesStore::open(dir.clone(), false).unwrap();
    let current = std::fs::read(dir.join("current.json")).unwrap();
    let pending = std::fs::read(dir.join("pending.json")).unwrap();
    let state = std::fs::read(dir.join("state.json")).unwrap();
    // A target the applied rules lag (as a crash leaves it).
    store.save_target(2, &timeout(Some(300))).unwrap();
    let target = std::fs::read(dir.join("target.json")).unwrap();
    w.ctx.account_rules.fail_next_reload();
    assert!(w.ctx.account_rules.open(&w.ctx).await.is_err());
    assert_eq!(std::fs::read(dir.join("current.json")).unwrap(), current);
    assert_eq!(std::fs::read(dir.join("target.json")).unwrap(), target);
    assert_eq!(std::fs::read(dir.join("pending.json")).unwrap(), pending);
    assert_eq!(std::fs::read(dir.join("state.json")).unwrap(), state);
    assert!(!dir.join("current.prev.json").exists());
    assert_eq!(w.ctx.policy().hash, h1);
    assert!(w.ctx.account_rules.enabled());
}

/// A bundle with an `acct.*` pack and an ask entry for its rule: the pack
/// is a tightening item, the ask entry a loosening one.
fn pack_and_ask() -> Bundle {
    let mut b = Bundle::empty();
    b.acct_packs
        .insert("acct.ok".into(), acct_pack("acct.ok", 1, "^zz$"));
    b.ask.insert("acct.ok/d0".into());
    b
}

/// Start: a `current.json` missing while the target holds rules (a crash
/// right after `enable` pinned a genesis that carries rules, before the
/// first write) is lag: the rules are applied again and loaded.
#[tokio::test]
async fn account_rules_start_rewrites_a_missing_current() {
    use std::os::unix::fs::PermissionsExt;
    let w = world().await;
    std::fs::set_permissions(&w.state, std::fs::Permissions::from_mode(0o700)).unwrap();
    let soft = SoftAuthenticator::new_es256();
    let mut rpub = vec![7u8; 65];
    rpub[0] = 0x04;
    let bytes = canonical_bytes(&timeout(Some(600)));
    let mut g = genesis(
        RULES_ORG,
        soft.credential(RP_CLI, 0, "k"),
        b64::enc(&rpub),
        now_secs(),
    );
    g.state.policy_sha256 = Some(bundle_sha256(&bytes));
    let item = (sign_stmt(g.clone(), &soft), Some(bytes), None);
    let a = Acct {
        soft,
        chain: g.hash(),
        head: g,
    };
    let mut link = Link::open(&w).await;
    pair_device(&w, &mut link).await;
    write_config(&w, &a.chain, &a.head.hash(), "signed");
    probe(&w, &mut link, &a.page(&[item], 0)).await;
    let r = control(&w, OP_ACCOUNT_RULES_ENABLE, enable_args(&a)).await;
    assert_eq!(
        (&r["ok"], &r["applied_seq"], &r["outcome"]),
        (&json!(true), &json!(0), &json!("applied")),
        "{r}"
    );
    let dir = rules_dir(&w);
    let current = std::fs::read(dir.join("current.json")).unwrap();
    let h1 = w.ctx.policy().hash.clone();
    assert!(h1.is_some());
    std::fs::remove_file(dir.join("current.json")).unwrap();
    let w2 = world_in(Some(w.state.clone())).await;
    assert_eq!(w2.ctx.policy().hash, None);
    w2.ctx.account_rules.open(&w2.ctx).await.unwrap();
    assert_eq!(std::fs::read(dir.join("current.json")).unwrap(), current);
    // Reloaded after the write: the policy is the one of the files.
    let h2 = w2.ctx.policy().hash.clone();
    assert!(h2.is_some());
    assert_eq!(reload_hash(&w2).await, h2);
}

/// `policy.reload` on `w`: the policy hash it answers.
async fn reload_hash(w: &World) -> Option<String> {
    let r = control(w, saiife_ipc::msg::OP_POLICY_RELOAD, json!({})).await;
    assert_eq!(r["result"], "loaded", "{r}");
    r["hash"].as_str().map(str::to_string)
}

/// Start: an applied seq newer than the target (a crash between a page's
/// `current.json` and its `target.json`) is not lag: the newer rules stay.
#[tokio::test]
async fn account_rules_start_keeps_rules_newer_than_the_target() {
    let (w, mut a, mut link, _d) = rules_world("signed").await;
    let s1 = a.next(Some(&timeout(Some(600))));
    let s2 = a.next(Some(&timeout(Some(300))));
    hub_says(&mut link, &a.page(&[s1, s2], 2)).await;
    let dir = rules_dir(&w);
    let current = std::fs::read(dir.join("current.json")).unwrap();
    let mut store = RulesStore::open(dir.clone(), false).unwrap();
    store.save_target(1, &timeout(Some(600))).unwrap();
    let w2 = world_in(Some(w.state.clone())).await;
    w2.ctx.account_rules.open(&w2.ctx).await.unwrap();
    assert_eq!(std::fs::read(dir.join("current.json")).unwrap(), current);
    assert!(!dir.join("current.prev.json").exists());
    assert_eq!(
        RulesStore::open(dir, false).unwrap().target,
        Some((1, timeout(Some(600))))
    );
}

/// Start: loosening items a reapply holds back (no touch) make the owed
/// ack `partial`, not the `applied` of the statement that set them.
#[tokio::test]
async fn account_rules_start_reapply_acks_what_it_held_back() {
    let (w, mut a, mut link, _d) = rules_world("signed").await;
    let s1 = a.next(Some(&pack_and_ask()));
    hub_says(&mut link, &a.page(&[s1], 1)).await;
    let n = [31u8; 32];
    let (_, ack) = the_ack(&w, &rules_out(&mut link, &n).await, &n, &[0u8; 32]);
    assert_eq!(
        (&ack["seq"], &ack["outcome"]),
        (&json!(1), &json!("applied"))
    );
    std::fs::remove_file(rules_dir(&w).join("current.json")).unwrap();
    let w2 = world_in(Some(w.state.clone())).await;
    w2.ctx.account_rules.open(&w2.ctx).await.unwrap();
    let s = control(&w2, OP_ACCOUNT_RULES_STATUS, json!({})).await;
    assert_eq!(s["outcome"], "partial", "{s}");
    assert_eq!(s["pending"].as_array().unwrap().len(), 1, "{s}");
    let mut link2 = Link::open(&w2).await;
    let n = [32u8; 32];
    let (_, ack) = the_ack(&w2, &rules_out(&mut link2, &n).await, &n, &[0u8; 32]);
    assert_eq!(
        (&ack["seq"], &ack["outcome"]),
        (&json!(1), &json!("partial"))
    );
    assert!(ack["pending_loosen"].as_u64().unwrap() > 0, "{ack}");
    let mut held = pack_and_ask();
    held.ask.clear();
    assert_eq!(
        RulesStore::open(rules_dir(&w), false)
            .unwrap()
            .applied(&a.chain)
            .unwrap(),
        Some((1, held))
    );
}

/// Another statement at the held head's seq (a fork) changes nothing: no
/// ack, no state, no head, no record, the same policy.
#[tokio::test]
async fn account_rules_a_fork_at_the_head_changes_nothing() {
    let (w, mut a, mut link, _d) = rules_world("signed").await;
    let g = a.head.clone();
    let s1 = a.next(Some(&timeout(Some(600))));
    hub_says(&mut link, &a.page(&[s1], 1)).await;
    let n = [33u8; 32];
    let (id, ack) = the_ack(&w, &rules_out(&mut link, &n).await, &n, &[0u8; 32]);
    let dir = rules_dir(&w);
    let chain = std::fs::read(dir.join("chain.json")).unwrap();
    let state = std::fs::read(dir.join("state.json")).unwrap();
    let h1 = w.ctx.policy().hash.clone();
    let recs = rules_records(&w).len();
    let other = canonical_bytes(&timeout(Some(60)));
    let st = next_policy(&g, Some(bundle_sha256(&other)), now_secs());
    let fork = (sign_stmt(st, &a.soft), Some(other), None);
    hub_says(&mut link, &a.page(&[fork], 1)).await;
    let (id2, ack2) = the_ack(&w, &rules_out(&mut link, &n).await, &n, &[0u8; 32]);
    assert_eq!((id2, unsigned(&ack2)), (id, unsigned(&ack)));
    assert_eq!(std::fs::read(dir.join("chain.json")).unwrap(), chain);
    assert_eq!(std::fs::read(dir.join("state.json")).unwrap(), state);
    assert_eq!(w.ctx.policy().hash, h1);
    assert_eq!(rules_records(&w).len(), recs);
}

// ---- account rules control ops ----

use saiife_ipc::msg::{
    ACCOUNT_RULES_OPS, OP_ACCOUNT_RULES_ACCEPT_BEGIN, OP_ACCOUNT_RULES_ACCEPT_COMMIT,
    OP_ACCOUNT_RULES_DISABLE, OP_ACCOUNT_RULES_DRAFTS, OP_ACCOUNT_RULES_ENABLE,
    OP_ACCOUNT_RULES_PROBE, OP_ACCOUNT_RULES_STATUS, OP_ACCOUNT_RULES_SUBMIT,
};
use saiife_touch::LOCAL_RP_ID;

/// A personal broker whose owner has a chain on the hub (its genesis, also
/// returned as a page item) that this machine has not pinned, and a link of
/// the owner of a paired device.
async fn unpinned_world() -> (World, Acct, PageItem, Link) {
    let mut rpub = vec![7u8; 65];
    rpub[0] = 0x04;
    unpinned_world_with(b64::enc(&rpub)).await
}

/// [`unpinned_world`] with the chain's recovery public key.
async fn unpinned_world_with(recovery_pub: String) -> (World, Acct, PageItem, Link) {
    use std::os::unix::fs::PermissionsExt;
    let w = world().await;
    std::fs::set_permissions(&w.state, std::fs::Permissions::from_mode(0o700)).unwrap();
    let soft = SoftAuthenticator::new_es256();
    let g = genesis(
        RULES_ORG,
        soft.credential(RP_CLI, 0, "k"),
        recovery_pub,
        now_secs(),
    );
    let item = (sign_stmt(g.clone(), &soft), None, None);
    let a = Acct {
        soft,
        chain: g.hash(),
        head: g,
    };
    let mut link = Link::open(&w).await;
    pair_device(&w, &mut link).await;
    (w, a, item, link)
}

fn write_config(w: &World, chain: &str, head: &str, loosen: &str) {
    use std::os::unix::fs::PermissionsExt;
    let config = w.state.join("config.toml");
    std::fs::write(
        &config,
        format!("version = 2\n\n[account_rules]\nchain = \"{chain}\"\nhead = \"{head}\"\nloosen = \"{loosen}\"\n"),
    )
    .unwrap();
    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// Runs control op `op` while the hub answers the request it queues (the
/// outbox message `want`) with `answer`.
async fn ask_hub(
    w: &World,
    link: &mut Link,
    op: &str,
    args: Value,
    want: Value,
    answer: &str,
) -> Value {
    let hub = async {
        for _ in 0..1000 {
            let out = rules_out(link, &[11u8; 32]).await;
            if out.iter().any(|(_, m)| *m == want) {
                hub_says(link, answer).await;
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("the request {want} never reached the outbox");
    };
    let (a, ()) = tokio::join!(control(w, op, args), hub);
    a
}

fn probe_want() -> Value {
    json!({"t": "rules_want", "chain": null, "have": null})
}

async fn probe(w: &World, link: &mut Link, page: &str) -> Value {
    let p = ask_hub(
        w,
        link,
        OP_ACCOUNT_RULES_PROBE,
        json!({}),
        probe_want(),
        page,
    )
    .await;
    assert_eq!(p["ok"], true, "{p}");
    p
}

/// The pin fingerprint of `a`'s head, as the admin reads it on a machine
/// that already holds it.
fn fp(a: &Acct) -> String {
    saiife_org::pin::fingerprint(&a.chain, &a.head).unwrap()
}

/// `enable`'s arguments: the chain and the fingerprint of `a`'s head.
fn enable_args(a: &Acct) -> Value {
    json!({"chain": a.chain, "fingerprint": fp(a)})
}

fn refused_with(a: &Value, code: &str, text: &str) {
    assert_eq!(a["ok"], false, "{a}");
    assert_eq!(a["error"], code, "{a}");
    assert!(a["message"].as_str().unwrap().contains(text), "{a}");
}

/// Another user than the personal broker's own, and on a
/// locked host a user who is neither root nor in `[admin] groups`, gets
/// `forbidden` from every account-rules op.
#[tokio::test]
async fn account_rules_ops_are_for_admins_only() {
    let personal = world().await;
    let tmp = scratch();
    let state = tmp.path().join("state");
    let (ws, _) = Workspace::open(dir_in(&state));
    let locked = build_as(tmp, state, ws, DaemonMode::Locked, me()).await;
    let other = PeerCred {
        uid: me() + 1,
        gid: me() + 1,
        pid: std::process::id(),
        sid: None,
        group_sids: Vec::new(),
    };
    assert_ne!(other.uid, 0);
    for w in [&personal, &locked] {
        for op in ACCOUNT_RULES_OPS {
            let req = Request {
                id: 1,
                op: (*op).into(),
                args: Map::new(),
            };
            let a = ops::dispatch(&w.ctx, &other, req).await;
            assert_eq!(a["error"], "forbidden", "{op} {a}");
        }
        assert!(!w.state.join("account-rules").exists());
    }
}

/// A user in `[admin] groups` who is not root.
const ALICE: &str = "alice";

fn cred(uid: u32) -> PeerCred {
    PeerCred {
        uid,
        gid: uid,
        pid: std::process::id(),
        sid: None,
        group_sids: Vec::new(),
    }
}

/// The locked daemon's config: `[admin] groups = ["staff"]` and, when
/// given, `[account_rules]` naming `(chain, head)`.
fn write_locked_config(w: &World, rules: Option<(&str, &str)>) {
    use std::os::unix::fs::PermissionsExt;
    let mut text = "version = 2\n\n[admin]\ngroups = [\"staff\"]\n".to_string();
    if let Some((chain, head)) = rules {
        text.push_str(&format!(
            "\n[account_rules]\nchain = \"{chain}\"\nhead = \"{head}\"\nloosen = \"local\"\n"
        ));
    }
    let config = w.state.join("config.toml");
    std::fs::write(&config, text).unwrap();
    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o644)).unwrap();
}

/// A locked daemon whose config names `[admin] groups = ["staff"]`, with
/// alice (not root) in `staff`, and `[account_rules]` following a freshly
/// pinned chain, its account rules opened as the start does. Returns the
/// world and the chain's (id, head hash).
async fn locked_rules_world() -> (World, (String, String)) {
    use std::os::unix::fs::PermissionsExt;
    let tmp = scratch();
    let state = tmp.path().join("state");
    let (ws, _) = Workspace::open(dir_in(&state));
    let w = build_as(tmp, state, ws, DaemonMode::Locked, me()).await;
    std::fs::set_permissions(&w.state, std::fs::Permissions::from_mode(0o755)).unwrap();
    w.users.set(ALICE, me() + 1);
    w.users.set_groups(ALICE, &["staff"]);
    let soft = SoftAuthenticator::new_es256();
    let mut rpub = vec![7u8; 65];
    rpub[0] = 0x04;
    let now = now_secs();
    let g = genesis(
        RULES_ORG,
        soft.credential(RP_CLI, 0, "k"),
        b64::enc(&rpub),
        now,
    );
    let signed: SignedStatement = serde_json::from_slice(&sign_stmt(g, &soft)).unwrap();
    let head = verify_genesis(&signed, now).unwrap();
    write_locked_config(&w, Some((&head.org_id, &head.hash)));
    w.ctx.policy.lock().unwrap().admin_groups = vec!["staff".into()];
    let mut store = RulesStore::open(rules_dir(&w), true).unwrap();
    store.save_chain(&Chain::new(head.clone())).unwrap();
    w.ctx.account_rules.open(&w.ctx).await.unwrap();
    assert!(w.ctx.account_rules.enabled());
    (w, (head.org_id, head.hash))
}

async fn op_as(w: &World, peer: &PeerCred, op: &str, args: Value) -> Value {
    let req = Request {
        id: 1,
        op: op.into(),
        args: args.as_object().unwrap().clone(),
    };
    ops::dispatch(&w.ctx, peer, req).await
}

/// The account rules dir's files and their bytes.
fn dir_snapshot(w: &World) -> Vec<(std::ffi::OsString, Vec<u8>)> {
    let mut v: Vec<_> = std::fs::read_dir(rules_dir(w))
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            (e.file_name(), std::fs::read(e.path()).unwrap())
        })
        .collect();
    v.sort();
    v
}

/// On a locked host `enable` and `accept` change root's system config: an
/// `[admin] groups` member who is not root gets `forbidden` and nothing in
/// the account rules dir changes; root gets past the check.
#[tokio::test]
async fn account_rules_locked_enable_and_accept_need_root() {
    let (w, (chain, _)) = locked_rules_world().await;
    let alice = cred(me() + 1);
    assert_ne!(alice.uid, 0);
    // Alice is an admin: status is hers.
    let s = op_as(&w, &alice, OP_ACCOUNT_RULES_STATUS, json!({})).await;
    assert_eq!(s["ok"], true, "{s}");
    let before = dir_snapshot(&w);
    let fp = "aaaaa-aaaaa-aaaaa-aaaaa";
    for (op, args) in [
        (
            OP_ACCOUNT_RULES_ENABLE,
            json!({"chain": chain, "fingerprint": fp}),
        ),
        (OP_ACCOUNT_RULES_ACCEPT_BEGIN, json!({})),
        (OP_ACCOUNT_RULES_ACCEPT_COMMIT, json!({"assertion": {}})),
    ] {
        let a = op_as(&w, &alice, op, args.clone()).await;
        refused_with(&a, "forbidden", "run it as root");
        assert!(a["message"].as_str().unwrap().contains(op), "{a}");
        // Root is past the check (refused later, for other reasons).
        let a = op_as(&w, &cred(0), op, args).await;
        assert_ne!(a["error"], "forbidden", "{op} {a}");
    }
    assert_eq!(dir_snapshot(&w), before);
    assert!(w.ctx.account_rules.enabled());
}

/// On a locked host `disable` drops the layer only once root removed
/// `[account_rules]` from the config: with it (or with a config that does
/// not load) `disable` is `forbidden`, for root too, and the files and the
/// engine stay; without it an admin's `disable` removes the files.
#[tokio::test]
async fn account_rules_locked_disable_needs_config_without_account_rules() {
    let (w, (chain, head)) = locked_rules_world().await;
    let alice = cred(me() + 1);
    let before = dir_snapshot(&w);
    for p in [&alice, &cred(0)] {
        let a = op_as(&w, p, OP_ACCOUNT_RULES_DISABLE, json!({})).await;
        refused_with(&a, "forbidden", "[account_rules]");
        assert!(a["message"].as_str().unwrap().contains("remove"), "{a}");
        assert!(w.ctx.account_rules.enabled());
        assert_eq!(dir_snapshot(&w), before);
    }
    // A config that does not load: refused.
    std::fs::write(w.state.join("config.toml"), "version = [[[\n").unwrap();
    let a = op_as(&w, &alice, OP_ACCOUNT_RULES_DISABLE, json!({})).await;
    refused_with(&a, "forbidden", "does not load");
    assert!(w.ctx.account_rules.enabled());
    assert_eq!(dir_snapshot(&w), before);
    assert!(rules_records(&w).iter().all(|r| r["action"] != "disable"));
    // The section back, then removed: disable goes through.
    write_locked_config(&w, Some((&chain, &head)));
    let a = op_as(&w, &alice, OP_ACCOUNT_RULES_DISABLE, json!({})).await;
    refused_with(&a, "forbidden", "[account_rules]");
    write_locked_config(&w, None);
    let a = op_as(&w, &alice, OP_ACCOUNT_RULES_DISABLE, json!({})).await;
    assert_eq!(a["ok"], true, "{a}");
    assert_eq!(a["reload"], "loaded", "{a}");
    assert!(!w.ctx.account_rules.enabled());
    assert!(!rules_dir(&w).join("chain.json").exists());
    assert_eq!(rules_records(&w).last().unwrap()["action"], "disable");
}

/// A locked host moves from chain A to chain B as root does it: `disable`
/// is refused while the config names A; the config without
/// `[account_rules]`, a reload, and root's `disable` goes through; then the
/// config naming B, a reload, a probe and root's `enable` of B pin B.
#[tokio::test]
async fn account_rules_locked_moves_to_another_chain() {
    let (w, (chain_a, _)) = locked_rules_world().await;
    let root = cred(0);
    let a = op_as(&w, &root, OP_ACCOUNT_RULES_DISABLE, json!({})).await;
    refused_with(&a, "forbidden", "[account_rules]");
    assert!(w.ctx.account_rules.enabled());
    write_locked_config(&w, None);
    let r = op_as(&w, &root, saiife_ipc::msg::OP_POLICY_RELOAD, json!({})).await;
    assert_eq!(r["result"], "loaded", "{r}");
    let a = op_as(&w, &root, OP_ACCOUNT_RULES_DISABLE, json!({})).await;
    assert_eq!(a["ok"], true, "{a}");
    assert!(!w.ctx.account_rules.enabled());
    assert!(!rules_dir(&w).join("chain.json").exists());
    // Chain B.
    let soft = SoftAuthenticator::new_es256();
    let mut rpub = vec![7u8; 65];
    rpub[0] = 0x04;
    let g = genesis(
        RULES_ORG,
        soft.credential(RP_CLI, 0, "k"),
        b64::enc(&rpub),
        now_secs(),
    );
    let item: PageItem = (sign_stmt(g.clone(), &soft), None, None);
    let b = Acct {
        soft,
        chain: g.hash(),
        head: g,
    };
    assert_ne!(b.chain, chain_a);
    write_locked_config(&w, Some((&b.chain, &b.head.hash())));
    let r = op_as(&w, &root, saiife_ipc::msg::OP_POLICY_RELOAD, json!({})).await;
    assert_eq!(r["result"], "loaded", "{r}");
    // The probe, answered as the hub would over an admin's link.
    let page = saiife_wire::rules::parse_hub_rules(&b.page(&[item], 0)).unwrap();
    let done = std::sync::atomic::AtomicBool::new(false);
    let ctl = async {
        let p = op_as(&w, &root, OP_ACCOUNT_RULES_PROBE, json!({})).await;
        done.store(true, std::sync::atomic::Ordering::SeqCst);
        p
    };
    let hub = async {
        while !done.load(std::sync::atomic::Ordering::SeqCst) {
            w.ctx.account_rules.hub(&w.ctx, page.clone(), true).await;
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    let (p, ()) = tokio::join!(ctl, hub);
    assert_eq!(p["ok"], true, "{p}");
    assert_eq!((&p["t"], &p["chain"]), (&json!("rules"), &json!(b.chain)));
    let e = op_as(&w, &root, OP_ACCOUNT_RULES_ENABLE, enable_args(&b)).await;
    assert_eq!(e["ok"], true, "{e}");
    assert!(w.ctx.account_rules.enabled());
    let store = RulesStore::open(rules_dir(&w), false).unwrap();
    assert_eq!(store.chain.as_ref().unwrap().head.org_id, b.chain);
}

/// No answer from the hub: the op says "try again" after its wait, and the
/// request leaves the outbox.
#[tokio::test]
async fn account_rules_probe_times_out_cleanly() {
    let (w, mut link, _d) = paired().await;
    w.ctx
        .account_rules
        .set_request_wait(Duration::from_millis(300));
    let hub = async {
        for _ in 0..1000 {
            let out = rules_out(&mut link, &[12u8; 32]).await;
            if out.iter().any(|(_, m)| *m == probe_want()) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        false
    };
    let (a, seen) = tokio::join!(control(&w, OP_ACCOUNT_RULES_PROBE, json!({})), hub);
    assert!(seen, "the want went out");
    refused_with(&a, "unavailable", "try again");
    assert!(rules_out(&mut link, &[12u8; 32]).await.is_empty());
    assert!(rules_out(&mut link, &[13u8; 32]).await.is_empty());
    // Nobody polls the outbox any more: the same.
    let a = control(&w, OP_ACCOUNT_RULES_DRAFTS, json!({})).await;
    refused_with(&a, "unavailable", "try again");
    // Bad arguments are refused before anything is queued.
    let a = control(&w, OP_ACCOUNT_RULES_SUBMIT, json!({"statement": "!"})).await;
    assert_eq!(a["error"], "bad_request", "{a}");
}

// ---- probes longer than one page ----

use saiife_daemon::account_rules::service::{ProbeLimits, PROBE_MAX_WANTS};

/// Probe follow-ups wait `d` for a chunk before they send a want.
fn probe_quiet(w: &World, d: Duration) {
    w.ctx.account_rules.set_probe_limits(ProbeLimits {
        quiet: d,
        ..ProbeLimits::default()
    });
}

/// `a`'s chain grown to `n` statements (the genesis `g` first), as page
/// items.
fn grow(a: &mut Acct, g: PageItem, n: usize) -> Vec<PageItem> {
    let mut v = vec![g];
    while v.len() < n {
        v.push(a.next(None));
    }
    v
}

/// `rules_want{chain, have}` of `a`'s chain.
fn want_from(a: &Acct, have: u64) -> Value {
    json!({"t": "rules_want", "chain": a.chain, "have": have})
}

/// Runs `probe` while the hub answers each `rules_want` that reaches the
/// outbox (once per id) with the messages `hub` returns for it, back to
/// back. Returns the answer and the wants that went out, in order.
async fn probe_paged(
    w: &World,
    link: &mut Link,
    mut hub: impl FnMut(&Value) -> Vec<String>,
) -> (Value, Vec<Value>) {
    use std::sync::atomic::{AtomicBool, Ordering};
    let done = AtomicBool::new(false);
    let mut wants = Vec::new();
    let ctl = async {
        let a = control(w, OP_ACCOUNT_RULES_PROBE, json!({})).await;
        done.store(true, Ordering::SeqCst);
        a
    };
    let sim = async {
        let mut seen = std::collections::HashSet::new();
        while !done.load(Ordering::SeqCst) {
            for (id, m) in rules_out(link, &[11u8; 32]).await {
                if m["t"] == "rules_want" && seen.insert(id) {
                    wants.push(m.clone());
                    for text in hub(&m) {
                        hub_says(link, &text).await;
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    let (a, ()) = tokio::join!(ctl, sim);
    (a, wants)
}

/// A chain longer than a hub page: the probe asks on from the last seq it
/// holds and answers the whole chain up to the head; a page that does not
/// start right after it is not the continuation (ignored). `enable` pins
/// the head.
#[tokio::test]
async fn account_rules_probe_pages_to_the_head() {
    let (w, mut a, g, mut link) = unpinned_world().await;
    let items = grow(&mut a, g, 70);
    probe_quiet(&w, Duration::from_millis(50));
    let (first, next) = (probe_want(), want_from(&a, 63));
    let (p, wants) = probe_paged(&w, &mut link, |m| {
        if *m == first {
            vec![a.page(&items[..64], 69)]
        } else if *m == next {
            vec![a.page(&items[66..], 69), a.page(&items[64..], 69)]
        } else {
            Vec::new()
        }
    })
    .await;
    assert_eq!(p["ok"], true, "{p}");
    assert_eq!((&p["t"], &p["head"]), (&json!("rules"), &json!(69)));
    assert_eq!(p["statements"].as_array().unwrap().len(), 70);
    assert_eq!(wants, [probe_want(), want_from(&a, 63)]);
    write_config(&w, &a.chain, &a.head.hash(), "signed");
    let r = control(&w, OP_ACCOUNT_RULES_ENABLE, enable_args(&a)).await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["head"], 69, "{r}");
    let store = RulesStore::open(rules_dir(&w), false).unwrap();
    assert_eq!(store.chain.as_ref().unwrap().head.statement.seq, 69);
}

/// A page the link split in chunks: the probe takes the next chunk
/// without another want.
#[tokio::test]
async fn account_rules_probe_takes_chunked_continuation() {
    let (w, mut a, g, mut link) = unpinned_world().await;
    let items = grow(&mut a, g, 20);
    let first = probe_want();
    let (p, wants) = probe_paged(&w, &mut link, |m| {
        if *m == first {
            vec![a.page(&items[..10], 19), a.page(&items[10..], 19)]
        } else {
            Vec::new()
        }
    })
    .await;
    assert_eq!(p["ok"], true, "{p}");
    assert_eq!(p["head"], 19, "{p}");
    assert_eq!(p["statements"].as_array().unwrap().len(), 20);
    assert_eq!(wants, [probe_want()]);
}

/// Two chunks of a page arrive back to back before the probe follows the
/// first: the second is not lost (no extra want for it), and the want for
/// the rest goes out from where it ends.
#[tokio::test]
async fn account_rules_probe_keeps_chunks_that_arrive_back_to_back() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let (w, mut a, g, mut link) = unpinned_world().await;
    let items = grow(&mut a, g, 30);
    probe_quiet(&w, Duration::from_millis(50));
    let (first, next) = (probe_want(), want_from(&a, 19));
    let chunk = |r: std::ops::Range<usize>| {
        saiife_wire::rules::parse_hub_rules(&a.page(&items[r], 29)).unwrap()
    };
    let (c1, c2) = (chunk(0..10), chunk(10..20));
    let done = AtomicBool::new(false);
    let mut wants = Vec::new();
    let ctl = async {
        let p = control(&w, OP_ACCOUNT_RULES_PROBE, json!({})).await;
        done.store(true, Ordering::SeqCst);
        p
    };
    let sim = async {
        let mut seen = std::collections::HashSet::new();
        while !done.load(Ordering::SeqCst) {
            for (id, m) in rules_out(&mut link, &[11u8; 32]).await {
                if m["t"] != "rules_want" || !seen.insert(id) {
                    continue;
                }
                wants.push(m.clone());
                if m == first {
                    // Both chunks land before the probe task runs again.
                    w.ctx.account_rules.hub(&w.ctx, c1.clone(), true).await;
                    w.ctx.account_rules.hub(&w.ctx, c2.clone(), true).await;
                } else if m == next {
                    hub_says(&mut link, &a.page(&items[20..], 29)).await;
                }
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    let (p, ()) = tokio::join!(ctl, sim);
    assert_eq!(p["ok"], true, "{p}");
    assert_eq!(p["head"], 29, "{p}");
    assert_eq!(p["statements"].as_array().unwrap().len(), 30);
    assert_eq!(wants, [probe_want(), want_from(&a, 19)]);
}

/// A first page that needs paging must hold seqs 0.. in order: a gap
/// fails the probe and nothing is kept.
#[tokio::test]
async fn account_rules_probe_refuses_a_gap_in_the_first_page() {
    let (w, mut a, g, mut link) = unpinned_world().await;
    let items = grow(&mut a, g, 6);
    probe_quiet(&w, Duration::from_millis(20));
    let gap = vec![items[0].clone(), items[1].clone(), items[3].clone()];
    let first = probe_want();
    let (p, _) = probe_paged(&w, &mut link, |m| {
        if *m == first {
            vec![a.page(&gap, 5)]
        } else {
            vec![a.page(&items[4..], 5)]
        }
    })
    .await;
    refused_with(&p, "bad_request", "contiguous");
    let r = control(&w, OP_ACCOUNT_RULES_ENABLE, enable_args(&a)).await;
    refused_with(&r, "bad_request", "probe first");
}

/// A continuation with another head: the probe fails and keeps nothing.
#[tokio::test]
async fn account_rules_probe_refuses_a_moved_head() {
    let (w, mut a, g, mut link) = unpinned_world().await;
    let items = grow(&mut a, g, 21);
    let first = probe_want();
    let (p, _) = probe_paged(&w, &mut link, |m| {
        if *m == first {
            vec![a.page(&items[..10], 19), a.page(&items[10..], 20)]
        } else {
            Vec::new()
        }
    })
    .await;
    refused_with(&p, "bad_request", "moved");
    let r = control(&w, OP_ACCOUNT_RULES_ENABLE, enable_args(&a)).await;
    refused_with(&r, "bad_request", "probe first");
}

/// A continuation whose seqs have a gap: the probe fails and keeps
/// nothing.
#[tokio::test]
async fn account_rules_probe_refuses_non_contiguous_page() {
    let (w, mut a, g, mut link) = unpinned_world().await;
    let items = grow(&mut a, g, 20);
    let mut gap = vec![items[10].clone()];
    gap.extend_from_slice(&items[12..]);
    let first = probe_want();
    let (p, _) = probe_paged(&w, &mut link, |m| {
        if *m == first {
            vec![a.page(&items[..10], 19), a.page(&gap, 19)]
        } else {
            Vec::new()
        }
    })
    .await;
    refused_with(&p, "bad_request", "contiguous");
    let r = control(&w, OP_ACCOUNT_RULES_ENABLE, enable_args(&a)).await;
    refused_with(&r, "bad_request", "probe first");
}

/// `enable` pins only a probe whose last statement is the hub's head.
#[tokio::test]
async fn account_rules_enable_needs_the_probe_at_the_head() {
    let (w, mut a, g, mut link) = unpinned_world().await;
    let items = grow(&mut a, g, 2);
    probe(&w, &mut link, &a.page(&items, 0)).await;
    write_config(&w, &a.chain, &a.head.hash(), "signed");
    let r = control(&w, OP_ACCOUNT_RULES_ENABLE, enable_args(&a)).await;
    refused_with(&r, "bad_request", "up to seq 1 of 0");
    assert!(!rules_dir(&w).join("chain.json").exists());
    assert!(!w.ctx.account_rules.enabled());
}

/// One statement per page: the probe stops once its wants are spent.
#[tokio::test]
async fn account_rules_probe_stops_at_the_caps() {
    let (w, mut a, g, mut link) = unpinned_world().await;
    let n = PROBE_MAX_WANTS + 2;
    let items = grow(&mut a, g, n);
    let head = n as u64 - 1;
    probe_quiet(&w, Duration::from_millis(20));
    let first = probe_want();
    let (p, wants) = probe_paged(&w, &mut link, |m| {
        if *m == first {
            return vec![a.page(&items[..1], head)];
        }
        let have = m["have"].as_u64().unwrap() as usize;
        vec![a.page(&items[have + 1..have + 2], head)]
    })
    .await;
    refused_with(&p, "bad_request", "rules_want");
    assert_eq!(wants.len(), PROBE_MAX_WANTS, "{wants:?}");
    assert_eq!(
        wants.last(),
        Some(&want_from(&a, PROBE_MAX_WANTS as u64 - 2))
    );
    let r = control(&w, OP_ACCOUNT_RULES_ENABLE, enable_args(&a)).await;
    refused_with(&r, "bad_request", "probe first");
}

/// The hub refuses a follow-up want: the probe answers that refusal and
/// keeps nothing.
#[tokio::test]
async fn account_rules_probe_refused_want_mid_way() {
    let (w, mut a, g, mut link) = unpinned_world().await;
    let items = grow(&mut a, g, 20);
    probe_quiet(&w, Duration::from_millis(20));
    let (first, next) = (probe_want(), want_from(&a, 9));
    let refused =
        json!({"t": "rules_refused", "op": "want", "reason": "rate_limited", "head": null});
    let (p, wants) = probe_paged(&w, &mut link, |m| {
        if *m == first {
            vec![a.page(&items[..10], 19)]
        } else if *m == next {
            vec![refused.to_string()]
        } else {
            Vec::new()
        }
    })
    .await;
    assert_eq!(p["ok"], true, "{p}");
    assert_eq!(
        (&p["t"], &p["reason"]),
        (&json!("rules_refused"), &json!("rate_limited"))
    );
    assert_eq!(wants, [probe_want(), want_from(&a, 9)]);
    let r = control(&w, OP_ACCOUNT_RULES_ENABLE, enable_args(&a)).await;
    refused_with(&r, "bad_request", "probe first");
}

/// The hub's answer to a CLI request comes back as is (`t` names it).
#[tokio::test]
async fn account_rules_drafts_and_submit_return_the_hub_answer() {
    let (w, a, g, mut link) = unpinned_world().await;
    let ans = json!({"t": "rules_drafts", "chain": a.chain, "drafts": []});
    let r = ask_hub(
        &w,
        &mut link,
        OP_ACCOUNT_RULES_DRAFTS,
        json!({}),
        json!({"t": "rules_drafts"}),
        &ans.to_string(),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!((&r["t"], &r["drafts"]), (&ans["t"], &json!([])));
    let args = json!({"statement": b64::enc(&g.0), "bundle": null, "hash": a.chain,
        "draft": null});
    let want = json!({"t": "rules_submit", "statement": b64::enc(&g.0), "bundle": null,
        "hash": a.chain, "draft": null});
    let ans = json!({"t": "rules_refused", "op": "submit", "reason": "chain_exists", "head": 0});
    let r = ask_hub(
        &w,
        &mut link,
        OP_ACCOUNT_RULES_SUBMIT,
        args,
        want,
        &ans.to_string(),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    for k in ["t", "op", "reason", "head"] {
        assert_eq!(r[k], ans[k], "{r}");
    }
    // Nothing is applied from either.
    assert!(!rules_dir(&w).join("chain.json").exists());
}

/// `enable` pins the probed chain only when the config names its chain and
/// head; it applies the head's rules, reloads, queues the ack and records
/// it. `status` reports it; `disable` removes the files (not the dir).
#[tokio::test]
async fn account_rules_enable_status_disable() {
    let (w, mut a, g, mut link) = unpinned_world().await;
    let r = control(&w, OP_ACCOUNT_RULES_ENABLE, enable_args(&a)).await;
    refused_with(&r, "bad_request", "probe first");
    // A file of the CLI's in the dir (signer.json) is not the
    // daemon's: enable and disable leave it.
    std::fs::create_dir(rules_dir(&w)).unwrap();
    std::fs::write(rules_dir(&w).join("signer.json"), b"{}").unwrap();
    let s1 = a.next(Some(&timeout(Some(600))));
    let p = probe(&w, &mut link, &a.page(&[g, s1], 1)).await;
    assert_eq!((&p["t"], &p["head"]), (&json!("rules"), &json!(1)));
    assert_eq!(p["statements"].as_array().unwrap().len(), 2);
    assert_eq!(p["recoveries"], json!([]), "{p}");
    let other = format!("sha256:{}", "ab".repeat(32));
    let head = a.head.hash();
    // The config names another chain, then another head: refused.
    write_config(&w, &other, &head, "signed");
    let r = control(&w, OP_ACCOUNT_RULES_ENABLE, enable_args(&a)).await;
    refused_with(&r, "bad_request", "[account_rules] chain");
    write_config(&w, &a.chain, &other, "signed");
    let r = control(&w, OP_ACCOUNT_RULES_ENABLE, enable_args(&a)).await;
    refused_with(&r, "bad_request", "[account_rules] head");
    assert!(!rules_dir(&w).join("chain.json").exists());
    assert!(!w.ctx.account_rules.enabled());

    write_config(&w, &a.chain, &head, "signed");
    let r = control(&w, OP_ACCOUNT_RULES_ENABLE, enable_args(&a)).await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(
        (&r["head"], &r["applied_seq"], &r["outcome"], &r["reason"]),
        (&json!(1), &json!(1), &json!("applied"), &Value::Null)
    );
    assert!(w.ctx.account_rules.enabled());
    assert_eq!(r["recoveries"], json!([]), "{r}");
    assert_eq!(
        std::fs::read(rules_dir(&w).join("signer.json")).unwrap(),
        b"{}"
    );
    let store = RulesStore::open(rules_dir(&w), false).unwrap();
    assert_eq!(
        store.applied(&a.chain).unwrap(),
        Some((1, timeout(Some(600))))
    );
    assert_eq!(store.chain.as_ref().unwrap().head.hash, head);
    assert!(w.ctx.policy().hash.is_some());
    let n = [14u8; 32];
    let out = rules_out(&mut link, &n).await;
    assert_eq!(
        wants(&out),
        [json!({"t": "rules_want", "chain": a.chain, "have": 1})]
    );
    let (_, ack) = the_ack(&w, &out, &n, &[15u8; 32]);
    assert_eq!(
        (&ack["seq"], &ack["outcome"]),
        (&json!(1), &json!("applied"))
    );
    let recs = rules_records(&w);
    assert_eq!(recs.last().unwrap()["action"], "enable", "{recs:?}");
    // A second enable: refused.
    let r = control(&w, OP_ACCOUNT_RULES_ENABLE, enable_args(&a)).await;
    refused_with(&r, "bad_request", "already enabled");

    let s = control(&w, OP_ACCOUNT_RULES_STATUS, json!({})).await;
    assert!(
        exact_keys(
            &s,
            &[
                "id",
                "ok",
                "enabled",
                "chain",
                "head",
                "applied_seq",
                "outcome",
                "reason",
                "pending",
                "loosen",
                "last_rules_at",
                "stale",
                "fingerprint"
            ]
        ),
        "{s}"
    );
    assert_eq!(s["enabled"], true);
    assert_eq!(s["fingerprint"], json!(fp(&a)), "{s}");
    assert_eq!(s["chain"], json!(a.chain));
    assert_eq!((&s["head"], &s["applied_seq"]), (&json!(1), &json!(1)));
    assert_eq!(
        (&s["outcome"], &s["loosen"]),
        (&json!("applied"), &json!("signed"))
    );
    assert_eq!((&s["pending"], &s["stale"]), (&json!([]), &json!(false)));
    assert!(s["last_rules_at"].as_u64().is_some());

    let r = control(&w, OP_ACCOUNT_RULES_DISABLE, json!({})).await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["reload"], "loaded", "{r}");
    assert_eq!(r["removed"], 5, "{r}");
    assert!(rules_dir(&w).is_dir());
    let left: Vec<_> = std::fs::read_dir(rules_dir(&w))
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(left, ["signer.json"]);
    assert!(!w.ctx.account_rules.enabled());
    assert!(rules_out(&mut link, &[16u8; 32]).await.is_empty());
    assert_eq!(rules_records(&w).last().unwrap()["action"], "disable");
    let s = control(&w, OP_ACCOUNT_RULES_STATUS, json!({})).await;
    assert_eq!((&s["enabled"], &s["head"]), (&json!(false), &Value::Null));
    assert_eq!(s["fingerprint"], Value::Null, "{s}");
}

/// Nothing on disk, nothing enabled, no ack queued for the hub.
async fn nothing_pinned(w: &World, link: &mut Link) {
    assert!(!rules_dir(w).join("chain.json").exists());
    assert!(!rules_dir(w).join("current.json").exists());
    assert!(!rules_dir(w).join("state.json").exists());
    assert!(!w.ctx.account_rules.enabled());
    assert!(rules_out(link, &[19u8; 32]).await.is_empty());
    assert!(rules_records(w).iter().all(|r| r["action"] != "enable"));
}

/// `enable` without a typed fingerprint (none, empty, or not one) is
/// `forbidden` with rule `org_pin_mismatch`, before anything is written.
#[tokio::test]
async fn account_rules_enable_without_fingerprint_refused() {
    let (w, mut a, g, mut link) = unpinned_world().await;
    let s1 = a.next(Some(&timeout(Some(600))));
    write_config(&w, &a.chain, &a.head.hash(), "signed");
    probe(&w, &mut link, &a.page(&[g, s1], 1)).await;
    for args in [
        json!({"chain": a.chain}),
        json!({"chain": a.chain, "fingerprint": null}),
        json!({"chain": a.chain, "fingerprint": ""}),
        json!({"chain": a.chain, "fingerprint": 7}),
        json!({"chain": a.chain, "fingerprint": "not a fingerprint"}),
    ] {
        let r = control(&w, OP_ACCOUNT_RULES_ENABLE, args.clone()).await;
        refused_with(&r, "forbidden", "fingerprint");
        assert_eq!(r["rule"], "org_pin_mismatch", "{args} {r}");
    }
    nothing_pinned(&w, &mut link).await;
}

/// A fingerprint that is not the verified head's (another version's,
/// one character off, another chain's) is refused and nothing is pinned;
/// the message names the head's seq to re-read.
#[tokio::test]
async fn account_rules_enable_with_wrong_fingerprint_refused_and_nothing_pinned() {
    let (w, mut a, g, mut link) = unpinned_world().await;
    let fp0 = fp(&a);
    let s1 = a.next(Some(&timeout(Some(600))));
    write_config(&w, &a.chain, &a.head.hash(), "signed");
    probe(&w, &mut link, &a.page(&[g, s1], 1)).await;
    let right = fp(&a);
    let mut off: Vec<char> = right.chars().collect();
    off[0] = if off[0] == 'a' { 'b' } else { 'a' };
    let off: String = off.into_iter().collect();
    let other =
        saiife_org::pin::fingerprint(&format!("sha256:{}", "ab".repeat(32)), &a.head).unwrap();
    for wrong in [fp0, off, other] {
        let r = control(
            &w,
            OP_ACCOUNT_RULES_ENABLE,
            json!({"chain": a.chain, "fingerprint": wrong}),
        )
        .await;
        refused_with(&r, "forbidden", "re-read the fingerprint at seq 1");
        assert_eq!(r["rule"], "org_pin_mismatch", "{r}");
    }
    nothing_pinned(&w, &mut link).await;
}

/// The right fingerprint (typed with spaces and capitals) pins the head;
/// `status` then shows this machine's own fingerprint and seq.
#[tokio::test]
async fn account_rules_enable_with_fingerprint_pins() {
    let (w, mut a, g, mut link) = unpinned_world().await;
    let s1 = a.next(Some(&timeout(Some(600))));
    write_config(&w, &a.chain, &a.head.hash(), "signed");
    probe(&w, &mut link, &a.page(&[g, s1], 1)).await;
    let typed = fp(&a).to_uppercase().replace('-', " ");
    let r = control(
        &w,
        OP_ACCOUNT_RULES_ENABLE,
        json!({"chain": a.chain, "fingerprint": typed}),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!((&r["head"], &r["outcome"]), (&json!(1), &json!("applied")));
    assert!(w.ctx.account_rules.enabled());
    let store = RulesStore::open(rules_dir(&w), false).unwrap();
    assert_eq!(store.chain.as_ref().unwrap().head.hash, a.head.hash());
    let s = control(&w, OP_ACCOUNT_RULES_STATUS, json!({})).await;
    assert_eq!(
        (&s["fingerprint"], &s["head"]),
        (&json!(fp(&a)), &json!(1)),
        "{s}"
    );
    // A newer statement moves the head: the fingerprint follows it.
    let s2 = a.next(Some(&timeout(Some(300))));
    hub_says(&mut link, &a.page(&[s2], 2)).await;
    let s = control(&w, OP_ACCOUNT_RULES_STATUS, json!({})).await;
    assert_eq!(
        (&s["fingerprint"], &s["head"]),
        (&json!(fp(&a)), &json!(2)),
        "{s}"
    );
}

/// A probed chain whose statement does not link to its
/// predecessor, or whose signature is not the chain's, is never pinned.
#[tokio::test]
async fn account_rules_enable_refuses_a_broken_chain() {
    let (w, mut a, g, mut link) = unpinned_world().await;
    let b = canonical_bytes(&timeout(Some(600)));
    let mut st = next_policy(&a.head, Some(bundle_sha256(&b)), now_secs());
    st.prev = format!("sha256:{}", "00".repeat(32));
    let unlinked = (sign_stmt(st.clone(), &a.soft), Some(b.clone()), None);
    write_config(&w, &a.chain, &st.hash(), "signed");
    probe(&w, &mut link, &a.page(&[g.clone(), unlinked], 1)).await;
    let r = control(&w, OP_ACCOUNT_RULES_ENABLE, enable_args(&a)).await;
    refused_with(&r, "bad_request", "does not link");

    let st = next_policy(&a.head, Some(bundle_sha256(&b)), now_secs());
    let forged = (
        sign_stmt(st.clone(), &SoftAuthenticator::new_es256()),
        Some(b),
        None,
    );
    write_config(&w, &a.chain, &st.hash(), "signed");
    probe(&w, &mut link, &a.page(&[g.clone(), forged], 1)).await;
    let r = control(&w, OP_ACCOUNT_RULES_ENABLE, enable_args(&a)).await;
    refused_with(&r, "bad_request", "does not verify");

    // Statement 0 is another chain's genesis, under this chain's id.
    let other = SoftAuthenticator::new_es256();
    let mut rpub = vec![7u8; 65];
    rpub[0] = 0x04;
    let g2 = genesis(
        RULES_ORG,
        other.credential(RP_CLI, 0, "k"),
        b64::enc(&rpub),
        now_secs(),
    );
    write_config(&w, &a.chain, &g2.hash(), "signed");
    let foreign = (sign_stmt(g2, &other), None, None);
    probe(&w, &mut link, &a.page(&[foreign], 0)).await;
    let r = control(&w, OP_ACCOUNT_RULES_ENABLE, enable_args(&a)).await;
    refused_with(&r, "bad_request", "not the genesis");

    // A seq gap.
    let _s1 = a.next(Some(&timeout(Some(600))));
    let s2 = a.next(Some(&timeout(Some(300))));
    write_config(&w, &a.chain, &a.head.hash(), "signed");
    probe(&w, &mut link, &a.page(&[g, s2], 2)).await;
    let r = control(&w, OP_ACCOUNT_RULES_ENABLE, enable_args(&a)).await;
    refused_with(&r, "bad_request", "has seq 2");

    assert!(!rules_dir(&w).join("chain.json").exists());
    assert!(!rules_dir(&w).join("current.json").exists());
    assert!(!w.ctx.account_rules.enabled());
}

/// A chain whose head is a recovery still waiting out its delay is not
/// pinned; the probe names the recovery's seq for the CLI to show.
#[tokio::test]
async fn account_rules_enable_refuses_a_recovery_in_its_delay() {
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let rk =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let (w, a, g, mut link) = unpinned_world_with(b64::enc(rk.public_key().as_ref())).await;
    let now = now_secs();
    let mut st = a.head.clone();
    st.seq = 1;
    st.prev = a.head.hash();
    st.kind = saiife_org::Kind::Root;
    let mut next_pub = vec![9u8; 65];
    next_pub[0] = 0x04;
    st.state.recovery_pub = b64::enc(&next_pub);
    st.issued_at = now;
    st.valid_from = now + saiife_org::RECOVERY_DELAY;
    st.valid_until = now + saiife_org::RECOVERY_DELAY + 7 * 86_400;
    let sig = rk.sign(&rng, &st.preimage().unwrap()).unwrap();
    let rec = serde_json::to_vec(&SignedStatement {
        statement: st.clone(),
        sigs: vec![OrgSig::Recovery {
            signature: sig.as_ref().to_vec(),
        }],
    })
    .unwrap();
    write_config(&w, &a.chain, &st.hash(), "signed");
    let p = probe(&w, &mut link, &a.page(&[g, (rec, None, None)], 1)).await;
    assert_eq!(p["recoveries"], json!([1]), "{p}");
    let r = control(&w, OP_ACCOUNT_RULES_ENABLE, enable_args(&a)).await;
    refused_with(&r, "bad_request", "waiting out its delay");
    assert!(!rules_dir(&w).join("chain.json").exists());
    assert!(!w.ctx.account_rules.enabled());
}

/// Under `loosen = "local"` a loosening item waits; `accept` with a touch
/// of the admin's enrolled key (class `rules_loosen`, bound to the version
/// and the items) applies it, acks and records it.
#[tokio::test]
async fn account_rules_accept_applies_pending_loosening() {
    let (w, mut a, g, mut link) = unpinned_world().await;
    let s1 = a.next(Some(&timeout(Some(600))));
    write_config(&w, &a.chain, &a.head.hash(), "local");
    probe(&w, &mut link, &a.page(&[g, s1], 1)).await;
    let r = control(&w, OP_ACCOUNT_RULES_ENABLE, enable_args(&a)).await;
    assert_eq!(r["outcome"], "applied", "{r}");
    let r = control(&w, OP_ACCOUNT_RULES_ACCEPT_BEGIN, json!({})).await;
    refused_with(&r, "bad_request", "no loosening items");

    // Unset timeout: a loosening item, held back.
    let s2 = a.next(Some(&Bundle::empty()));
    hub_says(&mut link, &a.page(&[s2], 2)).await;
    let s = control(&w, OP_ACCOUNT_RULES_STATUS, json!({})).await;
    assert_eq!(s["outcome"], "partial", "{s}");
    assert_eq!(s["pending"].as_array().unwrap().len(), 1, "{s}");
    assert_eq!(s["pending"][0]["kind"], "timeout", "{s}");

    // No enrolled key: refused.
    let r = control(&w, OP_ACCOUNT_RULES_ACCEPT_BEGIN, json!({})).await;
    refused_with(&r, "forbidden", "enrolled key");
    let soft = SoftAuthenticator::new_es256();
    w.ctx
        .touch
        .add(soft.credential(LOCAL_RP_ID, me(), "key"))
        .unwrap();
    let b = control(&w, OP_ACCOUNT_RULES_ACCEPT_BEGIN, json!({})).await;
    assert_eq!(b["ok"], true, "{b}");
    assert_eq!(
        (&b["class"], &b["seq"], &b["count"]),
        (&json!("rules_loosen"), &json!(2), &json!(1))
    );
    let tr: saiife_touch::TouchRequest = serde_json::from_value(b["touch"].clone()).unwrap();
    assert_eq!(tr.summary, "accept 1 loosening items of version 2");
    // Another key's touch: refused, and the challenge is spent.
    let wrong = SoftAuthenticator::new_es256().assert_ctap(LOCAL_RP_ID, &tr.challenge);
    let r = control(
        &w,
        OP_ACCOUNT_RULES_ACCEPT_COMMIT,
        json!({"assertion": wrong}),
    )
    .await;
    assert_eq!(r["error"], "forbidden", "{r}");
    let asr = soft.assert_ctap(LOCAL_RP_ID, &tr.challenge);
    let r = control(
        &w,
        OP_ACCOUNT_RULES_ACCEPT_COMMIT,
        json!({"assertion": asr}),
    )
    .await;
    assert_eq!(r["error"], "forbidden", "a spent challenge: {r}");

    let b = control(&w, OP_ACCOUNT_RULES_ACCEPT_BEGIN, json!({})).await;
    let tr: saiife_touch::TouchRequest = serde_json::from_value(b["touch"].clone()).unwrap();
    let asr = soft.assert_ctap(LOCAL_RP_ID, &tr.challenge);
    let r = control(
        &w,
        OP_ACCOUNT_RULES_ACCEPT_COMMIT,
        json!({"assertion": asr}),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(
        (&r["seq"], &r["outcome"], &r["pending_loosen"]),
        (&json!(2), &json!("applied"), &json!(0))
    );
    let store = RulesStore::open(rules_dir(&w), false).unwrap();
    assert_eq!(store.applied(&a.chain).unwrap(), Some((2, Bundle::empty())));
    let s = control(&w, OP_ACCOUNT_RULES_STATUS, json!({})).await;
    assert_eq!(
        (&s["outcome"], &s["pending"]),
        (&json!("applied"), &json!([]))
    );
    let n = [17u8; 32];
    let (_, ack) = the_ack(&w, &rules_out(&mut link, &n).await, &n, &[18u8; 32]);
    assert_eq!(
        (&ack["seq"], &ack["outcome"]),
        (&json!(2), &json!("applied"))
    );
    assert_eq!(rules_records(&w).last().unwrap()["action"], "accept");

    // A grant dies with the version it was for: begin for seq 4, then a
    // newer statement (seq 5) arrives before the commit.
    let s3 = a.next(Some(&timeout(Some(600))));
    let s4 = a.next(Some(&timeout(Some(1200))));
    hub_says(&mut link, &a.page(&[s3, s4], 4)).await;
    let b = control(&w, OP_ACCOUNT_RULES_ACCEPT_BEGIN, json!({})).await;
    assert_eq!((&b["seq"], &b["count"]), (&json!(4), &json!(1)), "{b}");
    let tr: saiife_touch::TouchRequest = serde_json::from_value(b["touch"].clone()).unwrap();
    let s5 = a.next(Some(&timeout(Some(1500))));
    hub_says(&mut link, &a.page(&[s5], 5)).await;
    let asr = soft.assert_ctap(LOCAL_RP_ID, &tr.challenge);
    let r = control(
        &w,
        OP_ACCOUNT_RULES_ACCEPT_COMMIT,
        json!({"assertion": asr}),
    )
    .await;
    assert_eq!(r["error"], "forbidden", "{r}");
    let store = RulesStore::open(rules_dir(&w), false).unwrap();
    let (pseq, items) = store.pending.clone().unwrap();
    assert_eq!((pseq, items.len()), (5, 1));
    assert_eq!(
        store.applied(&a.chain).unwrap(),
        Some((5, timeout(Some(600))))
    );
}

/// On a locked host the CLI's requests go only over an admin's link: a
/// device owner who is not an admin never sees them in the outbox, and
/// their link cannot answer them (the op still says "try again").
#[tokio::test]
async fn account_rules_cli_requests_only_over_an_admins_link() {
    if me() == 0 {
        return; // root is always an admin
    }
    let (w, mut link, _d, _) = paired_locked("version = 2\nlocked = true\n").await;
    w.ctx
        .account_rules
        .set_request_wait(Duration::from_millis(400));
    let root = PeerCred {
        uid: 0,
        gid: 0,
        pid: std::process::id(),
        sid: None,
        group_sids: Vec::new(),
    };
    let req = Request {
        id: 1,
        op: OP_ACCOUNT_RULES_DRAFTS.into(),
        args: Map::new(),
    };
    let ans = json!({"t": "rules_drafts", "chain": format!("sha256:{}", "ab".repeat(32)),
        "drafts": []})
    .to_string();
    let mid = w.ctx.workspace.machine_id();
    let hub = async {
        let mut queued = false;
        for _ in 0..20 {
            let out = rules_out(&mut link, &[21u8; 32]).await;
            assert!(out.iter().all(|(_, m)| m["t"] != "rules_drafts"), "{out:?}");
            // What an admin's link would get: the request is queued.
            let all = w
                .ctx
                .account_rules
                .outbox(&[22u8; 32], &mid, &|_| Some([0u8; 64]), true)
                .unwrap();
            queued |= all
                .iter()
                .any(|r| r["msg"].as_str().unwrap().contains("rules_drafts"));
            hub_says(&mut link, &ans).await;
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        queued
    };
    let (a, queued) = tokio::join!(ops::dispatch(&w.ctx, &root, req), hub);
    assert!(queued, "the request was queued");
    refused_with(&a, "unavailable", "try again");
}

/// A `disable` whose files cannot be removed leaves account rules on, with
/// the engine back from the files still there.
#[tokio::test]
async fn account_rules_disable_that_fails_keeps_the_engine() {
    use std::os::unix::fs::PermissionsExt;
    if me() == 0 {
        return; // root removes files from a read-only dir
    }
    let (w, mut a, mut link, _d) = rules_world("signed").await;
    let s1 = a.next(Some(&timeout(Some(600))));
    hub_says(&mut link, &a.page(&[s1], 1)).await;
    let dir = rules_dir(&w);
    let mode = std::fs::metadata(&dir).unwrap().permissions().mode();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
    let r = control(&w, OP_ACCOUNT_RULES_DISABLE, json!({})).await;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();
    assert_eq!(r["error"], "internal", "{r}");
    assert!(w.ctx.account_rules.enabled());
    let s = control(&w, OP_ACCOUNT_RULES_STATUS, json!({})).await;
    assert_eq!(
        (&s["enabled"], &s["head"]),
        (&json!(true), &json!(1)),
        "{s}"
    );
    assert!(dir.join("current.json").exists());
    assert_eq!(
        wants(&rules_out(&mut link, &[23u8; 32]).await),
        [json!({"t": "rules_want", "chain": a.chain, "have": 1})]
    );
    assert!(rules_records(&w).iter().all(|r| r["action"] != "disable"));
}

/// A chain whose head is a recovery past its delay is pinned: `enable`
/// names the recovery's seq, and so does its record.
#[tokio::test]
async fn account_rules_enable_takes_a_recovery_past_its_delay() {
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let rk =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let (w, mut a, g, mut link) = unpinned_world_with(b64::enc(rk.public_key().as_ref())).await;
    let issued = now_secs() - saiife_org::RECOVERY_DELAY - 3600;
    let mut st = a.head.clone();
    st.seq = 1;
    st.prev = a.head.hash();
    st.kind = saiife_org::Kind::Root;
    let mut next_pub = vec![9u8; 65];
    next_pub[0] = 0x04;
    st.state.recovery_pub = b64::enc(&next_pub);
    st.issued_at = issued;
    st.valid_from = issued + saiife_org::RECOVERY_DELAY;
    st.valid_until = issued + saiife_org::RECOVERY_DELAY + 7 * 86_400;
    let sig = rk.sign(&rng, &st.preimage().unwrap()).unwrap();
    let rec = serde_json::to_vec(&SignedStatement {
        statement: st.clone(),
        sigs: vec![OrgSig::Recovery {
            signature: sig.as_ref().to_vec(),
        }],
    })
    .unwrap();
    a.head = st.clone();
    write_config(&w, &a.chain, &st.hash(), "signed");
    let p = probe(&w, &mut link, &a.page(&[g, (rec, None, None)], 1)).await;
    assert_eq!(p["recoveries"], json!([1]), "{p}");
    let r = control(&w, OP_ACCOUNT_RULES_ENABLE, enable_args(&a)).await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(
        (&r["head"], &r["recoveries"]),
        (&json!(1), &json!([1])),
        "{r}"
    );
    assert!(w.ctx.account_rules.enabled());
    let recs = rules_records(&w);
    let last = recs.last().unwrap();
    assert_eq!(
        (&last["action"], &last["recoveries"]),
        (&json!("enable"), &json!([1])),
        "{last}"
    );
}

// ---- a phone is named and needs its own yes ----

/// A frame as link passes it on for a hub session of `d`.
async fn send_via_hub(
    w: &World,
    link: &mut Link,
    d: &TestDevice,
    action: &str,
    args: Value,
    touch: Option<Value>,
) -> Value {
    let sf = frame_for(&w.ctx.workspace, d, action, args);
    let mut a = json!({"body": sf.body, "sig": sf.sig, "via": "hub",
        "channel_device": d.device_id()});
    if let Some(t) = touch {
        a["touch"] = t;
    }
    link.call(OP_WORKSPACE_FRAME, a).await
}

/// A phone that labels itself a browser is still named a phone that can
/// approve commands. An accept that does not say `accept_phone` (an older
/// CLI) pairs nothing and the offer goes on waiting; with it, the phone
/// pairs and approves a command as before. With and without a local key.
#[tokio::test]
async fn a_phone_is_named_and_needs_accept_phone() {
    use saiife_touch::Touch as _;
    for local_key in [false, true] {
        let w = world().await;
        let mut link = Link::open(&w).await;
        approvals_on(&w);
        if local_key {
            enrol_local_key(&w);
        }
        let mut kp = None;
        let (b, args, d) = app_pair_args(&w, |pid, d| {
            let (k, _, p) = app_key_for(pid, d);
            kp = Some(p);
            json!({"app_key": k, "label": "Browser on this machine", "hub_session": "S-hub"})
        })
        .await;
        let f = link.call(OP_WORKSPACE_PAIR_FINISH, args).await;
        assert_eq!(f["ok"], true, "{f}");
        let st = pair_status(&w, &b).await;
        assert_eq!(st["state"], "requested", "{st}");
        assert_eq!(st["kind"], "phone", "{st}");
        assert_eq!(st["can_approve_commands"], true, "{st}");
        assert_eq!(st["device_id"], d.device_id(), "{st}");

        let mut yes = json!({"pair_id": b["pair_id"], "accept": true});
        if local_key {
            let t = control(
                &w,
                saiife_ipc::msg::OP_TOUCH_BEGIN,
                json!({"purpose": "pair", "pair_id": b["pair_id"]}),
            )
            .await;
            assert_eq!(t["needed"], true, "{t}");
            let tr: saiife_touch::TouchRequest = serde_json::from_value(t).unwrap();
            let code = st["short_code"].as_str().unwrap();
            assert_eq!(tr.summary, format!("pair phone {code}"));
            yes["touch"] = serde_json::to_value(w.local.request(&tr).unwrap()).unwrap();
        }
        for said in [None, Some(Value::Null), Some(json!(false))] {
            let mut args = yes.clone();
            if let Some(v) = said {
                args["accept_phone"] = v;
            }
            let c = control(&w, OP_WORKSPACE_PAIR_CONFIRM, args).await;
            assert_eq!(c["ok"], false, "{c}");
            assert_eq!(c["error"], "forbidden", "{c}");
            assert_eq!(c["rule"], "phone_not_confirmed", "{c}");
            let m = c["message"].as_str().unwrap();
            assert!(m.contains("a PHONE wants to pair"), "{m}");
            assert!(m.contains("approve commands"), "{m}");
        }
        let mut odd = yes.clone();
        odd["accept_phone"] = json!("yes");
        let c = control(&w, OP_WORKSPACE_PAIR_CONFIRM, odd).await;
        assert_eq!(c["error"], "bad_request", "{c}");
        assert!(w.ctx.workspace.devices().is_empty());

        // What answered the offer cannot change under the question.
        let (_, args2, _) = app_pair_args(&w, |_, _| json!({})).await;
        let mut swap = args2;
        let (_, secret, _, _) = pair::parse_fragment(b["fragment"].as_str().unwrap()).unwrap();
        let d2 = TestDevice::generate();
        let pid = b["pair_id"].as_str().unwrap();
        swap["pair_id"] = b["pair_id"].clone();
        swap["device_pub"] = b64::enc(&d2.public_raw()).into();
        swap["proof"] = b64::enc(&pair::proof(&secret, pid, &d2.public_raw())).into();
        let f2 = link.call(OP_WORKSPACE_PAIR_FINISH, swap).await;
        assert_eq!(f2["ok"], false, "{f2}");
        assert_eq!(pair_status(&w, &b).await, st);

        // The touch was not spent by the refusals.
        yes["accept_phone"] = json!(true);
        let c = control(&w, OP_WORKSPACE_PAIR_CONFIRM, yes).await;
        assert_eq!(c["ok"], true, "{c}");
        let recs = records(&w);
        let rec = recs
            .iter()
            .rfind(|r| field(r, "action") == "paired")
            .unwrap();
        assert_eq!(field(rec, "device_kind"), "phone", "{rec}");
        assert_eq!(field(rec, "can_approve_commands"), &json!(true), "{rec}");

        let ph = AppPhone { d, kp: kp.unwrap() };
        let r = make_command(&w, Some("egress:external"));
        let begin = begin_args("approval.approve", json!({"id": r.id}));
        let a = send_via_hub(&w, &mut link, &ph.d, "workspace.touch.begin", begin, None).await;
        let tr = touch_request(&a);
        let rid: u64 = a["result"]["request_id"].as_str().unwrap().parse().unwrap();
        let a = send_via_hub(
            &w,
            &mut link,
            &ph.d,
            "approval.approve",
            json!({"id": r.id}),
            Some(ph.proof(rid, &tr.challenge)),
        )
        .await;
        assert_eq!(a["ok"], true, "local_key={local_key}: {a}");
    }
}

/// A phone whose key is not attested is still a phone, one that cannot
/// approve commands; so is a device with only a read key. A browser is a
/// browser whatever it calls itself, and needs no `accept_phone`.
#[tokio::test]
async fn pair_status_names_what_the_machine_verified() {
    let w = world().await;
    let mut link = Link::open(&w).await;
    let (b, args, _) = app_pair_args(&w, |pid, d| {
        let mut k = app_key_for(pid, d).0;
        k.attestation.clear();
        json!({"app_key": k, "label": "attested phone"})
    })
    .await;
    let f = link.call(OP_WORKSPACE_PAIR_FINISH, args).await;
    assert_eq!(f["ok"], true, "{f}");
    let st = pair_status(&w, &b).await;
    assert_eq!(st["kind"], "phone", "{st}");
    assert_eq!(st["can_approve_commands"], false, "{st}");
    let yes = json!({"pair_id": b["pair_id"], "accept": true});
    let c = control(&w, OP_WORKSPACE_PAIR_CONFIRM, yes).await;
    assert_eq!(c["rule"], "phone_not_confirmed", "{c}");
    assert!(!c["message"].as_str().unwrap().contains("approve commands"));

    let (b, args, d) = app_pair_args(&w, |_, _| json!({"label": "phone"})).await;
    let f = link.call(OP_WORKSPACE_PAIR_FINISH, args).await;
    assert_eq!(f["ok"], true, "{f}");
    let st = pair_status(&w, &b).await;
    assert_eq!(st["kind"], "browser", "{st}");
    assert_eq!(st["can_approve_commands"], false, "{st}");
    let yes = json!({"pair_id": b["pair_id"], "accept": true});
    let c = control(&w, OP_WORKSPACE_PAIR_CONFIRM, yes).await;
    assert_eq!(c["ok"], true, "{c}");
    assert_eq!(c["device_id"], d.device_id(), "{c}");
}
