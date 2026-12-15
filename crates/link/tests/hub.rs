//! The hub client against a fake hub: an rcgen CA and a leaf for
//! `hub.test`, a `TlsAcceptor` on 127.0.0.1:0, Task 8's `server_side`, and
//! `HubConfig::connect` in place of DNS. The fake hub plays the browser with
//! plan 28's `TestBrowserEnd`; the daemon is the in-process one of
//! `common`.
#![cfg(unix)]

mod common;

use common::{args, control, me, world, World};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::RootCertStore;
use saiife_daemon::activity::{to_activity, Answer, Mapped, Pending};
use saiife_daemon::forwarder::{hub_state_path, Forwarders, Host, Setup, SystemClock};
use saiife_ipc::msg::{
    LINK_SOCKET_NAME, OP_WORKSPACE_HUB_RELEASE, OP_WORKSPACE_PAIR_BEGIN, OP_WORKSPACE_PAIR_CONFIRM,
    OP_WORKSPACE_PAIR_FINISH,
};
use saiife_link::hub::{self, Backoff, HUB_PATH, MAX_SESSIONS};
use saiife_link::ws::server_side::{accept, AcceptOpts, ServerWs};
use saiife_link::ws::Message;
use saiife_link::{Daemon, HubConfig, HubOpts, Rate, MAX_DAEMON_CALLS};
use saiife_wire::events::{canonical_items, events_msg_v2, EVENTS_DOMAIN_V2};
use saiife_wire::frame::{Frame, SignedFrame};
use saiife_wire::seal::{
    hub_claim_msg, hub_release_msg, BrowserChannel, SealBinding, TestBrowserEnd, HUB_CLAIM_DOMAIN,
    HUB_HELLO_DOMAIN, HUB_RELEASE_DOMAIN,
};
use saiife_wire::sig::{verify_p256_domain, TestDevice};
use saiife_wire::{b64, pair};
use serde_json::{json, Value};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio_rustls::server::TlsStream;

const WAIT: Duration = Duration::from_secs(10);

/// A CA and its root store.
struct Ca {
    issuer: CertifiedIssuer<'static, KeyPair>,
    roots: RootCertStore,
}

fn ca() -> Ca {
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let issuer = CertifiedIssuer::self_signed(p, KeyPair::generate().unwrap()).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(issuer.der().clone()).unwrap();
    Ca { issuer, roots }
}

/// One link connection as the fake hub sees it after the hello.
struct Conn {
    ws: ServerWs<TlsStream<TcpStream>>,
    path: String,
    sni: Option<String>,
    alpn: Option<Vec<u8>>,
    nonce: Vec<u8>,
    hello: Value,
    /// Every `data` relayed either way, decoded.
    relayed: Arc<Mutex<Vec<Vec<u8>>>>,
}

struct FakeHub {
    addr: SocketAddr,
    /// TCP connections accepted.
    attempts: Arc<AtomicUsize>,
    conns: mpsc::Receiver<Conn>,
}

impl FakeHub {
    /// A hub whose leaf for `hub.test` is signed by `signer`.
    async fn start(signer: &Ca) -> FakeHub {
        let leaf_key = KeyPair::generate().unwrap();
        let leaf = CertificateParams::new(vec!["hub.test".to_string()])
            .unwrap()
            .signed_by(&leaf_key, &signer.issuer)
            .unwrap();
        let leaf_der: CertificateDer<'static> = leaf.der().clone();
        let key = PrivatePkcs8KeyDer::from(leaf_key.serialize_der());
        let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![leaf_der], PrivateKeyDer::Pkcs8(key))
        .unwrap();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let attempts = Arc::new(AtomicUsize::new(0));
        let (tx, conns) = mpsc::channel(4);
        let n = Arc::clone(&attempts);
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                n.fetch_add(1, Ordering::SeqCst);
                let (acceptor, tx) = (acceptor.clone(), tx.clone());
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let (_, sc) = tls.get_ref();
                    let sni = sc.server_name().map(str::to_string);
                    let alpn = sc.alpn_protocol().map(<[u8]>::to_vec);
                    let Ok((mut ws, path)) = accept(tls, AcceptOpts::default()).await else {
                        return;
                    };
                    let mut nonce = vec![0u8; 32];
                    getrandom::fill(&mut nonce).unwrap();
                    let ch = json!({"t": "challenge", "nonce": b64::enc(&nonce)});
                    ws.send(Message::Text(ch.to_string())).await.unwrap();
                    let Ok(Message::Text(h)) = ws.recv().await else {
                        return;
                    };
                    let _ = tx
                        .send(Conn {
                            ws,
                            path,
                            sni,
                            alpn,
                            nonce,
                            hello: serde_json::from_str(&h).unwrap(),
                            relayed: Arc::default(),
                        })
                        .await;
                });
            }
        });
        FakeHub {
            addr,
            attempts,
            conns,
        }
    }

    async fn next(&mut self) -> Conn {
        tokio::time::timeout(WAIT, self.conns.recv())
            .await
            .expect("no link connection")
            .unwrap()
    }

    fn config(&self, roots: &RootCertStore, opts: HubOpts) -> HubConfig {
        HubConfig {
            url: "wss://hub.test/v1/link".into(),
            roots: roots.clone(),
            connect: Some(self.addr),
            opts,
        }
    }
}

impl Conn {
    async fn send(&mut self, v: Value) {
        self.ws.send(Message::Text(v.to_string())).await.unwrap();
    }

    async fn recv(&mut self) -> Value {
        let m = tokio::time::timeout(WAIT, self.ws.recv())
            .await
            .expect("link sent nothing")
            .unwrap();
        let Message::Text(t) = m else {
            panic!("not text: {m:?}");
        };
        let v: Value = serde_json::from_str(&t).unwrap();
        if v["t"] == "msg" {
            let d = b64::dec(v["data"].as_str().unwrap()).unwrap();
            self.relayed.lock().unwrap().push(d);
        }
        v
    }

    async fn open(&mut self, s: &str) {
        self.send(json!({"t": "open", "session": s})).await;
    }

    async fn send_raw(&mut self, s: &str, data: &[u8]) {
        self.relayed.lock().unwrap().push(data.to_vec());
        self.send(json!({"t": "msg", "session": s, "data": b64::enc(data)}))
            .await;
    }

    async fn send_data(&mut self, s: &str, v: Value) {
        self.send_raw(s, v.to_string().as_bytes()).await;
    }

    /// The next message must be a `msg` for `s`.
    async fn from(&mut self, s: &str) -> Vec<u8> {
        let v = self.recv().await;
        assert_eq!(v["t"], "msg", "{v}");
        assert_eq!(v["session"], s, "{v}");
        b64::dec(v["data"].as_str().unwrap()).unwrap()
    }

    async fn expect_close(&mut self, s: &str) {
        let v = self.recv().await;
        assert_eq!(v, json!({"t": "close", "session": s}));
    }

    /// Nothing arrives for a moment.
    async fn quiet(&mut self) {
        let r = tokio::time::timeout(Duration::from_millis(300), self.ws.recv()).await;
        assert!(r.is_err(), "unexpected: {r:?}");
    }

    /// The machine's seal_hello for `binding` on session `s`, started with
    /// `be`; returns (machine_eph, session_id, machine_sig).
    async fn seal_hello(
        &mut self,
        s: &str,
        be: &TestBrowserEnd<'_>,
        binding: &SealBinding,
    ) -> ([u8; 65], [u8; 16], [u8; 64]) {
        self.open(s).await;
        let mut h = json!({"t": "seal_hello", "browser_eph": b64::enc(&be.eph_pub())});
        match binding {
            SealBinding::Device(d) => h["device_id"] = d.clone().into(),
            SealBinding::Pair(p) => h["pair_id"] = p.clone().into(),
        }
        self.send_data(s, h).await;
        let r: Value = serde_json::from_slice(&self.from(s).await).unwrap();
        assert_eq!(r["t"], "seal_hello", "{r}");
        assert_eq!(r.as_object().unwrap().len(), 4, "{r}");
        (
            b64::dec_n::<65>(r["machine_eph"].as_str().unwrap()).unwrap(),
            b64::dec_n::<16>(r["session_id"].as_str().unwrap()).unwrap(),
            b64::dec_n::<64>(r["machine_sig"].as_str().unwrap()).unwrap(),
        )
    }

    /// A full device session on `s`.
    async fn device_session(&mut self, w: &World, s: &str, d: &TestDevice) -> BrowserChannel {
        let be = TestBrowserEnd::new(Some(d));
        let binding = SealBinding::Device(d.device_id());
        let (meph, sid, msig) = self.seal_hello(s, &be, &binding).await;
        let sig = be.sign_handshake(&sid, &meph).unwrap();
        self.send_data(s, json!({"t": "seal_auth", "sig": b64::enc(&sig)}))
            .await;
        be.finish(&meph, &sid, &msig, &machine_pub(w), &binding)
            .unwrap()
    }

    /// A pairing session on `s` for `pair_id`.
    async fn pair_session(&mut self, w: &World, s: &str, pair_id: &str) -> BrowserChannel {
        let be = TestBrowserEnd::new(None);
        let binding = SealBinding::Pair(pair_id.into());
        let (meph, sid, msig) = self.seal_hello(s, &be, &binding).await;
        be.finish(&meph, &sid, &msig, &machine_pub(w), &binding)
            .unwrap()
    }

    /// One sealed request and its sealed answer.
    async fn ask(&mut self, s: &str, bc: &mut BrowserChannel, v: Value) -> Value {
        let sealed = bc.seal(v.to_string().as_bytes()).unwrap();
        self.send_raw(s, &sealed).await;
        let a = self.from(s).await;
        serde_json::from_slice(&bc.open(&a).unwrap()).unwrap()
    }

    /// One sealed message that must close the session.
    async fn refused(&mut self, s: &str, bc: &mut BrowserChannel, v: Value) {
        let sealed = bc.seal(v.to_string().as_bytes()).unwrap();
        self.send_raw(s, &sealed).await;
        self.expect_close(s).await;
    }
}

fn machine_pub(w: &World) -> [u8; 65] {
    b64::dec_n::<65>(w.ctx.workspace.hello()["machine_pub"].as_str().unwrap()).unwrap()
}

fn frame_for(w: &World, d: &TestDevice, action: &str) -> SignedFrame {
    let h = w.ctx.workspace.hello();
    let now = saiife_daemon::workspace::now_secs();
    let mut n = [0u8; 16];
    getrandom::fill(&mut n).unwrap();
    d.frame(&Frame {
        v: 1,
        machine_id: h["machine_id"].as_str().unwrap().into(),
        epoch: h["epoch"].as_str().unwrap().into(),
        device_id: d.device_id(),
        action: action.into(),
        args: Default::default(),
        nonce: b64::enc(&n),
        issued_at: now,
        expires_at: now + 60,
    })
}

fn frame_msg(sf: &SignedFrame) -> Value {
    json!({"t": "frame", "body": sf.body, "sig": sf.sig})
}

/// An open offer: (pair_id, secret).
async fn offer(w: &World) -> (String, [u8; 32]) {
    let b = control(w, OP_WORKSPACE_PAIR_BEGIN, json!({"label": "phone"})).await;
    assert_eq!(b["ok"], true, "{b}");
    let (pair_id, secret, _, _) = pair::parse_fragment(b["fragment"].as_str().unwrap()).unwrap();
    (pair_id, secret)
}

fn pair_request(pair_id: &str, secret: &[u8; 32], d: &TestDevice) -> Value {
    let pk = d.public_raw();
    json!({
        "t": "pair",
        "pair_id": pair_id,
        "device_pub": b64::enc(&pk),
        "label": "phone",
        "proof": b64::enc(&pair::proof(secret, pair_id, &pk)),
    })
}

/// A device paired over link.sock and confirmed on the control side.
async fn paired(w: &World) -> TestDevice {
    paired_with(w, None).await
}

/// A local security key of this test's uid, enrolled directly (as the
/// user's first host-approved `touch enrol`): once one device is paired,
/// the personal broker pairs another only with its touch.
fn local_key(w: &World) -> saiife_touch::soft::SoftAuthenticator {
    let k = saiife_touch::soft::SoftAuthenticator::new_es256();
    w.ctx
        .touch
        .add(k.credential(saiife_touch::LOCAL_RP_ID, me(), "security key"))
        .unwrap();
    k
}

/// [`paired`], touching with `key` when the daemon asks for a touch.
async fn paired_with(w: &World, key: Option<&saiife_touch::soft::SoftAuthenticator>) -> TestDevice {
    paired_over(w, key, None).await.0
}

/// [`paired`] as link reports a request that came over the hub pairing
/// session `S-hub`, accepted through the op by the user who began it. The
/// claim for `S-hub` goes out on `c`, the hub answers `claim_ok`, and only
/// that makes this test's uid the activity owner.
async fn paired_via_hub(w: &World, c: &mut Conn) {
    let (d, pair_id) = paired_over(w, None, Some("S-hub")).await;
    let device_id = expect_claim(c, w, "S-hub", &pair_id).await;
    assert_eq!(device_id, d.device_id());
    assert_eq!(
        w.ctx.workspace.activity_owner(),
        None,
        "no owner before the hub's answer"
    );
    c.send(claim_ok("S-hub", &pair_id, &device_id, CLAIM_A))
        .await;
    owned_under(w, CLAIM_A).await;
}

const CLAIM_A: &str = "0123456789abcdef0123456789abcdef";
const CLAIM_B: &str = "fedcba9876543210fedcba9876543210";

fn claim_ok(session: &str, pair_id: &str, device_id: &str, claim: &str) -> Value {
    json!({"t": "claim_ok", "pair_session": session, "pair_id": pair_id,
           "device_id": device_id, "claim": claim})
}

fn claim_refused(session: &str, pair_id: &str, device_id: &str) -> Value {
    json!({"t": "claim_refused", "pair_session": session, "pair_id": pair_id,
           "device_id": device_id})
}

/// Waits (at most [`WAIT`]) until `done`.
async fn until(what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + WAIT;
    while !done() {
        assert!(Instant::now() < deadline, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Waits until this test's uid owns the activity under `claim`.
async fn owned_under(w: &World, claim: &str) {
    until("the activity owner is confirmed", || {
        let o = w.ctx.workspace.activity_owner();
        o.is_some_and(|o| o.uid == me() && o.claim == claim)
    })
    .await;
}

async fn paired_over(
    w: &World,
    key: Option<&saiife_touch::soft::SoftAuthenticator>,
    hub_session: Option<&str>,
) -> (TestDevice, String) {
    let (pair_id, secret) = offer(w).await;
    let d = TestDevice::generate();
    let mut req = pair_request(&pair_id, &secret, &d);
    req.as_object_mut().unwrap().remove("t");
    if let Some(s) = hub_session {
        req["hub_session"] = s.into();
    }
    let daemon = Daemon::new(w.run.clone(), me());
    daemon
        .call(OP_WORKSPACE_PAIR_FINISH, args(req))
        .await
        .unwrap();
    accept_pairing(w, key, &pair_id).await;
    (d, pair_id)
}

/// The owner's yes at the machine, touching with `key` when the daemon asks
/// for a touch.
async fn accept_pairing(
    w: &World,
    key: Option<&saiife_touch::soft::SoftAuthenticator>,
    pair_id: &str,
) {
    use saiife_touch::Touch as _;
    let mut confirm = json!({"pair_id": pair_id, "accept": true});
    if let Some(key) = key {
        let t = control(
            w,
            saiife_ipc::msg::OP_TOUCH_BEGIN,
            json!({"purpose": "pair", "pair_id": pair_id}),
        )
        .await;
        assert_eq!(t["ok"], true, "{t}");
        if t["needed"] == true {
            let tr: saiife_touch::TouchRequest = serde_json::from_value(t).unwrap();
            confirm["touch"] = serde_json::to_value(key.request(&tr).unwrap()).unwrap();
        }
    }
    let c = control(w, OP_WORKSPACE_PAIR_CONFIRM, confirm).await;
    assert_eq!(c["ok"], true, "{c}");
}

/// A world, a fake hub and the link connected to it.
async fn up() -> (World, FakeHub, Conn) {
    let (w, hub, conn, _) = up_with(HubOpts::default()).await;
    (w, hub, conn)
}

/// [`up`] with `opts`; also the link's `Daemon` (its call counters).
async fn up_with(opts: HubOpts) -> (World, FakeHub, Conn, Daemon) {
    let w = world().await;
    let ca = ca();
    let mut hub = FakeHub::start(&ca).await;
    let daemon = Daemon::new(w.run.clone(), me());
    tokio::spawn(hub::run(hub.config(&ca.roots, opts), daemon.clone()));
    let conn = hub.next().await;
    (w, hub, conn, daemon)
}

/// No rate limit worth the name.
const UNLIMITED: Rate = Rate {
    per_sec: 1e9,
    burst: 1e9,
};

#[tokio::test]
async fn hello_is_signed_by_the_machine_key() {
    // No device yet: the personal broker's user may pair, so it may connect.
    let (w, _hub, c) = up().await;
    assert_eq!(c.path, HUB_PATH);
    assert_eq!(c.sni.as_deref(), Some("hub.test"));
    assert_eq!(c.alpn.as_deref(), Some(&b"http/1.1"[..]));
    let h = c.hello.as_object().unwrap();
    assert_eq!(h.len(), 5, "{h:?}");
    assert_eq!(h["t"], "hello");
    assert_eq!(h["v"], 1);
    let mid = w.ctx.workspace.machine_id();
    assert_eq!(h["machine_id"], mid.as_str());
    let mpub = b64::dec_n::<65>(h["machine_pub"].as_str().unwrap()).unwrap();
    assert_eq!(mpub, machine_pub(&w));
    let sig = b64::dec_n::<64>(h["challenge_sig"].as_str().unwrap()).unwrap();
    assert!(verify_p256_domain(
        &mpub,
        saiife_wire::seal::HUB_HELLO_DOMAIN,
        &saiife_wire::seal::hub_hello_msg(&c.nonce, &mid),
        &sig
    ));
    // Not over another nonce.
    let mut other = vec![0u8; 32];
    other.extend_from_slice(mid.as_bytes());
    assert!(!verify_p256_domain(
        &mpub,
        saiife_wire::seal::HUB_HELLO_DOMAIN,
        &other,
        &sig
    ));
}

/// The device session of `sealed_frame_roundtrip`; returns the relayed data.
async fn overview_over_the_hub() -> Vec<Vec<u8>> {
    let (w, _hub, mut c) = up().await;
    let d = paired(&w).await;
    let mut bc = c.device_session(&w, "s1", &d).await;
    let a = c
        .ask("s1", &mut bc, frame_msg(&frame_for(&w, &d, "box.overview")))
        .await;
    assert_eq!(a["t"], "result", "{a}");
    assert_eq!(a["ok"], true, "{a}");
    assert_eq!(a["result"]["boxes"].as_array().unwrap().len(), 4, "{a}");
    let a = c.ask("s1", &mut bc, json!({"t": "hello"})).await;
    assert_eq!(a["ok"], true, "{a}");
    assert_eq!(
        a["result"]["machine_id"],
        w.ctx.workspace.machine_id().as_str()
    );
    assert!(a["result"].get("id").is_none(), "{a}");
    // A refusal keeps its rule (box.land is touch-level).
    let a = c
        .ask("s1", &mut bc, frame_msg(&frame_for(&w, &d, "box.land")))
        .await;
    assert_eq!(a["ok"], false, "{a}");
    assert_eq!(a["rule"], "touch_required", "{a}");
    let r = c.relayed.lock().unwrap().clone();
    r
}

#[tokio::test]
async fn sealed_frame_roundtrip() {
    let relayed = overview_over_the_hub().await;
    assert!(relayed.len() >= 9, "{}", relayed.len());
}

#[tokio::test]
async fn hub_sees_no_plaintext() {
    let relayed = overview_over_the_hub().await;
    for d in &relayed {
        let s = String::from_utf8_lossy(d);
        for needle in ["box.overview", "b-run", "boxes", "frame", "machine_id"] {
            assert!(!s.contains(needle), "{needle} in {s}");
        }
    }
}

#[tokio::test]
async fn pairing_channel_is_pair_only() {
    let (w, _hub, mut c) = up().await;
    let known = paired(&w).await;
    let sf = frame_for(&w, &known, "box.overview");
    let (pair_id, secret) = offer(&w).await;

    let mut bc = c.pair_session(&w, "p1", &pair_id).await;
    c.refused("p1", &mut bc, frame_msg(&sf)).await;
    let mut bc = c.pair_session(&w, "p2", &pair_id).await;
    c.refused("p2", &mut bc, json!({"t": "hello"})).await;
    // A PairRequest for another offer than the session's.
    let (other_id, other_secret) = offer(&w).await;
    let d = TestDevice::generate();
    let mut bc = c.pair_session(&w, "p3", &pair_id).await;
    c.refused("p3", &mut bc, pair_request(&other_id, &other_secret, &d))
        .await;
    // The pairing itself.
    let mut bc = c.pair_session(&w, "p4", &pair_id).await;
    let a = c
        .ask("p4", &mut bc, pair_request(&pair_id, &secret, &d))
        .await;
    assert_eq!(a["ok"], true, "{a}");
    assert_eq!(a["result"]["device_id"], d.device_id(), "{a}");
    assert_eq!(a["result"]["short_code"].as_str().unwrap().len(), 7, "{a}");
    // A device channel takes no pair message.
    let mut bc = c.device_session(&w, "d1", &known).await;
    c.refused("d1", &mut bc, pair_request(&pair_id, &secret, &d))
        .await;
    // Nothing above reached the daemon as a frame: `sf` still runs once.
    let mut bc = c.device_session(&w, "d2", &known).await;
    let a = c.ask("d2", &mut bc, frame_msg(&sf)).await;
    assert_eq!(a["ok"], true, "{a}");
}

/// A refused passkey comes back over the hub with its rule, so the browser
/// (pairing.js) can retry the pairing without one; the offer stays open.
#[tokio::test]
async fn refused_passkey_keeps_its_rule_over_the_hub() {
    let (w, _hub, mut c) = up().await;
    let (pair_id, secret) = offer(&w).await;
    let d = TestDevice::generate();
    let mut req = pair_request(&pair_id, &secret, &d);
    req.as_object_mut().unwrap().insert(
        "passkey".into(),
        json!({"credential_id": "AA", "authenticator_data": "AA",
               "client_data_json": "AA", "device_sig": "AA"}),
    );
    let mut bc = c.pair_session(&w, "pk1", &pair_id).await;
    let a = c.ask("pk1", &mut bc, req).await;
    assert_eq!(a["ok"], false, "{a}");
    assert_eq!(a["rule"], "passkey_refused", "{a}");
    assert!(a["message"].is_string(), "{a}");
    // The same session pairs without the passkey.
    let mut bc = c.pair_session(&w, "pk2", &pair_id).await;
    let a = c
        .ask("pk2", &mut bc, pair_request(&pair_id, &secret, &d))
        .await;
    assert_eq!(a["ok"], true, "{a}");
}

/// `app_key` and `read_key` pass the hub whitelist; the daemon refuses junk
/// ones and the offer stays open. An unknown key still closes the session.
#[tokio::test]
async fn app_and_read_keys_pass_the_hub_whitelist() {
    let (w, _hub, mut c) = up().await;
    let (pair_id, secret) = offer(&w).await;
    let d = TestDevice::generate();
    for (i, key) in ["app_key", "read_key"].into_iter().enumerate() {
        let mut req = pair_request(&pair_id, &secret, &d);
        req.as_object_mut().unwrap().insert(
            key.into(),
            json!({"public_key": "AA", "credential_id": "AA",
                   "pop_sig": "AA", "device_sig": "AA"}),
        );
        let s = format!("k{i}");
        let mut bc = c.pair_session(&w, &s, &pair_id).await;
        let a = c.ask(&s, &mut bc, req).await;
        assert_eq!(a["ok"], false, "{a}");
        assert!(a["message"].is_string(), "{a}");
    }
    let mut req = pair_request(&pair_id, &secret, &d);
    req.as_object_mut()
        .unwrap()
        .insert("write_key".into(), json!({}));
    let mut bc = c.pair_session(&w, "k9", &pair_id).await;
    c.refused("k9", &mut bc, req).await;
    // The offer is still open.
    let mut bc = c.pair_session(&w, "k10", &pair_id).await;
    let a = c
        .ask("k10", &mut bc, pair_request(&pair_id, &secret, &d))
        .await;
    assert_eq!(a["ok"], true, "{a}");
}

#[tokio::test]
async fn bad_seal_drops_the_session_not_the_link() {
    let (w, hub, mut c) = up().await;
    let d = paired(&w).await;
    let other = TestDevice::generate();

    // seal_auth signed by another key.
    let be = TestBrowserEnd::new(Some(&other));
    let (meph, sid, _) = c
        .seal_hello("s1", &be, &SealBinding::Device(d.device_id()))
        .await;
    let sig = be.sign_handshake(&sid, &meph).unwrap();
    c.send_data("s1", json!({"t": "seal_auth", "sig": b64::enc(&sig)}))
        .await;
    c.expect_close("s1").await;
    // Not JSON, then both bindings, then an unknown device, then an extra key.
    let be = TestBrowserEnd::new(None);
    let eph = b64::enc(&be.eph_pub());
    for (s, first) in [
        ("s2", b"not json".to_vec()),
        (
            "s3",
            json!({"t": "seal_hello", "browser_eph": eph, "device_id": d.device_id(), "pair_id": "x"})
                .to_string()
                .into_bytes(),
        ),
        (
            "s4",
            json!({"t": "seal_hello", "browser_eph": eph, "device_id": other.device_id()})
                .to_string()
                .into_bytes(),
        ),
        (
            "s5",
            json!({"t": "seal_hello", "browser_eph": eph, "device_id": d.device_id(), "x": 1})
                .to_string()
                .into_bytes(),
        ),
        (
            "s6",
            json!({"t": "seal_hello", "browser_eph": "AAAA", "device_id": d.device_id()})
                .to_string()
                .into_bytes(),
        ),
    ] {
        c.open(s).await;
        c.send_raw(s, &first).await;
        c.expect_close(s).await;
    }
    // Unsealed data after the handshake, and a tampered sealed message.
    let mut bc = c.device_session(&w, "s7", &d).await;
    c.send_raw("s7", br#"{"t":"hello"}"#).await;
    c.expect_close("s7").await;
    let _ = c.device_session(&w, "s8", &d).await;
    let mut bad = bc.seal(br#"{"t":"hello"}"#).unwrap();
    bad[10] ^= 1;
    c.send_raw("s8", &bad).await;
    c.expect_close("s8").await;
    // Hub junk: dropped; a msg for an unknown session: dropped; a bad msg
    // for an open session closes it.
    c.send(json!({"t": "nope"})).await;
    c.ws.send(Message::Text("[".into())).await.unwrap();
    c.send_raw("ghost", b"x").await;
    c.quiet().await;
    c.open("s9").await;
    c.send(json!({"t": "msg", "session": "s9", "data": "!!"}))
        .await;
    c.expect_close("s9").await;

    // The link connection is the same and still serves.
    let mut bc = c.device_session(&w, "ok", &d).await;
    let a = c
        .ask("ok", &mut bc, frame_msg(&frame_for(&w, &d, "box.overview")))
        .await;
    assert_eq!(a["ok"], true, "{a}");
    assert_eq!(hub.attempts.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn ninth_session_is_refused() {
    // s1..s7 never finish their handshake: a long timeout keeps them open
    // however slow the machine is.
    let opts = HubOpts {
        handshake_timeout: Duration::from_secs(600),
        ..HubOpts::default()
    };
    let (w, _hub, mut c, _) = up_with(opts).await;
    let d = paired(&w).await;
    for i in 0..MAX_SESSIONS {
        c.open(&format!("s{i}")).await;
    }
    c.open("s9").await;
    c.expect_close("s9").await;
    // An open that is already open closes it.
    c.open("s0").await;
    c.expect_close("s0").await;
    // One slot is free again (s0): a session runs in it.
    let mut bc = c.device_session(&w, "s10", &d).await;
    let a = c.ask("s10", &mut bc, json!({"t": "hello"})).await;
    assert_eq!(a["ok"], true, "{a}");
    c.open("s11").await;
    c.expect_close("s11").await;
    // The hub closes one: its slot frees.
    c.send(json!({"t": "close", "session": "s1"})).await;
    let mut bc = c.device_session(&w, "s12", &d).await;
    let a = c.ask("s12", &mut bc, json!({"t": "hello"})).await;
    assert_eq!(a["ok"], true, "{a}");
}

#[tokio::test]
async fn hub_frame_carries_channel_device() {
    let (w, _hub, mut c) = up().await;
    // Two devices of one user: the local key's touch pairs them.
    let key = local_key(&w);
    let a_dev = paired_with(&w, Some(&key)).await;
    let b_dev = paired_with(&w, Some(&key)).await;
    let mut bc = c.device_session(&w, "a", &a_dev).await;
    let a = c
        .ask(
            "a",
            &mut bc,
            frame_msg(&frame_for(&w, &b_dev, "box.overview")),
        )
        .await;
    assert_eq!(a["ok"], false, "{a}");
    assert_eq!(a["error"], "forbidden", "{a}");
    assert_eq!(a["rule"], "wrong_device", "{a}");
    // B's own channel runs it.
    let mut bc = c.device_session(&w, "b", &b_dev).await;
    let a = c
        .ask(
            "b",
            &mut bc,
            frame_msg(&frame_for(&w, &b_dev, "box.overview")),
        )
        .await;
    assert_eq!(a["ok"], true, "{a}");
}

#[tokio::test]
async fn seal_signature_names_the_device() {
    let (w, _hub, mut c) = up().await;
    // Two devices of one user: the local key's touch pairs them.
    let key = local_key(&w);
    let a_dev = paired_with(&w, Some(&key)).await;
    let b_dev = paired_with(&w, Some(&key)).await;
    for (s, expect) in [
        ("s1", SealBinding::Device(b_dev.device_id())),
        ("s2", SealBinding::Pair("p-any".into())),
    ] {
        let be = TestBrowserEnd::new(Some(&a_dev));
        let (meph, sid, msig) = c
            .seal_hello(s, &be, &SealBinding::Device(a_dev.device_id()))
            .await;
        assert!(be
            .finish(&meph, &sid, &msig, &machine_pub(&w), &expect)
            .is_err());
    }
}

#[tokio::test]
async fn ws_url_is_refused() {
    let w = world().await;
    for url in [
        "ws://hub.test/v1/link",
        "https://hub.test/v1/link",
        "wss://hub.test/v2/link",
    ] {
        let cfg = HubConfig {
            url: url.into(),
            roots: RootCertStore::empty(),
            connect: None,
            opts: HubOpts::default(),
        };
        let r = tokio::time::timeout(
            Duration::from_secs(1),
            hub::run(cfg, Daemon::new(w.run.clone(), me())),
        )
        .await
        .expect("a config error returns at once");
        assert!(r.is_err(), "{url}");
    }
    let e = hub::parse_url("ws://hub.test/v1/link").unwrap_err();
    assert!(e.contains("wss://"), "{e}");
}

#[test]
fn reconnect_backs_off() {
    let mut b = Backoff::new();
    let mut mid = || 0.5;
    let got: Vec<u64> = (0..9)
        .map(|_| b.next(&mut mid).as_millis() as u64)
        .collect();
    assert_eq!(
        got,
        [1000, 2000, 4000, 8000, 16000, 32000, 60000, 60000, 60000]
    );
    b.connected_for(Duration::from_secs(59));
    assert_eq!(b.next(&mut mid), Duration::from_secs(60));
    b.connected_for(Duration::from_secs(60));
    assert_eq!(b.next(&mut mid), Duration::from_secs(1));
    assert_eq!(b.next(&mut mid), Duration::from_secs(2));
    // Jitter: ±20 %.
    let mut b = Backoff::new();
    assert_eq!(b.next(&mut || 0.0), Duration::from_millis(800));
    assert_eq!(b.next(&mut || 1.0), Duration::from_millis(2400));
}

#[tokio::test]
async fn reconnects_after_the_hub_closes() {
    let (_w, mut hub, mut c) = up().await;
    let t = Instant::now();
    c.ws.send(Message::Close(Some(1000))).await.unwrap();
    let c2 = hub.next().await;
    // After the first backoff (1 s ± 20 %).
    assert!(
        t.elapsed() >= Duration::from_millis(750),
        "{:?}",
        t.elapsed()
    );
    assert_eq!(c2.hello["t"], "hello");
    assert_eq!(hub.attempts.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn hub_cert_must_chain() {
    let w = world().await;
    let (trusted, other) = (ca(), ca());
    let mut hub = FakeHub::start(&other).await;
    tokio::spawn(hub::run(
        hub.config(&trusted.roots, HubOpts::default()),
        Daemon::new(w.run.clone(), me()),
    ));
    let t = Instant::now();
    // A first attempt, then one more after the backoff; never a hello.
    while hub.attempts.load(Ordering::SeqCst) < 2 {
        assert!(t.elapsed() < WAIT, "no retry");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        t.elapsed() >= Duration::from_millis(750),
        "{:?}",
        t.elapsed()
    );
    assert!(hub.conns.try_recv().is_err(), "a connection got through");
}

/// A session that never finishes its handshake is closed after the
/// handshake timeout; the link and its other sessions go on.
#[tokio::test]
async fn unfinished_handshake_is_closed_after_the_timeout() {
    let opts = HubOpts {
        handshake_timeout: Duration::from_secs(2),
        ..HubOpts::default()
    };
    let (w, hub, mut c, _) = up_with(opts).await;
    let d = paired(&w).await;
    let mut ready = c.device_session(&w, "ready", &d).await;
    // One sends nothing; one stops after the machine's seal_hello.
    let t = Instant::now();
    c.open("idle").await;
    let be = TestBrowserEnd::new(Some(&d));
    let _ = c
        .seal_hello("half", &be, &SealBinding::Device(d.device_id()))
        .await;
    let mut closed = vec![
        c.recv().await["session"].as_str().unwrap().to_string(),
        c.recv().await["session"].as_str().unwrap().to_string(),
    ];
    closed.sort();
    assert_eq!(closed, ["half", "idle"]);
    assert!(
        t.elapsed() >= Duration::from_millis(1900),
        "{:?}",
        t.elapsed()
    );
    // The ready session still answers, on the same connection.
    let a = c.ask("ready", &mut ready, json!({"t": "hello"})).await;
    assert_eq!(a["ok"], true, "{a}");
    assert_eq!(hub.attempts.load(Ordering::SeqCst), 1);
}

/// A hub that stops answering pings is dropped at the pong deadline, not
/// at the next ping tick, and the link connects again.
#[tokio::test]
async fn missing_pong_closes_and_reconnects() {
    let opts = HubOpts {
        // Far beyond the test: only the pong deadline can end the link.
        ping_interval: Duration::from_secs(60),
        pong_timeout: Duration::from_millis(500),
        ..HubOpts::default()
    };
    let (_w, mut hub, mut c, _) = up_with(opts).await;
    let t = Instant::now();
    // The fake hub sees the link go.
    let end = tokio::time::timeout(WAIT, c.ws.recv())
        .await
        .expect("still up");
    assert!(matches!(end, Ok(Message::Close(_)) | Err(_)), "{end:?}");
    let c2 = hub.next().await;
    assert!(t.elapsed() < Duration::from_secs(10), "{:?}", t.elapsed());
    assert_eq!(c2.hello["t"], "hello");
    assert_eq!(hub.attempts.load(Ordering::SeqCst), 2);
}

/// A hub that answers pings keeps the link past many pong timeouts.
#[tokio::test]
async fn answered_pings_keep_the_link() {
    let opts = HubOpts {
        ping_interval: Duration::from_millis(100),
        pong_timeout: Duration::from_millis(600),
        ..HubOpts::default()
    };
    let (_w, mut hub, mut c, _) = up_with(opts).await;
    let pongs = tokio::spawn(async move {
        let mut n = 0usize;
        while let Ok(f) = c.ws.recv_frame().await {
            if f.opcode == 0x9 {
                n += 1;
                if c.ws.send_frame(true, 0xA, &f.payload).await.is_err() {
                    break;
                }
            }
        }
        n
    });
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(hub.attempts.load(Ordering::SeqCst), 1);
    assert!(hub.conns.try_recv().is_err(), "the link reconnected");
    assert!(!pongs.is_finished(), "the link closed");
    pongs.abort();
}

/// `open`s over the rate are answered `close`, even with free slots.
#[tokio::test]
async fn opens_over_the_rate_are_closed() {
    let opts = HubOpts {
        opens: Rate {
            per_sec: 0.001,
            burst: 2.0,
        },
        handshake_timeout: Duration::from_secs(600),
        ..HubOpts::default()
    };
    let (_w, hub, mut c, _) = up_with(opts).await;
    c.open("a").await;
    c.open("b").await;
    c.quiet().await;
    c.open("c").await;
    c.expect_close("c").await;
    // A free slot does not refill the bucket.
    c.send(json!({"t": "close", "session": "a"})).await;
    c.open("d").await;
    c.expect_close("d").await;
    assert_eq!(hub.attempts.load(Ordering::SeqCst), 1);
}

/// A `seal_hello` over the rate closes its session before the daemon
/// signs; the link and the sessions already sealed go on.
#[tokio::test]
async fn seal_hellos_over_the_rate_close_the_session() {
    let opts = HubOpts {
        opens: UNLIMITED,
        seal_hellos: Rate {
            per_sec: 0.001,
            burst: 1.0,
        },
        ..HubOpts::default()
    };
    let (w, hub, mut c, _) = up_with(opts).await;
    let d = paired(&w).await;
    let mut ready = c.device_session(&w, "ready", &d).await;
    let be = TestBrowserEnd::new(Some(&d));
    c.open("over").await;
    c.send_data(
        "over",
        json!({"t": "seal_hello", "browser_eph": b64::enc(&be.eph_pub()), "device_id": d.device_id()}),
    )
    .await;
    c.expect_close("over").await;
    let a = c.ask("ready", &mut ready, json!({"t": "hello"})).await;
    assert_eq!(a["ok"], true, "{a}");
    assert_eq!(hub.attempts.load(Ordering::SeqCst), 1);
}

/// A `link.sock` in a dir of its own that forwards each connection to
/// `w`'s after `delay`: a slow daemon.
async fn slow_link_sock(w: &World, delay: Duration) -> tempfile::TempDir {
    let dir = common::scratch();
    let l = tokio::net::UnixListener::bind(dir.path().join(LINK_SOCKET_NAME)).unwrap();
    let real = w.run.join(LINK_SOCKET_NAME);
    tokio::spawn(async move {
        while let Ok((mut a, _)) = l.accept().await {
            let real = real.clone();
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                if let Ok(mut b) = tokio::net::UnixStream::connect(&real).await {
                    let _ = tokio::io::copy_bidirectional(&mut a, &mut b).await;
                }
            });
        }
    });
    dir
}

/// A hub churning sessions (open, seal_hello, close soon after, so each
/// session task is aborted while its daemon call runs) against a slow
/// daemon never has more than `MAX_DAEMON_CALLS` daemon calls in flight,
/// and the link stays up.
#[tokio::test]
async fn session_churn_stays_within_the_daemon_permits() {
    let opts = HubOpts {
        opens: UNLIMITED,
        seal_hellos: UNLIMITED,
        ..HubOpts::default()
    };
    let w = world().await;
    let slow = slow_link_sock(&w, Duration::from_millis(200)).await;
    let ca = ca();
    let mut hub = FakeHub::start(&ca).await;
    let daemon = Daemon::new(slow.path().to_path_buf(), me());
    tokio::spawn(hub::run(hub.config(&ca.roots, opts), daemon.clone()));
    let mut c = hub.next().await;
    let d = paired(&w).await;
    let be = TestBrowserEnd::new(Some(&d));
    let hello = json!({
        "t": "seal_hello", "browser_eph": b64::enc(&be.eph_pub()), "device_id": d.device_id(),
    });
    // 500 sessions, a full table at a time: each batch's calls start, then
    // the hub closes the batch while they wait on the slow daemon.
    for batch in 0..500 / MAX_SESSIONS + 1 {
        let ids: Vec<String> = (0..MAX_SESSIONS).map(|i| format!("c{batch}-{i}")).collect();
        for s in &ids {
            c.open(s).await;
            c.send_data(s, hello.clone()).await;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
        for s in &ids {
            c.send(json!({"t": "close", "session": s})).await;
        }
    }
    // Whatever the link still sends for them; then quiet.
    loop {
        match tokio::time::timeout(Duration::from_secs(1), c.ws.recv()).await {
            Err(_) => break,
            Ok(Ok(Message::Text(_))) => {}
            Ok(other) => panic!("the link went: {other:?}"),
        }
    }
    let peak = daemon.peak_calls();
    assert!(peak >= 1, "no daemon call was made");
    assert!(peak <= MAX_DAEMON_CALLS, "{peak} calls at once");
    // Still the same connection, and it serves.
    let mut bc = c.device_session(&w, "after", &d).await;
    let a = c.ask("after", &mut bc, json!({"t": "hello"})).await;
    assert_eq!(a["ok"], true, "{a}");
    assert_eq!(hub.attempts.load(Ordering::SeqCst), 1);
}

// ------------------------------------------------- content-free wake-ups

/// The one wake the link ever sends, byte for byte: no box, no text.
const WAKE: &str = r#"{"t":"wake"}"#;

/// `[workspace] push = true` in the daemon's policy.
fn push_on(w: &World) {
    let cfg: saiife_policy::SystemConfig =
        serde_json::from_value(json!({"version": 2, "workspace": {"push": true}})).unwrap();
    w.ctx.policy.lock().unwrap().system = Some(Arc::new(cfg));
}

/// Wake polls every 20 ms, at most one wake per `interval`.
fn wake_opts(interval: Duration) -> HubOpts {
    HubOpts {
        wake_poll: Duration::from_millis(20),
        wake_interval: interval,
        ..HubOpts::default()
    }
}

/// A land waiting in the inbox: its `box_waiting` (box id, short code).
fn box_waiting(w: &World) {
    let pa = saiife_wire::source::BoxSource::pending_actions(&*w.boxes)
        .into_iter()
        .next()
        .unwrap();
    saiife_daemon::workspace_touch::notify_pending(&w.ctx, &pa);
}

impl Conn {
    /// The next text message within `d`, as sent.
    async fn text_within(&mut self, d: Duration) -> Option<String> {
        match tokio::time::timeout(d, self.ws.recv()).await {
            Err(_) => None,
            Ok(Ok(Message::Text(t))) => Some(t),
            Ok(other) => panic!("not text: {other:?}"),
        }
    }
}

/// Raises `box_waiting` every 10 ms until the link sends something; that
/// must be the wake, exactly. Returns when it came.
async fn burst_until_wake(w: &World, c: &mut Conn) -> Instant {
    let t = Instant::now();
    loop {
        assert!(t.elapsed() < WAIT, "no wake");
        box_waiting(w);
        if let Some(m) = c.text_within(Duration::from_millis(10)).await {
            assert_eq!(m, WAKE);
            return Instant::now();
        }
    }
}

/// A flood of `box_waiting` is one wake, and that wake is exactly
/// `{"t":"wake"}`: no box id, no code, no text.
#[tokio::test]
async fn a_burst_is_one_content_free_wake() {
    let (w, _hub, mut c, _) = up_with(wake_opts(Duration::from_secs(3600))).await;
    push_on(&w);
    burst_until_wake(&w, &mut c).await;
    // The burst goes on: nothing more within the interval.
    for _ in 0..100 {
        box_waiting(&w);
        assert_eq!(c.text_within(Duration::from_millis(10)).await, None);
    }
    assert_eq!(c.text_within(Duration::from_millis(500)).await, None);
}

/// At most one wake per interval; events inside it are not lost but
/// coalesced into one wake when it ends.
#[tokio::test]
async fn wakes_are_spaced_and_coalesced() {
    let gap = Duration::from_millis(400);
    let (w, _hub, mut c, _) = up_with(wake_opts(gap)).await;
    push_on(&w);
    let first = burst_until_wake(&w, &mut c).await;
    // More events at once: held back, then one wake when the interval ends.
    for _ in 0..20 {
        box_waiting(&w);
    }
    let m = c.text_within(WAIT).await;
    let second = Instant::now();
    assert_eq!(m.as_deref(), Some(WAKE));
    assert!(
        second - first >= gap - Duration::from_millis(50),
        "{:?}",
        second - first
    );
    // Nothing left over.
    assert_eq!(c.text_within(gap * 2).await, None);
}

/// `[workspace] push` off (the default): no wake, however many events.
#[tokio::test]
async fn no_wake_while_push_is_off() {
    let (w, _hub, mut c, _) = up_with(wake_opts(Duration::from_millis(50))).await;
    for _ in 0..100 {
        box_waiting(&w);
        assert_eq!(c.text_within(Duration::from_millis(10)).await, None);
    }
    assert_eq!(c.text_within(Duration::from_millis(500)).await, None);
}

/// Events from before there was a hub link send nothing when it comes up.
#[tokio::test]
async fn no_wake_for_events_from_before_the_link() {
    let w = world().await;
    push_on(&w);
    for _ in 0..20 {
        box_waiting(&w);
    }
    let ca = ca();
    let mut hub = FakeHub::start(&ca).await;
    let daemon = Daemon::new(w.run.clone(), me());
    let opts = wake_opts(Duration::from_millis(50));
    tokio::spawn(hub::run(hub.config(&ca.roots, opts), daemon));
    let mut c = hub.next().await;
    assert_eq!(c.text_within(Duration::from_millis(800)).await, None);
    // A new one does.
    burst_until_wake(&w, &mut c).await;
}

// ---- hub claims and releases (security review 2026-12-01, M1) ---------------------------

/// The outbox polled and a failed claim report repeated every 20 ms.
fn claim_opts() -> HubOpts {
    HubOpts {
        outbox_poll: Duration::from_millis(20),
        claim_retry: Duration::from_millis(20),
        ..HubOpts::default()
    }
}

fn machine_id(w: &World) -> String {
    w.ctx.workspace.machine_id()
}

/// The owner's answer at the machine.
async fn confirm(w: &World, pair_id: &str, accept: bool) -> Value {
    let a = json!({"pair_id": pair_id, "accept": accept});
    control(w, OP_WORKSPACE_PAIR_CONFIRM, a).await
}

/// The next link message must be a claim for `session`, signed by the
/// machine over this connection's nonce; returns its device id.
async fn expect_claim(c: &mut Conn, w: &World, session: &str, pair_id: &str) -> String {
    let v = c.recv().await;
    assert_eq!(v["t"], "claim", "{v}");
    let m = v.as_object().unwrap();
    let mut keys: Vec<&str> = m.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["device_id", "pair_id", "pair_session", "sig", "t"]);
    assert_eq!(v["pair_session"], session);
    assert_eq!(v["pair_id"], pair_id);
    let device_id = v["device_id"].as_str().unwrap().to_string();
    let msg = hub_claim_msg(&c.nonce, &machine_id(w), session, pair_id, &device_id).unwrap();
    let sig = b64::dec_n::<64>(v["sig"].as_str().unwrap()).unwrap();
    assert!(verify_p256_domain(
        &machine_pub(w),
        HUB_CLAIM_DOMAIN,
        &msg,
        &sig
    ));
    device_id
}

/// Nothing arrives for `d`.
async fn quiet_for(c: &mut Conn, d: Duration) {
    let r = tokio::time::timeout(d, c.ws.recv()).await;
    assert!(r.is_err(), "unexpected: {r:?}");
}

#[tokio::test]
async fn a_hub_pairing_claims_only_after_the_proof_and_the_owners_yes() {
    let (w, _hub, mut c, _) = up_with(claim_opts()).await;
    let (pair_id, secret) = offer(&w).await;
    let d = TestDevice::generate();
    // Someone who learned the pair_id (not the secret) opens a pairing
    // session: the machine still signs the `p:` hello, but that claims
    // nothing, and the request without the secret is refused.
    let mut bc = c.pair_session(&w, "pa", &pair_id).await;
    let mut bad = pair_request(&pair_id, &[7u8; 32], &d);
    bad["label"] = "attacker".into();
    let a = c.ask("pa", &mut bc, bad).await;
    assert_eq!(a["ok"], false, "{a}");
    quiet_for(&mut c, Duration::from_millis(300)).await;
    // The real device proves the secret over its own session: still no claim
    // until the owner says yes.
    let mut bc = c.pair_session(&w, "po", &pair_id).await;
    let a = c
        .ask("po", &mut bc, pair_request(&pair_id, &secret, &d))
        .await;
    assert_eq!(a["ok"], true, "{a}");
    quiet_for(&mut c, Duration::from_millis(300)).await;
    let r = confirm(&w, &pair_id, true).await;
    assert_eq!(r["ok"], true, "{r}");
    // The claim names the session the proof came over, never the attacker's.
    let device_id = expect_claim(&mut c, &w, "po", &pair_id).await;
    assert_eq!(device_id, d.device_id());
    // Not again soon, however often the outbox is polled.
    quiet_for(&mut c, Duration::from_millis(300)).await;
}

#[tokio::test]
async fn a_rejected_hub_pairing_claims_nothing() {
    let (w, _hub, mut c, _) = up_with(claim_opts()).await;
    let (pair_id, secret) = offer(&w).await;
    let d = TestDevice::generate();
    let mut bc = c.pair_session(&w, "p1", &pair_id).await;
    let a = c
        .ask("p1", &mut bc, pair_request(&pair_id, &secret, &d))
        .await;
    assert_eq!(a["ok"], true, "{a}");
    // The secret was known (a leaked QR), but the owner says no.
    let r = confirm(&w, &pair_id, false).await;
    assert_eq!(r["ok"], true, "{r}");
    quiet_for(&mut c, Duration::from_millis(500)).await;
}

#[tokio::test]
async fn a_claim_is_sent_again_on_a_new_connection_with_its_nonce() {
    let w = world().await;
    let ca = ca();
    let mut hub = FakeHub::start(&ca).await;
    let daemon = Daemon::new(w.run.clone(), me());
    tokio::spawn(hub::run(hub.config(&ca.roots, claim_opts()), daemon));
    let mut c = hub.next().await;
    let (pair_id, secret) = offer(&w).await;
    let d = TestDevice::generate();
    let mut bc = c.pair_session(&w, "p1", &pair_id).await;
    c.ask("p1", &mut bc, pair_request(&pair_id, &secret, &d))
        .await;
    assert_eq!(confirm(&w, &pair_id, true).await["ok"], true);
    expect_claim(&mut c, &w, "p1", &pair_id).await;
    // The hub drops the link before it handled the claim: the next
    // connection carries it again, signed over its own nonce.
    c.ws.send(Message::Close(Some(1000))).await.unwrap();
    drop(c);
    let mut c2 = hub.next().await;
    expect_claim(&mut c2, &w, "p1", &pair_id).await;
}

#[tokio::test]
async fn release_is_machine_signed_and_confirmed_by_the_hub() {
    let (w, _hub, mut c, _) = up_with(claim_opts()).await;
    // A claim waiting to be sent is dropped by the release.
    let (pair_id, secret) = offer(&w).await;
    let d = TestDevice::generate();
    let mut bc = c.pair_session(&w, "p1", &pair_id).await;
    c.ask("p1", &mut bc, pair_request(&pair_id, &secret, &d))
        .await;
    assert_eq!(confirm(&w, &pair_id, true).await["ok"], true);
    expect_claim(&mut c, &w, "p1", &pair_id).await;
    let ctx = Arc::clone(&w.ctx);
    let asked = tokio::spawn(async move {
        let req = saiife_ipc::msg::Request {
            id: 9,
            op: OP_WORKSPACE_HUB_RELEASE.into(),
            args: Default::default(),
        };
        saiife_daemon::ops::dispatch(&ctx, &common::peer(), req).await
    });
    let v = c.recv().await;
    assert_eq!(v["t"], "release", "{v}");
    assert_eq!(v.as_object().unwrap().len(), 2, "{v}");
    let sig = b64::dec_n::<64>(v["sig"].as_str().unwrap()).unwrap();
    let msg = hub_release_msg(&c.nonce, &machine_id(&w));
    assert!(verify_p256_domain(
        &machine_pub(&w),
        HUB_RELEASE_DOMAIN,
        &msg,
        &sig
    ));
    assert!(!verify_p256_domain(
        &machine_pub(&w),
        HUB_HELLO_DOMAIN,
        &msg,
        &sig
    ));
    // Sent once per connection while it waits.
    quiet_for(&mut c, Duration::from_millis(200)).await;
    c.send(json!({"t": "released"})).await;
    let a = tokio::time::timeout(WAIT, asked).await.unwrap().unwrap();
    assert_eq!(a["ok"], true, "{a}");
    assert_eq!(a["released"], true, "{a}");
    // Nothing more: the claim it dropped is not sent again.
    quiet_for(&mut c, Duration::from_millis(300)).await;
}

// ---- the hub's claim answers ----------------------------------------------------------------

/// A `link.sock` in front of the daemon's that breaks every
/// `workspace.hub.claim` call while it is closed, holds each one back while
/// it is slow, and keeps the args of those it let through.
struct ClaimGate {
    dir: tempfile::TempDir,
    state: Arc<GateState>,
}

#[derive(Default)]
struct GateState {
    closed: AtomicBool,
    slow: AtomicBool,
    broken: AtomicUsize,
    held: AtomicUsize,
    passed: Mutex<Vec<Value>>,
}

impl ClaimGate {
    fn start(w: &World, closed: bool) -> ClaimGate {
        let dir = common::scratch();
        let l = tokio::net::UnixListener::bind(dir.path().join(LINK_SOCKET_NAME)).unwrap();
        let gate = ClaimGate {
            dir,
            state: Arc::default(),
        };
        gate.state.closed.store(closed, Ordering::SeqCst);
        let real = w.run.join(LINK_SOCKET_NAME);
        let state = Arc::clone(&gate.state);
        tokio::spawn(async move {
            while let Ok((a, _)) = l.accept().await {
                let (real, state) = (real.clone(), Arc::clone(&state));
                tokio::spawn(async move {
                    let Ok(b) = tokio::net::UnixStream::connect(&real).await else {
                        return;
                    };
                    gated(a, b, &state).await;
                });
            }
        });
        gate
    }

    fn open(&self) {
        self.state.closed.store(false, Ordering::SeqCst);
    }

    fn slow(&self, slow: bool) {
        self.state.slow.store(slow, Ordering::SeqCst);
    }

    fn broken(&self) -> usize {
        self.state.broken.load(Ordering::SeqCst)
    }

    /// The calls held back so far.
    fn held(&self) -> usize {
        self.state.held.load(Ordering::SeqCst)
    }

    /// (session, claim) of the reports let through, in order.
    fn passed(&self) -> Vec<(String, Option<String>)> {
        let text = |v: &Value| v.as_str().map(str::to_string);
        let g = self.state.passed.lock().unwrap();
        g.iter()
            .map(|v| (text(&v["pair_session"]).unwrap(), text(&v["claim"])))
            .collect()
    }
}

/// Relays one connection of a [`ClaimGate`]; dropping both ends breaks it.
async fn gated(a: tokio::net::UnixStream, b: tokio::net::UnixStream, state: &GateState) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (mut ar, mut aw) = a.into_split();
    let (mut br, mut bw) = b.into_split();
    let up = async {
        let mut buf = vec![0u8; 64 * 1024];
        while let Ok(n) = ar.read(&mut buf).await {
            if n == 0 {
                return;
            }
            if find(&buf[..n], "\"workspace.hub.claim\"").is_some() {
                if state.closed.load(Ordering::SeqCst) {
                    state.broken.fetch_add(1, Ordering::SeqCst);
                    return;
                }
                if state.slow.load(Ordering::SeqCst) {
                    state.held.fetch_add(1, Ordering::SeqCst);
                    while state.slow.load(Ordering::SeqCst) {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                }
                let at = find(&buf[..n], "{").unwrap();
                let v = serde_json::from_slice(&buf[at..n]).expect("one whole request");
                state.passed.lock().unwrap().push(v);
            }
            if bw.write_all(&buf[..n]).await.is_err() {
                return;
            }
        }
    };
    tokio::select! {
        () = up => {}
        _ = tokio::io::copy(&mut br, &mut aw) => {}
    }
}

/// [`up_with`] through a [`ClaimGate`].
async fn up_gated(opts: HubOpts, closed: bool) -> (World, FakeHub, Conn, ClaimGate) {
    let w = world().await;
    let gate = ClaimGate::start(&w, closed);
    let ca = ca();
    let mut hub = FakeHub::start(&ca).await;
    let daemon = Daemon::new(gate.dir.path().to_path_buf(), me());
    tokio::spawn(hub::run(hub.config(&ca.roots, opts), daemon));
    let conn = hub.next().await;
    (w, hub, conn, gate)
}

/// Two pairings of this test's user over the hub sessions `S-a` and `S-b`:
/// their (pair id, device id).
async fn two_hub_pairings(w: &World) -> [(String, String); 2] {
    let key = local_key(w);
    let (da, pa) = paired_over(w, Some(&key), Some("S-a")).await;
    let (db, pb) = paired_over(w, Some(&key), Some("S-b")).await;
    [(pa, da.device_id()), (pb, db.device_id())]
}

/// Reads until a claim for `session` came (at most [`WAIT`] in all); claims
/// only.
async fn claim_for(c: &mut Conn, session: &str) {
    let read = async {
        loop {
            let v = c.recv().await;
            assert_eq!(v["t"], "claim", "{v}");
            if v["pair_session"] == session {
                return;
            }
        }
    };
    tokio::time::timeout(WAIT, read)
        .await
        .unwrap_or_else(|_| panic!("no claim for {session}"));
}

/// The answers reach the daemon one after the other in the order they came,
/// also when the first one fails at first.
#[tokio::test]
async fn claim_answers_are_reported_in_order() {
    let (w, hub, mut c, gate) = up_gated(claim_opts(), true).await;
    let [(pa, da), (pb, db)] = two_hub_pairings(&w).await;
    claim_for(&mut c, "S-a").await;
    claim_for(&mut c, "S-b").await;
    c.send(claim_ok("S-a", &pa, &da, CLAIM_A)).await;
    c.send(claim_ok("S-b", &pb, &db, CLAIM_B)).await;
    until("the first report is repeated", || gate.broken() >= 3).await;
    assert_eq!(gate.passed(), []);
    assert_eq!(w.ctx.workspace.activity_owner(), None);
    gate.open();
    // The later answer is the one that stays.
    owned_under(&w, CLAIM_B).await;
    let want = [("S-a", CLAIM_A), ("S-b", CLAIM_B)];
    assert_eq!(
        gate.passed(),
        want.map(|(s, c)| (s.to_string(), Some(c.to_string())))
    );
    // The connection stayed.
    quiet_for(&mut c, Duration::from_millis(200)).await;
    assert_eq!(hub.attempts.load(Ordering::SeqCst), 1);
}

/// While the outbox lists a claim it goes again on the same connection, once
/// answered it does not.
#[tokio::test]
async fn an_answered_claim_is_not_sent_again() {
    let resend = Duration::from_secs(1);
    let opts = HubOpts {
        claim_resend: resend,
        ..claim_opts()
    };
    let (w, hub, mut c, _) = up_with(opts).await;
    // From before the first send, so a slow machine only makes it longer.
    let before = Instant::now();
    let (d, pair_id) = paired_over(&w, None, Some("S-hub")).await;
    expect_claim(&mut c, &w, "S-hub", &pair_id).await;
    expect_claim(&mut c, &w, "S-hub", &pair_id).await;
    assert!(before.elapsed() >= resend, "sent again early");
    c.send(claim_ok("S-hub", &pair_id, &d.device_id(), CLAIM_A))
        .await;
    owned_under(&w, CLAIM_A).await;
    // One sent before the answer counted may still arrive; then no more. Were
    // it still sent again, no two resend times would pass without one.
    let end = Instant::now() + Duration::from_secs(30);
    while let Ok(m) = tokio::time::timeout(resend * 2, c.ws.recv()).await {
        let Message::Text(text) = m.unwrap() else {
            panic!("not text");
        };
        let v: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["t"], "claim", "{v}");
        assert!(Instant::now() < end, "an answered claim is sent again");
    }
    assert_eq!(hub.attempts.load(Ordering::SeqCst), 1);
}

/// Only an answer whose three ids are those of a claim sent on this
/// connection reaches the daemon.
#[tokio::test]
async fn an_answer_to_a_claim_never_sent_is_not_reported() {
    let (w, hub, mut c, gate) = up_gated(claim_opts(), false).await;
    let (d, p) = (TestDevice::generate().device_id(), b64::enc(&[7; 8]));
    // Nothing was sent yet.
    c.send(claim_ok("S-hub", &p, &d, CLAIM_B)).await;
    let (dev, pair_id) = paired_over(&w, None, Some("S-hub")).await;
    let dev = dev.device_id();
    expect_claim(&mut c, &w, "S-hub", &pair_id).await;
    for (s, p, d) in [
        ("S-other", pair_id.as_str(), dev.as_str()),
        ("S-hub", p.as_str(), dev.as_str()),
        ("S-hub", pair_id.as_str(), d.as_str()),
    ] {
        c.send(claim_ok(s, p, d, CLAIM_B)).await;
        c.send(claim_refused(s, p, d)).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(gate.passed(), []);
    assert_eq!(w.ctx.workspace.activity_owner(), None);
    // The connection stays, and the right one counts.
    c.send(claim_ok("S-hub", &pair_id, &dev, CLAIM_A)).await;
    owned_under(&w, CLAIM_A).await;
    assert_eq!(gate.passed().len(), 1);
    assert_eq!(hub.attempts.load(Ordering::SeqCst), 1);
}

/// With the queue full an answer is dropped; its claim is still in the
/// outbox, so it is sent again and the next answer counts.
#[tokio::test]
async fn a_dropped_claim_answer_is_repaired_by_the_resend() {
    let opts = HubOpts {
        claim_resend: Duration::from_millis(500),
        ..claim_opts()
    };
    let (w, hub, mut c, gate) = up_gated(opts, true).await;
    let [(pa, da), (pb, db)] = two_hub_pairings(&w).await;
    claim_for(&mut c, "S-b").await;
    // The report under way holds one answer; then the queue is filled, and
    // the next one is dropped.
    c.send(claim_refused("S-a", &pa, &da)).await;
    until("the first answer is being reported", || gate.broken() >= 1).await;
    for _ in 0..hub::CLAIM_QUEUE {
        c.send(claim_refused("S-a", &pa, &da)).await;
    }
    c.send(claim_ok("S-b", &pb, &db, CLAIM_A)).await;
    // The connection is not held up meanwhile: the claim comes again.
    claim_for(&mut c, "S-b").await;
    gate.open();
    until("the queue is empty", || {
        gate.passed().len() > hub::CLAIM_QUEUE
    })
    .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(gate.passed().iter().all(|(s, c)| s == "S-a" && c.is_none()));
    assert_eq!(w.ctx.workspace.activity_owner(), None);
    claim_for(&mut c, "S-b").await;
    c.send(claim_ok("S-b", &pb, &db, CLAIM_B)).await;
    owned_under(&w, CLAIM_B).await;
    assert_eq!(hub.attempts.load(Ordering::SeqCst), 1);
}

/// An answer not reported when its connection ended is gone: the next
/// connection sends the claim again and reports only its own answer.
#[tokio::test]
async fn a_claim_answer_of_an_old_connection_is_not_reported_on_a_new_one() {
    let (w, mut hub, mut c, gate) = up_gated(claim_opts(), true).await;
    let (d, pair_id) = paired_over(&w, None, Some("S-hub")).await;
    expect_claim(&mut c, &w, "S-hub", &pair_id).await;
    c.send(claim_ok("S-hub", &pair_id, &d.device_id(), CLAIM_A))
        .await;
    until("the report failed", || gate.broken() >= 1).await;
    c.ws.send(Message::Close(Some(1000))).await.unwrap();
    drop(c);
    let mut c2 = hub.next().await;
    gate.open();
    expect_claim(&mut c2, &w, "S-hub", &pair_id).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(gate.passed(), []);
    assert_eq!(w.ctx.workspace.activity_owner(), None);
    c2.send(claim_ok("S-hub", &pair_id, &d.device_id(), CLAIM_B))
        .await;
    owned_under(&w, CLAIM_B).await;
    assert_eq!(gate.passed().len(), 1);
}

/// A report still running when its connection ended lands before any report
/// of the next connection, so it cannot put its older claim back. The next
/// connection works meanwhile.
#[tokio::test]
async fn a_slow_claim_report_of_an_old_connection_lands_first() {
    let opts = HubOpts {
        claim_resend: Duration::from_millis(500),
        ..claim_opts()
    };
    let (w, mut hub, mut c, gate) = up_gated(opts, false).await;
    let [(pa, da), (pb, db)] = two_hub_pairings(&w).await;
    claim_for(&mut c, "S-b").await;
    gate.slow(true);
    c.send(claim_ok("S-a", &pa, &da, CLAIM_A)).await;
    until("the first report runs", || gate.held() == 1).await;
    c.ws.send(Message::Close(Some(1000))).await.unwrap();
    drop(c);
    let mut c2 = hub.next().await;
    claim_for(&mut c2, "S-b").await;
    c2.send(claim_ok("S-b", &pb, &db, CLAIM_B)).await;
    // The connection goes on: the claims are sent again.
    claim_for(&mut c2, "S-b").await;
    claim_for(&mut c2, "S-b").await;
    assert_eq!(gate.held(), 1, "the second report did not wait");
    gate.slow(false);
    owned_under(&w, CLAIM_B).await;
    let want = [("S-a", CLAIM_A), ("S-b", CLAIM_B)];
    assert_eq!(
        gate.passed(),
        want.map(|(s, c)| (s.to_string(), Some(c.to_string())))
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(w.ctx.workspace.activity_owner().unwrap().claim, CLAIM_B);
}

// ---- activity batches (plan T-R1 Task 6) ---------------------------------------------------

/// An audit line of the daemon's activity vocabulary, with `v` merged in,
/// written now (after the activity owner was set).
fn activity_line(v: Value) -> bytes::Bytes {
    let mut base = json!({
        "v": 2, "ts": saiife_daemon::ops::now_ts(), "uid": me(), "agent": "claude",
        "project": "/home/u/zqproj", "tool": "Bash", "input": "zqcmd --token zqtok",
        "decision": "allow", "saiife": "1.0.0",
    });
    for (k, x) in v.as_object().unwrap() {
        base[k] = x.clone();
    }
    bytes::Bytes::from(serde_json::to_vec(&base).unwrap())
}

/// The hub's `events_ok` for `p`.
fn events_ok(p: &Pending) -> Value {
    json!({"t": "events_ok", "v": 2, "epoch": p.epoch, "n": p.n})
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

/// Makes a batch the daemon's pending one, as its hub target's worker does;
/// with no owner, one that another owner's worker left there.
fn put_batch(w: &World, lines: &[bytes::Bytes]) -> (Pending, oneshot::Receiver<Answer>) {
    let owner = w.ctx.workspace.activity_owner();
    let any = saiife_daemon::workspace::ActivityOwner {
        v: 2,
        user: "nobody".into(),
        uid: me(),
        sid: None,
        since: 0,
        claim: "0123456789abcdef0123456789abcdef".into(),
    };
    let built_for = owner.as_ref().unwrap_or(&any);
    let items = items_of(lines, built_for);
    let p = Pending {
        id: w.ctx.activity.next_id(),
        epoch: "00112233aabbccdd".into(),
        n: 42,
        claim: built_for.claim.clone(),
        canonical: canonical_items(&items).unwrap(),
        items,
        owner,
    };
    let rx = w.ctx.activity.put(p.clone());
    (p, rx)
}

/// The next link message must be an `events` v2 text with exactly its keys,
/// signed by the machine over this connection's nonce and the batch's own
/// items, epoch, number and claim.
async fn next_events(c: &mut Conn, w: &World) -> (String, Value) {
    let m = tokio::time::timeout(WAIT, c.ws.recv())
        .await
        .expect("link sent nothing")
        .unwrap();
    let Message::Text(text) = m else {
        panic!("not text: {m:?}");
    };
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(
        (v["t"].as_str(), &v["v"]),
        (Some("events"), &json!(2)),
        "{v}"
    );
    let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["claim", "epoch", "items", "n", "sig", "t", "v"]);
    let msg = events_msg_v2(
        &c.nonce,
        &machine_id(w),
        &canonical_items(&v["items"]).unwrap(),
        v["epoch"].as_str().unwrap(),
        v["n"].as_u64().unwrap(),
        v["claim"].as_str().unwrap(),
    )
    .unwrap();
    let sig = b64::dec_n::<64>(v["sig"].as_str().unwrap()).unwrap();
    assert!(verify_p256_domain(
        &machine_pub(w),
        EVENTS_DOMAIN_V2,
        &msg,
        &sig
    ));
    (text, v)
}

/// [`next_events`], which must be `p`, with `items` as the very bytes that
/// were signed.
async fn expect_events(c: &mut Conn, w: &World, p: &Pending) {
    let (text, v) = next_events(c, w).await;
    assert_eq!(
        (v["claim"].as_str(), v["epoch"].as_str(), v["n"].as_u64()),
        (Some(p.claim.as_str()), Some(p.epoch.as_str()), Some(p.n))
    );
    let canon = std::str::from_utf8(&p.canonical).unwrap();
    assert!(text.contains(&format!("\"items\":{canon},")), "{text}");
}

/// The outbox's batch goes once per connection, again on a new connection
/// signed over its nonce, and the hub's `events_ok` with the batch's epoch
/// and `n` reaches the daemon as `workspace.hub.events {batch, epoch, n}`;
/// another number or a malformed answer does not.
#[tokio::test]
async fn events_go_once_per_connection_and_events_ok_reaches_the_daemon() {
    let w = world().await;
    let ca = ca();
    let mut hub = FakeHub::start(&ca).await;
    let daemon = Daemon::new(w.run.clone(), me());
    tokio::spawn(hub::run(hub.config(&ca.roots, claim_opts()), daemon));
    let mut c = hub.next().await;
    // Only the activity owner (whose claim the hub confirmed) is given the
    // batch.
    paired_via_hub(&w, &mut c).await;
    let (p, mut rx) = put_batch(
        &w,
        &[
            activity_line(json!({"seq": 7, "decision": "deny", "pack": "core.git",
                    "rule": r"^git\s+push\b.*(?:--force\b|(?:^|\s)-f(?:\s|$))",
                    "rule_id": "force-push"})),
            activity_line(json!({"seq": 9, "kind": "lockdown", "action": "on"})),
        ],
    );
    assert_eq!(p.items[0]["kind"], "guard_denied", "{}", p.items);
    assert_eq!(
        p.items[0]["attrs"]["rule"], "core.git/force-push",
        "{}",
        p.items
    );
    expect_events(&mut c, &w, &p).await;
    // Once per connection, though every poll signs it anew.
    quiet_for(&mut c, Duration::from_millis(300)).await;
    // The hub drops the link before it answered: the next connection sends
    // the same batch again, signed over its own nonce, once.
    c.ws.send(Message::Close(Some(1000))).await.unwrap();
    drop(c);
    let mut c2 = hub.next().await;
    // The first message: the answered claim is not sent again.
    expect_events(&mut c2, &w, &p).await;
    quiet_for(&mut c2, Duration::from_millis(300)).await;
    // Answers that do not fit are not reported: another `n` or epoch, a
    // float, an extra key, a v1 answer, an `after` out of range.
    let wrong = |k: &str, x: Value| {
        let mut v = events_ok(&p);
        v[k] = x;
        v
    };
    c2.send(wrong("n", json!(p.n + 1))).await;
    c2.send(wrong("n", json!(p.n as f64))).await;
    c2.send(wrong("epoch", json!("00112233aabbccde"))).await;
    c2.send(wrong("x", json!(1))).await;
    c2.send(wrong("v", json!(1))).await;
    c2.send(json!({"t": "events_ok", "to": p.n})).await;
    c2.send(json!({"t": "events_later", "after": 0})).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        rx.try_recv().is_err(),
        "an answer that does not fit counted"
    );
    assert_eq!(w.ctx.activity.pending().map(|x| x.id), Some(p.id));
    // The hub's `events_ok` for the batch: the daemon gets it.
    c2.send(events_ok(&p)).await;
    let a = tokio::time::timeout(WAIT, &mut rx).await.unwrap().unwrap();
    let done = Answer::Ok {
        epoch: p.epoch.clone(),
        n: p.n,
    };
    assert_eq!(a, done);
    assert_eq!(w.ctx.activity.pending(), None);
    // Nothing more goes out, and the link stays.
    quiet_for(&mut c2, Duration::from_millis(300)).await;
    assert_eq!(hub.attempts.load(Ordering::SeqCst), 2);
}

/// `events_later` reaches the daemon as `workspace.hub.events {batch,
/// after}` for the batch sent last.
#[tokio::test]
async fn events_later_reaches_the_daemon() {
    let (w, _hub, mut c, _) = up_with(claim_opts()).await;
    paired_via_hub(&w, &mut c).await;
    let (p, rx) = put_batch(
        &w,
        &[activity_line(
            json!({"seq": 4, "kind": "lockdown", "action": "on"}),
        )],
    );
    expect_events(&mut c, &w, &p).await;
    c.send(json!({"t": "events_later", "after": 30})).await;
    let a = tokio::time::timeout(WAIT, rx).await.unwrap().unwrap();
    assert_eq!(a, Answer::Later(30));
}

/// A link whose user is not the activity owner (and has no paired device) is
/// given no batch and sends nothing; a stray `events_ok` from the hub is
/// ignored and the link stays.
#[tokio::test]
async fn no_events_without_a_paired_device() {
    let (w, hub, mut c, _) = up_with(claim_opts()).await;
    let (p, mut rx) = put_batch(
        &w,
        &[activity_line(
            json!({"seq": 4, "kind": "lockdown", "action": "on"}),
        )],
    );
    quiet_for(&mut c, Duration::from_millis(300)).await;
    c.send(events_ok(&p)).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(rx.try_recv().is_err());
    quiet_for(&mut c, Duration::from_millis(200)).await;
    assert_eq!(hub.attempts.load(Ordering::SeqCst), 1);
}

/// Pairs a device over the hub session `session` of `c` (its sealed pairing
/// channel) and accepts it; the claim that then goes out: (pair id, device
/// id).
async fn pair_over(
    c: &mut Conn,
    w: &World,
    key: &saiife_touch::soft::SoftAuthenticator,
    session: &str,
) -> (String, String) {
    let (pair_id, secret) = offer(w).await;
    let d = TestDevice::generate();
    let mut bc = c.pair_session(w, session, &pair_id).await;
    let a = c
        .ask(session, &mut bc, pair_request(&pair_id, &secret, &d))
        .await;
    assert_eq!(a["ok"], true, "{a}");
    accept_pairing(w, Some(key), &pair_id).await;
    let device_id = expect_claim(c, w, session, &pair_id).await;
    assert_eq!(device_id, d.device_id());
    (pair_id, device_id)
}

/// Puts an audit record in the daemon's log, through its writer.
async fn log_record(w: &World, v: Value) {
    let rec = serde_json::from_slice(&activity_line(v)).unwrap();
    w.ctx.writer.append(rec).await.unwrap();
}

/// A parked approval with the id `id`: its batch goes at once.
async fn log_approval(w: &World, id: u64) {
    let v = json!({"kind": "approval", "action": "created", "decision": "ask",
                   "id": id, "approval": id, "type": "command"});
    log_record(w, v).await;
}

/// From the pairing to the batches and over a change of the claim, with the
/// daemon's own hub worker on its real audit log: nothing is served or sent
/// before the hub's `claim_ok`; then signed batches numbered from 1, the
/// next number only after `events_ok`; and once the hub confirms another
/// claim, a new epoch from 1 and nothing of the old claim.
#[tokio::test]
async fn activity_from_the_pairing_to_a_new_claim() {
    let (w, hub, mut c, _) = up_with(claim_opts()).await;
    let state = w._tmp.path().join("state");
    let host: Arc<dyn Host> = w.ctx.clone();
    let fw = Forwarders::default();
    fw.configure(Setup {
        audit_dir: w.ctx.audit_dir.clone(),
        state_dir: state.clone(),
        appended: w.ctx.writer.appends(),
        clock: Arc::new(SystemClock::default()),
        host: Arc::downgrade(&host),
        make: Arc::new(|_, _| Err("no transport".into())),
        activity: Arc::clone(&w.ctx.activity),
        send_timeout: Duration::from_secs(1),
    });
    let cfg = saiife_policy::ForwardCfg::Hub {
        level: Default::default(),
    };
    fw.apply(&[("hub".to_string(), cfg)].into_iter().collect())
        .await;
    // The worker starts at the log's end for each claim: from its first
    // state for the claim on, every record is read.
    let file = hub_state_path(&state, "hub");
    let reads_for = |claim: &'static str| {
        let file = file.clone();
        move || {
            let s = std::fs::read(&file).unwrap_or_default();
            serde_json::from_slice::<Value>(&s).is_ok_and(|s| s["claim"] == claim)
        }
    };
    let requests = |v: &Value| -> Vec<u64> {
        let items = v["items"].as_array().unwrap().iter();
        items
            .map(|i| {
                assert_eq!(i["kind"], "approval_parked", "{v}");
                i["attrs"]["request"].as_u64().unwrap()
            })
            .collect()
    };
    let ok = |v: &Value| json!({"t": "events_ok", "v": 2, "epoch": v["epoch"], "n": v["n"]});

    // Paired, accepted, the claim sent, but not answered: no owner, so an
    // approval goes nowhere.
    let key = local_key(&w);
    let (pair_id, device_id) = pair_over(&mut c, &w, &key, "S-1").await;
    log_approval(&w, 1).await;
    quiet_for(&mut c, Duration::from_millis(1500)).await;
    assert_eq!(w.ctx.workspace.activity_owner(), None);
    assert_eq!(w.ctx.activity.pending(), None);
    assert!(!file.exists());

    // Confirmed: the first batch, without what came before.
    c.send(claim_ok("S-1", &pair_id, &device_id, CLAIM_A)).await;
    owned_under(&w, CLAIM_A).await;
    until("the worker reads for the claim", reads_for(CLAIM_A)).await;
    log_approval(&w, 2).await;
    let (_, b1) = next_events(&mut c, &w).await;
    assert_eq!((&b1["claim"], &b1["n"]), (&json!(CLAIM_A), &json!(1)));
    assert_eq!(requests(&b1), [2]);

    // The next number waits for the answer.
    log_approval(&w, 3).await;
    quiet_for(&mut c, Duration::from_millis(500)).await;
    c.send(ok(&b1)).await;
    let (_, b2) = next_events(&mut c, &w).await;
    assert_eq!((&b2["claim"], &b2["n"]), (&json!(CLAIM_A), &json!(2)));
    assert_eq!(b2["epoch"], b1["epoch"]);
    assert_eq!(requests(&b2), [3]);

    // Removed in the dashboard with that batch unanswered and more in the
    // log, then paired again: the hub confirms another claim.
    log_approval(&w, 4).await;
    let (pair_id, device_id) = pair_over(&mut c, &w, &key, "S-2").await;
    assert_eq!(w.ctx.workspace.activity_owner().unwrap().claim, CLAIM_A);
    c.send(claim_ok("S-2", &pair_id, &device_id, CLAIM_B)).await;
    owned_under(&w, CLAIM_B).await;
    until("the worker reads for the new claim", reads_for(CLAIM_B)).await;
    // A late answer to the old claim's batch counts for nothing.
    c.send(ok(&b2)).await;
    log_approval(&w, 5).await;
    let (_, b3) = next_events(&mut c, &w).await;
    assert_eq!((&b3["claim"], &b3["n"]), (&json!(CLAIM_B), &json!(1)));
    assert_ne!(b3["epoch"], b1["epoch"]);
    assert_eq!(requests(&b3), [5]);
    c.send(ok(&b3)).await;
    log_approval(&w, 6).await;
    let (_, b4) = next_events(&mut c, &w).await;
    assert_eq!((&b4["claim"], &b4["n"]), (&json!(CLAIM_B), &json!(2)));
    assert_eq!(b4["epoch"], b3["epoch"]);
    assert_eq!(requests(&b4), [6]);
    c.send(ok(&b4)).await;
    quiet_for(&mut c, Duration::from_millis(500)).await;
    assert_eq!(hub.attempts.load(Ordering::SeqCst), 1);
    fw.stop_all().await;
}

// ---- account rules ----------------------------------------------------------

/// A `link.sock` in a dir of its own that forwards each connection to
/// `w`'s and keeps a copy of every byte link sent to the daemon.
async fn recording_link_sock(w: &World) -> (tempfile::TempDir, Arc<Mutex<Vec<u8>>>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let dir = common::scratch();
    let l = tokio::net::UnixListener::bind(dir.path().join(LINK_SOCKET_NAME)).unwrap();
    let real = w.run.join(LINK_SOCKET_NAME);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let tee = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((a, _)) = l.accept().await {
            let real = real.clone();
            let tee = Arc::clone(&tee);
            tokio::spawn(async move {
                let Ok(b) = tokio::net::UnixStream::connect(&real).await else {
                    return;
                };
                let (mut ar, mut aw) = a.into_split();
                let (mut br, mut bw) = b.into_split();
                let up = async move {
                    let mut buf = vec![0u8; 64 * 1024];
                    while let Ok(n) = ar.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        tee.lock().unwrap().extend_from_slice(&buf[..n]);
                        if bw.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                    let _ = bw.shutdown().await;
                };
                let down = async move {
                    let _ = tokio::io::copy(&mut br, &mut aw).await;
                };
                tokio::join!(up, down);
            });
        }
    });
    (dir, seen)
}

/// Where `needle` first occurs in `hay`.
fn find(hay: &[u8], needle: &str) -> Option<usize> {
    hay.windows(needle.len())
        .position(|w| w == needle.as_bytes())
}

/// Every account-rules type from the hub reaches the daemon as
/// `workspace.hub.rules`, whole and in order; an unknown `rules_*` type
/// does not. Whatever the daemon answers (a refusal included), the
/// link sends nothing back and stays up.
#[tokio::test]
async fn rules_text_is_passed_to_the_daemon() {
    let w = world().await;
    let (sock, seen) = recording_link_sock(&w).await;
    let ca = ca();
    let mut hub = FakeHub::start(&ca).await;
    let daemon = Daemon::new(sock.path().to_path_buf(), me());
    tokio::spawn(hub::run(hub.config(&ca.roots, claim_opts()), daemon));
    let mut c = hub.next().await;
    let types = [
        "rules",
        "rules_ack_ok",
        "rules_drafts",
        "rules_draft",
        "rules_submitted",
        "rules_refused",
    ];
    for (i, t) in types.iter().enumerate() {
        c.send(json!({"t": t, "mark": format!("zqrules{i}")})).await;
    }
    c.send(json!({"t": "rules_x", "mark": "zqdropped"})).await;
    c.send(json!({"t": "rules_ack", "mark": "zqdropped"})).await;
    // All six arrive, in the order the hub sent them.
    let deadline = Instant::now() + WAIT;
    loop {
        let got = seen.lock().unwrap().clone();
        if find(&got, "zqrules5").is_some() {
            let at: Vec<usize> = (0..types.len())
                .map(|i| find(&got, &format!("zqrules{i}")).expect("missing"))
                .collect();
            assert!(at.windows(2).all(|p| p[0] < p[1]), "out of order: {at:?}");
            break;
        }
        assert!(Instant::now() < deadline, "the daemon got no rules text");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // Nothing back to the hub, and the same connection stays.
    quiet_for(&mut c, Duration::from_millis(300)).await;
    let got = seen.lock().unwrap().clone();
    assert!(find(&got, "workspace.hub.rules").is_some());
    assert_eq!(find(&got, "zqdropped"), None);
    assert_eq!(hub.attempts.load(Ordering::SeqCst), 1);
}

/// A daemon call that hangs does not stall later account-rules messages:
/// each call is bounded by `rules_call_timeout` and the next one starts.
#[tokio::test]
async fn a_hung_rules_call_does_not_stall_the_next() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let w = world().await;
    // A `link.sock` in front of the daemon that holds every
    // `workspace.hub.rules` request unanswered (and counts them).
    let dir = common::scratch();
    let l = tokio::net::UnixListener::bind(dir.path().join(LINK_SOCKET_NAME)).unwrap();
    let real = w.run.join(LINK_SOCKET_NAME);
    let held = Arc::new(AtomicUsize::new(0));
    let n = Arc::clone(&held);
    tokio::spawn(async move {
        while let Ok((a, _)) = l.accept().await {
            let real = real.clone();
            let n = Arc::clone(&n);
            tokio::spawn(async move {
                let Ok(b) = tokio::net::UnixStream::connect(&real).await else {
                    return;
                };
                let (mut ar, mut aw) = a.into_split();
                let (mut br, mut bw) = b.into_split();
                let up = async move {
                    let mut buf = vec![0u8; 64 * 1024];
                    while let Ok(k) = ar.read(&mut buf).await {
                        if k == 0 {
                            break;
                        }
                        if find(&buf[..k], "workspace.hub.rules").is_some() {
                            n.fetch_add(1, Ordering::SeqCst);
                            // Hold it: keep the socket, never answer.
                            std::future::pending::<()>().await;
                        }
                        if bw.write_all(&buf[..k]).await.is_err() {
                            break;
                        }
                    }
                };
                let down = async move {
                    let _ = tokio::io::copy(&mut br, &mut aw).await;
                };
                tokio::join!(up, down);
            });
        }
    });
    let ca = ca();
    let mut hub = FakeHub::start(&ca).await;
    let opts = HubOpts {
        rules_call_timeout: Duration::from_millis(100),
        ..HubOpts::default()
    };
    let daemon = Daemon::new(dir.path().to_path_buf(), me());
    tokio::spawn(hub::run(hub.config(&ca.roots, opts), daemon));
    let mut c = hub.next().await;
    for i in 0..3 {
        c.send(json!({"t": "rules_ack_ok", "mark": i})).await;
    }
    // Without the bound the second call would wait for the first one's
    // 10 s call deadline.
    let start = Instant::now();
    while held.load(Ordering::SeqCst) < 3 {
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "stalled after {} calls",
            held.load(Ordering::SeqCst)
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    quiet_for(&mut c, Duration::from_millis(200)).await;
    assert_eq!(hub.attempts.load(Ordering::SeqCst), 1);
}

/// A contract-maximal `rules` page (just under 1 MiB) reaches the daemon
/// as several `workspace.hub.rules` calls, each under the IPC request cap,
/// carrying every statement and bundle string unchanged.
#[tokio::test]
async fn a_maximal_rules_page_reaches_the_daemon_in_chunks() {
    let w = world().await;
    let (sock, seen) = recording_link_sock(&w).await;
    let ca = ca();
    let mut hub = FakeHub::start(&ca).await;
    let daemon = Daemon::new(sock.path().to_path_buf(), me());
    tokio::spawn(hub::run(hub.config(&ca.roots, HubOpts::default()), daemon));
    let mut c = hub.next().await;
    let st: Vec<String> = (0..3u8).map(|i| b64::enc(&vec![i; 10_000])).collect();
    let bu: Vec<String> = (0..3u8).map(|i| b64::enc(&vec![!i; 245_000])).collect();
    let page = json!({
        "t": "rules", "org": format!("acct_{}", "a".repeat(32)),
        "chain": format!("sha256:{}", "b".repeat(64)), "head": 7,
        "statements": st, "bundles": bu, "refused": [null, null, null],
    });
    let text = page.to_string();
    assert!(text.len() > hub::RULES_CHUNK_BYTES && text.len() <= hub::RULES_MAX_BYTES);
    c.send(page).await;
    let deadline = Instant::now() + WAIT;
    loop {
        let got = seen.lock().unwrap().clone();
        let calls = got
            .windows("workspace.hub.rules".len())
            .filter(|x| *x == b"workspace.hub.rules")
            .count();
        if calls >= 2 && st.iter().chain(&bu).all(|s| find(&got, s).is_some()) {
            break;
        }
        assert!(Instant::now() < deadline, "{calls} rules calls");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    quiet_for(&mut c, Duration::from_millis(200)).await;
    assert_eq!(hub.attempts.load(Ordering::SeqCst), 1);
}
