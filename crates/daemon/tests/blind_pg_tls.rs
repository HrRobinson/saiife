//! Data Shield stage 2 (plan 55 T2, R55-1..R55-4): a Postgres source on
//! another host over TLS verified against the admin's CA file only, with
//! channel binding. No real Postgres: a loopback server that speaks the
//! Postgres TLS request and a rustls handshake, then records whether a
//! StartupMessage arrived (rcgen certificates; nothing leaves 127.0.0.1).
#![cfg(target_os = "linux")]

use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair, SanType,
    PKCS_ECDSA_P384_SHA384, PKCS_ED25519,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use saiife_audit::{ChainWriter, WriterOptions};
use saiife_daemon::blind::pg;
use saiife_daemon::blind::pg_tls::{
    self, PgTlsOpts, CA_BAD, CB_REFUSED, TLS_REFUSED, TLS_UNTRUSTED,
};
use saiife_daemon::ops::{Ctx, CtxInit, Mode};
use saiife_daemon::vault;
use saiife_daemon::writer::{self, WriterConfig};
use saiife_policy::blind::{BlindSource, PgTlsCfg};
use saiife_policy::{Directory, FixedDirectory, Fsync};
use sha2::{Digest, Sha256, Sha384};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use zeroize::Zeroizing;

const PASSWD: &str = "me:x:1000:1000::/home/me:/bin/sh\n";
/// The Postgres SSLRequest code.
const SSL_REQUEST: u32 = 80_877_103;
/// Protocol 3.0, the start of a StartupMessage's body.
const PROTO_3: u32 = 196_608;

/// The timeout seam is process-wide: a test that connects holds this for
/// reading, the one that sets the seam for writing.
static SEAM: tokio::sync::RwLock<()> = tokio::sync::RwLock::const_new(());

fn scratch() -> tempfile::TempDir {
    let base = std::env::var_os("SAIIFE_TEST_TMP")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_TARGET_TMPDIR")));
    std::fs::create_dir_all(&base).unwrap();
    tempfile::tempdir_in(base).unwrap()
}

// ------------------------------------------------------------- context ----

/// A context in `root` in `mode`, its vault holding the `pg` password.
fn ctx(root: &Path, mode: Mode) -> Arc<Ctx> {
    let audit = root.join("audit");
    let state = root.join("state");
    std::fs::create_dir_all(&audit).unwrap();
    std::fs::create_dir_all(&state).unwrap();
    let cw = ChainWriter::open(
        &audit,
        WriterOptions {
            mode: mode.as_str().into(),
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
    let dirs: Arc<dyn Directory + Send + Sync> = Arc::new(FixedDirectory::from_text(PASSWD, ""));
    let ctx = Arc::new(Ctx::new(CtxInit {
        audit_dir: audit,
        mode,
        own_uid: if mode == Mode::Personal { 1000 } else { 999 },
        own_user: "me".into(),
        vault: vault::open_with_key(Zeroizing::new([5; 32]), &state.join("vault/vault.bin")),
        ..CtxInit::minimal(handle, cfg, dirs, &state)
    }));
    {
        let mut g = ctx.vault.lock();
        let vault::VaultState::Ready(v) = &mut *g else {
            panic!("vault")
        };
        let mut fields = std::collections::BTreeMap::new();
        fields.insert("password".to_string(), Zeroizing::new("pw".to_string()));
        v.put(vault::Entry {
            name: "pg".into(),
            kind: vault::Kind::Basic,
            fields,
            allowed_services: vec![],
            created_by: 1000,
            created: "2026-12-03T00:00:00Z".into(),
            last_used: None,
            rotate_after: None,
        })
        .unwrap();
    }
    ctx
}

fn src(host: &str, port: u16) -> BlindSource {
    src_tls(host, port, None)
}

fn src_tls(host: &str, port: u16, tls: Option<PgTlsCfg>) -> BlindSource {
    BlindSource::Postgres {
        host: host.into(),
        port: Some(port),
        dbname: "crm".into(),
        user: "me".into(),
        password_secret: "pg".into(),
        tables: vec!["customers".into()],
        tls,
    }
}

// ----------------------------------------------------------------- pki ----

struct Ca {
    issuer: CertifiedIssuer<'static, KeyPair>,
    pem: String,
}

fn ca() -> Ca {
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let issuer = CertifiedIssuer::self_signed(p, KeyPair::generate().unwrap()).unwrap();
    let pem = issuer.pem();
    Ca { issuer, pem }
}

/// A server certificate signed by `ca` for `sans` (DNS names and IPs).
fn leaf(ca: &Ca, sans: &[&str]) -> (CertificateDer<'static>, PrivatePkcs8KeyDer<'static>) {
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    p.subject_alt_names = sans
        .iter()
        .map(|s| match s.parse::<std::net::IpAddr>() {
            Ok(ip) => SanType::IpAddress(ip),
            Err(_) => SanType::DnsName((*s).try_into().unwrap()),
        })
        .collect();
    let key = KeyPair::generate().unwrap();
    let cert = p.signed_by(&key, &ca.issuer).unwrap();
    (
        cert.der().clone(),
        PrivatePkcs8KeyDer::from(key.serialize_der()),
    )
}

fn write_ca(root: &Path, pem: &str) -> PathBuf {
    let p = root.join("ca.pem");
    std::fs::write(&p, pem).unwrap();
    p
}

// -------------------------------------------------------------- server ----

/// What the fake server saw.
#[derive(Default)]
struct Saw {
    /// The TLS handshake completed.
    tls: AtomicBool,
    /// A StartupMessage arrived (over TLS, or in clear after `N`).
    startup: AtomicBool,
    /// Something came after the server's login reply (a password).
    more: AtomicBool,
}

/// Reads one length-prefixed startup-phase message; its body.
async fn read_msg<S: tokio::io::AsyncRead + Unpin>(s: &mut S) -> Option<Vec<u8>> {
    let mut len = [0u8; 4];
    s.read_exact(&mut len).await.ok()?;
    let len = u32::from_be_bytes(len) as usize;
    if !(8..=10_000).contains(&len) {
        return None;
    }
    let mut body = vec![0u8; len - 4];
    s.read_exact(&mut body).await.ok()?;
    Some(body)
}

fn is_startup(body: &[u8]) -> bool {
    body.len() >= 4 && body[..4] == PROTO_3.to_be_bytes()
}

/// A one-connection server on 127.0.0.1: reads the 8-byte TLS request,
/// answers `S` with `cert` (a rustls acceptor) or `N` without, records a
/// StartupMessage, then closes. Its port, what it saw, and its task.
async fn server(
    cert: Option<(CertificateDer<'static>, PrivatePkcs8KeyDer<'static>)>,
) -> (u16, Arc<Saw>, tokio::task::JoinHandle<()>) {
    login_server(cert, None).await
}

/// [`server`] that answers a StartupMessage over TLS with `login` (an
/// authentication request) and records whether anything follows.
async fn login_server(
    cert: Option<(CertificateDer<'static>, PrivatePkcs8KeyDer<'static>)>,
    login: Option<Vec<u8>>,
) -> (u16, Arc<Saw>, tokio::task::JoinHandle<()>) {
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = l.local_addr().unwrap().port();
    let saw = Arc::new(Saw::default());
    let acc = cert.map(|(c, k)| {
        let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![c], PrivateKeyDer::Pkcs8(k))
        .unwrap();
        tokio_rustls::TlsAcceptor::from(Arc::new(cfg))
    });
    let s2 = Arc::clone(&saw);
    let task = tokio::spawn(async move {
        let Ok((mut tcp, _)) = l.accept().await else {
            return;
        };
        let Some(req) = read_msg(&mut tcp).await else {
            return;
        };
        assert_eq!(
            req,
            SSL_REQUEST.to_be_bytes(),
            "the first message is the TLS request"
        );
        match acc {
            Some(acc) => {
                tcp.write_all(b"S").await.unwrap();
                let Ok(mut tls) = acc.accept(tcp).await else {
                    return;
                };
                s2.tls.store(true, Ordering::SeqCst);
                if read_msg(&mut tls).await.is_some_and(|b| is_startup(&b)) {
                    s2.startup.store(true, Ordering::SeqCst);
                    if let Some(login) = login {
                        tls.write_all(&login).await.unwrap();
                        tls.flush().await.unwrap();
                        let mut b = [0u8; 1];
                        if matches!(tls.read(&mut b).await, Ok(n) if n > 0) {
                            s2.more.store(true, Ordering::SeqCst);
                        }
                    }
                }
            }
            None => {
                tcp.write_all(b"N").await.unwrap();
                if read_msg(&mut tcp).await.is_some_and(|b| is_startup(&b)) {
                    s2.startup.store(true, Ordering::SeqCst);
                }
            }
        }
    });
    (port, saw, task)
}

/// `pg_source_with` against `host:port`, bounded; its error.
async fn refused(ctx: &Ctx, host: &str, port: u16, tls: &PgTlsOpts) -> String {
    tokio::time::timeout(
        Duration::from_secs(20),
        pg::pg_source_with(ctx, &src(host, port), Some(tls)),
    )
    .await
    .expect("pg_source_with hung")
    .expect_err("the connect must fail")
}

async fn finished(task: tokio::task::JoinHandle<()>) {
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("the server hung")
        .unwrap();
}

// --------------------------------------------------------------- tests ----

#[test]
fn fixed_texts() {
    assert_eq!(
        TLS_UNTRUSTED,
        "the database's TLS certificate is not trusted (check [blind.dataset] tls.ca_file and the host name)"
    );
    assert_eq!(TLS_REFUSED, "the database does not accept TLS");
    assert_eq!(
        CB_REFUSED,
        "the database cannot bind the login to TLS (it needs SCRAM-SHA-256-PLUS)"
    );
    assert_eq!(CA_BAD, "tls.ca_file is not a usable CA file");
}

/// The CA file's certificate verifies the server's chain and the name
/// `server_name` gives: the StartupMessage goes over TLS. The fake then
/// closes, which is the fixed "connection ended" text, never a library's.
#[tokio::test]
async fn verified_tls_reaches_startup() {
    let _seam = SEAM.read().await;
    let t = scratch();
    let c = ctx(t.path(), Mode::Personal);
    let ca = ca();
    let (port, saw, task) = server(Some(leaf(&ca, &["db.test", "127.0.0.1"]))).await;
    let opts = PgTlsOpts {
        ca_file: write_ca(t.path(), &ca.pem),
        server_name: Some("db.test".into()),
    };
    let e = refused(&c, "127.0.0.1", port, &opts).await;
    finished(task).await;
    assert!(saw.tls.load(Ordering::SeqCst));
    assert!(
        saw.startup.load(Ordering::SeqCst),
        "no StartupMessage over TLS"
    );
    assert_eq!(e, "the database connection ended early");
}

/// The policy's `tls` reaches the connector: `pg_source` with a policy
/// source naming the CA file and `server_name` shakes hands and sends the
/// StartupMessage over TLS.
#[tokio::test]
async fn policy_tls_reaches_the_connector() {
    let _seam = SEAM.read().await;
    let t = scratch();
    let c = ctx(t.path(), Mode::Personal);
    let ca = ca();
    let (port, saw, task) = server(Some(leaf(&ca, &["db.test"]))).await;
    let cfg = PgTlsCfg {
        ca_file: write_ca(t.path(), &ca.pem).to_str().unwrap().to_string(),
        server_name: Some("db.test".into()),
    };
    let e = tokio::time::timeout(
        Duration::from_secs(20),
        pg::pg_source(&c, &src_tls("127.0.0.1", port, Some(cfg))),
    )
    .await
    .expect("pg_source hung")
    .expect_err("the fake server closes after the StartupMessage");
    finished(task).await;
    assert!(saw.tls.load(Ordering::SeqCst), "no TLS handshake");
    assert!(
        saw.startup.load(Ordering::SeqCst),
        "no StartupMessage over TLS"
    );
    assert_eq!(e, "the database connection ended early");
}

/// A server certificate from a CA the file does not hold (as a public CA
/// would be) is untrusted: no system roots, no StartupMessage.
#[tokio::test]
async fn public_roots_are_not_trusted() {
    let _seam = SEAM.read().await;
    let t = scratch();
    let c = ctx(t.path(), Mode::Personal);
    let (pinned, other) = (ca(), ca());
    let (port, saw, task) = server(Some(leaf(&other, &["db.test", "127.0.0.1"]))).await;
    let opts = PgTlsOpts {
        ca_file: write_ca(t.path(), &pinned.pem),
        server_name: Some("db.test".into()),
    };
    let e = refused(&c, "127.0.0.1", port, &opts).await;
    finished(task).await;
    assert_eq!(e, TLS_UNTRUSTED);
    assert!(!saw.startup.load(Ordering::SeqCst));
}

/// A host given by IP is checked as that IP: a certificate for a name only
/// is untrusted unless `server_name` names it.
#[tokio::test]
async fn ip_host_needs_server_name() {
    let _seam = SEAM.read().await;
    let t = scratch();
    let c = ctx(t.path(), Mode::Personal);
    let ca = ca();
    let (port, saw, task) = server(Some(leaf(&ca, &["db.test"]))).await;
    let opts = PgTlsOpts {
        ca_file: write_ca(t.path(), &ca.pem),
        server_name: None,
    };
    let e = refused(&c, "127.0.0.1", port, &opts).await;
    finished(task).await;
    assert_eq!(e, TLS_UNTRUSTED);
    assert!(!saw.startup.load(Ordering::SeqCst));
    // The wrong name is refused the same way.
    let (port, saw, task) = server(Some(leaf(&ca, &["db.test"]))).await;
    let opts = PgTlsOpts {
        server_name: Some("other.test".into()),
        ..opts
    };
    let e = refused(&c, "127.0.0.1", port, &opts).await;
    finished(task).await;
    assert_eq!(e, TLS_UNTRUSTED);
    assert!(!saw.startup.load(Ordering::SeqCst));
}

/// A verified server that cannot do SCRAM-SHA-256-PLUS (it logs in without
/// a password, or offers plain SCRAM-SHA-256 only) is refused, and nothing
/// follows its login request: no password is sent.
#[tokio::test]
async fn server_without_scram_plus_refused() {
    let _seam = SEAM.read().await;
    let t = scratch();
    let c = ctx(t.path(), Mode::Personal);
    let ca = ca();
    let opts = PgTlsOpts {
        ca_file: write_ca(t.path(), &ca.pem),
        server_name: Some("db.test".into()),
    };
    // AuthenticationOk; AuthenticationCleartextPassword; AuthenticationSASL
    // offering SCRAM-SHA-256 only.
    let mut sasl = vec![b'R', 0, 0, 0, 23, 0, 0, 0, 10];
    sasl.extend_from_slice(b"SCRAM-SHA-256\0\0");
    for login in [
        vec![b'R', 0, 0, 0, 8, 0, 0, 0, 0],
        vec![b'R', 0, 0, 0, 8, 0, 0, 0, 3],
        sasl,
    ] {
        let (port, saw, task) = login_server(Some(leaf(&ca, &["db.test"])), Some(login)).await;
        let e = refused(&c, "127.0.0.1", port, &opts).await;
        finished(task).await;
        assert!(saw.startup.load(Ordering::SeqCst));
        assert_eq!(e, CB_REFUSED);
        assert!(!saw.more.load(Ordering::SeqCst), "something was sent");
    }
}

/// A server that answers `N`: refused, nothing (no password) sent in clear.
#[tokio::test]
async fn plaintext_server_refused() {
    let _seam = SEAM.read().await;
    let t = scratch();
    let c = ctx(t.path(), Mode::Personal);
    let ca = ca();
    let (port, saw, task) = server(None).await;
    let opts = PgTlsOpts {
        ca_file: write_ca(t.path(), &ca.pem),
        server_name: Some("db.test".into()),
    };
    let e = refused(&c, "127.0.0.1", port, &opts).await;
    finished(task).await;
    assert_eq!(e, TLS_REFUSED);
    assert!(!saw.startup.load(Ordering::SeqCst));
}

/// A server that says yes to TLS and then never shakes hands: the bounded
/// timeout's fixed text ([`pg::TIMEOUT`]; the seam shortens it), never a
/// hang, and no StartupMessage.
#[tokio::test]
async fn stalled_handshake_times_out() {
    let _seam = SEAM.write().await;
    let t = scratch();
    let c = ctx(t.path(), Mode::Personal);
    let ca = ca();
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = l.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let (mut tcp, _) = l.accept().await.unwrap();
        read_msg(&mut tcp).await.unwrap();
        tcp.write_all(b"S").await.unwrap();
        // Reads the ClientHello and never answers.
        let mut b = vec![0u8; 4096];
        while matches!(tcp.read(&mut b).await, Ok(n) if n > 0) {}
    });
    let opts = PgTlsOpts {
        ca_file: write_ca(t.path(), &ca.pem),
        server_name: Some("db.test".into()),
    };
    std::env::set_var(pg::TIMEOUT_MS_SEAM, "300");
    let e = refused(&c, "127.0.0.1", port, &opts).await;
    std::env::remove_var(pg::TIMEOUT_MS_SEAM);
    assert_eq!(e, pg::NO_ANSWER);
    finished(task).await;
}

/// An empty or non-PEM CA file is refused before any connect (never an
/// empty root store).
#[tokio::test]
async fn empty_ca_file_refused() {
    let t = scratch();
    let c = ctx(t.path(), Mode::Personal);
    let ca_file = write_ca(t.path(), "");
    assert_eq!(pg_tls::load_ca(&ca_file, false).unwrap_err(), CA_BAD);
    let opts = PgTlsOpts {
        ca_file,
        server_name: None,
    };
    // A remote host that is never reached: the CA is refused first.
    assert_eq!(refused(&c, "db.example.test", 9, &opts).await, CA_BAD);
    let junk = write_ca(t.path(), "not a certificate\n");
    assert_eq!(pg_tls::load_ca(&junk, false).unwrap_err(), CA_BAD);
    let key_only = write_ca(
        t.path(),
        "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
    );
    assert_eq!(pg_tls::load_ca(&key_only, false).unwrap_err(), CA_BAD);
    // A relative path and a missing file too.
    assert_eq!(
        pg_tls::load_ca(Path::new("ca.pem"), false).unwrap_err(),
        CA_BAD
    );
    assert_eq!(
        pg_tls::load_ca(&t.path().join("missing.pem"), false).unwrap_err(),
        CA_BAD
    );
    // A good one loads.
    let good = write_ca(t.path(), &ca().pem);
    assert_eq!(pg_tls::load_ca(&good, false).unwrap().len(), 1);
}

/// Only a regular file: a directory or a FIFO is refused, and the FIFO's
/// open never blocks.
#[test]
fn non_regular_ca_file_refused() {
    let t = scratch();
    assert_eq!(pg_tls::load_ca(t.path(), false).unwrap_err(), CA_BAD);
    let fifo = t.path().join("ca.fifo");
    let ok = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap()
        .success();
    assert!(ok, "mkfifo");
    assert_eq!(pg_tls::load_ca(&fifo, false).unwrap_err(), CA_BAD);
}

/// At most 64 KiB and 32 certificates.
#[test]
fn oversized_ca_file_refused() {
    let t = scratch();
    let pem = ca().pem;
    let mut big = pem.clone();
    big.push_str(&"#".repeat(64 * 1024 + 1 - pem.len()));
    assert_eq!(big.len(), 64 * 1024 + 1);
    let p = write_ca(t.path(), &big);
    assert_eq!(pg_tls::load_ca(&p, false).unwrap_err(), CA_BAD);
    // Exactly 64 KiB is read.
    big.pop();
    let p = write_ca(t.path(), &big);
    assert_eq!(pg_tls::load_ca(&p, false).unwrap().len(), 1);
    // 33 certificates are too many; 32 are not.
    let many: Vec<String> = (0..33).map(|_| ca().pem).collect();
    let p = write_ca(t.path(), &many.concat());
    assert_eq!(pg_tls::load_ca(&p, false).unwrap_err(), CA_BAD);
    let p = write_ca(t.path(), &many[..32].concat());
    assert_eq!(pg_tls::load_ca(&p, false).unwrap().len(), 32);
}

/// Locked mode: a CA file owned by the (non-root) test user is refused
/// before connecting, though the same file serves in personal mode.
#[tokio::test]
async fn locked_ca_file_must_be_root_owned() {
    if rustix::process::geteuid().is_root() {
        eprintln!("skipped: as root the test's own file is root-owned");
        return;
    }
    let _seam = SEAM.read().await;
    let t = scratch();
    let ca = ca();
    let ca_file = write_ca(t.path(), &ca.pem);
    assert!(pg_tls::load_ca(&ca_file, false).is_ok());
    assert_eq!(pg_tls::load_ca(&ca_file, true).unwrap_err(), CA_BAD);
    let c = ctx(t.path(), Mode::Locked);
    let (port, saw, task) = server(Some(leaf(&ca, &["db.test"]))).await;
    let opts = PgTlsOpts {
        ca_file,
        server_name: Some("db.test".into()),
    };
    let e = refused(&c, "127.0.0.1", port, &opts).await;
    assert_eq!(e, CA_BAD);
    task.abort();
    assert!(!saw.tls.load(Ordering::SeqCst));
}

/// `tls-server-end-point` (RFC 5929 §4.1): sha256 of the DER for an
/// ECDSA-P256-SHA256 certificate, the signature's own hash when stronger,
/// none for a signature without one (Ed25519): the login is then refused.
#[test]
fn channel_binding_endpoint() {
    let self_signed = |alg: Option<&'static rcgen::SignatureAlgorithm>| {
        let key = match alg {
            Some(a) => KeyPair::generate_for(a).unwrap(),
            None => KeyPair::generate().unwrap(),
        };
        CertificateParams::new(vec!["db.test".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap()
            .der()
            .to_vec()
    };
    let p256 = self_signed(None);
    assert_eq!(
        pg_tls::tls_server_end_point(&p256).unwrap(),
        Sha256::digest(&p256).to_vec()
    );
    let p384 = self_signed(Some(&PKCS_ECDSA_P384_SHA384));
    assert_eq!(
        pg_tls::tls_server_end_point(&p384).unwrap(),
        Sha384::digest(&p384).to_vec()
    );
    let ed = self_signed(Some(&PKCS_ED25519));
    assert!(pg_tls::tls_server_end_point(&ed).is_none());
    assert!(pg_tls::tls_server_end_point(b"not der").is_none());
    assert!(pg_tls::tls_server_end_point(&[]).is_none());
}

/// A host on another machine without `tls` is refused before any connect.
#[tokio::test]
async fn remote_host_without_tls_refused() {
    let t = scratch();
    let c = ctx(t.path(), Mode::Personal);
    let e = pg::pg_source_with(&c, &src("db.example.test", 5432), None)
        .await
        .unwrap_err();
    assert_eq!(e, "a remote Postgres host needs tls.ca_file");
    let e = pg::pg_source(&c, &src("10.0.0.7", 5432)).await.unwrap_err();
    assert_eq!(e, "a remote Postgres host needs tls.ca_file");
}
