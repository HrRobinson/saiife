//! `saiife api` end to end (plan 10, Task 9): a real daemon on temp dirs, a
//! generic `http` service pointing at a loopback HTTPS mock, and a vault
//! secret added through `saiife secret add`. The mock's CA is trusted
//! through `<config dir>/ca/`, the same directory production uses, and
//! the service's base URL is the IP literal `127.0.0.1`: no test seam in
//! the daemon. Nothing leaves loopback; signals go to the test's own child
//! through a syscall.
#![cfg(unix)]

mod common;

use common::daemon::{own_group, own_user, wait_for, Opts, TestDaemon};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{json, Value};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

const SECRET: &str = "erp-secret-value-123";
const SECRET_NAME: &str = "erp-key";

// ---------------------------------------------------------------- mock

struct Mock {
    port: u16,
    hits: Arc<Mutex<Vec<String>>>,
    gate: Arc<(Mutex<bool>, Condvar)>,
    ca_pem: String,
}

impl Mock {
    fn hits(&self) -> Vec<String> {
        self.hits.lock().unwrap().clone()
    }
    fn release(&self) {
        let (m, c) = &*self.gate;
        *m.lock().unwrap() = true;
        c.notify_all();
    }
}

fn mock() -> Mock {
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = CertifiedIssuer::self_signed(ca_params, KeyPair::generate().unwrap()).unwrap();
    let leaf_key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec!["127.0.0.1".to_string()])
        .unwrap()
        .signed_by(&leaf_key, &ca)
        .unwrap();
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![leaf.der().clone()],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
    )
    .unwrap();
    let cfg = Arc::new(cfg);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(Mutex::new(Vec::new()));
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let (h, g) = (hits.clone(), gate.clone());
    std::thread::spawn(move || {
        for tcp in listener.incoming().flatten() {
            let (cfg, h, g) = (cfg.clone(), h.clone(), g.clone());
            std::thread::spawn(move || serve_one(cfg, tcp, h, g));
        }
    });
    Mock {
        port,
        hits,
        gate,
        ca_pem: ca.pem(),
    }
}

fn serve_one(
    cfg: Arc<rustls::ServerConfig>,
    tcp: TcpStream,
    hits: Arc<Mutex<Vec<String>>>,
    gate: Arc<(Mutex<bool>, Condvar)>,
) {
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(20)));
    let conn = rustls::ServerConnection::new(cfg).unwrap();
    let mut tls = rustls::StreamOwned::new(conn, tcp);
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        match tls.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut lines = head.lines();
    let mut first = lines.next().unwrap_or("").split(' ');
    let method = first.next().unwrap_or("").to_string();
    let path = first.next().unwrap_or("").to_string();
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    let header = |n: &str| {
        headers
            .iter()
            .find(|(k, _)| k == n)
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    };
    let len: usize = header("content-length").parse().unwrap_or(0);
    while buf.len() < head_end + len {
        match tls.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    hits.lock().unwrap().push(format!("{method} {path}"));
    let (status, body) = match path.split('?').next().unwrap_or("") {
        "/api/echo" => (
            200,
            json!({"echo": header("x-api-key"), "items": [1, 2]}).to_string(),
        ),
        "/api/missing" => (404, r#"{"error":"no such invoice"}"#.to_string()),
        "/api/block" => {
            let (m, c) = &*gate;
            let mut open = m.lock().unwrap();
            while !*open {
                let (g, t) = c.wait_timeout(open, Duration::from_secs(20)).unwrap();
                open = g;
                if t.timed_out() {
                    break;
                }
            }
            (200, r#"{"ok":true,"blocked":true}"#.to_string())
        }
        _ => (200, r#"{"ok":true}"#.to_string()),
    };
    let resp = format!(
        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = tls.write_all(resp.as_bytes());
    tls.conn.send_close_notify();
    let _ = tls.flush();
}

// ---------------------------------------------------------------- setup

struct World {
    d: TestDaemon,
    m: Mock,
    opts: Opts,
    project: PathBuf,
}

/// The policy: one scope for the test user with `erp`; `other` exists
/// but is not in the scope. `{limits}` goes into `[services.erp]`.
fn policy(port: u16, scope_services: &str, erp_extra: &str) -> String {
    let base = format!("https://127.0.0.1:{port}/api");
    format!(
        r#"[admin]
groups = [{group:?}]

[[scope]]
name = "agents"
users = [{user:?}]
services = [{scope_services}]
env = "prod"

[environments.prod]

[services.erp]
connector = "http"
base_url = "{base}"
secret = "{SECRET_NAME}"
auth = {{ kind = "header", name = "X-Api-Key" }}
allow = ["invoices:read"]
ask = ["invoices:write"]
{erp_extra}

[[services.erp.operation]]
id = "invoices.list"
capability = "invoices:read"
kind = "read"
method = "GET"
path = "/echo"
query = ["status"]

[[services.erp.operation]]
id = "invoices.missing"
capability = "invoices:read"
kind = "read"
method = "GET"
path = "/missing"

[[services.erp.operation]]
id = "invoices.block"
capability = "invoices:read"
kind = "read"
method = "GET"
path = "/block"

[[services.erp.operation]]
id = "invoices.create"
capability = "invoices:write"
kind = "write"
method = "POST"
path = "/invoices"
body = "json"

[[services.erp.operation]]
id = "reports.get"
capability = "reports:read"
kind = "read"
method = "GET"
path = "/reports"

[services.other]
connector = "http"
base_url = "{base}"
allow = ["things:read"]

[[services.other.operation]]
id = "things.list"
capability = "things:read"
kind = "read"
method = "GET"
path = "/echo"
"#,
        group = own_group(),
        user = own_user(),
    )
}

/// The CA dir is the test user's, not root's: the debug-build owner seam.
fn spawn(d: &mut TestDaemon) {
    let uid = common::daemon::own_uid().to_string();
    d.spawn_and_wait_with(&[("SAIIFE_TEST_CA_OWNER", &uid)]);
}

fn world_with(policy_text: impl FnOnce(u16) -> String, secret_services: &[&str]) -> World {
    world_spawned(policy_text, secret_services, spawn)
}

fn world_spawned(
    policy_text: impl FnOnce(u16) -> String,
    secret_services: &[&str],
    start: impl FnOnce(&mut TestDaemon),
) -> World {
    let m = mock();
    let opts = Opts {
        extra: policy_text(m.port),
        ..Opts::default()
    };
    let mut d = TestDaemon::prepare(&opts);
    let ca = d.path().join("etc/ca");
    fs::create_dir_all(&ca).unwrap();
    fs::write(ca.join("test-ca.pem"), &m.ca_pem).unwrap();
    start(&mut d);
    let project = d.path().join("project");
    fs::create_dir_all(&project).unwrap();
    let mut args = vec!["add", SECRET_NAME, "--kind", "header", "--from-env", "SV"];
    for s in secret_services {
        args.push("--service");
        args.push(s);
    }
    // No services: no secret (a test whose policy does not load).
    if !secret_services.is_empty() {
        let o = secret(&d, &args);
        assert_eq!(
            o.status.code(),
            Some(0),
            "{} daemon: {}",
            stderr(&o),
            d.stderr_text()
        );
    }
    World {
        d,
        m,
        opts,
        project,
    }
}

fn world() -> World {
    world_with(|p| policy(p, "\"erp\"", ""), &["erp"])
}

fn base_cmd(d: &TestDaemon) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_saiife"));
    c.env("HOME", d.path().join("home"))
        .env("XDG_RUNTIME_DIR", d.path().join("no-runtime"))
        .env("PATH", "/usr/bin:/bin")
        .env("SAIIFE_DATA_DIR", d.path().join("data"))
        .env("SAIIFE_AUDIT_DIR", d.audit_dir())
        .stdin(Stdio::null());
    c
}

fn secret(d: &TestDaemon, args: &[&str]) -> Output {
    base_cmd(d)
        .arg("secret")
        .arg("--system-config")
        .arg(d.config())
        .args(args)
        .env("SV", SECRET)
        .output()
        .unwrap()
}

fn api_cmd(w: &World, args: &[&str]) -> Command {
    let mut c = base_cmd(&w.d);
    c.arg("api")
        .arg("--system-config")
        .arg(w.d.config())
        .args(args)
        .current_dir(&w.project);
    c
}

fn api(w: &World, args: &[&str]) -> Output {
    api_cmd(w, args).output().unwrap()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn connector(d: &TestDaemon) -> Vec<Value> {
    d.of_kind("connector")
}

fn signal(d: &TestDaemon, sig: rustix::process::Signal) {
    let pid = rustix::process::Pid::from_raw(d.pid() as i32).unwrap();
    rustix::process::kill_process(pid, sig).unwrap();
}

fn policy_records(d: &TestDaemon, result: &str) -> Vec<Value> {
    d.of_kind("policy")
        .into_iter()
        .filter(|r| r["result"] == json!(result))
        .collect()
}

fn reload(w: &World) {
    signal(&w.d, rustix::process::Signal::HUP);
}

fn denied_rule(o: &Output) -> String {
    assert_eq!(o.status.code(), Some(2), "{}", stderr(o));
    let e = stderr(o);
    let rule = e
        .lines()
        .find_map(|l| l.strip_prefix("saiife: denied ("))
        .and_then(|r| r.strip_suffix(')'))
        .unwrap_or_else(|| panic!("no denied line: {e}"));
    rule.to_string()
}

// ---------------------------------------------------------------- tests

/// One HTTP/1.1 request by hand on `gateway.sock`; the whole answer.
fn gateway(d: &TestDaemon, req: &str) -> String {
    let mut s =
        std::os::unix::net::UnixStream::connect(d.socket_dir().join("gateway.sock")).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    s.write_all(req.as_bytes()).unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

#[test]
fn gateway_socket_runs_the_same_pipeline() {
    let w = world();
    let body = r#"{"params":{"status":"open"}}"#;
    let out = gateway(
        &w.d,
        &format!(
            "POST /v1/api/erp/invoices.list HTTP/1.1\r\nHost: saiife\r\nAuthorization: Bearer agent-tok\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
    );
    assert!(out.starts_with("HTTP/1.1 200"), "{out}");
    assert!(
        out.to_ascii_lowercase()
            .contains("x-saiife-upstream-status: 200"),
        "{out}"
    );
    // The vault value the mock echoed is masked.
    assert!(out.contains("[MASKED]") && !out.contains(SECRET), "{out}");
    let out = gateway(
        &w.d,
        "GET /v1/proxy/erp/echo/%2e%2e HTTP/1.1\r\nHost: saiife\r\nConnection: close\r\n\r\n",
    );
    assert!(out.starts_with("HTTP/1.1 403"), "{out}");
    assert!(out.contains(r#""rule":"bad_path""#), "{out}");
    assert_eq!(w.m.hits(), vec!["GET /api/echo?status=open".to_string()]);
    let recs = connector(&w.d);
    assert_eq!(recs.len(), 2);
    assert!(recs.iter().all(|r| r["via"] == "http"), "{recs:?}");
}

#[test]
fn no_scope_denied_no_upstream_call() {
    let w = world_with(|p| policy(p, "", ""), &["erp"]);
    let o = api(&w, &["erp", "invoices.list"]);
    assert_eq!(denied_rule(&o), "no_scope");
    assert!(w.m.hits().is_empty());
    let r = &connector(&w.d)[0];
    assert_eq!(r["decision"], "deny");
    assert_eq!(r["rule"], "no_scope");
}

#[test]
fn scope_conflict_denied() {
    // The user's primary group in a second scope: only the per-request
    // check sees it (a group line that lists the user would be caught at
    // load time instead, so skip then).
    let g = own_group();
    // The daemon's own lookup (getent on Linux, Directory Services on
    // macOS, which has no getent).
    use saiife_policy::Directory as _;
    let members = saiife_policy::Getent
        .group(&g)
        .map(|e| e.members)
        .unwrap_or_default();
    if members.iter().any(|m| *m == own_user()) {
        eprintln!("skipped: {g} lists {} as a member", own_user());
        return;
    }
    let w = world_with(
        |p| {
            format!(
                "{}\n[[scope]]\nname = \"by-group\"\nusers = [\"group:{g}\"]\nservices = [\"erp\"]\n",
                policy(p, "\"erp\"", "")
            )
        },
        &["erp"],
    );
    let o = api(&w, &["erp", "invoices.list"]);
    assert_eq!(denied_rule(&o), "scope_conflict");
    assert!(w.m.hits().is_empty());
}

#[test]
fn unknown_operation_denied() {
    let w = world();
    let o = api(&w, &["erp", "invoices.nuke"]);
    assert_eq!(denied_rule(&o), "unknown_operation");
    assert!(w.m.hits().is_empty());
}

#[test]
fn default_deny_denied() {
    let w = world();
    let o = api(&w, &["erp", "reports.get"]);
    assert_eq!(denied_rule(&o), "default_deny");
    assert!(w.m.hits().is_empty());
}

/// `ask` (plan 11): exit 3 with the id and how to get the result. The
/// approval itself needs a second uid; `tests/approvals.rs` covers it.
fn ask(w: &World) -> u64 {
    let body = w.d.path().join("body.json");
    fs::write(&body, br#"{"amount": 5}"#).unwrap();
    let at = format!("@{}", body.display());
    let o = api(w, &["erp", "invoices.create", "--body", &at]);
    assert_eq!(o.status.code(), Some(3), "{}", stderr(&o));
    let e = stderr(&o);
    let id: u64 = e
        .lines()
        .find_map(|l| l.strip_prefix("saiife: pending approval #"))
        .and_then(|r| r.split(' ').next())
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("no pending line: {e}"));
    assert!(
        e.contains(&format!(
            "saiife: pending approval #{id} (saiife api result {id})"
        )),
        "{e}"
    );
    id
}

#[test]
fn ask_is_pending_exit_3_no_upstream_call() {
    let w = world();
    let id = ask(&w);
    assert!(w.m.hits().is_empty());
    let o = api(&w, &["result", &id.to_string()]);
    assert_eq!(o.status.code(), Some(3), "{}", stderr(&o));
    let r: Vec<Value> =
        w.d.of_kind("approval")
            .into_iter()
            .filter(|r| r["approval"] == json!(id))
            .collect();
    assert_eq!(r.len(), 1, "{r:?}");
    assert_eq!(r[0]["action"], "created");
    assert_eq!(r[0]["decision"], "ask");
    let c = connector(&w.d);
    assert_eq!(c[0]["decision"], "ask");
    assert_eq!(c[0]["approval"], json!(id));
    // The request file is the daemon's, 0600, with the request sealed.
    let file = w.d.state_dir().join(format!("approvals/{id}.json"));
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        fs::metadata(&file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let v: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    assert_eq!(v["state"], "pending");
    assert!(v["request_sealed"].as_str().is_some_and(|s| !s.is_empty()));
    // Over HTTP: 202 at once, whatever `wait` says (decision 3).
    let body = r#"{"body":{"amount":5},"wait":"10m"}"#;
    let out = gateway(
        &w.d,
        &format!(
            "POST /v1/api/erp/invoices.create HTTP/1.1\r\nHost: saiife\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
    );
    assert!(out.starts_with("HTTP/1.1 202"), "{out}");
    assert!(
        out.contains(&format!(r#"{{"pending":{}}}"#, id + 1)),
        "{out}"
    );
    assert!(w.m.hits().is_empty());
}

/// A request not decided within `[approval] timeout` (30 min) expires: the
/// start sweep of a daemon whose clock (`SAIIFE_DAEMON_NOW`) is an hour on
/// expires it, with its record; the result is 410 and exit 2.
#[test]
fn expired_after_timeout() {
    let mut w = world();
    let id = ask(&w);
    signal(&w.d, rustix::process::Signal::TERM);
    assert!(w.d.wait_exit(Duration::from_secs(10)).is_some());
    let later = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 3600;
    let uid = common::daemon::own_uid().to_string();
    w.d.spawn_and_wait_with(&[
        ("SAIIFE_TEST_CA_OWNER", &uid),
        ("SAIIFE_DAEMON_NOW", &later.to_string()),
    ]);
    let expired: Vec<Value> =
        w.d.of_kind("approval")
            .into_iter()
            .filter(|r| r["approval"] == json!(id) && r["action"] == "expired")
            .collect();
    assert_eq!(expired.len(), 1);
    assert_eq!(expired[0]["decision"], "expired");
    let o = api(&w, &["result", &id.to_string()]);
    assert_eq!(o.status.code(), Some(2), "{}", stderr(&o));
    assert!(stderr(&o).contains(&format!("request #{id} was expired")));
    let out = gateway(
        &w.d,
        &format!("GET /v1/requests/{id} HTTP/1.1\r\nHost: saiife\r\nConnection: close\r\n\r\n"),
    );
    assert!(out.starts_with("HTTP/1.1 410"), "{out}");
    assert!(out.ends_with(r#"{"state":"expired"}"#), "{out}");
    assert!(w.m.hits().is_empty());
}

/// What every answer about a send that was cut off says, and what it never
/// says.
fn assert_may_have_been_sent(text: &str) {
    assert!(
        text.contains("may have been sent") && text.contains("check the service"),
        "{text}"
    );
    assert!(!text.contains("denied"), "{text}");
}

/// The daemon is killed while the upstream holds the request: the caller
/// hears that it may have been sent, not only that saiife is gone.
#[test]
fn a_call_cut_off_by_a_crash_may_have_been_sent() {
    let mut w = world();
    let child = api_cmd(&w, &["erp", "invoices.block", "--json"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    assert!(wait_for(Duration::from_secs(10), || !w.m.hits().is_empty()));
    signal(&w.d, rustix::process::Signal::KILL);
    assert!(w.d.wait_exit(Duration::from_secs(10)).is_some());
    let o = child.wait_with_output().unwrap();
    assert_eq!(o.status.code(), Some(5), "{}", stderr(&o));
    assert_may_have_been_sent(&stderr(&o));
    assert!(o.stdout.is_empty(), "{}", stdout(&o));
    assert_eq!(w.m.hits().len(), 1, "never sent again by itself");

    // With no daemon to ask, nothing left the machine: no such claim.
    let o = api(&w, &["erp", "invoices.list"]);
    assert_eq!(o.status.code(), Some(5), "{}", stderr(&o));
    assert!(!stderr(&o).contains("may have been sent"), "{}", stderr(&o));
    w.m.release();
}

/// The daemon goes away while `--wait` polls: the request may have been
/// approved, and its send begun, since the last answer.
#[test]
fn a_wait_cut_off_by_a_crash_may_have_been_sent() {
    let mut w = world();
    let body = w.d.path().join("body.json");
    fs::write(&body, br#"{"amount": 5}"#).unwrap();
    let at = format!("@{}", body.display());
    let args = ["erp", "invoices.create", "--body", &at, "--wait", "60s"];
    let child = api_cmd(&w, &args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let file = w.d.state_dir().join("approvals/1.json");
    assert!(wait_for(Duration::from_secs(10), || file.exists()));
    // Let the first polls be answered: the client then holds the connection.
    std::thread::sleep(Duration::from_secs(1));
    signal(&w.d, rustix::process::Signal::KILL);
    assert!(w.d.wait_exit(Duration::from_secs(10)).is_some());
    let o = child.wait_with_output().unwrap();
    assert_eq!(o.status.code(), Some(5), "{}", stderr(&o));
    assert_may_have_been_sent(&stderr(&o));
}

/// A request left `approved` by a stop between the approval and the end of
/// the send is not sent at the next start: `send_failed`, `rule =
/// interrupted`. Nothing tells whether it went out, so no answer says
/// `denied`.
#[test]
fn approved_but_unsent_at_start_is_interrupted() {
    let mut w = world();
    let id = ask(&w);
    let id_text = id.to_string();
    signal(&w.d, rustix::process::Signal::TERM);
    assert!(w.d.wait_exit(Duration::from_secs(10)).is_some());
    // What a crash right after the approval leaves behind.
    let file = w.d.state_dir().join(format!("approvals/{id}.json"));
    let mut v: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    v["state"] = json!("approved");
    v["decided_by"] = json!(4242);
    fs::write(&file, serde_json::to_vec(&v).unwrap()).unwrap();
    spawn(&mut w.d);
    let failed_records = || -> Vec<Value> {
        w.d.of_kind("approval")
            .into_iter()
            .filter(|r| r["approval"] == json!(id) && r["action"] == "send_failed")
            .collect()
    };
    // The record is written at start, maybe just after the socket is up.
    wait_for(Duration::from_secs(10), || !failed_records().is_empty());
    let failed = failed_records();
    assert_eq!(failed.len(), 1, "{}", w.d.stderr_text());
    assert_eq!(failed[0]["rule"], "interrupted");
    assert_eq!(failed[0]["by_uid"], 4242);
    assert_may_have_been_sent(failed[0]["reason"].as_str().unwrap());
    for args in [
        vec!["result", id_text.as_str()],
        vec!["result", id_text.as_str(), "--json"],
        vec!["result", id_text.as_str(), "--wait", "5s"],
    ] {
        let o = api(&w, &args);
        assert_eq!(o.status.code(), Some(1), "{args:?}: {}", stderr(&o));
        assert_may_have_been_sent(&stderr(&o));
        assert!(o.stdout.is_empty(), "{}", stdout(&o));
    }
    let get =
        format!("GET /v1/requests/{id} HTTP/1.1\r\nHost: saiife\r\nConnection: close\r\n\r\n");
    let out = gateway(&w.d, &get);
    assert!(out.starts_with("HTTP/1.1 410"), "{out}");
    assert!(out.contains(r#""rule":"interrupted""#), "{out}");
    assert_may_have_been_sent(&out);
    assert!(w.m.hits().is_empty());

    // Once the kept result is gone, nothing says why it failed: still no
    // `denied`, and still a warning before a repeat.
    signal(&w.d, rustix::process::Signal::TERM);
    assert!(w.d.wait_exit(Duration::from_secs(10)).is_some());
    let mut v: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    v["result_ref"] = Value::Null;
    fs::write(&file, serde_json::to_vec(&v).unwrap()).unwrap();
    spawn(&mut w.d);
    let o = api(&w, &["result", &id_text]);
    assert_eq!(o.status.code(), Some(1), "{}", stderr(&o));
    assert_may_have_been_sent(&stderr(&o));
    let out = gateway(&w.d, &get);
    assert!(out.starts_with("HTTP/1.1 410"), "{out}");
    assert_may_have_been_sent(&out);
}

#[test]
fn project_deny_tightens() {
    let w = world();
    fs::create_dir_all(w.project.join(".saiife")).unwrap();
    fs::write(
        w.project.join(".saiife/config.toml"),
        "version = 2\n[services.erp]\ndeny = [\"invoices:read\"]\nallow = [\"reports:read\"]\n",
    )
    .unwrap();
    let o = api(&w, &["erp", "invoices.list"]);
    assert_eq!(denied_rule(&o), "deny:invoices:read");
    let o = api(&w, &["erp", "reports.get"]);
    assert_eq!(denied_rule(&o), "default_deny");
    assert!(w.m.hits().is_empty());
}

#[test]
fn secret_not_allowed_for_service() {
    let w = world_with(|p| policy(p, "\"erp\"", ""), &["billing"]);
    let o = api(&w, &["erp", "invoices.list"]);
    assert_eq!(denied_rule(&o), "secret_not_allowed_for_service");
    assert!(w.m.hits().is_empty());
}

#[test]
fn limit_reached_exit_4() {
    let w = world_with(
        |p| {
            policy(
                p,
                "\"erp\"",
                "[services.erp.limits]\nrequests_per_minute = 2\n",
            )
        },
        &["erp"],
    );
    for _ in 0..2 {
        let o = api(&w, &["erp", "invoices.list"]);
        assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    }
    let o = api(&w, &["erp", "invoices.list"]);
    assert_eq!(o.status.code(), Some(4), "{}", stderr(&o));
    assert!(
        stderr(&o).contains("limit reached (requests_per_minute)"),
        "{}",
        stderr(&o)
    );
    assert_eq!(w.m.hits().len(), 2);
    let r = connector(&w.d).pop().unwrap();
    assert_eq!(r["decision"], "deny");
    assert_eq!(r["limit"], "requests_per_minute");
}

#[test]
fn limit_survives_restart() {
    let mut w = world_with(
        |p| {
            policy(
                p,
                "\"erp\"",
                "[services.erp.limits]\nrequests_per_minute = 1\n",
            )
        },
        &["erp"],
    );
    let o = api(&w, &["erp", "invoices.list"]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    signal(&w.d, rustix::process::Signal::TERM);
    assert!(w.d.wait_exit(Duration::from_secs(10)).is_some());
    spawn(&mut w.d);
    let o = api(&w, &["erp", "invoices.list"]);
    assert_eq!(o.status.code(), Some(4), "{}", stderr(&o));
    assert_eq!(w.m.hits().len(), 1);
}

/// The daemon's `event` records, skipping lines that are not JSON (a torn
/// line a test planted).
fn events_lenient(d: &TestDaemon, event: &str) -> Vec<Value> {
    let mut files: Vec<PathBuf> = fs::read_dir(d.audit_dir())
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "jsonl"))
        .collect();
    files.sort();
    files
        .iter()
        .flat_map(|f| {
            fs::read_to_string(f)
                .unwrap()
                .lines()
                .filter_map(|l| serde_json::from_str::<Value>(l).ok())
                .collect::<Vec<_>>()
        })
        .filter(|r| r["kind"] == "daemon" && r["event"] == json!(event))
        .collect()
}

/// The newest month file of the audit log.
fn newest_month(d: &TestDaemon) -> PathBuf {
    let mut files: Vec<PathBuf> = fs::read_dir(d.audit_dir())
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "jsonl"))
        .collect();
    files.sort();
    files.pop().unwrap()
}

fn restart(w: &mut World) {
    signal(&w.d, rustix::process::Signal::TERM);
    assert!(w.d.wait_exit(Duration::from_secs(10)).is_some());
    spawn(&mut w.d);
}

#[test]
fn torn_audit_line_warns_at_restart_but_calls_go_through() {
    let mut w = world();
    let o = api(&w, &["erp", "invoices.list"]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    signal(&w.d, rustix::process::Signal::TERM);
    assert!(w.d.wait_exit(Duration::from_secs(10)).is_some());
    // A crash mid-write: half a line at the end of the month file. The
    // next open terminates it, so it stays as a middle line for good.
    let month = newest_month(&w.d);
    fs::OpenOptions::new()
        .append(true)
        .open(&month)
        .unwrap()
        .write_all(b"{\"kind\":\"connector\",\"ts\":\"20")
        .unwrap();
    spawn(&mut w.d);
    // Twice: every later start sees the same torn line.
    for start in 1..=2 {
        let o = api(&w, &["erp", "invoices.list"]);
        assert_eq!(o.status.code(), Some(0), "start {start}: {}", stderr(&o));
        let notes = events_lenient(&w.d, "limits_rebuild_failed");
        assert_eq!(notes.len(), start, "{notes:?}");
        let n = notes.last().unwrap();
        assert_eq!(n["fatal"], false, "{n}");
        assert_eq!(n["skipped_lines"], 1, "{n}");
        assert_eq!(n["unreadable_files"], 0, "{n}");
        if start == 1 {
            restart(&mut w);
        }
    }
    assert_eq!(w.m.hits().len(), 3);
}

#[test]
fn unreadable_audit_month_denies_limits_unavailable() {
    use std::os::unix::fs::PermissionsExt;
    let mut w = world();
    let o = api(&w, &["erp", "invoices.list"]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    signal(&w.d, rustix::process::Signal::TERM);
    assert!(w.d.wait_exit(Duration::from_secs(10)).is_some());
    // An older month file the daemon cannot open: the window may hide
    // calls in it.
    let older = w.d.audit_dir().join("2000-01.jsonl");
    fs::write(&older, b"").unwrap();
    fs::set_permissions(&older, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::File::open(&older).is_ok() {
        // As root every file opens: nothing to check here.
        return;
    }
    spawn(&mut w.d);
    let o = api(&w, &["erp", "invoices.list"]);
    assert_eq!(denied_rule(&o), "limits_unavailable");
    fs::set_permissions(&older, fs::Permissions::from_mode(0o600)).unwrap();
    let n = w.d.events("limits_rebuild_failed").pop().unwrap();
    assert_eq!(n["fatal"], true, "{n}");
    assert_eq!(n["unreadable_files"], 1, "{n}");
    assert_eq!(w.m.hits().len(), 1);
}

#[test]
fn reload_mid_request_uses_start_snapshot() {
    let mut w = world();
    let h1 = w.d.status()["policy"].clone();
    // The scope's environment (prod) has its own hash: the one in records.
    let o = api(&w, &["erp", "invoices.list"]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let e1 = connector(&w.d).pop().unwrap()["policy"].clone();
    let child = api_cmd(&w, &["erp", "invoices.block"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    assert!(wait_for(Duration::from_secs(10), || w
        .m
        .hits()
        .iter()
        .any(|h| h == "GET /api/block")));
    // The new policy no longer allows invoices:read.
    w.opts.extra = policy(w.m.port, "\"erp\"", "")
        .replace("allow = [\"invoices:read\"]", "allow = [\"reports:read\"]");
    w.d.write_config(&w.opts);
    reload(&w);
    assert!(wait_for(Duration::from_secs(10), || policy_records(
        &w.d, "loaded"
    )
    .len()
        >= 2));
    let h2 = w.d.status()["policy"].clone();
    assert_ne!(h1, h2);
    w.m.release();
    let o = child.wait_with_output().unwrap();
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert!(stdout(&o).contains("blocked"));
    let r = connector(&w.d)
        .into_iter()
        .find(|r| r["operation"] == "invoices.block")
        .unwrap();
    assert_eq!(r["policy"], e1);
    assert_eq!(r["decision"], "allow");
    // A call that starts after the reload runs under the new policy.
    let o = api(&w, &["erp", "invoices.list"]);
    assert_eq!(denied_rule(&o), "default_deny");
    let e2 = connector(&w.d).pop().unwrap()["policy"].clone();
    assert_ne!(e2, e1);
    assert_ne!(e2, h2, "the env hash, not the base one");
}

#[test]
fn connector_record_fields_exact() {
    let w = world();
    let o = api(&w, &["erp", "invoices.list", "status=open"]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let r = connector(&w.d).pop().unwrap();
    let mut keys: Vec<&str> = r.as_object().unwrap().keys().map(String::as_str).collect();
    keys.sort();
    let mut want = vec![
        "v",
        "seq",
        "prev",
        "ts",
        "kind",
        "host",
        "uid",
        "user",
        "mode",
        "policy",
        "agent",
        "project",
        "session",
        "tool",
        "input",
        "decision",
        "pack",
        "rule",
        "reason",
        "saiife",
        "peer",
        "service",
        "operation",
        "capability",
        "env",
        "collection",
        "params",
        "body_sha256",
        "body_bytes",
        "status",
        "resp_bytes",
        "duration_ms",
        "secret",
        "limit",
        "via",
        "op_kind",
        "amount",
    ];
    want.sort();
    assert_eq!(keys, want);
    assert_eq!(r["v"], 2);
    assert_eq!(r["kind"], "connector");
    assert_eq!(r["uid"], common::daemon::own_uid());
    assert_eq!(r["user"], own_user());
    assert_eq!(r["mode"], "locked");
    // The scope's environment (prod) is applied: its own hash, not the
    // base policy's that status reports.
    assert!(r["policy"].as_str().unwrap().starts_with("sha256:"), "{r}");
    assert_ne!(r["policy"], w.d.status()["policy"]);
    // ... and it is exactly the hash `policy show` prints for prod.
    let shown = base_cmd(&w.d)
        .args(["policy", "show", "--system-config"])
        .arg(w.d.config())
        .output()
        .unwrap();
    let shown = stdout(&shown);
    let prod = shown
        .lines()
        .find_map(|l| l.strip_prefix("policy (env prod): "))
        .unwrap_or_else(|| panic!("no per-env hash in:\n{shown}"));
    assert_eq!(r["policy"], prod, "record hash is the shown per-env hash");
    assert_eq!(r["project"], w.project.display().to_string());
    assert_eq!(r["tool"], "api");
    assert_eq!(r["input"], "erp invoices.list status=open");
    assert_eq!(r["decision"], "allow");
    assert_eq!(r["service"], "erp");
    assert_eq!(r["operation"], "invoices.list");
    assert_eq!(r["capability"], "invoices:read");
    assert_eq!(r["env"], "prod");
    assert_eq!(r["collection"], Value::Null);
    assert_eq!(r["params"], json!({"status": "open"}));
    assert_eq!(r["body_sha256"], Value::Null);
    assert_eq!(r["body_bytes"], 0);
    assert_eq!(r["status"], 200);
    assert!(r["resp_bytes"].as_u64().unwrap() > 0);
    assert!(r["duration_ms"].is_u64());
    assert_eq!(r["secret"], SECRET_NAME);
    assert_eq!(r["limit"], Value::Null);
    assert_eq!(r["via"], "cli");
    assert_eq!(r["op_kind"], "read");
    assert_eq!(r["amount"], Value::Null);
    assert!(r["peer"]["pid"].is_u64());
    // The chain still verifies with connector records in it.
    let v = w.d.verify();
    assert_eq!(v.status.code(), Some(0), "{}", stderr(&v));
}

#[test]
fn response_value_masked_end_to_end() {
    let w = world();
    let o = api(&w, &["erp", "invoices.list"]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let out = stdout(&o);
    assert!(!out.contains(SECRET), "{out}");
    let v: Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(v["echo"], "[MASKED]");
    assert!(
        stderr(&o).contains("saiife: erp invoices.list → 200 ("),
        "{}",
        stderr(&o)
    );
    // The upstream got the vault value.
    assert_eq!(w.m.hits(), vec!["GET /api/echo"]);
}

#[test]
fn secret_values_absent_from_all_audit_files() {
    let w = world();
    let mut errs = String::new();
    for args in [
        vec!["erp", "invoices.list"],
        vec!["erp", "invoices.missing"],
        vec!["erp", "invoices.list", &format!("status={SECRET}")],
        vec!["erp", "reports.get", &format!("x={SECRET}")],
        vec!["erp", "--json", "invoices.list"],
    ] {
        let args: Vec<&str> = args.iter().map(|s| s.as_ref()).collect();
        let o = api(&w, &args);
        errs.push_str(&stderr(&o));
        assert!(!stdout(&o).contains(SECRET));
    }
    let mut texts = vec![errs, w.d.stderr_text()];
    for e in fs::read_dir(w.d.audit_dir()).unwrap() {
        texts.push(String::from_utf8_lossy(&fs::read(e.unwrap().path()).unwrap()).into_owned());
    }
    let b64 = common_b64(SECRET.as_bytes());
    for t in &texts {
        assert!(!t.contains(SECRET), "a secret value in: {t}");
        assert!(!t.contains(&b64), "a base64 secret value in: {t}");
    }
    assert!(connector(&w.d).len() >= 5);
}

fn common_b64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16
            | (*c.get(1).unwrap_or(&0) as u32) << 8
            | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..=c.len() {
            out.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
        }
    }
    out
}

#[test]
fn upstream_404_exit_1_and_body_on_stdout() {
    let w = world();
    let o = api(&w, &["erp", "invoices.missing"]);
    assert_eq!(o.status.code(), Some(1), "{}", stderr(&o));
    assert!(stdout(&o).contains("no such invoice"), "{}", stdout(&o));
    assert!(
        stderr(&o).contains("saiife: erp invoices.missing → 404 ("),
        "{}",
        stderr(&o)
    );
    assert_eq!(connector(&w.d).pop().unwrap()["status"], 404);
}

#[test]
fn json_envelope() {
    let w = world();
    let o = api(&w, &["--json", "erp", "invoices.list"]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["status"], 200);
    assert_eq!(v["body"]["items"], json!([1, 2]));
    assert_eq!(v["truncated"], false);
}

#[test]
fn daemon_down_exit_5() {
    let d = TestDaemon::prepare(&Opts::default());
    let o = base_cmd(&d)
        .args(["api", "--system-config"])
        .arg(d.config())
        .args(["erp", "invoices.list"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(5), "{}", stderr(&o));
    assert!(
        stderr(&o).contains("cannot reach the saiife daemon"),
        "{}",
        stderr(&o)
    );
}

#[test]
fn list_shows_only_scoped_services() {
    let w = world();
    let o = api(&w, &["--list", "--json"]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    let names: Vec<&str> = v["services"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["erp"]);
    let ops = v["services"][0]["operations"].as_array().unwrap();
    let action = |id: &str| {
        ops.iter()
            .find(|o| o["id"] == id)
            .map(|o| o["action"].as_str().unwrap().to_string())
            .unwrap()
    };
    assert_eq!(action("invoices.list"), "allow");
    assert_eq!(action("invoices.create"), "ask");
    assert_eq!(action("reports.get"), "deny");
    assert_eq!(ops[0]["kind"], "read");
    // The text form names the service; no scope lists nothing.
    let o = api(&w, &["--list"]);
    assert!(stdout(&o).contains("invoices.list"), "{}", stdout(&o));
    let w2 = world_with(|p| policy(p, "", ""), &["erp"]);
    let o = api(&w2, &["--list", "--json"]);
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["services"], json!([]));
}

#[test]
fn policy_with_unknown_connector_rejected_on_reload() {
    let mut w = world();
    let h1 = w.d.status()["policy"].clone();
    let o = api(&w, &["erp", "invoices.list"]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let e1 = connector(&w.d).pop().unwrap()["policy"].clone();
    w.opts.extra = format!(
        "{}\n[services.bad]\nconnector = \"nope\"\n",
        policy(w.m.port, "\"erp\"", "")
    );
    w.d.write_config(&w.opts);
    reload(&w);
    assert!(wait_for(Duration::from_secs(10), || !policy_records(
        &w.d, "rejected"
    )
    .is_empty()));
    let r = &policy_records(&w.d, "rejected")[0];
    assert!(r["reason"].as_str().unwrap().contains("nope"), "{r}");
    // The old policy stays, and connectors keep working under it.
    assert_eq!(w.d.status()["policy"], h1);
    let o = api(&w, &["erp", "invoices.list"]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert_eq!(connector(&w.d).pop().unwrap()["policy"], e1);
}

#[test]
fn broken_service_config_at_start_denies_policy_invalid() {
    let w = world_with(
        |p| {
            format!(
                "{}\n[services.bad]\nconnector = \"nope\"\n",
                policy(p, "\"erp\"", "")
            )
        },
        &[],
    );
    let o = api(&w, &["erp", "invoices.list"]);
    assert_eq!(denied_rule(&o), "policy_invalid");
    assert!(w.m.hits().is_empty());
}

#[test]
fn api_result_of_unknown_request() {
    let w = world();
    let mut c = w.d.client();
    let e = c
        .call("api.result", serde_json::Map::new(), common::daemon::dl())
        .unwrap_err();
    assert_eq!(common::daemon::refused_code(&e), "bad_request");
    let o = api(&w, &["result", "999"]);
    assert_eq!(o.status.code(), Some(2), "{}", stderr(&o));
    assert!(
        stderr(&o).contains("no approval request #999"),
        "{}",
        stderr(&o)
    );
    let o = api(&w, &["result", "x"]);
    assert_eq!(o.status.code(), Some(2), "{}", stderr(&o));
    let out = gateway(
        &w.d,
        "GET /v1/requests/999 HTTP/1.1\r\nHost: saiife\r\nConnection: close\r\n\r\n",
    );
    assert!(out.starts_with("HTTP/1.1 404"), "{out}");
}

/// Without the owner seam the CA dir is not root's: the daemon starts
/// without the extra CAs, says so in a `ca_refused` record, and the
/// loopback upstream (signed by that CA) is not trusted.
#[test]
fn ca_dir_not_owned_by_root_refused() {
    let w = world_spawned(
        |p| policy(p, "\"erp\"", ""),
        &["erp"],
        |d| d.spawn_and_wait(),
    );
    let ev = w.d.events("ca_refused");
    assert_eq!(ev.len(), 1, "{:?}", w.d.records());
    assert!(ev[0]["reason"].as_str().unwrap().contains("owned by root"));
    assert!(w.d.stderr_text().contains("extra CAs not used"));
    let o = api(&w, &["erp", "invoices.list"]);
    assert_eq!(o.status.code(), Some(1), "{}", stderr(&o));
    assert!(stderr(&o).contains("upstream failed"), "{}", stderr(&o));
    // The TLS handshake failed: provably not sent.
    assert!(!stderr(&o).contains("may have been sent"), "{}", stderr(&o));
}

#[test]
fn oversized_overlay_is_bad_request() {
    let w = world();
    fs::create_dir_all(w.project.join(".saiife")).unwrap();
    let many: Vec<String> = (0..300).map(|i| format!("\"r{i}:read\"")).collect();
    fs::write(
        w.project.join(".saiife/config.toml"),
        format!(
            "version = 2\n[services.erp]\ndeny = [{}]\n",
            many.join(", ")
        ),
    )
    .unwrap();
    let o = api(&w, &["erp", "invoices.list"]);
    assert_eq!(o.status.code(), Some(2), "{}", stderr(&o));
    assert!(stderr(&o).contains("overlay too large"), "{}", stderr(&o));
    let o = api(&w, &["--list"]);
    assert_eq!(o.status.code(), Some(2), "{}", stderr(&o));
    assert!(w.m.hits().is_empty());
}

// ---------------------------------------------------------------- tcp

const TCP_ON: &str = "\n[gateway]\ntcp = \"127.0.0.1:0\"\n";

/// One HTTP/1.1 request by hand on the loopback TCP listener.
fn tcp_request(addr: &str, req: &str) -> String {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    s.write_all(req.as_bytes()).unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

fn tcp_addr(d: &TestDaemon) -> Option<String> {
    d.status()
        .get("gateway_tcp")
        .and_then(Value::as_str)
        .map(str::to_string)
}

#[test]
fn tcp_off_by_default() {
    let w = world();
    assert_eq!(w.d.status().get("gateway_tcp"), Some(&Value::Null));
    assert!(w.d.events("gateway_tcp").is_empty());
}

#[test]
fn tcp_listener_with_api_token() {
    let w = world_with(
        |p| format!("{}{TCP_ON}", policy(p, "\"erp\"", "")),
        &["erp"],
    );
    // The ephemeral port, as bound.
    let addr = tcp_addr(&w.d).expect("a TCP listener");
    let port: u16 = addr.strip_prefix("127.0.0.1:").unwrap().parse().unwrap();
    assert_ne!(port, 0);
    let ev = w.d.events("gateway_tcp");
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0]["addr"], json!(addr));

    let o = api(&w, &["token", "--json"]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let v: Value = serde_json::from_str(stdout(&o).trim()).unwrap();
    let tok = v["token"].as_str().unwrap().to_string();
    assert!(tok.starts_with("saiife_gw_"), "{tok}");
    assert!(v["expires"].as_str().unwrap().ends_with('Z'));
    assert!(stderr(&o).contains("valid until"), "{}", stderr(&o));
    // Plain: the token alone on stdout.
    let o = api(&w, &["token"]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert!(stdout(&o).trim().starts_with("saiife_gw_"));

    let body = r#"{"params":{"status":"open"}}"#;
    let call = |auth: &str| {
        tcp_request(
            &addr,
            &format!(
                "POST /v1/api/erp/invoices.list HTTP/1.1\r\nHost: {addr}\r\n{auth}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ),
        )
    };
    let out = call(&format!("Authorization: Bearer {tok}\r\n"));
    assert!(out.starts_with("HTTP/1.1 200"), "{out}");
    assert!(out.contains("[MASKED]") && !out.contains(SECRET), "{out}");
    let out = call("");
    assert!(out.starts_with("HTTP/1.1 401"), "{out}");
    assert!(out.ends_with(r#"{"error":"token"}"#), "{out}");
    assert_eq!(w.m.hits().len(), 1);
    let recs = connector(&w.d);
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0]["uid"], json!(common::daemon::own_uid()));
    assert_eq!(recs[0]["peer"]["auth"], "token");

    // Stored hashed, 0600; the token is in no record and no log line.
    use std::os::unix::fs::PermissionsExt;
    let file = w.d.state_dir().join("state/gateway-tokens.json");
    let text = fs::read_to_string(&file).unwrap();
    assert!(!text.contains(&tok[10..]), "{text}");
    assert_eq!(
        fs::metadata(&file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let audit: String =
        w.d.records()
            .iter()
            .map(|r| r.to_string())
            .collect::<Vec<_>>()
            .join("\n");
    assert!(!audit.contains(&tok[10..]));
    assert!(!w.d.stderr_text().contains(&tok[10..]));
}

#[test]
fn api_token_without_scope_forbidden() {
    // The only scope is someone else's.
    let w = world_with(
        |p| {
            let text = policy(p, "\"erp\"", "").replace(
                &format!("users = [{:?}]", own_user()),
                "users = [\"someone-else\"]",
            );
            format!("{text}{TCP_ON}")
        },
        &["erp"],
    );
    let o = api(&w, &["token"]);
    assert_eq!(o.status.code(), Some(2), "{}", stderr(&o));
    assert!(stdout(&o).is_empty());
}

#[test]
fn tcp_bind_failure_keeps_the_daemon() {
    let taken = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = taken.local_addr().unwrap().to_string();
    let w = world_with(
        |p| {
            format!(
                "{}\n[gateway]\ntcp = \"{addr}\"\n",
                policy(p, "\"erp\"", "")
            )
        },
        &["erp"],
    );
    let ev = w.d.events("gateway_tcp_failed");
    assert_eq!(ev.len(), 1, "{:?}", w.d.records());
    assert!(ev[0]["reason"].as_str().unwrap().contains(&addr));
    assert_eq!(tcp_addr(&w.d), None);
    // The Unix sockets serve as before.
    let o = api(&w, &["erp", "invoices.list"]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    drop(taken);
}

#[test]
fn non_loopback_tcp_rejected_at_reload() {
    let w = world_with(
        |p| format!("{}{TCP_ON}", policy(p, "\"erp\"", "")),
        &["erp"],
    );
    let addr = tcp_addr(&w.d).unwrap();
    let text = fs::read_to_string(w.d.config())
        .unwrap()
        .replace("tcp = \"127.0.0.1:0\"", "tcp = \"0.0.0.0:7431\"");
    fs::write(w.d.config(), text).unwrap();
    reload(&w);
    assert!(wait_for(Duration::from_secs(5), || !policy_records(
        &w.d, "rejected"
    )
    .is_empty()));
    // Only the address changed, so it is what was refused. The record names
    // the file, not what it holds.
    let r = &policy_records(&w.d, "rejected")[0];
    let reason = r["reason"].as_str().unwrap();
    assert!(reason.contains("config.toml"), "{r}");
    assert!(reason.contains("`saiife policy check` says what"), "{r}");
    assert!(!reason.contains("7431"), "{r}");
    // The listener stays as started.
    assert_eq!(tcp_addr(&w.d), Some(addr));
}

#[test]
fn corrupt_token_file_resets() {
    let w = world_spawned(
        |p| format!("{}{TCP_ON}", policy(p, "\"erp\"", "")),
        &["erp"],
        |d| {
            let dir = d.state_dir().join("state");
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("gateway-tokens.json"), "{not json").unwrap();
            spawn(d);
        },
    );
    let ev = w.d.events("tokens_reset");
    assert_eq!(ev.len(), 1, "{:?}", w.d.records());
    // Tokens work again from scratch.
    let o = api(&w, &["token"]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
}

/// A collection (plan 14 Task 5) against the real daemon: each step is one
/// ordinary `api.call` through the whole pipeline. An allowed step reaches
/// the upstream; a step the policy denies is denied and recorded as any
/// call would be, and stops the run; an ask step waits for approval like a
/// single call. Every record names the collection.
#[test]
fn collection_steps_run_the_full_pipeline() {
    let w = world();
    let dir = w.project.join(".saiife/collections");
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("month-end.toml"),
        r#"name = "month-end"
[[step]]
service = "erp"
operation = "invoices.list"
params = { status = "{{status}}" }
[[step]]
service = "erp"
operation = "reports.get"
[[step]]
service = "erp"
operation = "invoices.list"
"#,
    )
    .unwrap();
    let o = api(&w, &["collection", "run", "month-end", "status=open"]);
    assert_eq!(o.status.code(), Some(2), "{}", stderr(&o));
    assert!(stderr(&o).contains("default_deny"), "{}", stderr(&o));
    // Only step 1 went upstream, with the filled value.
    assert_eq!(w.m.hits(), vec!["GET /api/echo?status=open"]);
    let out: Value = serde_json::from_str(&stdout(&o)).unwrap();
    assert_eq!(out.as_array().unwrap().len(), 1, "{out}");
    assert_eq!(out[0]["status"], 200);
    // The response masking applies to a step as to any call.
    assert_eq!(out[0]["data"]["echo"], "[MASKED]");
    let c = connector(&w.d);
    assert_eq!(c.len(), 2, "{c:?}");
    assert_eq!(c[0]["decision"], "allow");
    assert_eq!(c[0]["input"], "erp invoices.list status=open");
    assert_eq!(c[1]["decision"], "deny");
    assert_eq!(c[1]["rule"], "default_deny");
    for r in &c {
        assert_eq!(r["collection"], "month-end");
        assert_eq!(r["via"], "cli");
    }

    // An ask step: pending, exit 3, nothing sent for it or after it.
    fs::write(
        dir.join("bill.toml"),
        "name = \"bill\"\n[[step]]\nservice = \"erp\"\noperation = \"invoices.create\"\n\
         body = { amount = 5 }\n[[step]]\nservice = \"erp\"\noperation = \"invoices.list\"\n",
    )
    .unwrap();
    let o = api(&w, &["collection", "run", "bill"]);
    assert_eq!(o.status.code(), Some(3), "{}", stderr(&o));
    assert!(stderr(&o).contains("pending approval #"), "{}", stderr(&o));
    assert_eq!(w.m.hits().len(), 1);
    let c = connector(&w.d);
    assert_eq!(c.len(), 3, "{c:?}");
    assert_eq!(c[2]["decision"], "ask");
    assert_eq!(c[2]["collection"], "bill");
    // The approval keeps the collection for the record of its send.
    let id = c[2]["approval"].as_u64().unwrap();
    let file = w.d.state_dir().join(format!("approvals/{id}.json"));
    assert!(file.is_file());
    // The secret never shows in the output or the audit files.
    assert!(!stdout(&o).contains(SECRET) && !stderr(&o).contains(SECRET));
    for e in fs::read_dir(w.d.audit_dir()).unwrap().flatten() {
        if e.path().is_file() {
            let text = String::from_utf8_lossy(&fs::read(e.path()).unwrap()).into_owned();
            assert!(!text.contains(SECRET), "{}", e.path().display());
        }
    }
}
