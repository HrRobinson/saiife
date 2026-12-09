//! Plan 52 Task 3: `saiife __calc-guest`, the calculator VM's server. The
//! tests run it in its debug `--stdio` mode (one connection on stdin and
//! stdout, `GUEST_SNAPSHOT` mapped to `--data`) against a fixture snapshot.
//! Stand-in calculators (`SAIIFE_TEST_BLIND_CALC`) are shell scripts that
//! record their start and sleep.
#![cfg(target_os = "linux")]

#[path = "../../shield/tests/common/mod.rs"]
mod common;

use saiife_boxproto::calc::{read_request, CalcRequest, Pong, GUEST_SNAPSHOT, PROTO_CALC};
use saiife_shield::calc_proto::{
    read_frame, write_frame, CalcAnswer, CalcJob, CALC_JOB_VERSION, MAX_ANSWER_BYTES, MAX_JOB_BYTES,
};
use saiife_shield::snapshot::hash_file;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

const BALANCE: &str = "SELECT SUM(i.amount) AS owed, c.credit_limit FROM invoices i \
    JOIN customers c ON c.id = i.customer_id WHERE c.id = :p1 AND i.status = 'open'";

fn scratch() -> tempfile::TempDir {
    let mut b = tempfile::Builder::new();
    b.prefix("p52-t3-");
    match std::env::var_os("SAIIFE_TEST_TMP") {
        Some(d) => b.tempdir_in(d).unwrap(),
        None => b.tempdir().unwrap(),
    }
}

fn snapshot(dir: &Path) -> PathBuf {
    let path = dir.join("snapshot.sqlite");
    common::fixture()
        .execute("VACUUM INTO ?1", [path.to_str().unwrap()])
        .unwrap();
    path
}

/// A job naming `snapshot` (hash of `real`).
fn job(snapshot: &Path, real: &Path) -> CalcJob {
    let mut p = common::entity(1);
    p.display = String::new();
    CalcJob {
        v: CALC_JOB_VERSION,
        snapshot: snapshot.to_path_buf(),
        snapshot_sha256: hash_file(real).unwrap(),
        schema: common::schema(),
        public: common::public(),
        method: BALANCE.into(),
        checks: vec![],
        params: vec![p],
        caps: Default::default(),
        mask_identifiers: false,
    }
}

struct Guest {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: Option<ChildStdout>,
}

fn guest(data: &Path, tmp: &Path, standin: Option<&Path>) -> Guest {
    let mut c = Command::new(env!("CARGO_BIN_EXE_saiife"));
    c.args(["__calc-guest", "--stdio", "--data"])
        .arg(data)
        .env_clear()
        .env("TMPDIR", tmp)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if let Some(s) = standin {
        c.env("SAIIFE_TEST_BLIND_CALC", s);
    }
    let mut child = c.spawn().unwrap();
    Guest {
        stdin: child.stdin.take(),
        stdout: child.stdout.take(),
        child,
    }
}

impl Guest {
    /// Sends `input` and reads everything back. Our write side stays open
    /// until the guest closes: closing it early is a hangup.
    fn exchange(self, input: &[u8]) -> Vec<u8> {
        self.talk(input, false)
    }

    /// Like `exchange`, but closes our write side after `input` (a host
    /// that ends its request early).
    fn exchange_eof(self, input: &[u8]) -> Vec<u8> {
        self.talk(input, true)
    }

    fn talk(mut self, input: &[u8], eof: bool) -> Vec<u8> {
        let mut stdin = self.stdin.take().unwrap();
        let data = input.to_vec();
        let w = std::thread::spawn(move || {
            let _ = stdin.write_all(&data);
            (!eof).then_some(stdin)
        });
        let mut out = Vec::new();
        self.stdout.take().unwrap().read_to_end(&mut out).unwrap();
        drop(w.join().unwrap());
        self.child.wait().unwrap();
        out
    }
}

fn job_bytes(j: &CalcJob) -> Vec<u8> {
    let mut v = b"JOB\n".to_vec();
    write_frame(&mut v, j, MAX_JOB_BYTES).unwrap();
    v
}

fn answer(out: &[u8]) -> CalcAnswer {
    let mut r = out;
    let a: CalcAnswer = read_frame(&mut r, MAX_ANSWER_BYTES).unwrap();
    assert!(r.is_empty(), "one answer frame only");
    a
}

/// The answer with `ResultSet::ms` zeroed: `ms` is the run's wall-clock
/// time, so two runs of the same job differ there and nowhere else.
fn without_ms(mut a: CalcAnswer) -> CalcAnswer {
    if let CalcAnswer::Ok { result, .. } = &mut a {
        result.ms = 0;
    }
    a
}

fn class(a: &CalcAnswer) -> &str {
    match a {
        CalcAnswer::Err { class, .. } => class,
        CalcAnswer::Ok { .. } => panic!("expected a refusal"),
    }
}

/// A stand-in calculator: records its start, its pid, then sleeps.
fn standin(dir: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let rec = dir.join("starts.txt");
    let pid = dir.join("pid.txt");
    let script = dir.join("standin.sh");
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\necho started >> '{}'\necho $$ > '{}'\nexec sleep 30\n",
            rec.display(),
            pid.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    (script, rec, pid)
}

fn wait_for(p: &Path, what: &str) -> String {
    let t = Instant::now();
    while t.elapsed() < Duration::from_secs(10) {
        if let Ok(s) = std::fs::read_to_string(p) {
            if s.ends_with('\n') {
                return s;
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("{what}: never appeared");
}

#[test]
fn ping_answers_pong() {
    let d = scratch();
    let snap = snapshot(d.path());
    let out = guest(&snap, d.path(), None).exchange(b"PING\n");
    let mut r: &[u8] = &out;
    let p: Pong = read_frame(&mut r, 4096).unwrap();
    assert!(r.is_empty());
    assert_eq!(p.proto, PROTO_CALC);
    assert_eq!(p.calc_job_version, CALC_JOB_VERSION);
    assert!(p.snapshot);
    assert!(!p.saiife.is_empty());
    let want = std::fs::read_to_string("/sys/kernel/security/lsm")
        .map(|s| s.trim().split(',').any(|l| l == "landlock"))
        .unwrap_or(false);
    assert_eq!(p.landlock, want);

    let out = guest(&d.path().join("absent.sqlite"), d.path(), None).exchange(b"PING\n");
    let p: Pong = read_frame(&mut &out[..], 4096).unwrap();
    assert!(!p.snapshot);
}

#[test]
fn job_runs_in_a_child() {
    let d = scratch();
    let snap = snapshot(d.path());
    // What the stage-1 calculator itself answers for the same job.
    let direct = {
        let j = job(&snap, &snap);
        let mut frame = Vec::new();
        write_frame(&mut frame, &j, MAX_JOB_BYTES).unwrap();
        let mut c = Command::new(env!("CARGO_BIN_EXE_saiife"))
            .arg("__blind-calc")
            .env("TMPDIR", d.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        c.stdin.take().unwrap().write_all(&frame).unwrap();
        let mut out = Vec::new();
        c.stdout.take().unwrap().read_to_end(&mut out).unwrap();
        c.wait().unwrap();
        answer(&out)
    };
    let j = job(Path::new(GUEST_SNAPSHOT), &snap);
    let out = guest(&snap, d.path(), None).exchange(&job_bytes(&j));
    let got = answer(&out);
    // `ms` is each run's own wall-clock time; everything else must match.
    assert_eq!(without_ms(got.clone()), without_ms(direct));
    if matches!(got, CalcAnswer::Ok { .. }) {
        eprintln!("job_runs_in_a_child: ran a method");
    } else {
        eprintln!("job_runs_in_a_child: no Landlock here; the refusal matched");
    }
}

#[test]
fn guest_refuses_other_snapshot_paths() {
    let d = scratch();
    let snap = snapshot(d.path());
    let (script, rec, _pid) = standin(d.path());
    for p in [
        "/etc/shadow",
        "/data/../data/snapshot.sqlite",
        "data/snapshot.sqlite",
        "/data//snapshot.sqlite",
        "/data/snapshot.sqlite/",
    ] {
        let j = job(Path::new(p), &snap);
        let out = guest(&snap, d.path(), Some(&script)).exchange(&job_bytes(&j));
        assert_eq!(class(&answer(&out)), "runtime_error", "{p}");
    }
    assert!(!rec.exists(), "a calculator was started");
}

#[test]
fn unknown_request_closes() {
    let d = scratch();
    let snap = snapshot(d.path());
    let (script, rec, _pid) = standin(d.path());
    for input in [&b"HELLO\n"[..], b"JOBJOBJOB\n", b"PING", b"", b"JOBS\n"] {
        let out = guest(&snap, d.path(), Some(&script)).exchange_eof(input);
        assert!(out.is_empty(), "{input:?}");
    }
    assert!(!rec.exists());
    let _ = read_request(&mut &b"PING\n"[..]).map(|r| assert_eq!(r, CalcRequest::Ping));
}

#[test]
fn oversized_job_refused() {
    let d = scratch();
    let snap = snapshot(d.path());
    let (script, rec, _pid) = standin(d.path());
    let mut input = b"JOB\n".to_vec();
    input.extend_from_slice(&((MAX_JOB_BYTES + 1) as u32).to_be_bytes());
    let out = guest(&snap, d.path(), Some(&script)).exchange(&input);
    assert_eq!(class(&answer(&out)), "runtime_error");
    // A job that is not JSON at all.
    let mut input = b"JOB\n".to_vec();
    input.extend_from_slice(&5u32.to_be_bytes());
    input.extend_from_slice(b"nope!");
    let out = guest(&snap, d.path(), Some(&script)).exchange(&input);
    assert_eq!(class(&answer(&out)), "runtime_error");
    assert!(!rec.exists());
}

#[test]
fn hangup_kills_child() {
    let d = scratch();
    let snap = snapshot(d.path());
    let (script, rec, pidf) = standin(d.path());
    let j = job(Path::new(GUEST_SNAPSHOT), &snap);
    let mut g = guest(&snap, d.path(), Some(&script));
    g.stdin.as_mut().unwrap().write_all(&job_bytes(&j)).unwrap();
    wait_for(&rec, "the stand-in's start record");
    let pid: u32 = wait_for(&pidf, "pid").trim().parse().unwrap();
    assert!(Path::new(&format!("/proc/{pid}")).exists());
    // The host hangs up.
    drop(g.stdin.take());
    drop(g.stdout.take());
    let t = Instant::now();
    while Path::new(&format!("/proc/{pid}")).exists() {
        assert!(
            t.elapsed() < Duration::from_secs(1),
            "the child is still there"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    // The server finished too (one connection in this mode).
    assert!(g.child.wait().unwrap().success());
}

#[test]
fn wall_cap_answers_time_cap() {
    let d = scratch();
    let snap = snapshot(d.path());
    let (script, _rec, pidf) = standin(d.path());
    let mut j = job(Path::new(GUEST_SNAPSHOT), &snap);
    j.caps.wall_ms = 200;
    let t = Instant::now();
    let out = guest(&snap, d.path(), Some(&script)).exchange(&job_bytes(&j));
    let took = t.elapsed();
    assert_eq!(class(&answer(&out)), "time_cap");
    assert!(took >= Duration::from_millis(5200), "{took:?}");
    assert!(took <= Duration::from_millis(5500), "{took:?}");
    let pid: u32 = std::fs::read_to_string(&pidf)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(!Path::new(&format!("/proc/{pid}")).exists());
}
