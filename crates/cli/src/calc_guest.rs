//! `saiife __calc-guest` (hidden): the Data Shield calculator VM's server
//! (plan 52 R52-4, R52-5). Plan 53's daemon dials it over vsock port
//! [`saiife_boxproto::calc::CALC_PORT`]; it listens on
//! [`GUEST_CALC_SOCK`] (0600, owned by the unprivileged user `calc` that the
//! unit runs it as: the children inherit that uid, the server switches no
//! user).
//!
//! A connection starts with one ASCII line. `PING\n` answers one [`Pong`]
//! frame. `JOB\n` reads one `CalcJob` frame (at most `MAX_JOB_BYTES`) and
//! answers one `CalcAnswer` frame, then closes. Anything else closes with
//! nothing written. A job whose `snapshot` is not [`GUEST_SNAPSHOT`], byte
//! for byte, is answered `runtime_error` and runs nothing.
//!
//! Each job is a fresh stage-1 `saiife __blind-calc` child, started as the
//! daemon starts it (empty environment, cwd `/`, stdin and stdout piped,
//! stderr drained and capped at 4 KiB). At most [`MAX_GUEST_JOBS`] run at
//! once; a further connection waits for a slot, bounded by the job's own
//! wall cap. While a child runs the connection is watched: a hangup kills
//! and reaps it and frees the slot; `caps.wall_ms` plus 5 s kills, reaps and
//! answers `time_cap`. The guest passes the job on unchanged (debug
//! `--stdio` mode maps [`GUEST_SNAPSHOT`] to `--data`, nothing else).
//!
//! Debug builds only: `--stdio --data <file>` serves one connection on
//! stdin and stdout (plan 53's `saiife-fake-ch` uses it), and
//! `SAIIFE_TEST_BLIND_CALC` names a stand-in calculator (read from the
//! server's own environment, which the child does not get). Linux only.

use rustix::event::{poll, PollFd, PollFlags, Timespec};
use saiife_boxproto::calc::{
    read_request, CalcRequest, Pong, GUEST_CALC_SOCK, GUEST_SNAPSHOT, MAX_GUEST_JOBS, PROTO_CALC,
};
use saiife_shield::calc_proto::{
    read_frame, write_frame, CalcAnswer, CalcJob, CALC_JOB_VERSION, CLASS_SANDBOX_UNAVAILABLE,
    MAX_ANSWER_BYTES, MAX_JOB_BYTES,
};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// The hidden command that is the calculator.
const CALC_ARG: &str = "__blind-calc";
/// The release calculator binary in the guest image.
const GUEST_BINARY: &str = "/usr/local/bin/saiife";
/// The job's wall cap is this much longer for the guest's own timer.
const WALL_SLACK_MS: u64 = 5_000;
/// The longest job wall cap the guest honours (one hour).
const MAX_WALL_MS: u64 = 3_600_000;
/// The calculator's stderr kept (the rest is read and dropped).
const STDERR_CAP: usize = 4096;
/// The longest stderr line logged, in chars.
const LOG_CHARS: usize = 200;
/// A host that sends its request line and job slower than this is dropped.
const READ_TIMEOUT: Duration = Duration::from_secs(10);
/// The kernel's LSM list; `landlock` in it means Landlock is enforced.
const LSM_LIST: &str = "/sys/kernel/security/lsm";

/// What the server runs with.
struct Config {
    /// The snapshot file (`GUEST_SNAPSHOT`, or `--data` in `--stdio`).
    snapshot: PathBuf,
    /// Rewrite `job.snapshot` to `snapshot` (debug `--stdio` only).
    map_snapshot: bool,
    /// The calculator program.
    program: PathBuf,
}

pub fn run(
    #[cfg(debug_assertions)] stdio: bool,
    #[cfg(debug_assertions)] data: Option<PathBuf>,
) -> ExitCode {
    std::panic::set_hook(Box::new(|_| {
        eprintln!("saiife: __calc-guest: internal error");
    }));
    let seam = seam_program();
    #[cfg(debug_assertions)]
    if stdio {
        let Some(data) = data else {
            eprintln!("saiife: __calc-guest: --stdio needs --data <file>");
            return ExitCode::from(2);
        };
        let cfg = Config {
            snapshot: data,
            map_snapshot: true,
            program: seam.unwrap_or_else(|| PathBuf::from("/proc/self/exe")),
        };
        let (Ok(r), Ok(w)) = (
            io::stdin().as_fd().try_clone_to_owned(),
            io::stdout().as_fd().try_clone_to_owned(),
        ) else {
            eprintln!("saiife: __calc-guest: cannot use stdin and stdout");
            return ExitCode::from(1);
        };
        let slots = Slots::new(MAX_GUEST_JOBS);
        handle(Conn::new(File::from(r), File::from(w)), &cfg, &slots);
        return ExitCode::SUCCESS;
    }
    let cfg = Arc::new(Config {
        snapshot: PathBuf::from(GUEST_SNAPSHOT),
        map_snapshot: false,
        program: seam.unwrap_or_else(|| PathBuf::from(GUEST_BINARY)),
    });
    serve(cfg)
}

/// Debug builds: the stand-in calculator, if the environment names one.
fn seam_program() -> Option<PathBuf> {
    #[cfg(debug_assertions)]
    {
        std::env::var_os("SAIIFE_TEST_BLIND_CALC")
            .filter(|p| !p.is_empty())
            .map(PathBuf::from)
    }
    #[cfg(not(debug_assertions))]
    {
        None
    }
}

fn serve(cfg: Arc<Config>) -> ExitCode {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    // A socket a previous run left; ours to replace.
    match std::fs::remove_file(GUEST_CALC_SOCK) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => {
            eprintln!(
                "saiife: __calc-guest: cannot clear the socket: {}",
                e.kind()
            );
            return ExitCode::from(1);
        }
        _ => {}
    }
    let listener = match UnixListener::bind(GUEST_CALC_SOCK) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("saiife: __calc-guest: cannot listen: {}", e.kind());
            return ExitCode::from(1);
        }
    };
    if let Err(e) =
        std::fs::set_permissions(GUEST_CALC_SOCK, std::fs::Permissions::from_mode(0o600))
    {
        eprintln!(
            "saiife: __calc-guest: cannot set the socket mode: {}",
            e.kind()
        );
        return ExitCode::from(1);
    }
    let slots = Arc::new(Slots::new(MAX_GUEST_JOBS));
    for conn in listener.incoming() {
        let Ok(s) = conn else { continue };
        let (cfg, slots) = (cfg.clone(), slots.clone());
        std::thread::spawn(move || {
            let _ = s.set_read_timeout(Some(READ_TIMEOUT));
            let Ok(w) = s.try_clone() else { return };
            handle(
                Conn::new(
                    File::from(std::os::fd::OwnedFd::from(s)),
                    File::from(std::os::fd::OwnedFd::from(w)),
                ),
                &cfg,
                &slots,
            );
        });
    }
    ExitCode::SUCCESS
}

/// One connection: what the host sends, what we answer, and the read side
/// we watch for a hangup.
struct Conn {
    r: File,
    w: File,
}

impl Conn {
    fn new(r: File, w: File) -> Conn {
        Conn { r, w }
    }
}

/// Counted job slots; a finished job frees one.
struct Slots {
    free: Mutex<usize>,
    cv: Condvar,
}

struct Slot<'a>(&'a Slots);

impl Slots {
    fn new(n: usize) -> Slots {
        Slots {
            free: Mutex::new(n),
            cv: Condvar::new(),
        }
    }

    /// Waits up to `wait` for a slot.
    fn acquire(&self, wait: Duration) -> Option<Slot<'_>> {
        let deadline = Instant::now() + wait;
        let mut free = self.free.lock().unwrap_or_else(|e| e.into_inner());
        while *free == 0 {
            let left = deadline.checked_duration_since(Instant::now())?;
            let (g, _) = self
                .cv
                .wait_timeout(free, left)
                .unwrap_or_else(|e| e.into_inner());
            free = g;
        }
        *free -= 1;
        Some(Slot(self))
    }
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        *self.0.free.lock().unwrap_or_else(|e| e.into_inner()) += 1;
        self.0.cv.notify_one();
    }
}

fn err_answer(class: &str) -> CalcAnswer {
    CalcAnswer::Err {
        class: class.to_string(),
        empty_for: None,
        confinement: None,
    }
}

fn handle(mut conn: Conn, cfg: &Config, slots: &Slots) {
    let Ok(req) = read_request(&mut conn.r) else {
        return;
    };
    match req {
        CalcRequest::Ping => {
            let _ = write_frame(&mut conn.w, &pong(&cfg.snapshot), 4096);
        }
        CalcRequest::Job => {
            let job = match read_frame::<CalcJob>(&mut conn.r, MAX_JOB_BYTES) {
                Ok(j) => j,
                Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                    let _ =
                        write_frame(&mut conn.w, &err_answer("runtime_error"), MAX_ANSWER_BYTES);
                    return;
                }
                Err(_) => return,
            };
            let a = run_job(&mut conn, job, cfg, slots);
            let _ = write_frame(&mut conn.w, &a, MAX_ANSWER_BYTES);
        }
    }
}

fn pong(snapshot: &Path) -> Pong {
    let landlock = std::fs::read_to_string(LSM_LIST)
        .map(|s| s.trim().split(',').any(|l| l == "landlock"))
        .unwrap_or(false);
    Pong {
        proto: PROTO_CALC.into(),
        calc_job_version: CALC_JOB_VERSION,
        saiife: env!("CARGO_PKG_VERSION").into(),
        snapshot: std::fs::symlink_metadata(snapshot).is_ok_and(|m| m.is_file()),
        landlock,
    }
}

/// Checks the job, takes a slot, runs the child; the answer for the host.
fn run_job(conn: &mut Conn, mut job: CalcJob, cfg: &Config, slots: &Slots) -> CalcAnswer {
    // Byte for byte: no normalisation, no other file.
    if job.snapshot.as_os_str().as_bytes() != GUEST_SNAPSHOT.as_bytes() {
        return err_answer("runtime_error");
    }
    if cfg.map_snapshot {
        job.snapshot = cfg.snapshot.clone();
    }
    // An absurd cap would overflow `Instant + Duration` below: clamp it.
    let wall = Duration::from_millis(
        job.caps
            .wall_ms
            .min(MAX_WALL_MS)
            .saturating_add(WALL_SLACK_MS),
    );
    let started = Instant::now();
    let Some(_slot) = slots.acquire(wall) else {
        return err_answer("time_cap");
    };
    let mut frame = Vec::new();
    if write_frame(&mut frame, &job, MAX_JOB_BYTES).is_err() {
        return err_answer("runtime_error");
    }
    let left = wall.saturating_sub(started.elapsed());
    run_child(conn, &cfg.program, frame, left)
}

fn run_child(conn: &Conn, program: &Path, frame: Vec<u8>, wall: Duration) -> CalcAnswer {
    let mut child = match Command::new(program)
        .arg(CALC_ARG)
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            eprintln!(
                "saiife: __calc-guest: cannot start the calculator: {}",
                e.kind()
            );
            return err_answer("runtime_error");
        }
    };
    let (Some(mut stdin), Some(mut stdout), Some(stderr)) =
        (child.stdin.take(), child.stdout.take(), child.stderr.take())
    else {
        reap(&mut child, true);
        return err_answer("runtime_error");
    };
    // A calculator that stops reading early answers on its own.
    let writer = std::thread::spawn(move || {
        let _ = stdin.write_all(&frame);
    });
    let drainer = std::thread::spawn(move || drain(stderr));

    let deadline = Instant::now() + wall;
    let mut out = Vec::new();
    let cap = 4 + MAX_ANSWER_BYTES + 1;
    let mut buf = vec![0u8; 64 * 1024];
    let mut host_gone = false;
    let mut timed_out = false;
    loop {
        let Some(left) = deadline.checked_duration_since(Instant::now()) else {
            timed_out = true;
            break;
        };
        let t = Timespec {
            tv_sec: left.as_secs() as _,
            tv_nsec: left.subsec_nanos() as _,
        };
        let (child_fd, host_fd) = (stdout.as_fd(), conn.r.as_fd());
        let mut fds = [
            PollFd::new(&child_fd, PollFlags::IN),
            PollFd::new(&host_fd, PollFlags::IN),
        ];
        match poll(&mut fds, Some(&t)) {
            Ok(0) => {
                timed_out = true;
                break;
            }
            Err(rustix::io::Errno::INTR) => continue,
            Err(_) => {
                host_gone = true;
                break;
            }
            Ok(_) => {}
        }
        let (c, h) = (fds[0].revents(), fds[1].revents());
        if !c.is_empty() {
            match stdout.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let room = cap.saturating_sub(out.len());
                    out.extend_from_slice(&buf[..n.min(room)]);
                    if out.len() >= cap {
                        break;
                    }
                }
            }
        } else if !h.is_empty() {
            // The host closed (or broke) the connection, or sent bytes it
            // had no business sending: only the first is a hangup.
            if h.intersects(PollFlags::HUP | PollFlags::ERR | PollFlags::NVAL) {
                host_gone = true;
                break;
            }
            let mut b = [0u8; 256];
            match (&conn.r).read(&mut b) {
                Ok(0) | Err(_) => {
                    host_gone = true;
                    break;
                }
                Ok(_) => {}
            }
        }
    }
    drop(stdout);
    if host_gone || timed_out {
        reap(&mut child, true);
        let _ = writer.join();
        let _ = drainer.join();
        return err_answer("time_cap");
    }
    // Stdout is closed: the child should be done or about to be.
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(5)),
            _ => {
                reap(&mut child, true);
                let _ = writer.join();
                let _ = drainer.join();
                return err_answer("time_cap");
            }
        }
    };
    let _ = writer.join();
    log_first_line(&drainer.join().unwrap_or_default());
    if let Some(a) = parse(&out) {
        return a;
    }
    match status {
        Some(s) if std::os::unix::process::ExitStatusExt::signal(&s).is_some() => {
            err_answer("time_cap")
        }
        _ => err_answer("runtime_error"),
    }
}

/// Kills (own child only) and reaps.
fn reap(child: &mut Child, kill: bool) {
    if kill {
        let _ = child.kill();
    }
    let _ = child.wait();
}

/// One whole answer frame and nothing after it, or None.
fn parse(out: &[u8]) -> Option<CalcAnswer> {
    let mut r = out;
    let a = read_frame::<CalcAnswer>(&mut r, MAX_ANSWER_BYTES).ok()?;
    if !r.is_empty() {
        return None;
    }
    // The calculator fails closed; an answer from an unconfined run must
    // not exist, and is refused if it does (as the daemon does).
    if let CalcAnswer::Ok { confinement, .. } = &a {
        if confinement.landlock_abi == 0 || !confinement.seccomp {
            return Some(err_answer(CLASS_SANDBOX_UNAVAILABLE));
        }
    }
    Some(a)
}

/// Stderr to its end, keeping the first [`STDERR_CAP`] bytes.
fn drain(mut stderr: impl Read) -> Vec<u8> {
    let mut kept = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match stderr.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let room = STDERR_CAP.saturating_sub(kept.len());
                kept.extend_from_slice(&buf[..n.min(room)]);
            }
        }
    }
    kept
}

/// Logs the calculator's first stderr line (fixed texts), printable ASCII
/// only and cut.
fn log_first_line(err: &[u8]) {
    let line = err.split(|b| *b == b'\n').next().unwrap_or_default();
    let shown: String = line
        .iter()
        .map(|b| match b {
            0x20..=0x7e => *b as char,
            _ => '?',
        })
        .take(LOG_CHARS)
        .collect();
    if !shown.trim().is_empty() {
        eprintln!("saiife: calculator: {shown}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn job_slots_are_bounded() {
        let s = Arc::new(Slots::new(MAX_GUEST_JOBS));
        let held: Vec<_> = (0..MAX_GUEST_JOBS)
            .map(|_| s.acquire(Duration::from_millis(10)).unwrap())
            .collect();
        // The fifth waits, and gives up at its bound.
        let t = Instant::now();
        assert!(s.acquire(Duration::from_millis(100)).is_none());
        assert!(t.elapsed() >= Duration::from_millis(100));
        // A finished job frees one for the waiter.
        let s2 = s.clone();
        let waiter = std::thread::spawn(move || s2.acquire(Duration::from_secs(5)).is_some());
        std::thread::sleep(Duration::from_millis(50));
        drop(held);
        assert!(waiter.join().unwrap());
        assert_eq!(*s.free.lock().unwrap(), MAX_GUEST_JOBS);
    }
}
