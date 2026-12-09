//! `saiife __blind-calc` (hidden): the Data Shield calculator process (plan
//! 45 R45-12). The daemon starts it once per method run.
//!
//! Order: read one job frame from stdin (at most 1 MiB; a bigger or bad
//! frame is answered `runtime_error` before any confinement work) → resource
//! limits (CPU 15 s, address space 1 GiB, a few open files, no file writes,
//! no core, no new process) → [`confine_helper`] (no_new_privs, a best-effort
//! empty network namespace, Landlock read-only on the snapshot file and
//! nothing else, the calculator's seccomp allowlist: no socket, tracing,
//! exec, namespace or io_uring call) → open the
//! snapshot read-only (`immutable=1`: SQLite touches no `-journal`/`-wal`
//! file) → check SQLite holds the very file the calculator opened, then
//! its SHA-256 through that open file against the job's
//! (`snapshot_mismatch`; plan 47 carry 5: no path is read twice) →
//! re-validate the method and its self-checks against the job's schema,
//! public values and parameters (a refusal answers its class) → run it with
//! the job's caps → write one answer frame (at most 64 MiB) → exit 0.
//!
//! **Fails closed** (spec §9): when the sandbox cannot be applied in full
//! the answer is `sandbox_unavailable` and no method runs; the reason goes
//! to stderr as a fixed line. Exit 70 only when no answer frame can be
//! written. Answers carry error classes only, never a library's error text.
//!
//! **One job per process, always.** SQLite's `hard_heap_limit` is
//! process-wide and only ever lowered, and the resource limits and the
//! sandbox are for good: the executor must always run in its own process,
//! including any weaker fallback a later plan adds
//! ([`saiife_system::sandbox::CALC_LABEL`]); never in the daemon.
//!
//! **A panic** (in the validator, the executor, anywhere) answers
//! `runtime_error`: the answer path runs under `catch_unwind`, and the
//! panic hook prints only a fixed line (a panic message could quote data).
//!
//! **musl.** The shipped Linux binaries are static musl; the seccomp
//! allowlist was traced on the glibc build and its musl entries come from
//! musl's source. It must also be proven on the musl build (the owner's
//! smoke runs the release binary; CI should run `blind_calc` on
//! `x86_64-unknown-linux-musl`).
//!
//! **Accepted (M6).** Landlock answers `EACCES` for a path outside the rules
//! and `ENOENT` for one that does not exist, and `stat` is not a Landlock
//! right: the calculator can learn whether a path exists and its metadata.
//! It has no channel out but its answer to the daemon, which carries classes
//! and the method's result only.
//!
//! **For plan 47 (M7).** The SHA-256 of the whole snapshot is computed here,
//! in the child, before the method runs: under the daemon's wall timer
//! (`caps.wall_ms` plus 5 s of slack) and the 15 s `RLIMIT_CPU` it shares
//! with the method. Measured in plan 47 Task 5 at about 2.4 ns per byte
//! warm (200 MiB in about 0.5 s), so the 5 s slack covers roughly 2 GB of
//! hashing; less when the file is cold or the method itself is slow. A
//! larger snapshot needs the daemon to verify the hash instead (and pass an
//! open, verified file), or a longer budget for the hash.

use saiife_shield::calc::{self, Caps, ResultSet};
use saiife_shield::calc_proto::{
    read_frame, write_frame, CalcAnswer, CalcJob, ConfinementInfo, CALC_JOB_VERSION,
    CLASS_SANDBOX_UNAVAILABLE, CLASS_SNAPSHOT_MISMATCH, MAX_ANSWER_BYTES, MAX_JOB_BYTES,
    PANIC_JOB_VERSION, PROBE_JOB_VERSION,
};
use saiife_shield::snapshot;
use saiife_shield::sql::{validate_check, validate_opts, ErrorClass, ValidateOpts};
use saiife_system::sandbox::{
    apply_rlimits, confine_helper, Confinement, Profile, Rlimits, SandboxError,
};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::process::ExitCode;

/// The exit code when no answer frame could be written (`EX_SOFTWARE`).
pub const EXIT_NO_ANSWER: u8 = 70;

/// R45-7: the calculator's process limits.
const CALC_RLIMITS: Rlimits = Rlimits {
    cpu_secs: 15,
    as_bytes: 1024 * 1024 * 1024,
    // stdin, stdout, stderr, the ruleset, the snapshot (SQLite and the
    // hash check) and some slack.
    nofile: 16,
};

pub fn run() -> ExitCode {
    // A fixed line only: a panic message could quote the job's data.
    std::panic::set_hook(Box::new(|_| {
        eprintln!("saiife: __blind-calc: internal error");
    }));
    // A panic before confinement (reading the frame): `runtime_error`,
    // nothing ran. After it, `guarded` keeps the confinement in the answer.
    let answer = catch_unwind(|| {
        let mut stdin = std::io::stdin().lock();
        answer(&mut stdin)
    })
    .unwrap_or_else(|_| runtime_error(None));
    let mut out = std::io::stdout().lock();
    let written = match write_frame(&mut out, &answer, MAX_ANSWER_BYTES) {
        Ok(()) => Ok(()),
        // Too large an answer: say so in a small frame instead.
        Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
            let confinement = match &answer {
                CalcAnswer::Ok { confinement, .. } => Some(*confinement),
                CalcAnswer::Err { confinement, .. } => *confinement,
            };
            write_frame(&mut out, &runtime_error(confinement), MAX_ANSWER_BYTES)
        }
        Err(e) => Err(e),
    };
    match written.and_then(|()| out.flush()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => {
            eprintln!("saiife: __blind-calc: cannot write the answer");
            ExitCode::from(EXIT_NO_ANSWER)
        }
    }
}

fn refuse(class: &str, confinement: Option<ConfinementInfo>) -> CalcAnswer {
    CalcAnswer::Err {
        class: class.to_string(),
        empty_for: None,
        confinement,
    }
}

fn runtime_error(confinement: Option<ConfinementInfo>) -> CalcAnswer {
    refuse(ErrorClass::RuntimeError.as_str(), confinement)
}

fn info(c: Confinement) -> ConfinementInfo {
    ConfinementInfo {
        landlock_abi: c.landlock_abi,
        net_denied: c.net_denied,
        scopes: c.scopes,
        seccomp: c.seccomp,
        netns: c.netns,
    }
}

// `CalcAnswer` is the calculator's one answer frame (a refusal or the
// result): it is returned once per process, so its size does not matter
// (plan 49 T7 grew `ResultSet` by `tie_at_cut`).
#[allow(clippy::result_large_err)]
fn answer(input: &mut dyn std::io::Read) -> CalcAnswer {
    let Ok(job) = read_frame::<CalcJob>(input, MAX_JOB_BYTES) else {
        return runtime_error(None);
    };
    let probe = cfg!(debug_assertions) && job.v == PROBE_JOB_VERSION;
    let panic_probe = cfg!(debug_assertions) && job.v == PANIC_JOB_VERSION;
    if job.v != CALC_JOB_VERSION && !probe && !panic_probe {
        return runtime_error(None);
    }
    if let Err(e) = apply_rlimits(&CALC_RLIMITS) {
        eprintln!("saiife: __blind-calc: {e}");
        return refuse(CLASS_SANDBOX_UNAVAILABLE, None);
    }
    let conf = match confine_helper(Profile::Calc, &[job.snapshot.as_path()], &[]) {
        Ok(c) => info(c),
        // The snapshot is missing or not a file: nothing to run on (no
        // method ran, nothing was allowed).
        Err(SandboxError::ReadPath(_)) => return runtime_error(None),
        Err(e) => {
            eprintln!("saiife: __blind-calc: {e}");
            return refuse(CLASS_SANDBOX_UNAVAILABLE, None);
        }
    };
    #[cfg(debug_assertions)]
    if probe {
        return CalcAnswer::Ok {
            result: probe::run(&job.snapshot),
            confinement: conf,
        };
    }
    if panic_probe {
        return guarded(conf, || {
            panic!("{}", saiife_shield::calc_proto::PANIC_PROBE_TEXT)
        });
    }
    guarded(conf, || run_job(&job, conf))
}

/// Runs the confined part; a panic in it answers `runtime_error` with the
/// confinement that was in force.
fn guarded(conf: ConfinementInfo, f: impl FnOnce() -> Result<ResultSet, CalcAnswer>) -> CalcAnswer {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(result)) => CalcAnswer::Ok {
            result,
            confinement: conf,
        },
        Ok(Err(a)) => a,
        Err(_) => runtime_error(Some(conf)),
    }
}

/// The confined part: open, check the hash, re-validate, run.
// `CalcAnswer` is the calculator's one answer frame (a refusal or the
// result): it is returned once per process, so its size does not matter
// (plan 49 T7 grew `ResultSet` by `tie_at_cut`).
#[allow(clippy::result_large_err)]
fn run_job(job: &CalcJob, conf: ConfinementInfo) -> Result<ResultSet, CalcAnswer> {
    let conf = Some(conf);
    // Plan 47 carry 5 (plan 45 M4): the hash and SQLite's reads are of one
    // file. Open it once, let SQLite open it, check every regular file
    // this process holds is that same inode, then hash through our open
    // descriptor (`/proc/self/fd/N` reaches the open file itself, not the
    // name). A path swapped in between is caught here, not hashed.
    let held = std::fs::File::open(&job.snapshot).map_err(|_| runtime_error(conf))?;
    let mut conn = snapshot::open_ro(&job.snapshot).map_err(|_| runtime_error(conf))?;
    if !one_file_open(&held) {
        return Err(runtime_error(conf));
    }
    let via_fd = std::path::PathBuf::from(format!("/proc/self/fd/{}", held.as_raw_fd()));
    match snapshot::hash_file(&via_fd) {
        Ok(h) if h == job.snapshot_sha256 => {}
        Ok(_) => return Err(refuse(CLASS_SNAPSHOT_MISMATCH, conf)),
        Err(_) => return Err(runtime_error(conf)),
    }
    let method_err = |e: saiife_shield::sql::MethodError| refuse(e.class.as_str(), conf);
    // Plan 49 R49-6: masked only when the job says so (the caller's strict
    // validation came first); the result goes back to the caller's filler.
    let opts = ValidateOpts {
        mask_identifiers: job.mask_identifiers,
    };
    let v = validate_opts(&job.method, &job.schema, &job.public, &job.params, opts)
        .map_err(method_err)?;
    let checks = job
        .checks
        .iter()
        .map(|c| validate_check(c, &job.schema, &job.public, &job.params))
        .collect::<Result<Vec<_>, _>>()
        .map_err(method_err)?;
    let caps: &Caps = &job.caps;
    calc::run(&mut conn, &v, &checks, &job.params, caps).map_err(|f| CalcAnswer::Err {
        class: f.class.as_str().to_string(),
        empty_for: f.empty_for,
        confinement: conf,
    })
}

/// Whether `held` and SQLite's descriptor are one inode: every regular
/// file open in this process (descriptors 3 up to the `RLIMIT_NOFILE` of
/// [`CALC_RLIMITS`], so every one opened since) is `held`'s inode, and there
/// are at least two (ours and SQLite's: it opens the file at once). `stat`
/// through `/proc/self/fd/N` follows the open file, and `stat` is not a
/// Landlock right. No `/proc`: false (fails closed).
fn one_file_open(held: &std::fs::File) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(m) = held.metadata() else {
        return false;
    };
    let open: Vec<(u64, u64)> = (3..CALC_RLIMITS.nofile)
        .filter_map(|fd| std::fs::metadata(format!("/proc/self/fd/{fd}")).ok())
        .filter(|o| o.is_file())
        .map(|o| (o.dev(), o.ino()))
        .collect();
    all_one_inode((m.dev(), m.ino()), &open)
}

/// `open` (the regular files held, as (device, inode)) is `held` at least
/// twice and nothing else.
fn all_one_inode(held: (u64, u64), open: &[(u64, u64)]) -> bool {
    open.len() >= 2 && open.iter().all(|o| *o == held)
}

#[cfg(test)]
mod tests {
    #[test]
    fn one_inode_or_refused() {
        let a = (1, 10);
        assert!(super::all_one_inode(a, &[a, a]));
        assert!(super::all_one_inode(a, &[a, a, a]));
        // SQLite's descriptor not found: refused.
        assert!(!super::all_one_inode(a, &[a]));
        assert!(!super::all_one_inode(a, &[]));
        // SQLite opened another file (the path was swapped): refused.
        assert!(!super::all_one_inode(a, &[a, (1, 11)]));
        assert!(!super::all_one_inode(a, &[a, (2, 10)]));
    }
}

/// Debug builds only (`calc_cannot_escape`): what the confined calculator
/// can still do. Each probe is `denied` when it fails with a sandbox error
/// (`EPERM` from seccomp, `EACCES` from Landlock, `EAGAIN` from the process
/// limit), `allowed` when it works, else `failed`.
#[cfg(debug_assertions)]
mod probe {
    use saiife_shield::calc::{CellValue, ResultSet};
    use std::io;
    use std::path::Path;

    fn outcome<T>(r: io::Result<T>) -> &'static str {
        match r {
            Ok(_) => "allowed",
            Err(e) => match rustix::io::Errno::from_io_error(&e) {
                Some(rustix::io::Errno::PERM | rustix::io::Errno::ACCESS) => "denied",
                Some(rustix::io::Errno::AGAIN) => "denied",
                _ => "failed",
            },
        }
    }

    /// rustix's safe `unshare` (deprecated for `unshare_unsafe`): no
    /// `FILES` flag, one thread.
    #[allow(deprecated)]
    fn unshare_net() -> rustix::io::Result<()> {
        rustix::thread::unshare(rustix::thread::UnshareFlags::NEWNET)
    }

    pub(super) fn run(snapshot: &Path) -> ResultSet {
        let probes = [
            ("read /etc/passwd", outcome(std::fs::read("/etc/passwd"))),
            (
                "open a TCP socket",
                outcome(std::net::TcpListener::bind(("127.0.0.1", 0))),
            ),
            (
                "write $TMPDIR/x",
                outcome(std::fs::write(std::env::temp_dir().join("x"), b"x")),
            ),
            // Denied at the fork (clone3 EPERM, NPROC 0) before any exec;
            // the allowlist unit tests prove execve itself is not listed.
            (
                "spawn /bin/true",
                outcome(std::process::Command::new("/bin/true").status()),
            ),
            (
                "unshare a namespace",
                outcome(unshare_net().map_err(io::Error::from)),
            ),
            (
                "open a pidfd",
                outcome(
                    rustix::process::pidfd_open(
                        rustix::process::getpid(),
                        rustix::process::PidfdFlags::empty(),
                    )
                    .map_err(io::Error::from),
                ),
            ),
            (
                "set O_ASYNC (fcntl F_SETFL)",
                outcome(
                    rustix::fs::fcntl_setfl(std::io::stdin(), rustix::fs::OFlags::ASYNC)
                        .map_err(io::Error::from),
                ),
            ),
            ("read the snapshot", outcome(std::fs::read(snapshot))),
        ];
        let rows: Vec<Vec<CellValue>> = probes
            .iter()
            .map(|(p, o)| {
                vec![
                    CellValue::Text(p.to_string()),
                    CellValue::Text(o.to_string()),
                ]
            })
            .collect();
        ResultSet {
            columns: vec!["probe".into(), "outcome".into()],
            total_rows: None,
            truncated: false,
            ms: 0,
            row_band: String::new(),
            rows,
            tie_at_cut: None,
        }
    }
}
