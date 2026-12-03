//! Data Shield's calculator client (plan 47 Task 5, R47-11): the daemon runs
//! `saiife __blind-calc` (plan 45) in a child process, one job per process.
//! The real calculator is the debug `saiife` binary of this target dir
//! (`cargo build -p saiife` first), reached through the debug-only seam
//! `SAIIFE_TEST_BLIND_CALC`; the fake calculators are shell scripts in
//! `$SAIIFE_TEST_TMP`. The seams are environment variables, so the tests
//! take one lock and run one at a time.
#![cfg(target_os = "linux")]

// The shield executor tests' fixture (it allows its own dead code).
#[path = "common/bins.rs"]
mod bins;
#[cfg(feature = "calc-box")]
#[path = "common/calcbox.rs"]
mod calcbox_fx;
#[path = "../../shield/tests/common/mod.rs"]
mod common;

use saiife_audit::{ChainWriter, WriterOptions};
use saiife_daemon::blind::calc::{
    self, Calculator, HeldSnapshot, Outcome, RunError, CALC_SEAM, NO_LANDLOCK, NO_LANDLOCK_SEAM,
};
use saiife_daemon::blind::calcbox::NOT_BUILT_TEXT;
use saiife_daemon::ops::{Ctx, CtxInit, Mode, PolicyState};
use saiife_daemon::writer::{self, WriterConfig};
use saiife_policy::{Directory, FixedDirectory, Fsync};
use saiife_shield::calc::{Caps, CellValue};
use saiife_shield::calc_proto::{read_frame, CalcAnswer, CalcJob, CALC_JOB_VERSION, MAX_JOB_BYTES};
use saiife_shield::schema::DatasetName;
use saiife_shield::snapshot::hash_file;
use saiife_system::sandbox::CALC_LABEL;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

const BALANCE: &str = "SELECT SUM(i.amount) AS owed, c.credit_limit FROM invoices i \
    JOIN customers c ON c.id = i.customer_id WHERE c.id = :p1 AND i.status = 'open'";

/// R45-13: grouped by the FK without outputting it; on 200 000 invoices it
/// runs far past a 50 ms cap.
const HEAVY: &str = "SELECT SUM(i.amount) AS s FROM invoices i \
    GROUP BY i.customer_id ORDER BY s DESC";

/// Customer 1 exists and has invoices, none this late: `empty_result`.
const NOTHING: &str = "SELECT SUM(i.amount) AS owed FROM invoices i \
    JOIN customers c ON c.id = i.customer_id WHERE c.id = :p1 AND i.issued > '2030-01-01'";

/// The name the daemon must strip before the job is written (carry 8).
const NAME: &str = "Soren Hansen p47-t5-name";

/// The env seams are process-wide: one test at a time.
static SEAMS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn scratch() -> tempfile::TempDir {
    let base = std::env::var_os("SAIIFE_TEST_TMP")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_TARGET_TMPDIR")));
    std::fs::create_dir_all(&base).unwrap();
    tempfile::tempdir_in(base).unwrap()
}

/// The debug `saiife` in the profile dir (`target/debug`).
fn saiife_bin() -> PathBuf {
    bins::saiife()
}

/// Points the seams: the calculator to run, and whether Landlock is hidden.
fn seams(calc: &Path, no_landlock: bool) {
    std::env::set_var(CALC_SEAM, calc);
    if no_landlock {
        std::env::set_var(NO_LANDLOCK_SEAM, "1");
    } else {
        std::env::remove_var(NO_LANDLOCK_SEAM);
    }
}

fn landlock() -> bool {
    saiife_system::sandbox::landlock_abi() > 0
}

/// A personal-mode context in `root`, `[blind.calc] mode = "process"`
/// (plan 53: the stage-1 tests run unchanged in process mode).
fn ctx(root: &Path) -> Arc<Ctx> {
    let c = ctx_with(root, None);
    set_calc(&c, root, "mode = \"process\"\n");
    c
}

/// `[blind.calc]` set to `lines`.
fn set_calc(ctx: &Ctx, root: &Path, lines: &str) {
    let conf = root.join("config.toml");
    std::fs::write(&conf, format!("version = 2\n\n[blind.calc]\n{lines}")).unwrap();
    let l = saiife_policy::load_system(&conf).unwrap();
    *ctx.policy.lock().unwrap() =
        PolicyState::from_loaded(&l, &[], saiife_broker::Catalog::new(&[], vec![]));
}

fn crm() -> DatasetName {
    "crm".parse().unwrap()
}

/// The stage-1 call: `calc::run` with no kept choice; the answer, or the
/// text of a run that could not start.
async fn run(ctx: &Ctx, snap: &HeldSnapshot, job: CalcJob) -> Result<CalcAnswer, String> {
    match calc::run(ctx, &crm(), snap, job, None).await {
        Ok(r) => {
            assert_eq!(r.calculator, Calculator::Process);
            Ok(r.answer)
        }
        Err(RunError::Failed(t)) => Err(t),
        Err(e) => panic!("{e:?}"),
    }
}

/// A personal-mode context in `root` with the image store `images`.
fn ctx_with(root: &Path, images: Option<saiife_daemon::box_images::ImagePaths>) -> Arc<Ctx> {
    let audit = root.join("audit");
    std::fs::create_dir_all(&audit).unwrap();
    let state = root.join("state");
    std::fs::create_dir_all(&state).unwrap();
    let cw = ChainWriter::open(
        &audit,
        WriterOptions {
            mode: Mode::Personal.as_str().into(),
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
    let dirs: Arc<dyn Directory + Send + Sync> = Arc::new(FixedDirectory::from_text(
        "me:x:1000:1000::/home/me:/bin/sh\n",
        "",
    ));
    Arc::new(Ctx::new(CtxInit {
        audit_dir: audit,
        mode: Mode::Personal,
        own_uid: rustix::process::getuid().as_raw(),
        own_user: "me".into(),
        box_images: images,
        ..CtxInit::minimal(handle, cfg, dirs, &state)
    }))
}

/// The shield executor fixture (plus `heavy` extra invoices), written to a
/// snapshot file.
fn snapshot(dir: &Path, heavy: i64) -> PathBuf {
    let path = dir.join("snapshot.sqlite");
    let db = common::fixture();
    if heavy > 0 {
        common::heavy(&db, heavy);
    }
    db.execute("VACUUM INTO ?1", [path.to_str().unwrap()])
        .unwrap();
    path
}

/// `snapshot` held as an ask holds the live one (plan 48 C2), under its
/// dir's `held/`, with its own hash.
fn held(snapshot: &Path) -> HeldSnapshot {
    let dir = snapshot.parent().unwrap().join("held");
    HeldSnapshot::hold(snapshot, &dir, hash_file(snapshot).unwrap()).unwrap()
}

/// A job as plan 48 will build it, the entity's display name still in it:
/// `run` strips it.
fn job(snapshot: &Path, method: &str) -> CalcJob {
    let mut p = common::entity(1);
    p.display = NAME.into();
    CalcJob {
        v: CALC_JOB_VERSION,
        snapshot: snapshot.to_path_buf(),
        snapshot_sha256: hash_file(snapshot).unwrap(),
        schema: common::schema(),
        public: common::public(),
        method: method.into(),
        checks: vec![],
        params: vec![p],
        caps: Caps::default(),
        mask_identifiers: false,
    }
}

/// A fake calculator: `/bin/sh` running `body` (empty environment: absolute
/// paths only).
fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    p
}

fn class(a: &CalcAnswer) -> &str {
    match a {
        CalcAnswer::Err { class, .. } => class,
        CalcAnswer::Ok { result, .. } => panic!("expected a refusal, got {result:?}"),
    }
}

#[tokio::test]
async fn runs_job_in_child() {
    let _g = SEAMS.lock().await;
    let d = scratch();
    let ctx = ctx(d.path());
    seams(&saiife_bin(), false);
    let snap = snapshot(d.path(), 0);
    let r = run(&ctx, &held(&snap), job(&snap, BALANCE)).await;
    if !landlock() {
        eprintln!("runs_job_in_child: skipped: this kernel has no Landlock");
        assert_eq!(r.unwrap_err(), NO_LANDLOCK);
        return;
    }
    let a = r.unwrap();
    let CalcAnswer::Ok {
        result,
        confinement,
    } = &a
    else {
        panic!("refused: {a:?}");
    };
    assert_eq!(result.rows.len(), 1);
    assert_eq!(result.rows[0][0], CellValue::Real(600.0));
    assert_eq!(result.rows[0][1], CellValue::Real(5000.0));
    assert!(confinement.landlock_abi > 0);
    assert!(confinement.seccomp);
    assert!(matches!(calc::outcome(&a), Outcome::Ran { .. }));
}

#[tokio::test]
async fn child_timeout_kills() {
    let _g = SEAMS.lock().await;
    let d = scratch();
    let ctx = ctx(d.path());
    if !landlock() {
        eprintln!("child_timeout_kills: skipped: this kernel has no Landlock");
        return;
    }
    // The real calculator, a 50 ms cap on a heavy grouping: its own timer
    // answers `time_cap`.
    seams(&saiife_bin(), false);
    let snap = snapshot(d.path(), 200_000);
    let mut j = job(&snap, HEAVY);
    j.params.clear();
    j.caps.wall_ms = 50;
    let a = run(&ctx, &held(&snap), j).await.unwrap();
    assert_eq!(class(&a), "time_cap");
    assert!(matches!(calc::outcome(&a), Outcome::TimeCap));

    // A calculator that hangs: the daemon's own timer (cap + 5 s) kills it.
    let pidfile = d.path().join("pid");
    let hang = script(
        d.path(),
        "hang.sh",
        &format!("echo $$ > {}\nexec /bin/sleep 60", pidfile.display()),
    );
    seams(&hang, false);
    let mut j = job(&snap, BALANCE);
    j.caps.wall_ms = 50;
    let t = Instant::now();
    let a = run(&ctx, &held(&snap), j).await.unwrap();
    let took = t.elapsed();
    assert_eq!(class(&a), "time_cap");
    assert!(
        took >= Duration::from_millis(5_050) && took < Duration::from_secs(20),
        "{took:?}"
    );
    // Killed and reaped: no such process any more.
    let pid = std::fs::read_to_string(&pidfile).unwrap();
    assert!(
        !Path::new("/proc").join(pid.trim()).exists(),
        "the hung calculator still runs"
    );
}

#[tokio::test]
async fn signal_exit_is_time_cap() {
    let _g = SEAMS.lock().await;
    let d = scratch();
    let ctx = ctx(d.path());
    if !landlock() {
        eprintln!("signal_exit_is_time_cap: skipped: this kernel has no Landlock");
        return;
    }
    // RLIMIT_CPU's SIGXCPU, as the calculator's 15 s limit sends it.
    let spin = script(d.path(), "spin.sh", "ulimit -t 1\nwhile :; do :; done");
    seams(&spin, false);
    let snap = snapshot(d.path(), 0);
    let a = run(&ctx, &held(&snap), job(&snap, BALANCE)).await.unwrap();
    assert_eq!(class(&a), "time_cap");
}

#[tokio::test]
async fn no_landlock_refuses() {
    let _g = SEAMS.lock().await;
    let d = scratch();
    let ctx = ctx(d.path());
    let marker = d.path().join("started");
    let fake = script(
        d.path(),
        "marker.sh",
        &format!("echo x > {}", marker.display()),
    );
    seams(&fake, true);
    let snap = snapshot(d.path(), 0);
    let r = run(&ctx, &held(&snap), job(&snap, BALANCE)).await;
    std::env::remove_var(NO_LANDLOCK_SEAM);
    assert_eq!(r.unwrap_err(), NO_LANDLOCK);
    assert!(!marker.exists(), "a calculator started without Landlock");
}

#[tokio::test]
async fn job_has_no_names() {
    let _g = SEAMS.lock().await;
    let d = scratch();
    let ctx = ctx(d.path());
    if !landlock() {
        eprintln!("job_has_no_names: skipped: this kernel has no Landlock");
        return;
    }
    // A fake calculator that keeps the frame it was sent and answers
    // nothing: a plain exit without a frame is `runtime_error`.
    let dump = d.path().join("job.bin");
    let fake = script(
        d.path(),
        "dump.sh",
        &format!("exec /bin/cat > {}", dump.display()),
    );
    seams(&fake, false);
    let snap = snapshot(d.path(), 0);
    let a = run(&ctx, &held(&snap), job(&snap, BALANCE)).await.unwrap();
    assert_eq!(class(&a), "runtime_error");
    let bytes = std::fs::read(&dump).unwrap();
    let mut r: &[u8] = &bytes;
    let sent: CalcJob = read_frame(&mut r, MAX_JOB_BYTES).unwrap();
    assert!(r.is_empty(), "one job frame only");
    assert!(!sent.params.is_empty());
    assert!(sent.params.iter().all(|p| p.display.is_empty()));
    let text = String::from_utf8_lossy(&bytes);
    assert!(!text.contains("Soren Hansen"), "the name reached the child");
    // Carry 2: the path the child gets is absolute.
    assert!(sent.snapshot.is_absolute());
}

/// Plan 48 C2: the job runs on the held snapshot, whatever path and hash
/// the job named (a relative or stale one is replaced).
#[tokio::test]
async fn job_names_the_held_snapshot() {
    let _g = SEAMS.lock().await;
    let d = scratch();
    let ctx = ctx(d.path());
    if !landlock() {
        eprintln!("job_names_the_held_snapshot: skipped: this kernel has no Landlock");
        return;
    }
    let dump = d.path().join("job.bin");
    let fake = script(
        d.path(),
        "dump.sh",
        &format!("exec /bin/cat > {}", dump.display()),
    );
    seams(&fake, false);
    let snap = snapshot(d.path(), 0);
    let h = held(&snap);
    let mut j = job(&snap, BALANCE);
    j.snapshot = PathBuf::from("live/snapshot.sqlite");
    j.snapshot_sha256 = format!("sha256:{}", "1".repeat(64));
    run(&ctx, &h, j).await.unwrap();
    let bytes = std::fs::read(&dump).unwrap();
    let sent: CalcJob = read_frame(&mut &bytes[..], MAX_JOB_BYTES).unwrap();
    assert_eq!(sent.snapshot, h.path());
    assert!(sent.snapshot.is_absolute());
    assert!(sent.snapshot.starts_with(d.path().join("held")));
    assert_eq!(sent.snapshot_sha256, hash_file(&snap).unwrap());
    // The held name goes with the last holder.
    let p = h.path().to_path_buf();
    drop(h);
    assert!(!p.exists());
}

/// Plan 48 C2 (P47-37 I4): the snapshot's path is replaced (a refresh
/// swap renames a new file over it) after the ask held it: the job runs
/// on the old file, not `snapshot_mismatch`.
#[tokio::test]
async fn held_snapshot_survives_a_swap() {
    let _g = SEAMS.lock().await;
    let d = scratch();
    let ctx = ctx(d.path());
    if !landlock() {
        eprintln!("held_snapshot_survives_a_swap: skipped: this kernel has no Landlock");
        return;
    }
    seams(&saiife_bin(), false);
    let snap = snapshot(d.path(), 0);
    let h = held(&snap);
    // The new build: the amounts doubled, renamed over the old name.
    let other = d.path().join("other");
    std::fs::create_dir(&other).unwrap();
    let new = snapshot(&other, 0);
    {
        let c = rusqlite::Connection::open(&new).unwrap();
        c.execute("UPDATE invoices SET amount = amount * 2", [])
            .unwrap();
    }
    std::fs::rename(&new, &snap).unwrap();
    let a = run(&ctx, &h, job(&snap, BALANCE)).await.unwrap();
    let CalcAnswer::Ok { result, .. } = &a else {
        panic!("refused: {a:?}");
    };
    assert_eq!(result.rows[0][0], CellValue::Real(600.0));
    // A new hold reads the new file.
    let a = run(&ctx, &held(&snap), job(&snap, BALANCE)).await.unwrap();
    let CalcAnswer::Ok { result, .. } = &a else {
        panic!("refused: {a:?}");
    };
    assert_eq!(result.rows[0][0], CellValue::Real(1200.0));
}

#[tokio::test]
async fn snapshot_mismatch_passes_through() {
    let _g = SEAMS.lock().await;
    let d = scratch();
    let ctx = ctx(d.path());
    if !landlock() {
        eprintln!("snapshot_mismatch_passes_through: skipped: this kernel has no Landlock");
        return;
    }
    seams(&saiife_bin(), false);
    let snap = snapshot(d.path(), 0);
    let bogus = HeldSnapshot::hold(
        &snap,
        &d.path().join("held"),
        format!("sha256:{}", "0".repeat(64)),
    )
    .unwrap();
    let a = run(&ctx, &bogus, job(&snap, BALANCE)).await.unwrap();
    assert!(matches!(calc::outcome(&a), Outcome::SnapshotMismatch));
    // The method ran and found nothing: `empty_result`, unchanged.
    let a = run(&ctx, &held(&snap), job(&snap, NOTHING)).await.unwrap();
    assert!(
        matches!(calc::outcome(&a), Outcome::EmptyResult { .. }),
        "{a:?}"
    );
}

/// Carry 6: how long `hash_file` takes on a 200 MB snapshot (the calculator
/// hashes inside its 15 s CPU limit). Run by hand:
/// `cargo test -p saiife-daemon --test blind_calc -- --ignored hash_time`.
#[test]
#[ignore]
fn hash_time_200mb() {
    let d = scratch();
    let p = d.path().join("big.bin");
    {
        use std::io::Write;
        let mut f = std::fs::File::create(&p).unwrap();
        let block: Vec<u8> = (0..(1 << 20)).map(|i| (i * 31 % 251) as u8).collect();
        for _ in 0..200 {
            f.write_all(&block).unwrap();
        }
        f.sync_all().unwrap();
    }
    let t = Instant::now();
    hash_file(&p).unwrap();
    let cold = t.elapsed();
    let t = Instant::now();
    hash_file(&p).unwrap();
    eprintln!(
        "hash_file 200 MiB: {cold:?} (first), {:?} (second)",
        t.elapsed()
    );
}

#[tokio::test]
async fn missing_calculator_is_an_error() {
    let _g = SEAMS.lock().await;
    let d = scratch();
    let ctx = ctx(d.path());
    if !landlock() {
        eprintln!("missing_calculator_is_an_error: skipped: this kernel has no Landlock");
        return;
    }
    seams(&d.path().join("no-such-calculator"), false);
    let snap = snapshot(d.path(), 0);
    let e = run(&ctx, &held(&snap), job(&snap, BALANCE))
        .await
        .unwrap_err();
    assert!(e.starts_with("cannot start the calculator"), "{e}");
}

// ------------------------------------------------- plan 53: the dispatch

/// R53-1 `"process"`: the stage-1 calculator, labelled weaker; a usable
/// box (in a `calc-box` build) is not used.
#[tokio::test]
async fn process_mode_unchanged() {
    let _g = SEAMS.lock().await;
    let d = scratch();
    let root = std::fs::canonicalize(d.path()).unwrap();
    #[cfg(feature = "calc-box")]
    let ctx = {
        calcbox_fx::seams(&root);
        let paths = calcbox_fx::image_paths(&root.join("state"));
        let c = ctx_with(&root, Some(paths.clone()));
        calcbox_fx::add_image(&root, &paths, "shield image\n", Some(calcbox_fx::SEED));
        set_calc(
            &c,
            &root,
            &format!("mode = \"process\"\n{}", calcbox_fx::trust_seed()),
        );
        assert!(c.blind.calcboxes.usable(&c).is_ok());
        c
    };
    #[cfg(not(feature = "calc-box"))]
    let ctx = ctx(&root);
    if !landlock() {
        eprintln!("process_mode_unchanged: skipped: this kernel has no Landlock");
        return;
    }
    seams(&saiife_bin(), false);
    let snap = snapshot(&root, 0);
    let r = calc::run(&ctx, &crm(), &held(&snap), job(&snap, BALANCE), None)
        .await
        .unwrap();
    assert_eq!(r.calculator, Calculator::Process);
    assert_eq!(r.calculator.label(), CALC_LABEL);
    assert_eq!(r.calculator.image(), None);
    assert!(matches!(calc::outcome(&r.answer), Outcome::Ran { .. }));
    assert!(ctx.blind.calcboxes.status().is_empty());
}

/// R53-1: the class of a box that cannot run is a run-time class: never
/// one the planner may see (plan 45 R45-8).
#[test]
fn box_unavailable_is_a_run_time_class() {
    assert_eq!(calc::CLASS_BOX_UNAVAILABLE, "box_unavailable");
    assert!(!saiife_shield::firewall::PLANNER_ERROR_CLASSES.contains(&calc::CLASS_BOX_UNAVAILABLE));
    assert_eq!(
        RunError::BoxUnavailable(NOT_BUILT_TEXT).class(),
        calc::CLASS_BOX_UNAVAILABLE
    );
}

/// Built without `calc-box`: `"box"` refuses with [`NOT_BUILT_TEXT`] and
/// nothing runs; `"auto"` uses the process, labelled.
#[cfg(not(feature = "calc-box"))]
#[tokio::test]
async fn not_built_refuses_box_mode() {
    let _g = SEAMS.lock().await;
    let d = scratch();
    let ctx = ctx_with(d.path(), None);
    let marker = d.path().join("started");
    let fake = script(
        d.path(),
        "marker.sh",
        &format!("echo x > {}", marker.display()),
    );
    seams(&fake, false);
    let snap = snapshot(d.path(), 0);
    set_calc(&ctx, d.path(), "mode = \"box\"\n");
    let e = calc::run(&ctx, &crm(), &held(&snap), job(&snap, BALANCE), None)
        .await
        .unwrap_err();
    assert_eq!(e, RunError::BoxUnavailable(NOT_BUILT_TEXT));
    assert!(!marker.exists(), "a calculator ran in box mode");
    if !landlock() {
        eprintln!("not_built_refuses_box_mode: auto skipped: this kernel has no Landlock");
        return;
    }
    set_calc(&ctx, d.path(), "mode = \"auto\"\n");
    seams(&saiife_bin(), false);
    let r = calc::run(&ctx, &crm(), &held(&snap), job(&snap, BALANCE), None)
        .await
        .unwrap();
    assert_eq!(r.calculator, Calculator::Process);
    assert_eq!(r.calculator.label(), CALC_LABEL);
}

/// R53-1: inside one ask the choice is made once. A box failure on a later
/// run of an ask that chose the box is refused with `box_unavailable`,
/// never a silent switch to the process; a new ask (no kept choice) falls
/// back, labelled.
#[cfg(feature = "calc-box")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn choice_kept_within_ask() {
    let _g = SEAMS.lock().await;
    if !landlock() {
        eprintln!("choice_kept_within_ask: skipped: this kernel has no Landlock");
        return;
    }
    let d = scratch();
    let root = std::fs::canonicalize(d.path()).unwrap();
    calcbox_fx::seams(&root);
    let state = root.join("state");
    let paths = calcbox_fx::image_paths(&state);
    let ctx = ctx_with(&root, Some(paths.clone()));
    let image = calcbox_fx::add_image(&root, &paths, "shield image\n", Some(calcbox_fx::SEED));
    set_calc(
        &ctx,
        &root,
        &format!("mode = \"auto\"\n{}", calcbox_fx::trust_seed()),
    );
    let snap = snapshot(&root, 0);
    let h = held(&snap);
    // The first run decides: the box.
    let first = calc::run(&ctx, &crm(), &h, job(&snap, BALANCE), None)
        .await
        .unwrap();
    let kept = first.calculator.clone();
    assert_eq!(
        kept,
        Calculator::Box {
            image: image.clone(),
            signed: true
        }
    );
    assert_eq!(kept.label(), "calculator box");
    assert!(matches!(calc::outcome(&first.answer), Outcome::Ran { .. }));
    // The box goes and no new one can start (no /dev/kvm now).
    ctx.blind.calcboxes.stop_all().await;
    std::env::set_var(saiife_daemon::blind::calcbox::NO_KVM_SEAM, "1");
    let marker = root.join("started");
    let fake = script(
        &root,
        "marker.sh",
        &format!("echo x > {}", marker.display()),
    );
    seams(&fake, false);
    let e = calc::run(&ctx, &crm(), &h, job(&snap, BALANCE), Some(&kept))
        .await
        .unwrap_err();
    assert_eq!(
        e,
        RunError::BoxUnavailable(saiife_daemon::blind::calcbox::NO_KVM_TEXT)
    );
    assert_eq!(e.class(), calc::CLASS_BOX_UNAVAILABLE);
    assert!(
        !marker.exists(),
        "the kept box choice switched to the process"
    );
    // A new ask decides again: the labelled process.
    seams(&saiife_bin(), false);
    let r = calc::run(&ctx, &crm(), &h, job(&snap, BALANCE), None)
        .await
        .unwrap();
    assert_eq!(r.calculator, Calculator::Process);
    assert_eq!(r.calculator.label(), CALC_LABEL);
    std::env::remove_var(saiife_daemon::blind::calcbox::NO_KVM_SEAM);
    drop(h);
    ctx.blind.calcboxes.stop_all().await;
    assert_eq!(calcbox_fx::box_dirs(&state), Vec::<String>::new());
}
