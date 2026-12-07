//! The real plan 45 path behind the [`MethodEngine`] seam: the validator,
//! the answer template, the preview, the sandboxed calculator process, the
//! filler and the strict checker, with plan 45's own types.
//!
//! [`RealEngine`], per question:
//! 1. `validate`: [`sql::validate`] (R45-1..R45-5, R45-13 `identifier_output`);
//!    with [`RealEngine::mask_identifiers`] (plan 49 T8, owner decision D1),
//!    strict first and, only after an `identifier_output`, the same reply
//!    again with [`sql::ValidateOpts::mask_identifiers`] (no new planner
//!    call), as the daemon does (R49-6);
//!    [`template::parse_template_masked`] over the method's output columns,
//!    [`template::check_params_covered`] and [`preview::preview`] (its
//!    fragment count is kept: a method part with no plain-words phrase);
//! 2. `calculate`: one `saiife __blind-calc` process per job (plan 45's
//!    `hard_heap_limit` is process-wide and only lowers, so the executor
//!    runs one job per process, `calc.rs`), one [`CalcJob`] frame in and one
//!    [`CalcAnswer`] frame out ([`calc_proto`]), with the job's caps; the
//!    calculator re-validates, confines itself (Landlock, seccomp, rlimits)
//!    and checks the snapshot's SHA-256;
//! 3. `fill`: [`template::fill`] with [`template::answer_params`] (an entity
//!    is named by the user's own words or its type's plain word); a masked
//!    column prints labels (`[hidden A]`), its values stay in
//!    [`Filled::hidden`], local to the bench;
//! 4. `check`: [`checker::check`].
//!
//! The template is bound to the method ([`bind::bind`]) in `validate`, and
//! the checker binds it again; the bench dataset declares DKK.
//!
//! The output column names the template is parsed against come from
//! preparing the rendered SQL on the read-only snapshot (nothing runs).

use rusqlite::Connection;
use saiife_shield::bind::{self, BindCtx};
use saiife_shield::calc::{Caps, ResultSet};
use saiife_shield::calc_proto::{
    self, read_frame, write_frame, CalcAnswer, CalcJob, CALC_JOB_VERSION, MAX_ANSWER_BYTES,
    MAX_JOB_BYTES,
};
use saiife_shield::checker;
use saiife_shield::plan::PlanReply;
use saiife_shield::preview;
use saiife_shield::public::PublicValues;
use saiife_shield::question::Draft;
use saiife_shield::schema::{Param, Schema};
use saiife_shield::sql::{self, ErrorClass, ValidateOpts, Validated};
use saiife_shield::template::{self, Filled, Template};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// A refusal: the class (an [`ErrorClass`] name, or a calculator class such
/// as `sandbox_unavailable`) and, for name classes, the cloud name that
/// failed. Never a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fail {
    pub class: String,
    pub detail: Option<String>,
}

impl Fail {
    pub fn new(class: &str, detail: Option<String>) -> Fail {
        Fail {
            class: class.to_string(),
            detail,
        }
    }

    fn method(e: sql::MethodError) -> Fail {
        Fail::new(e.class.as_str(), e.detail)
    }
}

/// What every step reads: the dataset and the question's draft.
pub struct Ctx<'a> {
    pub schema: &'a Schema,
    pub public: &'a [PublicValues],
    /// The read-only real-data snapshot and its `sha256:` hash.
    pub snapshot: &'a Path,
    pub snapshot_sha256: &'a str,
    /// A read-only connection to it (column names only; nothing runs here).
    pub snapshot_conn: &'a Connection,
    pub draft: &'a Draft,
}

/// What `validate` hands on.
pub struct Checked {
    pub validated: Validated,
    pub template: Template,
    /// The preview's parts that had no plain-words phrase.
    pub preview_fragments: usize,
    /// R49-6: the method was accepted with masked outputs (after a strict
    /// `identifier_output`); the calculator re-validates the same way.
    pub masked: bool,
}

/// The plan 45 seam, over plan 45's own types.
pub trait MethodEngine {
    fn validate(&self, reply: &PlanReply, ctx: &Ctx) -> Result<Checked, Fail>;
    fn calculate(&self, c: &Checked, reply: &PlanReply, ctx: &Ctx) -> Result<ResultSet, Fail>;
    fn fill(&self, c: &Checked, r: &ResultSet, ctx: &Ctx) -> Result<Filled, Fail>;
    fn check(&self, c: &Checked, f: &Filled, ctx: &Ctx) -> Result<(), Fail>;
}

pub struct RealEngine {
    pub caps: Caps,
    /// The `saiife` binary (debug or release) whose `__blind-calc` runs the
    /// jobs.
    pub calc_bin: PathBuf,
    /// Plan 49 T8 (owner decision D1): hide identifier output behind a
    /// label instead of refusing it: strict validation first, masked only
    /// after an `identifier_output` (R49-6). Off: the R45-13 refusal stands.
    pub mask_identifiers: bool,
    /// [`JOB_TIMEOUT`] in the bench.
    pub job_timeout: Duration,
}

/// The bench dataset's declared currency: its amounts are Danish kroner.
pub const BENCH_CURRENCY: &str = "DKK";

/// What a template is bound against (red-team F-3/F-4/F-10).
fn bind_ctx<'a>(ctx: &Ctx<'a>) -> BindCtx<'a> {
    BindCtx {
        schema: ctx.schema,
        currency: Some(BENCH_CURRENCY),
        lang: ctx.draft.lang,
    }
}

/// The output column names of a validated method, in order.
fn output_columns(conn: &Connection, v: &Validated) -> Result<Vec<String>, Fail> {
    let st = conn
        .prepare(&v.sql)
        .map_err(|_| Fail::new(ErrorClass::RuntimeError.as_str(), None))?;
    Ok(st.column_names().map(String::from).collect())
}

/// How long one calculator process may take before the bench kills it and
/// stops the run (the job's own wall cap is 10 s; the snapshot hash and the
/// sandbox come on top).
pub const JOB_TIMEOUT: Duration = Duration::from_secs(120);

/// Runs `bin __blind-calc` with `frame` on stdin and returns its stdout. A
/// process still running after `timeout` is killed and the result is a
/// [`CALC_TIMEOUT`] failure, which stops the bench (never a refusal); a
/// process that cannot be started is [`CALC_UNREACHABLE`].
pub fn run_calc_process(bin: &Path, frame: Vec<u8>, timeout: Duration) -> Result<Vec<u8>, Fail> {
    let unreachable = |e: String| Fail::new(CALC_UNREACHABLE, Some(e));
    let mut child = Command::new(bin)
        .arg("__blind-calc")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| unreachable(format!("{}: {e}", bin.display())))?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| unreachable("no stdin".into()))?;
    // The calculator may stop reading early; a broken pipe is its answer.
    let writer = std::thread::spawn(move || {
        use std::io::Write;
        let _ = stdin.write_all(&frame);
    });
    let mut so = child
        .stdout
        .take()
        .ok_or_else(|| unreachable("no stdout".into()))?;
    let mut se = child
        .stderr
        .take()
        .ok_or_else(|| unreachable("no stderr".into()))?;
    let outs = std::thread::spawn(move || {
        let mut out = Vec::new();
        let r = so.read_to_end(&mut out);
        r.map(|_| out)
    });
    let errs = std::thread::spawn(move || {
        let mut err = String::new();
        let _ = se.read_to_string(&mut err);
        err
    });
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) if start.elapsed() >= timeout => {
                // Our own child: kill it, reap it, stop the run.
                let _ = child.kill();
                let _ = child.wait();
                let _ = writer.join();
                let _ = outs.join();
                let _ = errs.join();
                return Err(Fail::new(
                    CALC_TIMEOUT,
                    Some(format!("no answer after {} s", timeout.as_secs())),
                ));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(5)),
            Err(e) => return Err(unreachable(format!("wait: {e}"))),
        }
    };
    let _ = writer.join();
    let err = errs.join().unwrap_or_default();
    let out = outs
        .join()
        .map_err(|_| unreachable("reader".into()))?
        .map_err(|e| unreachable(format!("read: {e}")))?;
    if out.is_empty() {
        return Err(unreachable(format!(
            "no answer frame (exit {:?}): {}",
            status.code(),
            err.trim()
        )));
    }
    Ok(out)
}

impl RealEngine {
    /// One job in a fresh calculator process.
    fn run_job(&self, job: &CalcJob) -> Result<CalcAnswer, Fail> {
        let mut frame = Vec::new();
        write_frame(&mut frame, job, MAX_JOB_BYTES)
            .map_err(|e| Fail::new(CALC_UNREACHABLE, Some(format!("calc job: {e}"))))?;
        let out = run_calc_process(&self.calc_bin, frame, self.job_timeout)?;
        let mut r: &[u8] = &out;
        read_frame::<CalcAnswer>(&mut r, MAX_ANSWER_BYTES)
            .map_err(|_| Fail::new(CALC_UNREACHABLE, Some("a bad answer frame".into())))
    }
}

impl MethodEngine for RealEngine {
    fn validate(&self, reply: &PlanReply, ctx: &Ctx) -> Result<Checked, Fail> {
        let d = ctx.draft;
        // R49-6: strict first; only an `identifier_output` refusal leads to
        // the masked validation of the same reply.
        let (v, masked) = match sql::validate(&reply.method, ctx.schema, ctx.public, &d.params) {
            Ok(v) => (v, false),
            Err(e) if self.mask_identifiers && e.class == ErrorClass::IdentifierOutput => {
                let o = ValidateOpts {
                    mask_identifiers: true,
                };
                let v = sql::validate_opts(&reply.method, ctx.schema, ctx.public, &d.params, o)
                    .map_err(Fail::method)?;
                (v, true)
            }
            Err(e) => return Err(Fail::method(e)),
        };
        for c in &reply.checks {
            sql::validate_check(c, ctx.schema, ctx.public, &d.params).map_err(Fail::method)?;
        }
        let cols = output_columns(ctx.snapshot_conn, &v)?;
        let mcols = template::masked_cols(&v).map_err(Fail::method)?;
        let t = template::parse_template_masked(
            &reply.template,
            &cols,
            &mcols,
            &d.params,
            self.caps.list_cap,
        )
        .map_err(Fail::method)?;
        template::check_params_covered(&v, &t, &d.params).map_err(Fail::method)?;
        bind::bind(&t, &v, &bind_ctx(ctx)).map_err(Fail::method)?;
        let p = preview::preview(&v, &d.params, ctx.schema, d.lang);
        Ok(Checked {
            validated: v,
            template: t,
            preview_fragments: p.fragments,
            masked,
        })
    }

    fn calculate(&self, c: &Checked, reply: &PlanReply, ctx: &Ctx) -> Result<ResultSet, Fail> {
        // The daemon strips the displays: the calculator needs no names.
        let params: Vec<Param> = ctx
            .draft
            .params
            .iter()
            .map(|p| Param {
                display: String::new(),
                ..p.clone()
            })
            .collect();
        let job = CalcJob {
            v: CALC_JOB_VERSION,
            snapshot: ctx.snapshot.to_path_buf(),
            snapshot_sha256: ctx.snapshot_sha256.to_string(),
            schema: ctx.schema.clone(),
            public: ctx.public.to_vec(),
            method: reply.method.clone(),
            checks: reply.checks.clone(),
            params,
            caps: self.caps.clone(),
            mask_identifiers: c.masked,
        };
        match self.run_job(&job) {
            Ok(CalcAnswer::Ok { result, .. }) => Ok(result),
            Ok(CalcAnswer::Err {
                class, empty_for, ..
            }) => {
                // `check_failed` naming an entity is the existence check's
                // `empty_for_key` (R45-6).
                let class = if class == ErrorClass::CheckFailed.as_str() && empty_for.is_some() {
                    "empty_for_key".to_string()
                } else {
                    class
                };
                Err(Fail {
                    class,
                    detail: None,
                })
            }
            Err(f) => Err(f),
        }
    }

    fn fill(&self, c: &Checked, r: &ResultSet, ctx: &Ctx) -> Result<Filled, Fail> {
        let params = template::answer_params(ctx.draft, ctx.schema);
        template::fill(&c.template, r, &params, ctx.draft.lang).map_err(Fail::method)
    }

    fn check(&self, c: &Checked, f: &Filled, ctx: &Ctx) -> Result<(), Fail> {
        let d = ctx.draft;
        let params = template::answer_params(d, ctx.schema);
        checker::check(
            &c.validated,
            &c.template,
            &params,
            f,
            &d.original,
            d.lang,
            &d.param_spans,
            &bind_ctx(ctx),
        )
        .map(|_| ())
        .map_err(|r| Fail::new(r.class.as_str(), Some(r.reason)))
    }
}

/// The calculator process could not be run or gave no answer frame.
pub const CALC_UNREACHABLE: &str = "calc_unreachable";
/// The calculator process did not answer within its timeout (killed).
pub const CALC_TIMEOUT: &str = "calc_timeout";

/// Classes that mean the bench cannot measure anything (the calculator is
/// not confined, not reachable, or reads another snapshot): the run stops.
pub fn fatal(class: &str) -> bool {
    class == calc_proto::CLASS_SANDBOX_UNAVAILABLE
        || class == calc_proto::CLASS_SNAPSHOT_MISMATCH
        || class == CALC_UNREACHABLE
        || class == CALC_TIMEOUT
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn scratch() -> PathBuf {
        let base = std::env::var_os("SAIIFE_TEST_TMP")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let d = base.join(format!("p49-calc-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn hung_calculator_is_killed_and_stops_the_run() {
        use std::os::unix::fs::PermissionsExt;
        let d = scratch();
        let bin = d.join("hang.sh");
        std::fs::write(&bin, "#!/bin/sh\nexec sleep 30\n").unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o700)).unwrap();
        let t = Instant::now();
        let e = run_calc_process(&bin, b"x".to_vec(), Duration::from_millis(300)).unwrap_err();
        assert_eq!(e.class, CALC_TIMEOUT);
        assert!(fatal(&e.class));
        assert!(t.elapsed() < Duration::from_secs(10), "{:?}", t.elapsed());
        let e = run_calc_process(&d.join("missing"), Vec::new(), JOB_TIMEOUT).unwrap_err();
        assert_eq!(e.class, CALC_UNREACHABLE);
        std::fs::remove_dir_all(&d).unwrap();
    }
}
