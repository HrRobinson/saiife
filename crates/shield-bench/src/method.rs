//! The real plan 45 path behind the [`MethodEngine`] seam: the validator,
//! the answer template, the preview, the sandboxed calculator process, the
//! filler and the strict checker, with plan 45's own types.
//!
//! [`RealEngine`], per question:
//! 1. `validate`: [`sql::validate`] (R45-1..R45-5, R45-13 `identifier_output`),
//!    [`template::parse_template`] over the method's output columns,
//!    [`template::check_params_covered`] and [`preview::preview`] (its
//!    fragment count is kept: a method part with no plain-words phrase);
//! 2. `calculate`: one `saiife __blind-calc` process per job (plan 45's
//!    `hard_heap_limit` is process-wide and only lowers, so the executor
//!    runs one job per process, `calc.rs`), one [`CalcJob`] frame in and one
//!    [`CalcAnswer`] frame out ([`calc_proto`]), with the job's caps; the
//!    calculator re-validates, confines itself (Landlock, seccomp, rlimits)
//!    and checks the snapshot's SHA-256;
//! 3. `fill`: [`template::fill`] with [`template::answer_params`] (an entity
//!    is named by the user's own words or its type's plain word);
//! 4. `check`: [`checker::check`].
//!
//! The output column names the template is parsed against come from
//! preparing the rendered SQL on the read-only snapshot (nothing runs).

use rusqlite::Connection;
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
use saiife_shield::sql::{self, ErrorClass, Validated};
use saiife_shield::template::{self, Filled, Template};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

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
}

/// The plan 45 seam, over plan 45's own types.
pub trait MethodEngine {
    fn validate(&self, reply: &PlanReply, ctx: &Ctx) -> Result<Checked, Fail>;
    fn calculate(&self, reply: &PlanReply, ctx: &Ctx) -> Result<ResultSet, Fail>;
    fn fill(&self, c: &Checked, r: &ResultSet, ctx: &Ctx) -> Result<Filled, Fail>;
    fn check(&self, c: &Checked, f: &Filled, ctx: &Ctx) -> Result<(), Fail>;
}

pub struct RealEngine {
    pub caps: Caps,
    /// The `saiife` binary (debug or release) whose `__blind-calc` runs the
    /// jobs.
    pub calc_bin: PathBuf,
    /// Task 8 (owner decision D1): hide identifier output behind a touch
    /// instead of refusing it. Off until then; the validator's R45-13
    /// refusal stands.
    pub mask_identifiers: bool,
}

/// The output column names of a validated method, in order.
fn output_columns(conn: &Connection, v: &Validated) -> Result<Vec<String>, Fail> {
    let st = conn
        .prepare(&v.sql)
        .map_err(|_| Fail::new(ErrorClass::RuntimeError.as_str(), None))?;
    Ok(st.column_names().map(String::from).collect())
}

impl RealEngine {
    /// One job in a fresh calculator process.
    fn run_job(&self, job: &CalcJob) -> Result<CalcAnswer, String> {
        let mut frame = Vec::new();
        write_frame(&mut frame, job, MAX_JOB_BYTES).map_err(|e| format!("calc job: {e}"))?;
        let mut child = Command::new(&self.calc_bin)
            .arg("__blind-calc")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("{}: {e}", self.calc_bin.display()))?;
        let mut stdin = child.stdin.take().ok_or("calc: no stdin")?;
        // The calculator may stop reading early; a broken pipe is its answer.
        let writer = std::thread::spawn(move || {
            use std::io::Write;
            let _ = stdin.write_all(&frame);
        });
        let mut out = Vec::new();
        let mut err = String::new();
        let mut so = child.stdout.take().ok_or("calc: no stdout")?;
        let mut se = child.stderr.take().ok_or("calc: no stderr")?;
        let errs = std::thread::spawn(move || {
            let _ = se.read_to_string(&mut err);
            err
        });
        let read = so.read_to_end(&mut out);
        let status = child.wait().map_err(|e| format!("calc: {e}"))?;
        let _ = writer.join();
        let err = errs.join().unwrap_or_default();
        read.map_err(|e| format!("calc: {e}"))?;
        let mut r: &[u8] = &out;
        read_frame::<CalcAnswer>(&mut r, MAX_ANSWER_BYTES).map_err(|_| {
            format!(
                "calc: no answer frame (exit {:?}): {}",
                status.code(),
                err.trim()
            )
        })
    }
}

impl MethodEngine for RealEngine {
    fn validate(&self, reply: &PlanReply, ctx: &Ctx) -> Result<Checked, Fail> {
        let d = ctx.draft;
        let v = sql::validate(&reply.method, ctx.schema, ctx.public, &d.params)
            .map_err(Fail::method)?;
        for c in &reply.checks {
            sql::validate_check(c, ctx.schema, ctx.public, &d.params).map_err(Fail::method)?;
        }
        let cols = output_columns(ctx.snapshot_conn, &v)?;
        let t = template::parse_template(&reply.template, &cols, &d.params, self.caps.list_cap)
            .map_err(Fail::method)?;
        template::check_params_covered(&v, &t, &d.params).map_err(Fail::method)?;
        let p = preview::preview(&v, &d.params, ctx.schema, d.lang);
        Ok(Checked {
            validated: v,
            template: t,
            preview_fragments: p.fragments,
        })
    }

    fn calculate(&self, reply: &PlanReply, ctx: &Ctx) -> Result<ResultSet, Fail> {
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
            Err(e) => Err(Fail::new(CALC_UNREACHABLE, Some(e))),
        }
    }

    fn fill(&self, c: &Checked, r: &ResultSet, ctx: &Ctx) -> Result<Filled, Fail> {
        let params = template::answer_params(ctx.draft, ctx.schema);
        template::fill(&c.template, r, &params, ctx.draft.lang).map_err(Fail::method)
    }

    fn check(&self, c: &Checked, f: &Filled, ctx: &Ctx) -> Result<(), Fail> {
        let d = ctx.draft;
        let params = template::answer_params(d, ctx.schema);
        checker::check(&c.validated, &c.template, &params, f, &d.original, d.lang)
            .map(|_| ())
            .map_err(|r| Fail::new(r.class.as_str(), Some(r.reason)))
    }
}

/// The calculator process could not be run or gave no answer frame.
pub const CALC_UNREACHABLE: &str = "calc_unreachable";

/// Classes that mean the bench cannot measure anything (the calculator is
/// not confined, not reachable, or reads another snapshot): the run stops.
pub fn fatal(class: &str) -> bool {
    class == calc_proto::CLASS_SANDBOX_UNAVAILABLE
        || class == calc_proto::CLASS_SNAPSHOT_MISMATCH
        || class == CALC_UNREACHABLE
}
