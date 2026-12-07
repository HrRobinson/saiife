//! The bench's name detector (`--ner oracle|model:<dir>`).
//!
//! - `oracle` (the default, and CI's): a perfect detector that marks exactly
//!   the person names the question set lists, as written. Real numbers are
//!   worse or equal on names, never better.
//! - `model:<dir>` (feature `ner-model`, off by default, never in CI): the
//!   plan 46 ONNX detector (`saiife_shield_ner::NerModel`), loaded in process
//!   from `<dir>/model.onnx`, `<dir>/vocab.txt` and `<dir>/labels.json`, to
//!   measure its misses and false marks. The bench never downloads a model.

use crate::questions::Question;
use saiife_shield::ner::{DetectError, ListDetector, NameDetector, NameSpan, SpanLabel};

/// Where the bench's name detector comes from (parsed from `--ner`).
pub enum NerSource {
    Oracle,
    #[cfg(feature = "ner-model")]
    Model(std::sync::Arc<saiife_shield_ner::NerModel>),
}

impl NerSource {
    /// `oracle` or `model:<dir>`.
    pub fn parse(arg: &str) -> Result<NerSource, String> {
        if arg == "oracle" {
            return Ok(NerSource::Oracle);
        }
        let Some(dir) = arg.strip_prefix("model:") else {
            return Err("--ner takes oracle or model:<dir>".into());
        };
        load_model(std::path::Path::new(dir))
    }

    pub fn name(&self) -> &'static str {
        match self {
            NerSource::Oracle => "oracle",
            #[cfg(feature = "ner-model")]
            NerSource::Model(_) => "model",
        }
    }

    /// The detector for one question.
    pub fn for_question(&self, q: &Question) -> Detector {
        match self {
            NerSource::Oracle => {
                let marked: Vec<(&str, SpanLabel)> = q
                    .names
                    .iter()
                    .map(|n| (n.written.as_str(), SpanLabel::Person))
                    .collect();
                Detector::Oracle(ListDetector::new(&marked))
            }
            #[cfg(feature = "ner-model")]
            NerSource::Model(m) => Detector::Model(std::sync::Arc::clone(m)),
        }
    }
}

#[cfg(feature = "ner-model")]
fn load_model(dir: &std::path::Path) -> Result<NerSource, String> {
    let read = |f: &str| std::fs::read(dir.join(f)).map_err(|e| format!("--ner: {f}: {e}"));
    let m = saiife_shield_ner::NerModel::load(
        &read("model.onnx")?,
        &read("vocab.txt")?,
        &read("labels.json")?,
    )
    .map_err(|e| format!("--ner: {e}"))?;
    Ok(NerSource::Model(std::sync::Arc::new(m)))
}

#[cfg(not(feature = "ner-model"))]
fn load_model(dir: &std::path::Path) -> Result<NerSource, String> {
    let _ = dir;
    Err("--ner model:<dir> needs a build with --features ner-model".into())
}

/// One question's name detector.
pub enum Detector {
    Oracle(ListDetector),
    #[cfg(feature = "ner-model")]
    Model(std::sync::Arc<saiife_shield_ner::NerModel>),
}

impl NameDetector for Detector {
    fn detect(&self, text: &str) -> Result<Vec<NameSpan>, DetectError> {
        match self {
            Detector::Oracle(d) => d.detect(text),
            #[cfg(feature = "ner-model")]
            Detector::Model(m) => {
                let spans = m.detect(text).map_err(|_| DetectError::Failed)?;
                // A span the model reports out of bounds or off a char
                // boundary fails the question, never silently drops a name.
                spans
                    .iter()
                    .map(|w| w.to_span(text).ok_or(DetectError::Failed))
                    .collect()
            }
        }
    }
}
