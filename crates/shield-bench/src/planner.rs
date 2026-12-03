//! The FAKE PLANNER: there is no network, so the cloud planner is a
//! hand-written mapping. Each question carries its category's method and
//! answer template with placeholders, and the planner fills them in from
//! what the cloud would see: the parameterized question's parameters as
//! the ENVELOPE lists them (names and type tags), never the values.
//!
//! A placeholder the envelope cannot fill (the question has no parameter of
//! that kind, because the parameterizer did not make one) makes the planner
//! answer `needs_judgment` with the missing kind: a real planner could not
//! write the method either, short of putting the value into the method as a
//! literal, which plan 45 R45-4 refuses for anything but public values.
//!
//! Placeholders: `{c1}`/`{c2}` customer entities, `{pr1}` a product,
//! `{rN.from}`/`{rN.to}` date ranges, `{dN}` dates, `{numN}`
//! amount/integer/percent, `{nN}` integers, `{phN}` quoted phrases (plan 49
//! R49-2), `{t:col}` / `{t:col|'lit'}` the
//! text parameter of a column (or the literal, which the planner may read in
//! the cloud schema's public values). In templates `param(KEY)` names the
//! parameter and `{nN}` inside a slot is its name.
//!
//! Every method is written in plan 45's R45-1 grammar (`sql.rs`). A question
//! the grammar cannot express has a method `!grammar: <construct>`
//! ([`grammar`]): the planner answers `needs_judgment` with that why, so the
//! report shows the grammar's own cost as its own reason (`planner:
//! grammar: NOT EXISTS`), apart from the validator's refusals of methods a
//! planner can write.

use saiife_shield::envelope::Envelope;
use saiife_shield::plan::{parse_reply, PlanReply};

/// What the planner returns: plan 45's `PlanReply`, and the bench's reason
/// when it says `needs_judgment` (the real reply carries no reason).
#[derive(Debug, Clone)]
pub struct Reply {
    pub reply: PlanReply,
    pub why: Option<String>,
}

/// The method of a question the R45-1 grammar cannot express.
pub fn grammar(construct: &str) -> String {
    format!("!grammar: {construct}")
}

fn judgment(why: String) -> Reply {
    Reply {
        reply: PlanReply {
            method: String::new(),
            template: String::new(),
            checks: Vec::new(),
            intent: String::new(),
            needs_judgment: true,
            context: Vec::new(),
        },
        why: Some(why),
    }
}

/// The seam for the real planner (plan 47's model client). TODO(plan 47):
/// the bench keeps this fake; a live run would plug the model client here.
pub trait Planner {
    fn plan(&self, envelope: &Envelope, method: &str, template: &str) -> Reply;
}

pub struct FakePlanner {
    /// A careful planner refuses a parameterized question whose parameters
    /// do not carry its meaning (see [`trap`]); a naive one fills the
    /// placeholders anyway. The bench default is careful.
    pub careful: bool,
}

/// Period words a date-range parameter must have absorbed.
const PERIOD_WORDS: &[&str] = &[
    "quarter",
    "quarters",
    "kvartal",
    "half",
    "halvår",
    "halvåret",
    "month",
    "måned",
    "week",
    "uge",
    "q1",
    "q2",
    "q3",
    "q4",
];

/// A generic check a careful planner makes on what it sees: two number
/// parameters side by side (one value split in two, `:p1 :p2`), or a
/// period word left in the text next to a method that needs a date range
/// (`the :p1 quarter of :p2`: the range parameter is the whole year).
pub fn trap(e: &Envelope, method: &str) -> Option<&'static str> {
    let text = e.question.to_lowercase();
    let numeric = |name: &str| {
        e.params
            .iter()
            .any(|p| p.name == name && matches!(p.ty.as_str(), "amount" | "integer" | "percent"))
    };
    let toks: Vec<&str> = text
        .split(|c: char| c.is_whitespace() || matches!(c, '?' | '.' | ',' | '!'))
        .filter(|t| !t.is_empty())
        .collect();
    for w in toks.windows(2) {
        if let (Some(a), Some(b)) = (w[0].strip_prefix(':'), w[1].strip_prefix(':')) {
            if numeric(a) && numeric(b) {
                return Some("two number parameters side by side");
            }
        }
    }
    if method.contains("{r") && toks.iter().any(|t| PERIOD_WORDS.contains(t)) {
        return Some("a period word the date parameter does not cover");
    }
    None
}

/// The params of the envelope by kind, in order.
struct Kinds<'a> {
    e: &'a Envelope,
}

impl Kinds<'_> {
    fn nth(&self, pred: impl Fn(&str) -> bool, n: usize) -> Option<String> {
        self.e
            .params
            .iter()
            .filter(|p| pred(&p.ty))
            .nth(n)
            .map(|p| p.name.clone())
    }

    /// The parameter name for a placeholder key (no braces, no suffix).
    fn resolve(&self, key: &str) -> Option<String> {
        let (kind, idx) = split_key(key)?;
        match kind {
            "c" => self.nth(|t| t == "entity:customers", idx),
            "pr" => self.nth(|t| t == "entity:products", idx),
            "r" => self.nth(|t| t == "date_range", idx),
            "d" => self.nth(|t| t == "date", idx),
            "num" => self.nth(|t| matches!(t, "amount" | "integer" | "percent"), idx),
            "n" => self.nth(|t| t == "integer", idx),
            "ph" => self.nth(|t| t == "phrase", idx),
            _ => None,
        }
    }

    /// `'lit'` is in the cloud schema's public values or in the question.
    fn visible(&self, quoted: &str) -> bool {
        let lit = quoted.trim_matches('\'').replace("''", "'");
        let schema = serde_json::to_string(&self.e.schema).unwrap_or_default();
        let as_json = serde_json::to_string(&lit).unwrap_or_default();
        schema.contains(&as_json) || self.e.question.to_lowercase().contains(&lit.to_lowercase())
    }

    fn text(&self, col: &str) -> Option<String> {
        let suffix = format!(".{col}");
        self.nth(|t| t.starts_with("text:") && t.ends_with(&suffix), 0)
    }
}

/// `c1` -> ("c", 0); `num2` -> ("num", 1).
fn split_key(key: &str) -> Option<(&str, usize)> {
    let at = key.find(|c: char| c.is_ascii_digit())?;
    let (k, n) = key.split_at(at);
    let n: usize = n.parse().ok()?;
    Some((k, n.checked_sub(1)?))
}

/// Fills `{...}` placeholders of a method. Unknown braces are an error.
fn fill_method(m: &str, k: &Kinds) -> Result<String, String> {
    let mut out = String::with_capacity(m.len());
    let mut rest = m;
    while let Some(a) = rest.find('{') {
        out.push_str(&rest[..a]);
        let Some(b) = rest[a..].find('}') else {
            return Err("an unclosed placeholder".into());
        };
        let inner = &rest[a + 1..a + b];
        rest = &rest[a + b + 1..];
        if let Some(t) = inner.strip_prefix("t:") {
            let (col, fallback) = match t.split_once('|') {
                Some((c, f)) => (c, Some(f)),
                None => (t, None),
            };
            match (k.text(col), fallback) {
                (Some(p), _) => {
                    out.push(':');
                    out.push_str(&p);
                }
                // The planner may write a literal only when it can see it:
                // a public value in the cloud schema, or text left in the
                // parameterized question.
                (None, Some(f)) if k.visible(f) => out.push_str(f),
                (None, Some(_)) => return Err(format!("no text:{col} parameter")),
                (None, None) => return Err(format!("no text:{col} parameter")),
            }
            continue;
        }
        let (key, suffix) = match inner.split_once('.') {
            Some((k, s)) => (k, Some(s)),
            None => (inner, None),
        };
        let Some(p) = k.resolve(key) else {
            return Err(format!("no {} parameter", kind_word(key)));
        };
        out.push(':');
        out.push_str(&p);
        if let Some(s) = suffix {
            out.push('_');
            out.push_str(s);
        }
    }
    out.push_str(rest);
    Ok(out)
}

fn kind_word(key: &str) -> &'static str {
    match split_key(key).map(|x| x.0) {
        Some("c") => "customer",
        Some("pr") => "product",
        Some("r") => "date range",
        Some("d") => "date",
        Some("num") => "number",
        Some("n") => "integer",
        Some("ph") => "phrase",
        _ => "known",
    }
}

/// Fills a template: `param(KEY)` and nested `{KEY}` become parameter
/// names. An unresolved key is left as written (the template parser then
/// refuses it as `template_slot`, as plan 45 would).
fn fill_template(t: &str, k: &Kinds) -> String {
    let mut out = String::with_capacity(t.len());
    let mut rest = t;
    while let Some(a) = rest.find("param(") {
        out.push_str(&rest[..a + 6]);
        rest = &rest[a + 6..];
        let Some(b) = rest.find(')') else { break };
        let key = &rest[..b];
        let name = if let Some(col) = key.strip_prefix("t:") {
            k.text(col)
        } else {
            k.resolve(key)
        };
        out.push_str(&name.unwrap_or_else(|| key.to_string()));
        rest = &rest[b..];
    }
    out.push_str(rest);
    // A nested `{n1}` (round digits): the planner only knows the name.
    let mut s = out;
    for key in ["n1", "n2", "num1"] {
        let pat = format!("{{{key}}}");
        if s.contains(&pat) {
            let name = k.resolve(key).unwrap_or_else(|| key.to_string());
            s = s.replace(&pat, &name);
        }
    }
    s
}

impl Planner for FakePlanner {
    fn plan(&self, envelope: &Envelope, method: &str, template: &str) -> Reply {
        let k = Kinds { e: envelope };
        if let Some(why) = method.strip_prefix('!') {
            return judgment(why.to_string());
        }
        if self.careful {
            if let Some(why) = trap(envelope, method) {
                return judgment(why.to_string());
            }
        }
        match fill_method(method, &k) {
            Ok(m) => {
                let reply = PlanReply {
                    method: m,
                    template: fill_template(template, &k),
                    checks: Vec::new(),
                    intent: "Computes the asked figure from the schema.".into(),
                    needs_judgment: false,
                    context: Vec::new(),
                };
                // The reply as the planner would send it: the size caps.
                let text = serde_json::to_string(&reply).unwrap_or_default();
                match parse_reply(&text) {
                    Ok(reply) => Reply { reply, why: None },
                    Err(c) => judgment(format!("reply refused ({})", c.as_str())),
                }
            }
            Err(why) => judgment(why),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_split() {
        assert_eq!(split_key("c1"), Some(("c", 0)));
        assert_eq!(split_key("num2"), Some(("num", 1)));
        assert_eq!(split_key("ph1"), Some(("ph", 0)));
        assert_eq!(split_key("c0"), None);
        assert_eq!(split_key("x"), None);
    }
}
