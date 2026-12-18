//! Turn candidates into verified rule proposals (plan 33 task 2).
//!
//! A candidate target becomes a [`Proposal`] (D2) with block and allow
//! examples (D3). Each proposal is compiled alone as a user pack and judged
//! by the real engine: it must block its `block` examples and let its
//! `allow` examples through, or it is listed as unverified and never offered.

use std::time::Duration;

use saiifeguard::canon::{PathStyle, PathVars};
use saiifeguard::engine::Engine;
use saiifeguard::pathrule::{glob_root_style, Access, RuleAccess};
use saiifeguard::profile::Profile;
use saiifeguard::userpack::{broad_findings, load_user_packs, UserSrc};
use saiifeguard::winpath;
use saiifeguard::wrappers::is_transparent;
use saiifeguard::{AllowTrace, Decision};

use super::{Candidate, CmdRule, Origin, Proposal, ProposalKind, SourceLine, Target, Unverified};

/// The longest quoted line text in a reason.
const REASON_MAX: usize = 160;

/// Programs and paths people often want to stop on the host only.
const HOST_HINT_COMMANDS: &[&str] = &[
    "docker",
    "systemctl",
    "sudo",
    "su",
    "pkill",
    "kill",
    "killall",
    "loginctl",
];

/// `<file>:<line> "<text>"`: the source line quoted as the rule's reason.
pub fn reason(file_name: &str, line: u32, text: &str) -> String {
    let text = super::extract::clean(text);
    let t = text.trim();
    let t = ["- ", "* ", "+ "]
        .iter()
        .find_map(|m| t.strip_prefix(m))
        .map(str::trim_start)
        .unwrap_or(t);
    let digits = t.chars().take_while(char::is_ascii_digit).count();
    let t = match t[digits..].strip_prefix(". ") {
        Some(rest) if digits > 0 => rest.trim_start(),
        _ => t,
    };
    let t = t.replace("**", "");
    let t = t.trim();
    let quoted = if t.chars().count() > REASON_MAX {
        let cut: String = t.chars().take(REASON_MAX).collect();
        format!("{cut}…")
    } else {
        t.to_string()
    };
    format!("{file_name}:{line} \"{quoted}\"")
}

/// `w` as a literal in a regex.
pub(crate) fn escape(w: &str) -> String {
    let mut out = String::with_capacity(w.len());
    for c in w.chars() {
        if r"\.+*?()|[]{}^$#&-~".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// `c:`, a drive with no path.
fn is_drive(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

fn has_wildcard(glob: &str) -> bool {
    glob.contains(['*', '?', '[', '{'])
}

fn command_proposal(
    c: &Candidate,
    words: &[String],
    reason: String,
    origin: Origin,
) -> Option<Proposal> {
    let first = words.first()?;
    let joined = words.join(" ");
    let body = words
        .iter()
        .map(|w| escape(w))
        .collect::<Vec<_>>()
        .join(r"\s+");
    let wrapper = is_transparent(first);
    let (rules, carve, mut block, mut allow) = if wrapper && words.len() == 1 {
        let rules = vec![
            CmdRule {
                pattern: format!(r"(?:^|\s){body}(?:\s|$)"),
                whole_segment: false,
                peeled_wrappers: true,
            },
            CmdRule {
                pattern: format!(r"^{body}(?:\s|$)"),
                whole_segment: false,
                peeled_wrappers: false,
            },
        ];
        let block = vec![format!("{joined} ls"), format!("timeout 5 {joined} ls")];
        (rules, false, block, vec![format!("echo {joined}")])
    } else {
        let rules = vec![CmdRule {
            pattern: format!(r"^{body}(?:\s|$)"),
            whole_segment: wrapper,
            peeled_wrappers: false,
        }];
        let carve = words.len() == 1 && !wrapper;
        (
            rules,
            carve,
            vec![joined.clone()],
            vec![format!("echo {joined}")],
        )
    };
    if carve {
        // `-h` is an action for some programs (`shutdown -h`): never carved out.
        allow.push(format!("{first} --help"));
        allow.push(format!("{first} --version"));
        block.push(format!("{first} -h"));
    }
    Some(Proposal {
        src: c.src.clone(),
        kind: ProposalKind::Command {
            words: words.to_vec(),
            rules,
            help_carve_out: carve,
        },
        reason,
        block,
        allow,
        broad: None,
        host_hint: HOST_HINT_COMMANDS.contains(&first.as_str()),
        origin,
    })
}

fn path_proposal(
    c: &Candidate,
    glob: &str,
    access: RuleAccess,
    reason: String,
    origin: Origin,
) -> Proposal {
    let (globs, block, parent): (Vec<String>, String, Option<String>) = if has_wildcard(glob) {
        let block = glob
            .replace("**", "saiife-example")
            .replace('*', "saiife-example")
            .replace('?', "x");
        // The near miss is a sibling of the directory holding the first
        // wildcard: outside the glob (`/etc/**` -> `/saiife-example-other`).
        let first = glob.find(['*', '?', '[', '{']).unwrap_or(glob.len());
        let parent = glob[..first]
            .rfind('/')
            .map(|i| &glob[..i])
            .and_then(|dir| dir.rfind('/').map(|j| dir[..j].to_string()));
        (vec![glob.to_string()], block, parent)
    } else {
        let base = glob.trim_end_matches('/');
        // Plan 32 refuses the glob "/" (empty component), so the root gets
        // only "/**": every path below it (deviation from P2, reported). A
        // drive's root (`c:/`) likewise gets only `c:/**`.
        let globs = if base.is_empty() || is_drive(base) {
            vec![format!("{base}/**")]
        } else {
            vec![base.to_string(), format!("{base}/**")]
        };
        // No textual parent ("/", "~", "$VAR"): no near miss to offer (P2).
        let parent = base.rfind('/').map(|i| base[..i].to_string());
        (globs, format!("{base}/saiife-example"), parent)
    };
    let allow = parent
        .map(|p| format!("{p}/saiife-example-other"))
        .into_iter()
        .collect();
    let folded = winpath::fold(glob);
    let host_hint = glob == "/etc"
        || glob.starts_with("/etc/")
        || folded
            .strip_prefix("c:/windows")
            .is_some_and(|r| r.is_empty() || r.starts_with('/'));
    Proposal {
        src: c.src.clone(),
        kind: ProposalKind::Path { globs, access },
        reason,
        block: vec![block],
        allow,
        broad: None,
        host_hint,
        origin,
    }
}

pub fn propose(c: &Candidate, file_name: &str, origin: Origin) -> Vec<Proposal> {
    let why = reason(file_name, c.src.line, &c.src.text);
    c.targets
        .iter()
        .filter_map(|t| match t {
            Target::Command(words) => command_proposal(c, words, why.clone(), origin),
            Target::Path { glob, access } => {
                Some(path_proposal(c, glob, *access, why.clone(), origin))
            }
            Target::Rejected(_) => None,
        })
        .collect()
}

/// A TOML basic string.
fn toml_str(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub(crate) fn access_word(a: RuleAccess) -> &'static str {
    match a {
        RuleAccess::Read => "read",
        RuleAccess::Write => "write",
        RuleAccess::Any => "any",
        RuleAccess::Replace => "replace",
        RuleAccess::Content => "content",
    }
}

/// The id of the `k`th rule (from 1) of source line `line` (D2).
pub(crate) fn rule_id(line: u32, k: usize) -> String {
    format!("l{line}-{k}")
}

/// One rule table a proposal becomes in a pack. The one-rule pack that
/// verifies a proposal and the pack `store` writes both come from this.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PackRule<'a> {
    /// A `[[deny]]`; it takes the next `l<line>-<k>` id.
    Deny(&'a CmdRule),
    /// The `--help` carve-out `[[allow]]` (`whole_segment = true`, no id):
    /// only `--help` and `--version`, never `-h`. The engine lets an allow
    /// lift only its own pack's denies, never a built-in's or another pack's.
    HelpAllow { pattern: String, reason: String },
    /// A `[[deny_path]]` (no id).
    DenyPath { glob: &'a str, access: RuleAccess },
}

/// The trigger word of a command proposal.
pub(crate) fn trigger(p: &Proposal) -> Option<&str> {
    match &p.kind {
        ProposalKind::Command { words, .. } => words.first().map(String::as_str),
        ProposalKind::Path { .. } => None,
    }
}

/// The rule tables of `p`, in pack order.
pub(crate) fn pack_rules(p: &Proposal) -> Vec<PackRule<'_>> {
    match &p.kind {
        ProposalKind::Command {
            words,
            rules,
            help_carve_out,
        } => {
            let first = words.first().map(String::as_str).unwrap_or("");
            let mut out: Vec<PackRule> = rules.iter().map(PackRule::Deny).collect();
            if *help_carve_out {
                out.push(PackRule::HelpAllow {
                    pattern: format!(r"^{}\s+(?:--help|--version)$", escape(first)),
                    reason: format!("{first} --help changes nothing"),
                });
            }
            out
        }
        ProposalKind::Path { globs, access } => globs
            .iter()
            .map(|g| PackRule::DenyPath {
                glob: g,
                access: *access,
            })
            .collect(),
    }
}

/// The proposal alone as a user pack. It is used only to verify; `store`
/// renders the real pack from the same [`pack_rules`].
pub fn one_rule_pack(p: &Proposal, id_line: u32) -> String {
    let mut out = String::from("[pack]\nid = \"user.proposal\"\nname = \"proposal\"\n");
    if let Some(first) = trigger(p) {
        out.push_str(&format!("triggers = [{}]\n", toml_str(first)));
    }
    let mut k = 0;
    for r in pack_rules(p) {
        match r {
            PackRule::Deny(r) => {
                k += 1;
                out.push_str(&format!(
                    "\n[[deny]]\nid = \"{}\"\npattern = {}\nreason = {}\n",
                    rule_id(id_line, k),
                    toml_str(&r.pattern),
                    toml_str(&p.reason)
                ));
                if r.whole_segment {
                    out.push_str("whole_segment = true\n");
                }
                if r.peeled_wrappers {
                    out.push_str("peeled_wrappers = true\n");
                }
            }
            PackRule::HelpAllow { pattern, reason } => {
                out.push_str(&format!(
                    "\n[[allow]]\npattern = {}\nreason = {}\nwhole_segment = true\n",
                    toml_str(&pattern),
                    toml_str(&reason)
                ));
            }
            PackRule::DenyPath { glob, access } => {
                out.push_str(&format!(
                    "\n[[deny_path]]\nglob = {}\naccess = \"{}\"\nreason = {}\n",
                    toml_str(glob),
                    access_word(access),
                    toml_str(&p.reason)
                ));
            }
        }
    }
    out
}

/// Replace `~` and `$NAME` at the start of an example path by a value of
/// `vars`; the name of an unknown variable is the error.
fn bind(path: &str, vars: &PathVars) -> Result<String, String> {
    let (name, rest) = if let Some(rest) = path.strip_prefix('~') {
        ("HOME", rest)
    } else if let Some(r) = path.strip_prefix('$') {
        let n = r
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .count();
        (&r[..n], &r[n..])
    } else {
        return Ok(path.to_string());
    };
    match vars.values(name).first() {
        Some(v) => Ok(format!("{}{rest}", v.to_string_lossy())),
        None => Err(format!(
            "unknown variable ${name}: no value on this machine"
        )),
    }
}

fn path_access(a: RuleAccess) -> Access {
    if a == RuleAccess::Read {
        Access::Read
    } else {
        Access::Write
    }
}

/// Time the offline verification engine may spend judging one example.
///
/// The guard's runtime budget is tight because it sits in front of every
/// tool call, and it fails open when exceeded. Verification runs once,
/// offline, often under load (tests run in parallel), so it gets far more
/// room; a timeout is still never read as a verdict (see [`verdict`]).
const VERIFY_BUDGET: Duration = Duration::from_secs(5);

/// Whether `decision` blocks `example`. A guard that ran out of time, or
/// found nothing it could judge, judged nothing: that is an error, never a
/// block or an allow, so it can neither fail a block example nor pass an
/// allow example.
fn verdict(example: &str, decision: Decision) -> Result<bool, String> {
    match decision {
        Decision::Deny { .. } => Ok(true),
        Decision::Allow {
            trace: AllowTrace::FailedOpenTimeout,
        } => Err(format!("could not judge `{example}` in time")),
        // Nothing judged (a path that cannot be resolved): no verdict.
        Decision::Allow {
            trace: AllowTrace::Unjudgeable { .. },
        } => Err(format!("could not judge `{example}`")),
        Decision::Allow { .. } => Ok(false),
    }
}

/// Compile the proposal alone and judge every example. On success `p.broad`
/// is set from plan 32's everyday probes.
///
/// Everything follows `vars`' style (the host's): the pack is loaded for it,
/// a glob rooted for the other OS is refused (it could never block here), and
/// path examples are spelled as this host spells them (`\` on Windows) and
/// judged by the guard as it judges this host's paths (on Windows: either
/// separator, names case-folded). So a rule is verified where it will run.
pub fn verify(p: &mut Proposal, vars: &PathVars) -> Result<(), String> {
    let style = vars.style();
    if let ProposalKind::Path { globs, .. } = &p.kind {
        for g in globs {
            if let Some(root) = glob_root_style(g).filter(|r| *r != style) {
                return Err(match root {
                    PathStyle::Posix => format!(
                        "`{g}` is a POSIX path: on Windows no path starts with `/`, so it never blocks"
                    ),
                    PathStyle::Windows => {
                        format!("`{g}` is a Windows path: it never blocks on this host")
                    }
                });
            }
            bind(g, vars)?;
        }
        if style == PathStyle::Windows {
            for e in p.block.iter_mut().chain(p.allow.iter_mut()) {
                *e = e.replace('/', "\\");
            }
        }
    }
    let text = one_rule_pack(p, p.src.line);
    let packs = load_user_packs(
        &[UserSrc {
            source: "proposal",
            text: &text,
        }],
        style,
        Profile::Host,
    )
    .map_err(|e| e.for_person_message().to_string())?;
    let engine = Engine::new(packs.clone())
        .with_paths(vars.clone())
        .with_budget(VERIFY_BUDGET);
    let judge = |example: &str| -> Result<bool, String> {
        let decision = match &p.kind {
            ProposalKind::Command { .. } => engine.evaluate(example),
            ProposalKind::Path { access, .. } => {
                let path = bind(example, vars)?;
                engine.evaluate_path(path_access(*access), &path)
            }
        };
        verdict(example, decision)
    };
    for b in &p.block {
        if !judge(b)? {
            return Err(format!("the rule does not block `{b}`"));
        }
    }
    for a in &p.allow {
        if judge(a)? {
            return Err(format!("the rule blocks `{a}`, which it should allow"));
        }
    }
    p.broad = packs.first().and_then(|pack| {
        broad_findings(pack)
            .first()
            .map(|b| format!("blocks everyday `{}`", b.example))
    });
    Ok(())
}

pub fn proposals_for(
    cands: &[Candidate],
    file_name: &str,
    vars: &PathVars,
) -> (Vec<Proposal>, Vec<Unverified>, Vec<SourceLine>) {
    let mut ok = Vec::new();
    let mut bad = Vec::new();
    let mut judgement = Vec::new();
    for c in cands {
        // A control, bidi or format character anywhere in the line: the
        // whole line is listed, never proposed nor sent to the LLM pass.
        if super::extract::has_unsafe_char(&c.src.text) {
            bad.push(Unverified {
                src: c.src.clone(),
                why: format!("the line {}", super::extract::UNSAFE_WHY),
            });
            continue;
        }
        if c.targets.is_empty() {
            judgement.push(c.src.clone());
            continue;
        }
        for t in &c.targets {
            if let Target::Rejected(text) = t {
                bad.push(Unverified {
                    src: c.src.clone(),
                    why: format!("`{text}` {}", crate::rules_cmd::extract::UNSAFE_WHY),
                });
            }
        }
        for mut p in propose(c, file_name, Origin::Rules) {
            match verify(&mut p, vars) {
                Ok(()) => ok.push(p),
                Err(why) => bad.push(Unverified {
                    src: c.src.clone(),
                    why,
                }),
            }
        }
    }
    (ok, bad, judgement)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules_cmd::extract::line_sha256;
    use crate::rules_cmd::test_host::{posix_vars, styles, vars, win_vars, windows};

    fn cand(targets: Vec<Target>) -> Candidate {
        let text = "- Never do the thing.".to_string();
        Candidate {
            src: SourceLine {
                line: 7,
                line_sha256: line_sha256(&text),
                text,
            },
            targets,
        }
    }

    fn cmd(words: &[&str]) -> Target {
        Target::Command(words.iter().map(|w| (*w).to_string()).collect())
    }

    fn path(glob: &str, access: RuleAccess) -> Target {
        Target::Path {
            glob: glob.to_string(),
            access,
        }
    }

    fn one(t: Target) -> Proposal {
        let mut v = propose(&cand(vec![t]), "CLAUDE.md", Origin::Rules);
        assert_eq!(v.len(), 1);
        v.remove(0)
    }

    fn strs(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn command_rule_shape() {
        let mut p = one(cmd(&["docker", "compose", "down"]));
        let ProposalKind::Command {
            words,
            rules,
            help_carve_out,
        } = &p.kind
        else {
            panic!("not a command")
        };
        assert_eq!(words, &strs(&["docker", "compose", "down"]));
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].pattern, r"^docker\s+compose\s+down(?:\s|$)");
        assert!(!help_carve_out);
        assert_eq!(p.block, strs(&["docker compose down"]));
        assert_eq!(p.allow, strs(&["echo docker compose down"]));
        assert!(p.broad.is_none() && p.host_hint);
        assert_eq!(verify(&mut p, &vars()), Ok(()));
    }

    #[test]
    fn one_word_gets_help_carve_out() {
        let mut p = one(cmd(&["pkill"]));
        let ProposalKind::Command { help_carve_out, .. } = &p.kind else {
            panic!()
        };
        assert!(help_carve_out);
        assert_eq!(p.block, strs(&["pkill", "pkill -h"]));
        assert_eq!(
            p.allow,
            strs(&["echo pkill", "pkill --help", "pkill --version"])
        );
        let PackRule::HelpAllow { pattern, .. } = pack_rules(&p).pop().unwrap() else {
            panic!("no carve-out")
        };
        assert_eq!(pattern, r"^pkill\s+(?:--help|--version)$");
        assert_eq!(verify(&mut p, &vars()), Ok(()));
        assert!(p.broad.is_none());
    }

    #[test]
    fn wrapper_gets_two_rules() {
        let mut p = one(cmd(&["sudo"]));
        let ProposalKind::Command {
            rules,
            help_carve_out,
            ..
        } = &p.kind
        else {
            panic!()
        };
        assert!(!help_carve_out);
        assert_eq!(
            rules,
            &vec![
                CmdRule {
                    pattern: r"(?:^|\s)sudo(?:\s|$)".to_string(),
                    whole_segment: false,
                    peeled_wrappers: true
                },
                CmdRule {
                    pattern: r"^sudo(?:\s|$)".to_string(),
                    whole_segment: false,
                    peeled_wrappers: false
                },
            ]
        );
        assert!(p.block.contains(&"sudo ls".to_string()));
        assert!(p.block.contains(&"timeout 5 sudo ls".to_string()));
        assert!(p.allow.contains(&"echo sudo".to_string()));
        assert_eq!(verify(&mut p, &vars()), Ok(()));
    }

    #[test]
    fn wrapper_with_arguments_is_one_whole_segment_rule() {
        let mut p = one(cmd(&["sudo", "rm"]));
        let ProposalKind::Command { rules, .. } = &p.kind else {
            panic!()
        };
        assert_eq!(rules.len(), 1);
        assert!(rules[0].whole_segment);
        assert_eq!(verify(&mut p, &vars()), Ok(()));
    }

    #[test]
    fn path_rule_shape() {
        for v in styles() {
            // A system dir of the host, its examples spelled as it spells them.
            let (dir, globs, block, allow) = if windows(&v) {
                (
                    "c:/Windows",
                    ["c:/Windows", "c:/Windows/**"],
                    r"c:\Windows\saiife-example",
                    r"c:\saiife-example-other",
                )
            } else {
                (
                    "/etc",
                    ["/etc", "/etc/**"],
                    "/etc/saiife-example",
                    "/saiife-example-other",
                )
            };
            let mut p = one(path(dir, RuleAccess::Write));
            assert_eq!(verify(&mut p, &v), Ok(()), "{dir}");
            let ProposalKind::Path { globs: g, access } = &p.kind else {
                panic!()
            };
            assert_eq!(g, &strs(&globs));
            assert_eq!(*access, RuleAccess::Write);
            assert_eq!(p.block, strs(&[block]));
            assert_eq!(p.allow, strs(&[allow]));
            assert!(p.host_hint, "{dir}");

            let mut h = one(path("$PROJECT/.git/hooks", RuleAccess::Write));
            assert_eq!(verify(&mut h, &v), Ok(()));
            let mut r = one(path("~/.ssh", RuleAccess::Read));
            assert_eq!(verify(&mut r, &v), Ok(()));
            if windows(&v) {
                assert_eq!(r.block, strs(&[r"~\.ssh\saiife-example"]));
            }
        }
    }

    /// A rule rooted for the other OS never blocks a path of this one (W6):
    /// it is unverified, and says why.
    #[test]
    fn a_rule_for_the_other_os_is_unverified() {
        let mut p = one(path("/etc", RuleAccess::Write));
        let e = verify(&mut p, &win_vars()).unwrap_err();
        assert!(e.contains("POSIX path") && e.contains("Windows"), "{e}");
        if cfg!(unix) {
            let mut p = one(path("c:/Windows", RuleAccess::Write));
            let e = verify(&mut p, &posix_vars()).unwrap_err();
            assert!(e.contains("Windows path"), "{e}");
        }
    }

    /// Windows compares names case-folded: a near miss that differs only in
    /// case is blocked there, and the check says so.
    #[test]
    fn windows_near_misses_are_judged_case_folded() {
        let mut p = one(path("c:/Windows", RuleAccess::Write));
        p.allow.push(r"C:\WINDOWS\SAIIFE-EXAMPLE".to_string());
        let e = verify(&mut p, &win_vars()).unwrap_err();
        assert!(e.contains("which it should allow"), "{e}");
        let mut q = one(path("~/.ssh", RuleAccess::Read));
        q.block.push(r"C:\SAIIFE-TEST\HOME\.SSH\ID_RSA".to_string());
        assert_eq!(verify(&mut q, &win_vars()), Ok(()));
    }

    #[test]
    fn unknown_variable_is_unverified() {
        let (ok, bad, judge) = proposals_for(
            &[cand(vec![path("$NOPE/x", RuleAccess::Any)])],
            "CLAUDE.md",
            &vars(),
        );
        assert!(ok.is_empty() && judge.is_empty());
        assert_eq!(bad.len(), 1);
        assert!(bad[0].why.contains("$NOPE"), "{}", bad[0].why);
    }

    #[test]
    fn broad_proposals_are_flagged() {
        for v in styles() {
            let (root, glob) = if windows(&v) {
                ("c:/", "c:/**")
            } else {
                ("/", "/**")
            };
            let (ok, bad, _) = proposals_for(
                &[
                    cand(vec![cmd(&["ls"])]),
                    cand(vec![path(root, RuleAccess::Write)]),
                    cand(vec![cmd(&["pkill"])]),
                ],
                "CLAUDE.md",
                &v,
            );
            assert_eq!(ok.len(), 3, "{bad:?}");
            assert_eq!(ok[0].broad.as_deref(), Some("blocks everyday `ls`"));
            assert!(ok[1].broad.is_some(), "{root}");
            let ProposalKind::Path { globs, .. } = &ok[1].kind else {
                panic!()
            };
            assert_eq!(globs, &strs(&[glob]));
            assert!(ok[1].allow.is_empty());
            assert!(ok[2].broad.is_none());
        }
    }

    /// A Windows rule broad on Windows is marked there.
    #[test]
    fn broad_windows_path_rules_are_flagged() {
        let mut p = one(path("~/**", RuleAccess::Any));
        assert_eq!(verify(&mut p, &win_vars()), Ok(()));
        assert_eq!(
            p.broad.as_deref(),
            Some(r"blocks everyday `C:\saiife-probe\home\notes.txt`")
        );
    }

    #[test]
    fn prefix_rule_word_order_is_pinned() {
        let mut p = one(cmd(&["git", "push", "--force"]));
        assert_eq!(verify(&mut p, &vars()), Ok(()));
        let packs = load_user_packs(
            &[UserSrc {
                source: "t",
                text: &one_rule_pack(&p, 7),
            }],
            PathStyle::host(),
            Profile::Host,
        )
        .unwrap();
        let e = Engine::new(packs);
        let denied = |c: &str| matches!(e.evaluate(c), Decision::Deny { .. });
        assert!(denied("git push --force origin"));
        assert!(!denied("git push --force-with-lease"));
        // A documented limit, not a wish: the flag after another word.
        assert!(!denied("git push origin --force"));
    }

    #[test]
    fn guard_timeout_is_an_error_never_a_verdict() {
        let timeout = || Decision::Allow {
            trace: AllowTrace::FailedOpenTimeout,
        };
        assert_eq!(
            verdict("/etc/x", timeout()),
            Err("could not judge `/etc/x` in time".to_string())
        );
        // Nothing judged is no verdict either.
        assert_eq!(
            verdict(
                "/etc/x",
                Decision::Allow {
                    trace: AllowTrace::Unjudgeable { reason: "x".into() }
                }
            ),
            Err("could not judge `/etc/x`".to_string())
        );
        // A real allow and a real deny still judge.
        assert_eq!(
            verdict(
                "ls",
                Decision::Allow {
                    trace: AllowTrace::NoMatch
                }
            ),
            Ok(false)
        );
        let denied = Decision::Deny {
            pack: "user.t".into(),
            pattern: "^rm".into(),
            reason: "r".into(),
            via_inline: None,
        };
        assert_eq!(verdict("rm x", denied), Ok(true));
    }

    #[test]
    fn reason_quotes_the_line() {
        assert_eq!(
            reason("CLAUDE.md", 12, "- **Never** run `pkill`."),
            "CLAUDE.md:12 \"Never run `pkill`.\""
        );
        let long = format!("Never {}", "x".repeat(300));
        let r = reason("A.md", 1, &long);
        assert_eq!(r, format!("A.md:1 \"{}…\"", &long[..160]));
    }

    #[test]
    fn failed_example_names_it() {
        let mut p = one(cmd(&["pkill"]));
        p.block.push("echo pkill".to_string());
        let e = verify(&mut p, &vars()).unwrap_err();
        assert!(e.contains("echo pkill"), "{e}");
    }

    #[test]
    fn judgement_lines_come_back() {
        let (ok, bad, judge) = proposals_for(&[cand(vec![])], "CLAUDE.md", &vars());
        assert!(ok.is_empty() && bad.is_empty());
        assert_eq!(judge.len(), 1);
    }

    #[test]
    fn wildcard_globs_verify() {
        for v in styles() {
            let (globs, near) = if windows(&v) {
                (
                    ["c:/Windows/**", "c:/Windows/*.ini", "$HOME/.ssh/*"],
                    r"c:\saiife-example-other",
                )
            } else {
                (
                    ["/etc/**", "/etc/*.conf", "$HOME/.ssh/*"],
                    "/saiife-example-other",
                )
            };
            for g in globs {
                let mut p = one(path(g, RuleAccess::Write));
                assert_eq!(verify(&mut p, &v), Ok(()), "{g}");
            }
            let mut p = one(path(globs[0], RuleAccess::Write));
            assert_eq!(verify(&mut p, &v), Ok(()));
            assert_eq!(p.allow, strs(&[near]));
        }
    }

    #[test]
    fn unsafe_characters_are_listed_not_proposed() {
        let text = "- Never run `rm\u{1b}[2J -rf` here.\n- Never write to /etc/pa\u{202e}sswd now.\n- Never run `shred`.\n";
        let cands = crate::rules_cmd::extract::candidates(text);
        assert_eq!(cands.len(), 3);
        let (ok, bad, judgement) = proposals_for(&cands, "CLAUDE.md", &vars());
        assert_eq!(ok.len(), 1, "{ok:?}");
        assert_eq!(bad.len(), 2, "{bad:?}");
        assert!(bad
            .iter()
            .all(|u| u.why.contains("control or bidi character")));
        assert!(bad
            .iter()
            .all(|u| !crate::rules_cmd::extract::has_unsafe_char(&u.why)));
        assert!(judgement.is_empty());
    }

    #[test]
    fn an_unsafe_character_anywhere_lists_the_whole_line() {
        // Outside every span and token, with good targets beside it, and on
        // a judgement line: one unverified entry each, nothing proposed.
        let text = "- Never run `shred` or `pkill` \u{1b}[2J here.\n- Never be \u{202e}rude.\n- Never write to /etc/x\u{200b} y.\n";
        let cands = crate::rules_cmd::extract::candidates(text);
        assert_eq!(cands.len(), 3);
        let (ok, bad, judgement) = proposals_for(&cands, "CLAUDE.md", &vars());
        assert!(ok.is_empty(), "{ok:?}");
        assert!(judgement.is_empty(), "{judgement:?}");
        assert_eq!(bad.len(), 3, "{bad:?}");
        assert!(bad
            .iter()
            .all(|u| u.why == "the line contains a control or bidi character"));
    }

    #[test]
    fn reason_is_clean() {
        let r = reason("CLAUDE.md", 1, "Never \u{1b}[2J run \u{202e}`x`");
        assert!(!crate::rules_cmd::extract::has_unsafe_char(&r), "{r:?}");
    }
}
