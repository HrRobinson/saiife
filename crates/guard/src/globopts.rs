//! Glob options the line itself may switch on. The guard expands a glob as bash
//! does by default: `*` skips dotfiles, case counts, `@(a|b)` is no pattern. After
//! `shopt -s dotglob`, with `GLOBIGNORE` set or with a zsh qualifier (`*(D)`) that is
//! wrong. A line that names one of these is read a second time with every glob as
//! wide as an option could make it. Only a deny comes of that reading.

use std::sync::LazyLock;

use regex::Regex;

use crate::operands::{Operand, Source};

/// Names that say the line may change how globs expand, as they read without
/// quotes, backslashes and `_`, in lower case. `shopt` itself counts: the option
/// may be a word the guard cannot read.
const NAMES: &[&str] = &[
    "shopt",
    "setopt",
    "emulate",
    "globignore",
    "dotglob",
    "globdots",
    "caseglob",
    "extglob",
    "bashopts",
];

/// A group right behind a word (`@(a|b)`, `*(D)`, `.e(n|x)v`): a ksh or zsh pattern, a
/// zsh qualifier or flag. Not `$(…)`, `<(…)`, `a=(…)` or `f()`.
static GROUP_AFTER: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?:[@!+?*]|([^\s$<>=;&|()`'\x22]))\([^()]+\)"));
/// The same in front of one: `(#i).ENV`, `(.)env`.
static GROUP_BEFORE: LazyLock<Regex> =
    LazyLock::new(|| re(r"(^|[^$<>=(])\([^()]+\)([^\s;&|()<>`'\x22])"));
/// `((a|b))` is `(a|b)`.
static DOUBLE: LazyLock<Regex> = LazyLock::new(|| re(r"\((\([^()]*\))\)"));
/// `<1-9>`, `<->`: a zsh range of numbers.
static RANGE: LazyLock<Regex> = LazyLock::new(|| re(r"<[0-9]*-[0-9]*>"));

fn re(p: &str) -> Regex {
    Regex::new(p).expect("glob option pattern compiles")
}

/// Groups inside groups are read this deep.
const MAX_NESTED: usize = 8;

/// The line to read again with wide globs, its groups and qualifiers as plain
/// wildcards. `None`: nothing in it changes how globs expand.
pub(crate) fn wide_reading(raw: &str) -> Option<String> {
    let mut line = RANGE.replace_all(raw, "*").into_owned();
    for _ in 0..MAX_NESTED {
        let next = DOUBLE.replace_all(&line, "${1}");
        let next = GROUP_AFTER.replace_all(&next, "${1}*");
        let next = GROUP_BEFORE.replace_all(&next, "${1}*${2}").into_owned();
        if next == line {
            break;
        }
        line = next;
    }
    (line != raw || names_an_option(raw)).then_some(line)
}

fn names_an_option(raw: &str) -> bool {
    let plain: String = raw
        .chars()
        .filter(|c| !matches!(c, '\'' | '"' | '\\' | '_'))
        .map(|c| c.to_ascii_lowercase())
        .collect();
    NAMES.iter().any(|n| plain.contains(n))
}

/// Adds each operand with a glob once more, as wide as an option could make it:
/// matching dotfiles, in any case.
pub(crate) fn widen(ops: &mut Vec<Operand>) {
    let wide: Vec<Operand> = ops
        .iter()
        .filter(|op| op.glob || op.into.iter().any(|s| s.glob))
        .map(|op| Operand {
            path: if op.glob {
                any_case(&op.path)
            } else {
                op.path.clone()
            },
            dots: true,
            into: op
                .into
                .iter()
                .map(|s| Source {
                    path: if s.glob {
                        any_case(&s.path)
                    } else {
                        s.path.clone()
                    },
                    dots: true,
                    ..s.clone()
                })
                .collect(),
            ..op.clone()
        })
        .collect();
    ops.extend(wide);
}

/// `glob` with each letter in both cases (`.en?` is `.[eE][nN]?`), in the parts that
/// have a wildcard: the shell looks the others up as they are.
fn any_case(glob: &str) -> String {
    let part = |p: &str| {
        if p.contains(['*', '?', '[']) {
            any_case_part(p)
        } else {
            p.to_string()
        }
    };
    glob.split('/').map(part).collect::<Vec<_>>().join("/")
}

fn any_case_part(part: &str) -> String {
    let mut out = String::with_capacity(part.len() * 4);
    let mut rest = part;
    // One `[` without an end: no later one has an end either.
    let mut unclosed = false;
    while let Some(c) = rest.chars().next() {
        // A set ends at the first `]` that is not its first member.
        let set = (c == '[' && !unclosed)
            .then(|| {
                let from = 1 + usize::from(rest[1..].starts_with(['!', '^']));
                let first = rest[from..].chars().next()?.len_utf8();
                Some(from + first + rest[from + first..].find(']')?)
            })
            .flatten();
        unclosed |= c == '[' && set.is_none();
        if let Some(end) = set {
            let members = rest[1..end].trim_start_matches(['!', '^']);
            out.push_str(&rest[..end]);
            // `[a-c]` also gets `A-C`: a range swaps with its ends.
            out.extend(members.chars().filter(|c| *c != ']').map(swapped));
            out.push(']');
            rest = &rest[end + 1..];
            continue;
        }
        if c.is_ascii_alphabetic() {
            out.extend(['[', c, swapped(c), ']']);
        } else {
            out.push(c);
        }
        rest = &rest[c.len_utf8()..];
    }
    out
}

fn swapped(c: char) -> char {
    if c.is_ascii_lowercase() {
        c.to_ascii_uppercase()
    } else {
        c.to_ascii_lowercase()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_that_may_change_globs_is_read_again() {
        for (raw, read) in [
            ("shopt -s dotglob; cat ?env", "shopt -s dotglob; cat ?env"),
            ("shopt -s dot\"\"glob", "shopt -s dot\"\"glob"),
            ("setopt GLOB_DOTS; cat *", "setopt GLOB_DOTS; cat *"),
            ("cat *(D)", "cat *"),
            ("cat ?env(D)", "cat ?env*"),
            ("cat .en@(v|w)", "cat .en*"),
            ("cat .@(e@(n)v)", "cat .*"),
            ("cat .e(n|x)v", "cat .e*v"),
            ("cat .e((n|x))v", "cat .e*v"),
            ("cat (#i).ENV", "cat *.ENV"),
            ("cat f<1-9>.txt", "cat f*.txt"),
        ] {
            assert_eq!(wide_reading(raw).as_deref(), Some(read), "{raw}");
        }
        for raw in [
            "cat *.md",
            "x=$(ls *) y",
            "f() { ls *; }",
            "(cd a; ls)",
            "a=(1 2)",
            "cat <(ls)",
            "ls 2>&1 | cat",
        ] {
            assert_eq!(wide_reading(raw), None, "{raw}");
        }
    }

    #[test]
    fn letters_match_in_both_cases() {
        assert_eq!(any_case("a/.EN[V]"), "a/.[Ee][Nn][Vv]");
        assert_eq!(any_case("[a-c]*"), "[a-cA-C]*");
        assert_eq!(any_case("[!]x]?"), "[!]xX]?");
        assert_eq!(any_case("*[x"), "*[[xX]");
        assert_eq!(any_case("plain/é*"), "plain/é*");
    }
}
