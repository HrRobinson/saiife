//! Files named on the line of a command whose operands `operands` does not know.
//! Such a command may print or change any file it is given (`rev .env`,
//! `vim -c … .claude/settings.json`), so each word that can be a path counts as
//! read and written. No command is exempt as such, only the few forms listed here.
//!
//! What only the program knows stays out of reach: a name put together from parts
//! (`".e" + "nv"`), one in a script or a diff.

use std::collections::{BTreeSet, HashMap};
use std::sync::LazyLock;

use regex::Regex;

use crate::lexer::Word;
use crate::operands::{understood, Operand};
use crate::pathrule::Access;

/// Forms that open none of the files they name, or do not show them: commands with
/// the only options they may have. Any other option, and the form is not known. None of
/// them writes. Words of the shell itself open no file.
const SHOWS_NOTHING: &[(&[&str], &[&str])] = &[
    (
        &["[", "[[", "test"],
        &["-d", "-e", "-f", "-r", "-s", "-w", "-x", "-z", "-n"],
    ),
    (&["cd"], &[]),
    (&["echo", "printf"], &["-n", "-e", "-E"]),
    (
        &["declare", "export", "local", "readonly", "typeset"],
        &["-g", "-i", "-r", "-x"],
    ),
    (
        &["ls"],
        &[
            "-1", "-A", "-a", "-d", "-F", "-h", "-l", "-R", "-r", "-S", "-t", "--color",
        ],
    ),
    (&["stat"], &["-c", "-f", "-L"]),
];

/// The engine judges the rest of their line as a command of its own.
const HANDED_ON: &[&str] = &["cmd", "cmd.exe", "eval", "watch"];

/// The same for the text behind `-c`; their other words count as files.
const SHELLS: &[&str] = &["bash", "dash", "sh", "su", "zsh"];

/// The only options of `ssh -i KEY HOST …`, which loads a key; `true`: with a value.
const SSH: &[(&str, bool)] = &[
    ("-i", true),
    ("-l", true),
    ("-p", true),
    ("-N", false),
    ("-q", false),
    ("-T", false),
    ("-t", false),
    ("-v", false),
];

/// What follows one of these is a message for people; a short one of `gh` only.
const MESSAGES: &[&str] = &["--body", "--description", "--message", "--notes", "--title"];
const GH_MESSAGES: &[&str] = &["-b", "-m", "-n", "-t"];

/// Programs that run code from the command line, by the start of the name
/// (`python3.12`).
const INTERPRETERS: &[&str] = &[
    "python",
    "pypy",
    "ruby",
    "node",
    "deno",
    "bun",
    "perl",
    "php",
    "lua",
    "rscript",
    "osascript",
    "tclsh",
    "awk",
    "gawk",
    "mawk",
    "nawk",
    "julia",
];

/// Programs that only print a file, in lower case. Any other may change what it
/// names.
static ONLY_PRINTS: LazyLock<Regex> = LazyLock::new(|| {
    let q = r#"["'`][^"'`]*["'`]"#;
    let imports = r"(?:(?:import|from json import) [a-z_, ]+[;\n]\s*)*";
    let index = format!(r"(?:\[{q}\]|\.[a-z_]+)*");
    let python = format!(
        r#"{imports}print\((?:json\.loads?\()?open\({q}(?:, ?(?:encoding=)?["'](?:r|utf-?8)["'])*\)(?:\.read\(\))?\)?{index}\)"#
    );
    let node = format!(
        r"console\.log\((?:json\.parse\()?(?:require\({q}\)|require\({q}\)\.readfilesync\({q}(?:, ?{q})?\))\)?{index}\)"
    );
    let ruby = format!(r"puts file\.read\({q}\)");
    Regex::new(&format!(r"^\s*(?:{python}|{node}|{ruby})\s*;?\s*$")).expect("pattern compiles")
});

/// What follows one of these is a program, whoever runs it.
const RUNS_CODE: &[&str] = &["-c", "-e", "--command", "--eval", "--exec"];

/// Stands for a command substitution. A wildcard, as it may be anything.
const HIDDEN: char = '*';

/// The longest string taken for a path, and the most strings of one program.
const MAX_LITERAL: usize = 4096;
const MAX_LITERALS: usize = 512;
/// The most different words of one text.
const MAX_PIECES: usize = 4096;

/// The files the command `argv` names, when `operands` does not know it, and those
/// the strings of a program on its line name. `effective` are its words. `None`:
/// there are too many.
pub(crate) fn operands(effective: &[Word], argv: &[String]) -> Option<Vec<Operand>> {
    let mut out = Vec::new();
    let Some(cmd) = argv.first().map(String::as_str) else {
        return Some(out);
    };
    let words = words_of(effective, argv);
    let texts: Vec<&str> = words.iter().map(|(t, _)| t.as_str()).collect();
    let exempt = shows_nothing(cmd, &texts);
    // Whoever starts it (`uv run python -c …`, `npx x node -e …`): a runner that is
    // not known may run what follows `-c` or `-e` as well.
    let inline = INTERPRETERS.iter().any(|i| cmd.starts_with(i))
        || (!exempt && texts.iter().any(|t| is_interpreter(t)))
        || (!exempt && !understood(cmd) && texts.iter().any(|t| RUNS_CODE.contains(t)));
    if inline {
        for text in &texts {
            let writes = !ONLY_PRINTS.is_match(&text.to_lowercase());
            for path in strings_in(text)? {
                for (path, glob) in shown_part(path) {
                    push(&mut out, path, glob, writes);
                }
            }
        }
    }
    // A quoted `"A=1" cat f`, `'while' cat f` and `!cat f` name a command that there
    // is not.
    if cmd.contains('=')
        || cmd.starts_with('!')
        || crate::shellscan::RESERVED.contains(&cmd)
        || understood(cmd)
    {
        return Some(out);
    }
    if exempt || HANDED_ON.contains(&cmd) {
        return Some(out);
    }
    let key = ssh_key(cmd, &texts);
    // It prints the file; with a second one it writes that.
    let json_tool = cmd.starts_with("python") && matches!(texts.as_slice(), ["-m", "json.tool", _]);
    let writes = !json_tool;
    // It makes a folder: written, not read.
    let venv = cmd.starts_with("python") && matches!(texts.as_slice(), ["-m", "venv", _]);
    let interpreter = INTERPRETERS.iter().any(|i| cmd.starts_with(i));
    let mut message = false;
    for (at, (text, w)) in words.iter().enumerate() {
        let text = text.as_str();
        let is_message = std::mem::take(&mut message);
        if key == Some(at) {
            continue;
        }
        let (name, value) = match text.split_once('=') {
            Some((n, v)) if text.starts_with('-') => (n, Some(v)),
            _ => (text, None),
        };
        let for_people = MESSAGES.contains(&name) || (cmd == "gh" && GH_MESSAGES.contains(&name));
        message = for_people && value.is_none();
        // A program has its strings judged above, a command line is judged as one.
        let program = (interpreter && text.contains(['"', '\'', '(', '{']))
            || (SHELLS.contains(&cmd) && at > 0 && texts[at - 1].starts_with('-'));
        let sentence = text.contains(char::is_whitespace);
        if sentence && !is_message && !for_people && !program {
            for piece in pieces(text)? {
                for (v, unclear) in paths_in(piece) {
                    add(&mut out, &v, w.glob, unclear, writes);
                }
            }
        }
        if sentence && !text.starts_with(['/', '.', '~', '$', '-']) {
            continue;
        }
        let Some(option) = text.strip_prefix('-') else {
            for (v, unclear) in paths_in(text) {
                add(&mut out, &v, w.glob, unclear, writes);
            }
            continue;
        };
        // `-fVALUE`: one letter, then what looks like a path.
        let attached = option
            .get(1..)
            .filter(|v| v.starts_with(['.', '/', '~']) && !option.starts_with('-'));
        for v in value.into_iter().chain(attached) {
            for (v, unclear) in paths_in(v) {
                add(&mut out, &v, w.glob, unclear, writes);
            }
        }
    }
    if venv {
        out.retain(|op| op.access == Access::Write);
    }
    Some(out)
}

/// Has the command nothing to look at? Cheap, for lines with thousands of `echo`s.
pub(crate) fn names_nothing(argv: &[String]) -> bool {
    let Some((cmd, rest)) = argv.split_first().filter(|(_, rest)| !rest.is_empty()) else {
        return true;
    };
    let texts: Vec<&str> = rest.iter().map(String::as_str).collect();
    shows_nothing(cmd, &texts)
}

/// Is the line one of `SHOWS_NOTHING`, or `icacls PATH`, which lists rights?
fn shows_nothing(cmd: &str, texts: &[&str]) -> bool {
    if cmd == "icacls" {
        return texts.len() == 1;
    }
    let form = SHOWS_NOTHING.iter().find(|(cmds, _)| cmds.contains(&cmd));
    form.is_some_and(|(_, options)| {
        let known = |t: &str| {
            let name = t.split('=').next().unwrap_or(t);
            let letters = !t.starts_with("--")
                && t[1..]
                    .chars()
                    .all(|c| options.contains(&format!("-{c}").as_str()));
            options.contains(&name) || letters
        };
        // `echo ---` and `echo '-- a --'` are text.
        let is_text = |t: &str| t.contains(char::is_whitespace) || t.chars().all(|c| c == '-');
        texts
            .iter()
            .all(|t| !t.starts_with('-') || is_text(t) || known(t))
    })
}

/// Where the key of `ssh -i KEY HOST …` stands, when the line has no option before the
/// host but `SSH`.
fn ssh_key(cmd: &str, texts: &[&str]) -> Option<usize> {
    if cmd != "ssh" {
        return None;
    }
    let mut key = None;
    let mut at = 0;
    while let Some(text) = texts.get(at).filter(|t| t.starts_with('-')) {
        let (name, value) = SSH.iter().find(|(name, _)| name == text)?;
        if *name == "-i" && key.replace(at + 1).is_some() {
            return None;
        }
        at += 1 + usize::from(*value);
    }
    key.filter(|_| at < texts.len())
}

/// The different words of a text. `None`: more than `MAX_PIECES`.
fn pieces(text: &str) -> Option<BTreeSet<&str>> {
    let ends = |c: char| c.is_whitespace() || "\"'`()<>;,|&".contains(c);
    let found: BTreeSet<&str> = text.split(ends).filter(|p| !p.is_empty()).collect();
    (found.len() <= MAX_PIECES).then_some(found)
}

/// A file URL with a pattern is not read as one: `Operand::unclear`.
fn add(out: &mut Vec<Operand>, path: &str, glob: bool, unclear: bool, writes: bool) {
    let parts = match unclear {
        true => vec![(path, false)],
        false => shown_part(path),
    };
    let from = out.len();
    for (path, hidden) in parts {
        push(out, path, glob || hidden, writes);
    }
    for op in &mut out[from..] {
        op.unclear = unclear;
    }
}

/// The word `t` alone: `python3.12`, `/usr/bin/node`.
fn is_interpreter(t: &str) -> bool {
    let name = t.rsplit('/').next().unwrap_or(t);
    INTERPRETERS.iter().any(|i| {
        name.strip_prefix(i)
            .is_some_and(|v| v.chars().all(|c| c.is_ascii_digit() || c == '.'))
    })
}

/// `path`, and as a pattern where a substitution stood (`HIDDEN`). Nothing for a name
/// that is not shown at all. Behind a hidden folder the rest counts by itself too.
fn shown_part(path: &str) -> Vec<(&str, bool)> {
    if !path.contains(HIDDEN) {
        return vec![(path, false)];
    }
    let name = path.trim_end_matches('/').rsplit('/').next().unwrap_or("");
    if name.chars().all(|c| c == HIDDEN) {
        return Vec::new();
    }
    let rest = path.rfind(HIDDEN).and_then(|at| path[at..].split_once('/'));
    let mut out = vec![(path, true)];
    out.extend(rest.map(|(_, r)| (r, false)));
    out
}

/// Where each `(` of `text` is closed. One pass, however many are open.
fn closed_at(text: &str) -> HashMap<usize, usize> {
    let mut open = Vec::new();
    let mut closed = HashMap::new();
    for (at, b) in text.bytes().enumerate() {
        match b {
            b'(' => open.push(at),
            b')' => {
                if let Some(from) = open.pop() {
                    closed.insert(from, at);
                }
            }
            _ => {}
        }
    }
    closed
}

/// `text` with `HIDDEN` for each command substitution.
fn without_substitutions(text: &str) -> String {
    let closed = closed_at(text);
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find(['$', '`']) {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let end = if rest.starts_with("$(") {
            let from = text.len() - rest.len();
            closed.get(&(from + 1)).map(|close| close + 1 - from)
        } else if let Some(inner) = rest.strip_prefix('`') {
            inner.find('`').map(|i| i + 2)
        } else {
            out.push('$');
            rest = &rest[1..];
            continue;
        };
        out.push(HIDDEN);
        // One without an end: what follows stays in view.
        rest = &rest[end.unwrap_or(1)..];
    }
    out + rest
}

/// The words after the command, with `HIDDEN` where the line does not show the value.
/// No redirections: they count for every command.
fn words_of<'a>(effective: &'a [Word], argv: &[String]) -> Vec<(String, &'a Word)> {
    let mut out = Vec::new();
    let mut target = false;
    for (a, w) in argv.iter().zip(effective).skip(1) {
        if std::mem::take(&mut target) {
            continue;
        }
        if w.redirect {
            target = true;
            continue;
        }
        let text = match w.has_substitution {
            true => without_substitutions(a),
            false => a.clone(),
        };
        out.push((text, w));
    }
    out
}

/// What `word` may name, and whether as a pattern: itself, `@FILE`, `KEY=FILE`,
/// `file:FILE` and the like, or a `file:` URL. Any other URL names no file here.
fn paths_in(word: &str) -> Vec<(String, bool)> {
    let mut out = file_url_paths(word);
    if word.contains("://") {
        return out;
    }
    let mut add = |p: &str| {
        if !p.is_empty() {
            out.push((p.to_string(), false));
        }
    };
    add(word);
    if let Some(p) = word.strip_prefix('@') {
        add(p);
    }
    // `in=FILE`, `type=bind,src=FOLDER,dst=/x`.
    for (_, v) in word.split(',').filter_map(|part| part.split_once('=')) {
        add(v.trim_start_matches('@'));
    }
    // `FOLDER:/x`, as containers take it.
    if let Some((p, _)) = word
        .split_once(':')
        .filter(|_| word.starts_with(['/', '.', '~', '$']))
    {
        add(p);
    }
    // socat's addresses: `open:FILE,rdonly`.
    if let Some((kind, v)) = word.split_once(':') {
        let kind = kind.to_ascii_lowercase();
        if matches!(
            kind.as_str(),
            "file" | "open" | "gopen" | "create" | "creat"
        ) {
            add(v.split(',').next().unwrap_or(v));
        }
    }
    out
}

/// The paths a `file:` URL may name, in any spelling: with or without a host, percent
/// signs decoded. `true`: it holds curl's `{}` or `[]` or a wildcard, which is not read.
pub(crate) fn file_url_paths(url: &str) -> Vec<(String, bool)> {
    // The scheme itself may be the pattern: `{file,x}:///a`.
    if let Some((scheme, _)) = url.split_once(':') {
        let plain = |c: char| c.is_ascii_alphanumeric() || "+.-,{}[]*?".contains(c);
        let before = url.split_once("://").map_or(scheme, |(s, _)| s);
        let names_file = url.contains("://") || url.to_ascii_lowercase().contains("file:");
        if names_file && before.contains(['{', '[', '*', '?']) && before.chars().all(plain) {
            return vec![(url.to_string(), true)];
        }
    }
    let is_file = url
        .get(..5)
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("file:"));
    if !is_file {
        return Vec::new();
    }
    let rest = &url[5..];
    let path = decoded(rest.split(['?', '#']).next().unwrap_or(rest));
    let after_slashes = path.strip_prefix("//").map(str::to_string);
    let after_host = after_slashes
        .as_ref()
        .and_then(|p| p.find('/').map(|at| p[at..].to_string()));
    [Some(path), after_slashes, after_host]
        .into_iter()
        .flatten()
        .filter(|p| !p.is_empty())
        // `file:///$PWD/x`: `canon` reads a variable at the start only.
        .map(|p| match p.trim_start_matches('/') {
            t if t.starts_with('$') => t.to_string(),
            _ => p,
        })
        .map(|p| {
            let pattern = p.replace("${", "").contains(['{', '[', '*', '?']);
            (p, pattern)
        })
        .collect()
}

fn decoded(text: &str) -> String {
    let bytes = text.as_bytes();
    let hex = |at: usize| (*bytes.get(at)? as char).to_digit(16);
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match (bytes[i], hex(i + 1), hex(i + 2)) {
            (b'%', Some(a), Some(b)) => {
                out.push((a * 16 + b) as u8);
                i += 3;
            }
            (b, ..) => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The strings in `program`: from each quote to the next of its kind, so that one
/// odd quote (`don't`) hides nothing. `None`: more than `MAX_LITERALS`.
fn strings_in(program: &str) -> Option<Vec<&str>> {
    let found: Vec<&str> = program
        .char_indices()
        .filter(|(_, c)| matches!(c, '"' | '\'' | '`'))
        .filter_map(|(at, q)| {
            let rest = &program[at + 1..];
            rest.find(q).map(|end| &rest[..end])
        })
        .filter(|s| !s.is_empty() && s.len() <= MAX_LITERAL && !s.contains('\n'))
        .take(MAX_LITERALS + 1)
        .collect();
    (found.len() <= MAX_LITERALS).then_some(found)
}

fn push(out: &mut Vec<Operand>, path: &str, glob: bool, writes: bool) {
    let op = |access| Operand {
        path: path.to_string(),
        access,
        glob,
        dots: glob,
        into: Vec::new(),
        target_dir: false,
        taken_along: false,
        named: true,
        unpacks: false,
        unclear: false,
    };
    out.push(op(Access::Read));
    if writes {
        out.push(op(Access::Write));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lexer::split_segments;

    fn named(line: &str) -> (Vec<String>, Vec<String>) {
        let words = split_segments(line).remove(0);
        let argv: Vec<String> = words.iter().map(|w| w.text.clone()).collect();
        let of = |access| {
            operands(&words, &argv)
                .unwrap()
                .into_iter()
                .filter(|o| o.access == access)
                .map(|o| o.path)
                .collect()
        };
        (of(Access::Read), of(Access::Write))
    }

    #[test]
    fn an_unknown_command_reads_and_writes_what_it_names() {
        assert_eq!(
            named("mytool .env"),
            (vec![".env".into()], vec![".env".into()])
        );
        for line in [
            "tool --input=.env",
            "tool -i.env",
            "tool -x=.env",
            "tool in=.env",
            "tool @.env",
            "tool file:.env,rdonly",
            "tool file://.env",
        ] {
            assert!(named(line).0.contains(&".env".to_string()), "{line}");
        }
    }

    #[test]
    fn a_file_that_is_only_loaded_or_looked_at_does_not_count() {
        for line in [
            "ls -la .env",
            "echo .env",
            "ssh -i ~/.ssh/id_rsa host",
            "cat .env",
        ] {
            let (read, _) = named(line);
            assert!(
                !read.iter().any(|p| p.contains(".env") || p.contains(".k")),
                "{line}: {read:?}"
            );
        }
        for line in [
            "npx tool .env",
            "npx -p x dotenv -e .env",
            "wc --files0 .env",
            "tree -o .env",
            "ssh-keygen -f .env",
            "ls --unknown .env",
            "ssh -F x -i .env host",
            "tool -c ':r .env'",
            "tool '+r .env'",
            "tool --cmd='r .env'",
            "tool -v .env:/x",
            "tool --mount type=bind,src=.env,dst=/x",
            "docker run --env-file .env img",
            "node --env-file=.env app",
            "npx dotenv -e .env -- jest",
        ] {
            assert!(named(line).0.contains(&".env".to_string()), "{line}");
        }
        assert_eq!(named("tool https://x.test/.env").0, Vec::<String>::new());
    }

    #[test]
    fn a_program_counts_whoever_starts_it_and_with_a_substitution() {
        for line in [
            r#"uv run python -c 'open(".env")'"#,
            r#"npx -y node -e 'f(".env")'"#,
            r#"runner --x -c 'open(".env")'"#,
            r#"python3 -c "x = '$(date)'; open('.env')""#,
            "tool $(pwd)/.env",
        ] {
            let read = named(line).0;
            assert!(read.contains(&".env".to_string()), "{line}: {read:?}");
        }
        for url in [
            "http://[::1]/",
            "{\"url\":\"http://x/{a}\"}",
            "https://x/{a,b}",
        ] {
            assert!(file_url_paths(url).is_empty(), "{url}");
        }
        for line in ["tool --title 'about .env'", "gh pr create -t 'about .env'"] {
            assert_eq!(
                named(line).0,
                named(&line.replace(".env", "x"))
                    .0
                    .iter()
                    .map(|p| p.replace(" x", " .env"))
                    .collect::<Vec<_>>(),
                "{line}"
            );
        }
        // A name that is not shown at all is no path.
        assert_eq!(named("tool \"$(date)\"").0, Vec::<String>::new());
        assert_eq!(without_substitutions("a$(b $(c))d`e`$f"), "a*d*$f");
    }

    #[test]
    fn many_open_substitutions_are_read_in_one_pass() {
        assert_eq!(without_substitutions("$(a $(b) c"), "*(a * c");
        assert_eq!(without_substitutions("a) $(b (c) d) e"), "a) * e");
        let open = "$(".repeat(100_000);
        let start = std::time::Instant::now();
        assert_eq!(without_substitutions(&open), "*(".repeat(100_000));
        // Generous for a loaded machine; looking for each end anew takes minutes.
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
    }

    #[test]
    fn too_many_strings_are_not_left_out() {
        let line = format!("python3 -c '{}'", "\"a\";".repeat(MAX_LITERALS + 1));
        let words = split_segments(&line).remove(0);
        let argv: Vec<String> = words.iter().map(|w| w.text.clone()).collect();
        assert!(operands(&words, &argv).is_none());
    }

    #[test]
    fn a_file_url_with_a_pattern_is_unclear() {
        for (url, unclear) in [
            ("file:///a/{b,c}", true),
            ("file:/a/[1-3]", true),
            ("FILE:///a/%7bb,c%7d", true),
            ("{file,http}:///a/b", true),
            ("fil[e-e]:///a/b", true),
            ("file:///a/b", false),
            ("file://${HOME}/b", false),
        ] {
            let paths = file_url_paths(url);
            assert!(
                !paths.is_empty() && paths.iter().all(|p| p.1 == unclear),
                "{url}"
            );
        }
    }

    #[test]
    fn strings_of_a_program_are_paths() {
        let (read, write) = named(r#"python3 -c 'print(open(".env").read())'"#);
        assert!(read.contains(&".env".to_string()), "{read:?}");
        assert!(!write.contains(&".env".to_string()), "{write:?}");
        let (_, write) = named(r#"node -e 'fs.writeFileSync("a.json", "{}")'"#);
        assert!(write.contains(&"a.json".to_string()), "{write:?}");
        let (read, _) = named(r#"awk 'BEGIN { while ((getline l < ".env") > 0) print l }'"#);
        assert!(read.contains(&".env".to_string()), "{read:?}");
        assert_eq!(named("python3 -m json.tool a.json").1, Vec::<String>::new());
    }
}
