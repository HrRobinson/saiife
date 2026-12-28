//! Does a POSIX line hold a construct that may set a variable git reads in a
//! way `engine::GitEnv` does not follow? `unparsed_construct` answers it from
//! the shell-active text only, with a quote tracker of its own:
//! single-quoted spans, `$'…'`, quoted here-document bodies (`<<'EOF'`) and
//! comments are inert; in double quotes and unquoted here-document bodies
//! only what a `$` or a backtick starts is read.
//!
//! What counts (fail closed):
//! - constructs that assign a name, when the name is not a plain lower-case
//!   identifier or is one git reads (`http_proxy`): `read`, `mapfile`/
//!   `readarray`, `getopts`, `printf -v`, `for`/`select`, `${NAME:=…}` and
//!   `${NAME=…}`;
//! - arithmetic (`((…))`, `$((…))`, `$[…]`, `let`, a `${x:off}` offset, a
//!   subscript, `[[ … -eq … ]]`) that reads any variable: bash evaluates a
//!   variable's value as arithmetic too, so `n='HOME=0'; (( n ))` sets
//!   `HOME`. Only assignments of constants to plain lower-case names pass;
//! - opaque constructs: `eval`, `source`, `.`, `trap`, `alias`, `enable`,
//!   `case`, function definitions, subscript assignments (`a[i]=…`, any
//!   `name[…=…]`, `unset a[i]`), `test -v`/`[[ -v` with a subscript,
//!   `declare`/`typeset`/`local` with `-n`/`-i` or a subscript, `${!x}`,
//!   `${x@…}`, a process substitution a shell runs (`bash <(…)`), and a
//!   command word that expands on a line that also runs `git`;
//! - a named file descriptor (`{NAME}>file`, `exec {NAME}<&-`): it assigns
//!   NAME the descriptor's number, so NAME must be plain lower case;
//! - before a git (or a command word that expands, which may be git), a
//!   command word not known to set nothing git reads: only `NON_ASSIGNING`
//!   builtins, the builtins judged here (`read`, `printf`, `wait`, `set`,
//!   …), `EXTERNAL` programs and a path (`./x.sh`, `/usr/bin/x`) pass. A
//!   builtin or function off those lists may assign anything (`wait -p`,
//!   `coproc`, zsh's `zformat`, `vared`, `repeat`);
//! - anything the tracker cannot follow to its end (an unclosed quote,
//!   substitution or here-document, too deep a nesting).
//!
//! Pure reads do not count: `${CC:-gcc}`, `"${a[@]}"`, `[[ -f x ]]`,
//! `diff <(a) <(b)`; a `$(…)` is read for what its own commands do.

use std::collections::HashSet;

/// Deeper nesting than this is not followed: it counts.
const MAX_DEPTH: u32 = 64;

/// Lower-case variables git (through curl) reads.
const LOWER_GIT_ENV: &[&str] = &[
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
    "ftp_proxy",
];

/// Words a command may follow in a simple command.
pub(crate) const RESERVED: &[&str] = &[
    "!", "if", "then", "elif", "else", "while", "until", "do", "{", "}", "time",
];

/// Builtins and closing keywords that set no variable, directory or
/// option, and run no code, in bash, zsh and sh alike, whatever their
/// arguments. Builtins that do only with some arguments (`cd`, `dirs`,
/// `shift`, `type`, `which`, …) are judged in `command_unknown`. Not zsh's
/// `whence` or `where`: printing a function loads an autoloaded one, which
/// may run its file's code (`KSH_AUTOLOAD`).
const NON_ASSIGNING: &[&str] = &[
    ":", "echo", "exec", "false", "pwd", "true", "unalias", "done", "fi", "esac",
];

/// Programs that are no builtin of bash or zsh (not even one a zsh module
/// adds, as `stat` or `strftime`): run as a child, they cannot set the
/// shell's variables. A word with a `/` names a program too.
const EXTERNAL: &[&str] = &[
    "awk",
    "aws",
    "az",
    "base64",
    "basename",
    "bat",
    "brew",
    "cargo",
    "cat",
    "chmod",
    "chown",
    "clang",
    "cmake",
    "cmp",
    "code",
    "column",
    "comm",
    "cp",
    "curl",
    "cut",
    "date",
    "df",
    "diff",
    "dirname",
    "docker",
    "du",
    "env",
    "fd",
    "file",
    "find",
    "gawk",
    "gcc",
    "gcloud",
    "gh",
    "git",
    "go",
    "gradle",
    "grep",
    "gsutil",
    "gunzip",
    "gzip",
    "head",
    "helm",
    "hexdump",
    "hostname",
    "id",
    "install",
    "java",
    "jq",
    "kubectl",
    "less",
    "ln",
    "ls",
    "make",
    "md5sum",
    "mkdir",
    "mktemp",
    "mongosh",
    "more",
    "mv",
    "mvn",
    "mysql",
    "nice",
    "nl",
    "node",
    "nohup",
    "npm",
    "npx",
    "nproc",
    "od",
    "paste",
    "patch",
    "pip",
    "pip3",
    "pnpm",
    "printenv",
    "ps",
    "psql",
    "pytest",
    "python",
    "python3",
    "readlink",
    "realpath",
    "rg",
    "rm",
    "rmdir",
    "rsync",
    "ruby",
    "rustc",
    "rustfmt",
    "rustup",
    "saiife",
    "scp",
    "sed",
    "seq",
    "sha1sum",
    "sha256sum",
    "sha512sum",
    "sleep",
    "sort",
    "split",
    "ssh",
    "strings",
    "sudo",
    "tac",
    "tail",
    "tar",
    "tee",
    "terraform",
    "timeout",
    "touch",
    "tr",
    "tree",
    "uname",
    "uniq",
    "unzip",
    "wc",
    "wget",
    "whoami",
    "xargs",
    "xxd",
    "yarn",
    "yes",
    "zip",
];

/// `set -o` options that mean the same in bash, zsh and sh and change no
/// variable, directory or parsing the scan relies on. zsh reads option
/// names case- and `_`-blind (`ALL_EXPORT`): only these exact spellings
/// pass.
const SET_O_KNOWN: &[&str] = &[
    "errexit",
    "ignoreeof",
    "monitor",
    "noclobber",
    "noexec",
    "noglob",
    "notify",
    "nounset",
    "pipefail",
    "verbose",
    "xtrace",
];

/// `set` flags harmless in bash, zsh and sh alike: `-e`, `-u`, `-x`, `-v`,
/// `-n`, `-f` (noglob; zsh: no rc files), `-h`, `-m`, `-b`, `-C`. Not `-a`
/// or `-k` (export what is set), nor zsh's `-A` (assigns an array), `-P`,
/// `-T`, … which mean other things there.
const SET_FLAGS_KNOWN: &str = "euxvnfhmbC";

/// Programs that run a process substitution handed to them as a script.
const SHELLS: &[&str] = &[
    "bash", "sh", "zsh", "ksh", "dash", "ash", "mksh", "yash", "busybox", "fish", "source", ".",
];

/// Does `raw` (a POSIX line) hold a construct that may set a variable git
/// reads in a way the guard does not follow? See the module docs.
pub fn unparsed_construct(raw: &str) -> bool {
    if raw_backstop(raw) {
        return true;
    }
    let mut s = Scan::new(raw.as_bytes());
    s.commands(0, None);
    if !s.ok || !s.pending.is_empty() {
        return true;
    }
    s.verdict()
}

/// Read off the raw text, quotes and all: a `name[` with an `=` before its
/// `]` (a subscript that assigns), and `${NAME:=`/`${NAME=` with a name
/// that is not plain lower case.
fn raw_backstop(raw: &str) -> bool {
    let b = raw.as_bytes();
    // Scanned from the end, so each `[` costs O(1): is there an `=` before
    // the next `]`?
    let mut eq_before_close = false;
    for at in (0..b.len()).rev() {
        match b[at] {
            b']' => eq_before_close = false,
            b'=' => eq_before_close = true,
            b'[' if at > 0 && is_name_byte(b[at - 1]) && eq_before_close => return true,
            _ => {}
        }
    }
    for (at, _) in raw.match_indices("${") {
        let start = at + 2;
        let end = start
            + raw[start..]
                .bytes()
                .take_while(|c| is_name_byte(*c))
                .count();
        let rest = &raw[end..];
        let sets_or_checks = [":=", "=", ":?", "?"].iter().any(|op| rest.starts_with(op));
        if end > start && sets_or_checks && !plain_lower(&raw[start..end]) {
            return true;
        }
    }
    false
}

fn is_name_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// A name an assignment may set without git noticing: a plain lower-case
/// identifier git does not read.
fn plain_lower(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c == '_')
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        && !LOWER_GIT_ENV.contains(&name)
}

/// One shell word, after quote removal.
#[derive(Default, Clone)]
struct TWord {
    text: String,
    /// It holds an expansion (`$x`, `$(…)`, a backtick, `$'…'`).
    expands: bool,
    quoted: bool,
    /// It holds a process substitution.
    procsub: bool,
    /// The target (or file descriptor) of a redirection.
    redirect: bool,
    started: bool,
}

struct Heredoc {
    delim: Vec<u8>,
    quoted: bool,
    strip_tabs: bool,
}

struct Scan<'a> {
    b: &'a [u8],
    /// Every simple command, at every nesting level.
    cmds: Vec<Vec<TWord>>,
    /// The body of every arithmetic context.
    arith: Vec<String>,
    /// What every `${…}` holds.
    params: Vec<String>,
    pending: Vec<Heredoc>,
    funcdef: bool,
    /// A named file descriptor (`{NAME}>f`) whose NAME is not plain lower
    /// case.
    named_fd: bool,
    ok: bool,
    depth: u32,
}

impl<'a> Scan<'a> {
    fn new(b: &'a [u8]) -> Self {
        Scan {
            b,
            cmds: Vec::new(),
            arith: Vec::new(),
            params: Vec::new(),
            pending: Vec::new(),
            funcdef: false,
            named_fd: false,
            ok: true,
            depth: 0,
        }
    }

    fn text(&self, from: usize, to: usize) -> String {
        String::from_utf8_lossy(&self.b[from..to.min(self.b.len())]).into_owned()
    }

    /// Commands from `i` up to `close` (`)` or a backtick) or the end.
    /// Returns the index after `close`.
    fn commands(&mut self, mut i: usize, close: Option<u8>) -> usize {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            self.ok = false;
            return self.b.len();
        }
        let b = self.b;
        let mut cmd: Vec<TWord> = Vec::new();
        let mut w = TWord::default();
        // Inside `[[ … ]]`: `&&`, `<`, `(` are words there.
        let mut cond = false;
        // The next word is a redirection's target.
        let mut target = false;
        while i < b.len() && self.ok {
            if target && !w.started && !matches!(b[i], b' ' | b'\t') {
                w.redirect = true;
                target = false;
            }
            let c = b[i];
            if Some(c) == close && !(cond && c == b')') {
                end_word(&mut cmd, &mut w, &mut cond);
                self.end_cmd(&mut cmd, cond);
                self.depth -= 1;
                return i + 1;
            }
            match c {
                b' ' | b'\t' => {
                    end_word(&mut cmd, &mut w, &mut cond);
                    i += 1;
                }
                b'\n' => {
                    end_word(&mut cmd, &mut w, &mut cond);
                    if !cond {
                        self.end_cmd(&mut cmd, cond);
                    }
                    i += 1;
                    if !self.pending.is_empty() {
                        i = self.heredoc_bodies(i);
                    }
                }
                b';' | b'&' | b'|' if cond => {
                    let doubled = c != b';' && b.get(i + 1) == Some(&c);
                    if !doubled {
                        // Not valid inside `[[ … ]]`: not followed.
                        self.ok = false;
                    }
                    w.started = true;
                    w.text.push(c as char);
                    w.text.push(c as char);
                    i += 2;
                }
                b'&' if b.get(i + 1) == Some(&b'>') => {
                    // `&>file`, `&>>file`.
                    self.named_fd(&mut w);
                    end_word(&mut cmd, &mut w, &mut cond);
                    i += 2;
                    if b.get(i) == Some(&b'>') {
                        i += 1;
                    }
                    target = true;
                }
                b';' | b'&' | b'|' => {
                    end_word(&mut cmd, &mut w, &mut cond);
                    self.end_cmd(&mut cmd, cond);
                    i += 1;
                }
                b'(' | b')' | b'<' | b'>' if cond => {
                    end_word(&mut cmd, &mut w, &mut cond);
                    cmd.push(TWord {
                        text: (c as char).to_string(),
                        started: true,
                        ..TWord::default()
                    });
                    i += 1;
                }
                b'(' => {
                    if w.started || (!cmd.is_empty() && !at_command_position(&cmd)) {
                        // `name()`, `name ()`: a function definition, or
                        // syntax not followed. Either counts.
                        self.funcdef = true;
                        i += 1;
                    } else if b.get(i + 1) == Some(&b'(') {
                        match self.arith_close(i + 2) {
                            Some(end) => {
                                let body = self.text(i + 2, end);
                                self.arith.push(body);
                                i = end + 2;
                            }
                            None => i = self.commands(i + 1, Some(b')')),
                        }
                    } else {
                        self.end_cmd(&mut cmd, cond);
                        i = self.commands(i + 1, Some(b')'));
                    }
                }
                b')' => {
                    // Unbalanced (or a `case` pattern): not followed.
                    self.ok = false;
                }
                b'<' | b'>' if b.get(i + 1) == Some(&b'(') => {
                    self.named_fd(&mut w);
                    w.started = true;
                    w.procsub = true;
                    w.expands = true;
                    w.text.push_str("<()");
                    i = self.commands(i + 2, Some(b')'));
                }
                b'<' if b.get(i + 1) == Some(&b'<') && b.get(i + 2) != Some(&b'<') => {
                    self.named_fd(&mut w);
                    end_word(&mut cmd, &mut w, &mut cond);
                    i = self.heredoc_op(i + 2);
                }
                b'<' | b'>' => {
                    // `2>f`: the digits are a file descriptor.
                    if w.started
                        && !w.quoted
                        && !w.expands
                        && w.text.bytes().all(|c| c.is_ascii_digit())
                    {
                        w.redirect = true;
                    }
                    self.named_fd(&mut w);
                    end_word(&mut cmd, &mut w, &mut cond);
                    i += 1;
                    // `>>`, `<<<`, `>&`, `<&`, `>|`, `<>`.
                    while i < b.len() && matches!(b[i], b'<' | b'>' | b'&') {
                        i += 1;
                    }
                    if c == b'>' && b.get(i) == Some(&b'|') {
                        i += 1;
                    }
                    target = true;
                }
                b'#' if !w.started => {
                    while i < b.len() && b[i] != b'\n' {
                        i += 1;
                    }
                }
                b'\'' => {
                    w.started = true;
                    w.quoted = true;
                    i = self.single(i + 1, &mut w);
                }
                b'"' => {
                    w.started = true;
                    w.quoted = true;
                    i = self.dq(i + 1, b.len(), Some(b'"'), &mut w);
                }
                b'\\' => {
                    w.started = true;
                    w.quoted = true;
                    if let Some(&n) = b.get(i + 1) {
                        if n != b'\n' {
                            w.text.push(n as char);
                        }
                    }
                    i += 2;
                }
                b'`' => {
                    w.started = true;
                    w.expands = true;
                    w.text.push_str("$()");
                    i = self.commands(i + 1, Some(b'`'));
                }
                b'$' => {
                    w.started = true;
                    i = self.dollar(i, false, &mut w);
                }
                _ => {
                    w.started = true;
                    push_byte(&mut w.text, b, &mut i);
                }
            }
        }
        end_word(&mut cmd, &mut w, &mut cond);
        self.end_cmd(&mut cmd, cond);
        if close.is_some() {
            self.ok = false;
        }
        self.depth -= 1;
        i.min(b.len())
    }

    /// The word `w` directly before a redirection operator: `{NAME}` names
    /// a file descriptor and assigns NAME its number (bash). It is no
    /// argument; a NAME that is not plain lower case, or not a plain
    /// identifier at all, counts.
    fn named_fd(&mut self, w: &mut TWord) {
        let t = w.text.as_str();
        if !w.started || t.len() < 3 || !t.starts_with('{') || !t.ends_with('}') {
            return;
        }
        if w.quoted || w.expands || !plain_lower(&t[1..t.len() - 1]) {
            self.named_fd = true;
        }
        w.redirect = true;
    }

    /// Ends a simple command. A redirection's target is dropped, unless
    /// it is a process substitution (`bash < <(…)` runs it).
    fn end_cmd(&mut self, cmd: &mut Vec<TWord>, cond: bool) {
        if cond {
            // `[[` never closed before the command ended.
            self.ok = false;
        }
        cmd.retain(|w| !w.redirect || w.procsub);
        if !cmd.is_empty() {
            self.cmds.push(std::mem::take(cmd));
        }
    }

    /// A single-quoted span from `i`: inert.
    fn single(&mut self, i: usize, w: &mut TWord) -> usize {
        match self.b[i.min(self.b.len())..]
            .iter()
            .position(|&c| c == b'\'')
        {
            Some(n) => {
                w.text.push_str(&self.text(i, i + n));
                i + n + 1
            }
            None => {
                self.ok = false;
                self.b.len()
            }
        }
    }

    /// Double-quoted text (`term` `"`), or an unquoted here-document body
    /// (no `term`, up to `limit`): only `$` and backticks are read.
    fn dq(&mut self, mut i: usize, limit: usize, term: Option<u8>, w: &mut TWord) -> usize {
        let b = self.b;
        while i < limit && self.ok {
            let c = b[i];
            if Some(c) == term {
                return i + 1;
            }
            match c {
                b'\\' => {
                    let escapes = matches!(b.get(i + 1), Some(b'$' | b'`' | b'"' | b'\\' | b'\n'));
                    if escapes {
                        if b[i + 1] != b'\n' {
                            w.text.push(b[i + 1] as char);
                        }
                        i += 2;
                    } else {
                        w.text.push('\\');
                        i += 1;
                    }
                }
                b'$' => i = self.dollar(i, true, w),
                b'`' => {
                    w.expands = true;
                    w.text.push_str("$()");
                    i = self.commands(i + 1, Some(b'`'));
                }
                _ => push_byte(&mut w.text, b, &mut i),
            }
        }
        if term.is_some() {
            self.ok = false;
        }
        i.min(limit)
    }

    /// What a `$` at `i` starts. `in_dq`: inside double quotes or an
    /// unquoted here-document body.
    fn dollar(&mut self, i: usize, in_dq: bool, w: &mut TWord) -> usize {
        let b = self.b;
        match b.get(i + 1) {
            Some(b'(') => {
                w.expands = true;
                w.text.push_str("$()");
                if b.get(i + 2) == Some(&b'(') {
                    if let Some(end) = self.arith_close(i + 3) {
                        let body = self.text(i + 3, end);
                        self.arith.push(body);
                        return end + 2;
                    }
                }
                self.commands(i + 2, Some(b')'))
            }
            Some(b'{') => {
                w.expands = true;
                self.depth += 1;
                if self.depth > MAX_DEPTH {
                    self.ok = false;
                    return b.len();
                }
                let Some(end) = self.brace_close(i + 2, in_dq) else {
                    self.ok = false;
                    return b.len();
                };
                let body = self.text(i + 2, end);
                w.text.push_str("${");
                w.text.push_str(&body);
                w.text.push('}');
                self.params.push(body);
                // What the braces hold may hold more: `${x:-$(…)}`.
                let mut inner = TWord::default();
                self.dq(i + 2, end, None, &mut inner);
                self.depth -= 1;
                end + 1
            }
            Some(b'[') => {
                w.expands = true;
                w.text.push_str("$[]");
                match self.close_of(i + 2, b'[', b']') {
                    Some(end) => {
                        let body = self.text(i + 2, end);
                        self.arith.push(body);
                        end + 1
                    }
                    None => {
                        self.ok = false;
                        b.len()
                    }
                }
            }
            Some(b'\'') if !in_dq => {
                // `$'…'`: inert, but its text is not followed.
                w.expands = true;
                w.quoted = true;
                let mut j = i + 2;
                while j < b.len() && b[j] != b'\'' {
                    j += if b[j] == b'\\' { 2 } else { 1 };
                }
                if j >= b.len() {
                    self.ok = false;
                    return b.len();
                }
                j + 1
            }
            Some(b'"') if !in_dq => {
                w.quoted = true;
                self.dq(i + 2, b.len(), Some(b'"'), w)
            }
            Some(&c) if is_name_byte(c) && !c.is_ascii_digit() => {
                w.expands = true;
                let end = i + 1 + b[i + 1..].iter().take_while(|c| is_name_byte(**c)).count();
                w.text.push_str(&self.text(i, end));
                end
            }
            Some(&c) if c.is_ascii_digit() || b"#?@*$!-".contains(&c) => {
                w.expands = true;
                w.text.push_str(&self.text(i, i + 2));
                i + 2
            }
            _ => {
                w.text.push('$');
                i + 1
            }
        }
    }

    /// The index of the `)` of a `))` closing arithmetic opened before `j`.
    fn arith_close(&self, j: usize) -> Option<usize> {
        let b = self.b;
        let mut depth = 0usize;
        let mut k = j;
        while k < b.len() {
            match b[k] {
                b'(' => depth += 1,
                b')' if depth == 0 => {
                    return (b.get(k + 1) == Some(&b')')).then_some(k);
                }
                b')' => depth -= 1,
                _ => {}
            }
            k += 1;
        }
        None
    }

    /// The index of the `close` that ends what an `open` before `j` began.
    fn close_of(&self, j: usize, open: u8, close: u8) -> Option<usize> {
        let mut depth = 0usize;
        for (k, &c) in self.b.iter().enumerate().skip(j) {
            if c == open {
                depth += 1;
            } else if c == close {
                if depth == 0 {
                    return Some(k);
                }
                depth -= 1;
            }
        }
        None
    }

    /// The `}` that ends a `${` opened before `j`.
    fn brace_close(&self, j: usize, in_dq: bool) -> Option<usize> {
        let b = self.b;
        let mut depth = 0usize;
        let mut k = j;
        while k < b.len() {
            match b[k] {
                b'\\' => k += 1,
                b'\'' if !in_dq => k += b[k + 1..].iter().position(|&c| c == b'\'')? + 1,
                b'"' => {
                    k += 1;
                    while k < b.len() && b[k] != b'"' {
                        k += if b[k] == b'\\' { 2 } else { 1 };
                    }
                }
                b'$' if b.get(k + 1) == Some(&b'(') => k = self.close_of(k + 2, b'(', b')')?,
                b'{' => depth += 1,
                b'}' if depth == 0 => return Some(k),
                b'}' => depth -= 1,
                _ => {}
            }
            k += 1;
        }
        None
    }

    /// A here-document operator's delimiter, from just after `<<`.
    fn heredoc_op(&mut self, mut i: usize) -> usize {
        let b = self.b;
        let strip_tabs = b.get(i) == Some(&b'-');
        if strip_tabs {
            i += 1;
        }
        while i < b.len() && (b[i] == b' ' || b[i] == b'\t') {
            i += 1;
        }
        let (mut delim, mut quoted) = (Vec::new(), false);
        while i < b.len() && !b" \t\n;&|<>()".contains(&b[i]) {
            match b[i] {
                q @ (b'\'' | b'"') => {
                    quoted = true;
                    let Some(n) = b[i + 1..].iter().position(|&c| c == q) else {
                        self.ok = false;
                        return b.len();
                    };
                    delim.extend_from_slice(&b[i + 1..i + 1 + n]);
                    i += n + 2;
                }
                b'\\' => {
                    quoted = true;
                    if let Some(&n) = b.get(i + 1) {
                        delim.push(n);
                    }
                    i += 2;
                }
                b'$' => {
                    // A delimiter that looks expanded is not followed.
                    self.ok = false;
                    return b.len();
                }
                c => {
                    delim.push(c);
                    i += 1;
                }
            }
        }
        if delim.is_empty() {
            self.ok = false;
        }
        self.pending.push(Heredoc {
            delim,
            quoted,
            strip_tabs,
        });
        i.min(b.len())
    }

    /// The bodies of the pending here-documents, from `i` (a line start).
    fn heredoc_bodies(&mut self, mut i: usize) -> usize {
        let b = self.b;
        for h in std::mem::take(&mut self.pending) {
            let start = i;
            let mut body_end = None;
            while i < b.len() {
                let end = b[i..]
                    .iter()
                    .position(|&c| c == b'\n')
                    .map_or(b.len(), |n| i + n);
                let mut line = &b[i..end];
                if h.strip_tabs {
                    while let [b'\t', rest @ ..] = line {
                        line = rest;
                    }
                }
                let next = (end + 1).min(b.len());
                if line == h.delim.as_slice() {
                    body_end = Some(i);
                    i = next;
                    break;
                }
                i = next;
                if end == b.len() {
                    break;
                }
            }
            let Some(body_end) = body_end else {
                self.ok = false;
                return b.len();
            };
            if !h.quoted {
                let mut inner = TWord::default();
                self.dq(start, body_end, None, &mut inner);
            }
        }
        i
    }

    /// The names the line may set to a string (not a number): bash
    /// evaluates such a value as arithmetic when arithmetic reads the name,
    /// so `n='HOME=0'; (( n ))` sets HOME. Over-inclusive on purpose.
    fn string_names(&self) -> HashSet<String> {
        let mut out = HashSet::new();
        for p in &self.params {
            let len = p.bytes().take_while(|c| is_name_byte(*c)).count();
            if [":=", "="].iter().any(|op| p[len..].starts_with(op)) {
                out.insert(p[..len].to_string());
            }
        }
        for cmd in &self.cmds {
            let setter = command_index(cmd).is_some_and(|at| {
                matches!(
                    cmd[at].text.as_str(),
                    "read" | "mapfile" | "readarray" | "getopts" | "for" | "select" | "printf"
                )
            });
            for w in cmd {
                let t = w.text.as_str();
                let len = t.bytes().take_while(|c| is_name_byte(*c)).count();
                if is_assignment(w) {
                    let value = t[len..].trim_start_matches('+').trim_start_matches('=');
                    if w.expands || !value.bytes().all(|c| c.is_ascii_digit()) {
                        out.insert(t[..len].to_string());
                    }
                } else if setter {
                    let name = t.strip_prefix("-v").unwrap_or(t);
                    if !name.is_empty() && name.bytes().all(is_name_byte) {
                        out.insert(name.to_string());
                    }
                }
            }
        }
        out
    }

    fn verdict(&self) -> bool {
        if self.funcdef || self.named_fd {
            return true;
        }
        let strings = self.string_names();
        if self.arith.iter().any(|a| arith_unknown(a, &strings)) {
            return true;
        }
        if self.params.iter().any(|p| param_unknown(p, &strings)) {
            return true;
        }
        let is_git: Vec<bool> = self
            .cmds
            .iter()
            .map(|c| {
                let c: Vec<TWord> = c.iter().filter(|w| !w.redirect).cloned().collect();
                command_index(&c).is_some_and(|at| {
                    let t = &c[at].text;
                    !c[at].expands && (t == "git" || t.ends_with("/git"))
                })
            })
            .collect();
        // Git, or a command word that expands and so may be git.
        let maybe_git: Vec<bool> = self
            .cmds
            .iter()
            .zip(&is_git)
            .map(|(c, git)| {
                let c: Vec<TWord> = c.iter().filter(|w| !w.redirect).cloned().collect();
                *git || command_index(&c).is_some_and(|at| c[at].expands)
            })
            .collect();
        let last_git = is_git.iter().rposition(|g| *g);
        let gits = is_git.iter().filter(|g| **g).count();
        let last_maybe = maybe_git.iter().rposition(|g| *g);
        let maybes = maybe_git.iter().filter(|g| **g).count();
        // A loop runs what comes before a command after it as well.
        let looped =
            self.cmds.iter().flatten().any(|w| {
                !w.quoted && matches!(w.text.as_str(), "for" | "while" | "until" | "select")
            });
        // Commands are recorded as they end, so a `$(git …)` inside a
        // command word comes before it: only a git run after it (or in a
        // loop) can see what an expanding command word sets.
        self.cmds.iter().enumerate().any(|(k, c)| {
            let (git_after, maybe_after) = if looped {
                (
                    gits > usize::from(is_git[k]),
                    maybes > usize::from(maybe_git[k]),
                )
            } else {
                (
                    last_git.is_some_and(|j| j > k),
                    last_maybe.is_some_and(|j| j > k),
                )
            };
            command_unknown(c, git_after, maybe_after, &strings)
        })
    }
}

/// Appends the (UTF-8) character at `*i` and moves past it.
fn push_byte(text: &mut String, b: &[u8], i: &mut usize) {
    let len = match b[*i] {
        c if c < 0x80 => 1,
        c if c >= 0xF0 => 4,
        c if c >= 0xE0 => 3,
        _ => 2,
    };
    let end = (*i + len).min(b.len());
    text.push_str(&String::from_utf8_lossy(&b[*i..end]));
    *i = end;
}

fn end_word(cmd: &mut Vec<TWord>, w: &mut TWord, cond: &mut bool) {
    if !w.started {
        return;
    }
    let w = std::mem::take(w);
    if !w.quoted && !w.expands {
        if w.text == "[[" && at_command_position(cmd) {
            *cond = true;
        } else if w.text == "]]" && *cond {
            *cond = false;
        }
    }
    cmd.push(w);
}

/// Every word so far is a reserved word: the next one is a command word.
fn at_command_position(cmd: &[TWord]) -> bool {
    cmd.iter()
        .all(|w| !w.quoted && !w.expands && RESERVED.contains(&w.text.as_str()))
}

/// `NAME=…` or `NAME+=…` (a subscript is judged on its own).
fn is_assignment(w: &TWord) -> bool {
    let t = &w.text;
    let name_len = t.bytes().take_while(|c| is_name_byte(*c)).count();
    name_len > 0
        && !t.as_bytes()[0].is_ascii_digit()
        && (t[name_len..].starts_with('=') || t[name_len..].starts_with("+="))
}

/// `name[…]=…` or `name[…]+=…`.
fn is_subscript_assignment(text: &str) -> bool {
    let name_len = text.bytes().take_while(|c| is_name_byte(*c)).count();
    if name_len == 0 || !text[name_len..].starts_with('[') {
        return false;
    }
    text[name_len..].rfind(']').is_some_and(|k| {
        text[name_len + k + 1..].starts_with('=') || text[name_len + k + 1..].starts_with("+=")
    })
}

/// Where the command word of a simple command is: past reserved words,
/// assignments and `builtin`/`command` (with their options). `command -v`
/// and `-V` only print where a name is found: no command runs.
fn command_index(cmd: &[TWord]) -> Option<usize> {
    let mut at = 0;
    let mut wrapped = false;
    let mut command = false;
    while let Some(w) = cmd.get(at) {
        let t = w.text.as_str();
        let plain = !w.quoted && !w.expands;
        if !wrapped && ((plain && RESERVED.contains(&t)) || is_assignment(w)) {
            at += 1;
        } else if plain && (t == "builtin" || t == "command") {
            wrapped = true;
            command |= t == "command";
            at += 1;
        } else if wrapped && t.starts_with('-') {
            if command
                && plain
                && t[1..].bytes().all(|c| b"pvV".contains(&c))
                && t.contains(['v', 'V'])
            {
                return None;
            }
            at += 1;
        } else {
            return Some(at);
        }
    }
    None
}

/// Does a name an assignment sets leave git's environment unknown?
fn bad_name(w: Option<&TWord>) -> bool {
    match w {
        Some(w) => w.expands || !plain_lower(&w.text),
        // `read` alone sets `REPLY`, `mapfile` `MAPFILE`: upper case.
        None => true,
    }
}

/// `runs_git`: a git runs after `cmd` (or in a loop with it); `maybe_git`:
/// so does git or a command word that expands.
fn command_unknown(
    cmd: &[TWord],
    runs_git: bool,
    maybe_git: bool,
    strings: &HashSet<String>,
) -> bool {
    if cmd.iter().any(|w| is_subscript_assignment(&w.text)) {
        return true;
    }
    let fed = cmd.iter().any(|w| w.procsub);
    let cmd: Vec<TWord> = cmd.iter().filter(|w| !w.redirect).cloned().collect();
    let Some(at) = command_index(&cmd) else {
        return false;
    };
    let word = &cmd[at];
    let args: Vec<TWord> = cmd[at + 1..]
        .iter()
        .filter(|w| !w.procsub)
        .cloned()
        .collect();
    let args = args.as_slice();
    if word.expands {
        // It may be `eval`, `read GIT_DIR` or a shell reading `<(…)`.
        return runs_git || fed;
    }
    let name = word.text.rsplit('/').next().unwrap_or("");
    if SHELLS.contains(&name) && fed {
        return true;
    }
    match name {
        "eval" | "source" | "." | "trap" | "alias" | "enable" | "case" | "function" => true,
        "unset" => args.iter().any(|a| a.text.contains('[') || a.expands),
        "read" => read_unknown(args),
        "mapfile" | "readarray" => mapfile_unknown(args),
        "getopts" => {
            let operands: Vec<&TWord> = args.iter().filter(|a| !a.text.starts_with('-')).collect();
            operands.len() >= 2 && bad_name(operands.get(1).copied())
        }
        "printf" => printf_unknown(args),
        "wait" => wait_unknown(args),
        "set" => set_unknown(args),
        // `hash -p FILE git` (bash) and `hash git=FILE` (zsh) run FILE as
        // git: only `-r`, `-l`, `-t` and plain names pass.
        "hash" => args.iter().any(|a| {
            a.expands || !(matches!(a.text.as_str(), "-r" | "-l" | "-t") || is_plain_word(&a.text))
        }),
        // zsh's `cd old new` substitutes, `cd +1` rotates the stack:
        // one operand, not a stack entry, and only `-L`/`-P`.
        "cd" | "pushd" => cd_unknown(args, name == "pushd"),
        "popd" => !args.is_empty(),
        // zsh's `type` takes `whence` options (`-f`, `-c` load an
        // autoloaded function): plain names only.
        "type" => args.iter().any(|a| a.expands || !is_plain_word(&a.text)),
        // zsh's `which` is `whence -c`: it loads an autoloaded function it
        // prints. Only names from `EXTERNAL` (which run that function
        // anyway), and no option.
        "which" => args
            .iter()
            .any(|a| a.expands || !EXTERNAL.contains(&a.text.as_str())),
        // `dirs` with an operand sets zsh's directory stack.
        "dirs" => args
            .iter()
            .any(|a| a.expands || !matches!(a.text.as_str(), "-c" | "-l" | "-p" | "-v")),
        // zsh evaluates their operand as arithmetic (`shift` takes an array
        // name too): a literal number only.
        "shift" | "exit" | "return" | "break" | "continue" => {
            args.len() > 1
                || args
                    .iter()
                    .any(|a| a.expands || !a.text.bytes().all(|c| c.is_ascii_digit()))
        }
        "kill" => args.iter().any(|a| {
            let t = a.text.strip_prefix(['-', '%']).unwrap_or(&a.text);
            a.expands || t.is_empty() || !t.bytes().all(|c| c.is_ascii_alphanumeric())
        }),
        "ulimit" | "times" => args
            .iter()
            .any(|a| a.expands || !(is_plain_word(&a.text) || is_option(&a.text))),
        "umask" => args.iter().any(|a| {
            a.expands
                || !a
                    .text
                    .bytes()
                    .all(|c| b"01234567ugoa=+-,rwxXst".contains(&c))
        }),
        // `GitEnv` notes the names; zsh's `export`/`readonly` take every
        // `typeset` flag (`-T` ties, `-n` names a reference): only `-p`.
        "export" | "readonly" => args
            .iter()
            .any(|a| a.text.starts_with(['-', '+']) && !matches!(a.text.as_str(), "-p" | "--")),
        "for" | "select" => args.first().is_some_and(|a| bad_name(Some(a))),
        "let" => args
            .iter()
            .any(|a| a.quoted || arith_unknown(&a.text, strings)),
        "declare" | "typeset" | "local" => args.iter().any(|a| {
            let flags = a.text.starts_with(['-', '+']) && !a.quoted;
            (flags && a.text.contains(['n', 'i'])) || a.text.contains('[') || a.expands
        }),
        "test" | "[" => {
            args.iter().any(|a| a.text == "-v") && args.iter().any(|a| a.text.contains('['))
        }
        "[[" => cond_unknown(args, strings),
        // Any other word may be a builtin, a function or an alias that
        // assigns (zsh's `zformat`, `repeat`): fail closed before git.
        _ => {
            maybe_git
                && !word.text.contains('/')
                && !NON_ASSIGNING.contains(&name)
                && !EXTERNAL.contains(&name)
        }
    }
}

/// `read [-ers] [-a NAME] [-d D] [-i T] [-n N] [-N N] [-p P] [-t T] [-u FD] NAME…`.
fn read_unknown(args: &[TWord]) -> bool {
    let mut names: Vec<&TWord> = Vec::new();
    let mut array = false;
    let mut k = 0;
    let mut options = true;
    while let Some(w) = args.get(k) {
        k += 1;
        if options && w.text == "--" {
            options = false;
            continue;
        }
        if options && w.text.starts_with('-') && w.text.len() > 1 {
            for (n, ch) in w.text[1..].char_indices() {
                if "adinNptu".contains(ch) {
                    let attached = &w.text[1 + n + ch.len_utf8()..];
                    let value = if attached.is_empty() {
                        k += 1;
                        args.get(k - 1).cloned()
                    } else {
                        Some(TWord {
                            text: attached.to_string(),
                            expands: w.expands,
                            ..TWord::default()
                        })
                    };
                    if ch == 'a' {
                        array = true;
                        if bad_name(value.as_ref()) {
                            return true;
                        }
                    }
                    break;
                }
            }
            continue;
        }
        options = false;
        names.push(w);
    }
    if names.is_empty() {
        return !array;
    }
    names.into_iter().any(|n| bad_name(Some(n)))
}

/// `mapfile [-d D] [-n N] [-O O] [-s S] [-t] [-u FD] [-C CB] [-c Q] [NAME]`.
/// A callback (`-C`) runs code: it counts.
fn mapfile_unknown(args: &[TWord]) -> bool {
    let mut names: Vec<&TWord> = Vec::new();
    let mut k = 0;
    while let Some(w) = args.get(k) {
        k += 1;
        if w.text.starts_with('-') && w.text.len() > 1 {
            for (n, ch) in w.text[1..].char_indices() {
                if ch == 'C' {
                    return true;
                }
                if "dnOsuc".contains(ch) {
                    if w.text[1 + n + 1..].is_empty() {
                        k += 1;
                    }
                    break;
                }
            }
            continue;
        }
        names.push(w);
    }
    names.len() > 1 || bad_name(names.first().copied())
}

/// `printf -v NAME …`: counts whatever NAME is. Kept stricter than the
/// other named forms, as the guard pinned it before (`corpus_global_options`).
/// A word that expands may expand to `-vNAME`: it counts too.
fn printf_unknown(args: &[TWord]) -> bool {
    for w in args {
        if w.expands || w.text.starts_with("-v") {
            return true;
        }
        if !w.text.starts_with('-') || w.text == "--" {
            return false;
        }
    }
    false
}

/// `-x`, `-xy`: an option of letters only.
fn is_option(t: &str) -> bool {
    t.len() > 1 && t.starts_with('-') && t[1..].bytes().all(|c| c.is_ascii_alphabetic())
}

/// `cd`/`pushd`: `-L`/`-P`, then at most one operand that is no stack entry
/// (`+1`, `-1`) and no option (`-q`); `-` alone is `OLDPWD`. `pushd`
/// needs its operand (alone it swaps the stack).
fn cd_unknown(args: &[TWord], pushd: bool) -> bool {
    let mut operands = 0;
    let mut options = true;
    for a in args {
        let t = a.text.as_str();
        if options && !a.expands && matches!(t, "-L" | "-P") {
            continue;
        }
        if options && !a.expands && t == "--" {
            options = false;
            continue;
        }
        options = false;
        if !a.expands && t != "-" && t.starts_with(['+', '-']) {
            return true;
        }
        operands += 1;
    }
    operands > 1 || (pushd && operands == 0)
}

/// A word of letters, digits, `_`, `-` and `.` that is not an option.
fn is_plain_word(t: &str) -> bool {
    !t.is_empty()
        && !t.starts_with('-')
        && t.bytes().all(|c| is_name_byte(c) || c == b'-' || c == b'.')
}

/// `wait [-fn] [-p NAME] [ID…]` (bash 5.1+): `-p`, attached or not, counts
/// whatever NAME is, as does a word that expands where an option may be.
fn wait_unknown(args: &[TWord]) -> bool {
    for w in args {
        if w.expands {
            return true;
        }
        if !w.text.starts_with('-') || w.text == "--" {
            return false;
        }
        if w.text.contains('p') {
            return true;
        }
    }
    false
}

/// `set [-+FLAGS] [-+o NAME] [--] [ARG…]`: `-a`/`-k` (`allexport`,
/// `keyword`) export what is set; an option off the known lists, or a word
/// that expands where an option may be, counts. Positional arguments
/// (`set -- a b`) set nothing git reads.
fn set_unknown(args: &[TWord]) -> bool {
    let mut k = 0;
    while let Some(w) = args.get(k) {
        k += 1;
        if w.expands {
            return true;
        }
        let t = w.text.as_str();
        if t == "--" || t == "-" || !t.starts_with(['-', '+']) {
            return false;
        }
        for ch in t[1..].chars() {
            if ch == 'o' {
                // `set -o` alone prints the options.
                if let Some(o) = args.get(k) {
                    k += 1;
                    if o.expands || !SET_O_KNOWN.contains(&o.text.as_str()) {
                        return true;
                    }
                }
            } else if !SET_FLAGS_KNOWN.contains(ch) {
                return true;
            }
        }
    }
    false
}

/// `[[ … ]]`: `-v` with a subscript, or an arithmetic comparison with an
/// operand that is not a constant.
fn cond_unknown(args: &[TWord], strings: &HashSet<String>) -> bool {
    let words: Vec<&TWord> = args
        .iter()
        .take_while(|a| a.text != "]]" || a.quoted)
        .collect();
    if words.iter().any(|a| a.text == "-v") && words.iter().any(|a| a.text.contains('[')) {
        return true;
    }
    let arith_ops = ["-eq", "-ne", "-lt", "-gt", "-le", "-ge"];
    if !words
        .iter()
        .any(|a| !a.quoted && arith_ops.contains(&a.text.as_str()))
    {
        return false;
    }
    words.iter().any(|a| {
        let t = a.text.as_str();
        let structural =
            !a.quoted && (arith_ops.contains(&t) || matches!(t, "!" | "&&" | "||" | "(" | ")"));
        // A constant, `$#`, or a name (`n`, `$n`) the line never sets to a
        // string: arithmetic evaluation reads it, `arith_unknown`.
        let readable = !t.is_empty() && !a.quoted && !arith_unknown(t, strings);
        !structural && !readable
    })
}

/// Does an arithmetic body assign to, or read, a name that is not plain
/// lower case, or read one the line may set to a string (`strings`)? A
/// `$name` is read as the name; any other expansion counts.
fn arith_unknown(body: &str, strings: &HashSet<String>) -> bool {
    let body = body.replace("$#", "0").replace("$?", "0");
    let b0 = body.as_bytes();
    let dollar_name = |k: usize| {
        b0.get(k + 1)
            .is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_')
    };
    if body.contains(['`', '\'', '"', '\\', '['])
        || body.match_indices('$').any(|(k, _)| !dollar_name(k))
    {
        return true;
    }
    let body = body.replace('$', " ");
    let b = body.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c.is_ascii_digit() {
            while i < b.len() && (is_name_byte(b[i]) || b[i] == b'#' || b[i] == b'@') {
                i += 1;
            }
            continue;
        }
        if c.is_ascii_alphabetic() || c == b'_' {
            let s = i;
            while i < b.len() && is_name_byte(b[i]) {
                i += 1;
            }
            let name = &body[s..i];
            if !plain_lower(name) || strings.contains(name) {
                return true;
            }
            continue;
        }
        i += 1;
    }
    false
}

/// Does what a `${…}` holds assign, run code, or evaluate arithmetic that
/// may assign? A plain read does not.
fn param_unknown(p: &str, strings: &HashSet<String>) -> bool {
    let b = p.as_bytes();
    let Some(&first) = b.first() else {
        return true;
    };
    let mut i = 0;
    let length = first == b'#' && p != "#";
    if first == b'!' {
        // `${!}` is a number; `${!x}` reads a name held in x.
        return p != "!";
    }
    if length {
        i = 1;
    }
    let s = i;
    match b.get(i) {
        Some(&c) if c.is_ascii_alphabetic() || c == b'_' => {
            while i < b.len() && is_name_byte(b[i]) {
                i += 1;
            }
        }
        Some(c) if c.is_ascii_digit() => {
            while i < b.len() && b[i].is_ascii_digit() {
                i += 1;
            }
        }
        Some(c) if b"@*#?$-0".contains(c) => i += 1,
        _ => return true,
    }
    let name = &p[s..i];
    if b.get(i) == Some(&b'[') {
        let Some(k) = p[i..].find(']') else {
            return true;
        };
        let sub = &p[i + 1..i + k];
        let constant = sub == "@"
            || sub == "*"
            || (!sub.is_empty() && sub.bytes().all(|c| c.is_ascii_digit()));
        if !constant {
            return true;
        }
        i += k + 1;
    }
    let rest = &p[i..];
    if rest.is_empty() {
        return false;
    }
    if length {
        return true;
    }
    // `${X:?}` reads, but a check on what git reads fails closed as well.
    if [":=", "=", ":?", "?"].iter().any(|op| rest.starts_with(op)) {
        return !plain_lower(name);
    }
    if [":-", ":+", "-", "+", "#", "%", "/", "^", ","]
        .iter()
        .any(|op| rest.starts_with(op))
    {
        return false;
    }
    if let Some(expr) = rest.strip_prefix(':') {
        // `${x:offset:length}`: arithmetic.
        return expr.split(':').any(|e| arith_unknown(e, strings));
    }
    // `${x@P}` expands a prompt string, and anything else is not followed.
    true
}

#[cfg(test)]
mod tests {
    use super::unparsed_construct;

    #[test]
    fn reads_and_inert_text_do_not_count() {
        for line in [
            "git status",
            "git add .",
            "while read f; do git add \"$f\"; done < list.txt",
            "git ls-files | while read -r f; do wc -l \"$f\"; done",
            "while read l; do echo \"$l\"; done < <(git ls-files)",
            "for f in *.rs; do git add \"$f\"; done",
            "git commit -m \"$(cat <<'EOF'\nfix foo() and ((x)) [[y]] <(z) eval read GIT_DIR\nEOF\n)\"",
            "git commit -m 'fix foo() ((x)) ${GIT_DIR:-y}' # read GIT_DIR",
            "echo ${CC:-gcc}; git status",
            "echo \"${a[@]}\" ${#x} ${x%.rs}; git status",
            "[[ -f x ]] && git status",
            "[[ $# -gt 0 ]] && git status",
            "diff <(git show a) <(git show b)",
            "echo $((1 + 2)); (( n = 0 )); git status",
            "echo $((n + 1)); (( n == 1 )) && git status",
            "[[ $n -eq 1 ]] && git status",
            "mapfile -t files < <(git ls-files); git status",
            "x=$(git rev-parse HEAD); git log \"$x\"",
            "echo ${x:=y}; git status",
            "$(git rev-parse --show-toplevel)/x.sh",
            "\"$(git rev-parse --show-toplevel)/scripts/test.sh\" --all",
            "cat <<EOF\nplain $x text\nEOF\ngit status",
        ] {
            assert!(!unparsed_construct(line), "{line:?}");
        }
    }

    #[test]
    fn assigning_and_opaque_constructs_count() {
        for line in [
            "while read GIT_DIR; do git status; done",
            "read -p 'x: ' HOME; git status",
            "read; git status",
            "read \"$n\"; git status",
            "for GIT_DIR in a; do git status; done",
            "select http_proxy in a; do git fetch; done",
            "getopts ab GIT_DIR; git status",
            "printf -v GIT_DIR %s x; git status",
            "printf -vHOME %s x; git status",
            "mapfile GIT_DIR < f; git status",
            "mapfile -C cb x < f; git status",
            "let X=1; git status",
            "let n=n+1; git status",
            "i=x; (( i++ )); git status",
            "read n; echo $((n)); git status",
            "echo $(( X = 1 )); git status",
            "echo $[ X = 1 ]; git status",
            "echo ${GIT_DIR:=/x}; git status",
            "echo ${x:-${GIT_DIR=/x}}; git status",
            "echo ${x:-$(read GIT_DIR)}; git status",
            "echo ${y:X=1:2}; git status",
            "echo ${a[i]}; git status",
            "echo ${!x}; git status",
            "echo ${x@P}; git status",
            "[[ 1 -eq X=1 ]]; git status",
            "x=a; [[ $x -eq 1 ]]; git status",
            "[[ -v a[X=1] ]]; git status",
            "test -v 'a[i]'; git status",
            "eval x; git status",
            ": ${GIT_PAGER:?}; git log",
            "\\eval x; git status",
            "e\"va\"l x; git status",
            "source f; git status",
            "builtin . f; git status",
            "trap 'x' EXIT; git status",
            "f() { :; }; git status",
            "f () { :; }; git status",
            "function f { :; }; git status",
            "a[1]=x; git status",
            "unset 'a[i]'; git status",
            "declare -n r=GIT_DIR; git status",
            "local -gn r=GIT_DIR; git status",
            "typeset -i n; git status",
            "declare a[1]=x; git status",
            "bash <(echo x); git status",
            "source <(echo x); git status",
            "E=eval; $E x; git status",
            "case $x in a) git status;; esac",
            // Not followed to its end.
            "git status \"unclosed",
            "git status; cat <<EOF\nnever closed",
            "git status; echo $(",
        ] {
            assert!(unparsed_construct(line), "{line:?}");
        }
    }

    #[test]
    fn quote_and_nesting_tricks_around_assignments_count() {
        for line in [
            // `"a]]b"` does not end the `[[`.
            "[[ \"a]]b\" -eq X=1 ]]; git status",
            "[[ 'x]]' == y && X=1 -eq 1 ]]; git status",
            // Nested braces and quotes inside `${…}`.
            "echo ${x:-\"}\"}${GIT_DIR:=/x}; git status",
            "echo \"${x:-'}'}${GIT_DIR:=/x}\"; git status",
            "echo ${x:-$(echo })${GIT_DIR=/x}}; git status",
            "echo ${x:-${y:-${HOME:=/x}}}; git status",
            // A subscript that assigns, whatever its quoting.
            "echo \"${a[X=1]}\"; git status",
            "echo 'a[X=1]'; git status",
            // An assignment inside a substitution inside double quotes.
            "git log \"$(read GIT_DIR)\"",
            "git log \"`read GIT_DIR`\"",
            // An unquoted here-document body is read for `$`.
            "cat <<EOF\n${GIT_DIR:=/x}\nEOF\ngit status",
            "cat <<EOF\n$(read GIT_DIR)\nEOF\ngit status",
        ] {
            assert!(unparsed_construct(line), "{line:?}");
        }
    }

    #[test]
    fn named_fd_redirections_that_assign_count() {
        for line in [
            "exec {GIT_DIR}>x; git status",
            "{GIT_DIR}>x git status",
            ": {GIT_INDEX_FILE}<y; git commit -m m",
            "exec {GIT_DIR}>>x; git status",
            "exec {GIT_DIR}>&-; git status",
            "exec {GIT_DIR}<&0; git status",
            "exec {GIT_DIR}<>x; git status",
            "exec {GIT_DIR}>|x; git status",
            "exec {HOME}<<<x; git status",
            "exec {GIT_DIR}<<EOF\nx\nEOF\ngit status",
            "exec {http_proxy}>x; git fetch",
            // Not a plain identifier: not followed.
            "exec {$x}>f; git status",
            "exec {a-b}>f; git status",
            "exec {\"GIT_DIR\"}>f; git status",
            "git status; exec {GIT_DIR}>x",
        ] {
            assert!(unparsed_construct(line), "{line:?}");
        }
        for line in [
            "exec {fd}>log; echo hi",
            "exec {fd}>log; git status",
            "exec {fd}>&-; git status",
            "exec 3>log; git status",
            "echo {GIT_DIR} >x; git status",
        ] {
            assert!(!unparsed_construct(line), "{line:?}");
        }
    }

    #[test]
    fn builtins_that_may_assign_count() {
        for line in [
            "wait -p GIT_DIR; git status",
            "wait -pGIT_DIR; git status",
            "wait -n -p GIT_DIR; git status",
            "wait -np GIT_DIR; git status",
            "wait -f -p x; git status",
            "wait $o; git status",
            "coproc GIT_DIR { :; }; git status",
            "coproc { :; }; git status",
            "coproc cat; git status",
            "set -a; http_proxy=x; git fetch",
            "set -ea; git status",
            "set -o allexport; git status",
            "set -k; git status GIT_DIR=/x",
            "set $x; git status",
            "shopt -s extglob; git status",
            "compgen -V GIT_DIR x; git status",
            "compgen -F f x; git status",
            "complete -F f x; git status",
            "fc -s; git status",
            "bind -x '\"x\": y'; git status",
            "hash -p /x/evil git; git status",
            "printf \"$f\" x; git status",
            "printf $f x; git status",
            "builtin wait -p GIT_DIR; git status",
            // zsh builtins that assign or run code.
            "print -v GIT_DIR x; git status",
            "zparseopts -A GIT_DIR a; git status",
            "vared GIT_DIR; git status",
            "setopt allexport; git status",
            "emulate sh -c 'export GIT_DIR=/x'; git status",
            "zformat -f GIT_DIR x; git status",
            "zregexparse a b x; git status",
            "repeat 1 GIT_DIR=x; git status",
            "unhash git; git status",
            "hash git=/x/evil; git status",
            "strftime -s GIT_DIR %s 0; git status",
            "stat -A GIT_DIR f; git status",
            // Any word off the known lists: a function or alias may assign.
            "mytool; git status",
            "command mytool; git status",
            "command -p mytool; git status",
            // Builtins whose arguments mean other things in zsh.
            "set -P; git status",
            "set -T; git status",
            "set -A GIT_DIR x; git status",
            "set -o ALL_EXPORT; git status",
            "set -o physical; git status",
            "dirs +1; git status",
            "dirs -- x; git status",
            "dirs $d; git status",
            "shift GIT_DIR; git status",
            "shift $n; git status",
            "break GIT_DIR=1; git status",
            "exit $x; git status",
            "cd a b; git status",
            "cd +1; git status",
            "cd -q x; git status",
            "pushd +1; git status",
            "pushd; git status",
            "popd +1; git status",
            "export -n r=GIT_DIR; git status",
            "readonly -T x X; git status",
            "kill -s $s 1; git status",
            "umask $m; git status",
            "ulimit -n $n; git status",
            "r; git status",
            "zcompile f; git status",
            "bindkey -s x y; git status",
            "compdef _f git; git status",
            "compctl -K f git; git status",
            "which mytool; git status",
            "which -a git; git status",
            "whence -c f; git status",
            "where f; git status",
            "git log $(which $p)",
            "type -f f; git status",
            "type $f; git status",
            "rehash; git status",
            "disable -r if; git status",
            "limit; git status",
            "unlimit; git status",
            "ttyctl -f; git status",
            "mytool && git push",
            "mytool; $g status",
            "while true; do git status; mytool; done",
        ] {
            assert!(unparsed_construct(line), "{line:?}");
        }
        for line in [
            "set -e; git status",
            "set -euo pipefail; git status",
            "set -x; git status",
            "set +e; git status",
            "set -- a b; git status",
            "wait; git status",
            "wait 12; git status",
            "wait -n; git status",
            "cd x && git status",
            "pushd x && git status",
            "echo hi; git status",
            "true; git status",
            ": ; git status",
            "test -f x && git status",
            "[ -f x ] && git status",
            "pwd; git status",
            "type git; git status",
            "hash git; git status",
            "umask 022; git status",
            "printf '%s\\n' \"$x\"; git status",
            "export LANG=C; git status",
            "ls; git status",
            "dirs; git status",
            "dirs -v; git status",
            "shift; git status",
            "shift 2; git status",
            "exit 1; git status",
            "cd -P x && git status",
            "cd - && git status",
            "cd \"$d\" && git status",
            "popd; git status",
            "kill -9 123; git status",
            "kill %1; git status",
            "ulimit -n 1024; git status",
            "umask u=rwx,g=rx; git status",
            "export -p; git status",
            "command -v mytool && git status",
            "git log \"$(command -v mytool)\"",
            "which git; git status",
            "git log $(which python)",
            "cargo test && git commit -m m",
            "./build.sh && git status",
            "/usr/bin/zformat x; git status",
            // Nothing after it may be git.
            "git status; mytool",
            "git log | mytool",
            "mytool; echo hi",
        ] {
            assert!(!unparsed_construct(line), "{line:?}");
        }
    }
}
