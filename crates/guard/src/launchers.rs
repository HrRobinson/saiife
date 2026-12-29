//! Programs that start the command named behind them, with more around it than a
//! wrapper has (`wrappers`): as another user, traced, in a sandbox, without a
//! terminal. The rules may name them (`doas`, `systemd-run --user`) and they open
//! files of their own, so they are not peeled: the line is judged as it is written,
//! and once more without them. Only a deny comes of that second reading.
//!
//! A table of options is never complete: versions differ. An option it does not have,
//! or that is written short, may take the next word or not, so the line is read both
//! ways (`Options::starts`).

use std::collections::{BTreeSet, HashSet};

use crate::getopt::{flag, opt, req, Opt, Resolved, Spec};
use crate::lexer::{words_end, Word};
use crate::wrappers::{command_of, command_words};

/// How many readings without a launcher one command gets. A line that needs more is
/// not judged but denied (`Engine::launched_phase`).
pub(crate) const MAX_READINGS: usize = 8;

/// How a launcher reads its own options.
enum Options {
    /// With getopt. The letters are options that take the next word in some versions
    /// only.
    Getopt(&'static Spec<'static>, &'static str),
    /// Word by word: whether an option takes the next one. No short forms, no bundles.
    Words(fn(&str) -> bool),
}

/// OpenBSD `doas`.
const DOAS: Spec<'static> = Spec::new("+a:C:Lnsu:", &[]);

/// util-linux 2.42 `runuser -u USER COMMAND`; without `-u` it is `su`.
const RUNUSER: Spec<'static> = Spec::new(
    "+u:mpw:g:G:lc:fs:PThV",
    &[
        req("user", 'u'),
        flag("preserve-environment", 'p'),
        req("whitelist-environment", 'w'),
        req("group", 'g'),
        req("supp-group", 'G'),
        flag("login", 'l'),
        req("command", 'c'),
        req("session-command", 'C'),
        flag("fast", 'f'),
        req("shell", 's'),
        flag("pty", 'P'),
        flag("no-pty", 'T'),
        flag("help", 'h'),
        flag("version", 'V'),
    ],
);

/// `strace` 6, from its source.
const STRACE: Spec<'static> = Spec::new(
    "+a:Ab:cCdDe:E:fFhiI:knNo:O:p:P:qrs:S:tTu:U:vVwxX:yYzZ",
    &[
        req("columns", 'a'),
        flag("output-append-mode", 'A'),
        req("detach-on", 'b'),
        flag("summary-only", 'c'),
        flag("summary", 'C'),
        flag("debug", 'd'),
        opt("daemonize", '\0'),
        opt("daemonised", '\0'),
        opt("daemonized", '\0'),
        req("env", 'E'),
        flag("follow-forks", '\0'),
        flag("output-separately", '\0'),
        flag("help", 'h'),
        flag("instruction-pointer", 'i'),
        req("interruptible", 'I'),
        flag("kill-on-exit", '\0'),
        opt("stack-trace", '\0'),
        opt("stack-traces", '\0'),
        req("stack-trace-frame-limit", '\0'),
        req("syscall-limit", '\0'),
        flag("syscall-number", 'n'),
        flag("arg-names", 'N'),
        req("output", 'o'),
        req("summary-syscall-overhead", 'O'),
        req("attach", 'p'),
        req("trace-path", 'P'),
        opt("relative-timestamps", 'r'),
        req("string-limit", 's'),
        req("summary-sort-by", 'S'),
        opt("absolute-timestamps", '\0'),
        opt("timestamps", '\0'),
        opt("syscall-times", 'T'),
        req("user", 'u'),
        req("summary-columns", 'U'),
        flag("no-abbrev", 'v'),
        flag("version", 'V'),
        flag("summary-wall-clock", 'w'),
        opt("strings-in-hex", '\0'),
        req("const-print-style", 'X'),
        flag("pidns-translation", '\0'),
        flag("successful-only", 'z'),
        flag("failed-only", 'Z'),
        flag("failing-only", 'Z'),
        flag("seccomp-bpf", '\0'),
        opt("tips", '\0'),
        req("argv0", '\0'),
        flag("always-show-pid", '\0'),
        req("color", '\0'),
        opt("hyperlink", '\0'),
        req("trace", '\0'),
        req("trace-fds", '\0'),
        req("abbrev", '\0'),
        req("verbose", '\0'),
        req("raw", '\0'),
        req("signals", '\0'),
        req("status", '\0'),
        req("read", '\0'),
        req("write", '\0'),
        req("fault", '\0'),
        req("inject", '\0'),
        req("kvm", '\0'),
        opt("namespace", '\0'),
        opt("quiet", '\0'),
        opt("silent", '\0'),
        opt("silence", '\0'),
        opt("decode-fds", '\0'),
        req("decode-pids", '\0'),
        opt("secontext", '\0'),
    ],
);

/// `ltrace` 0.7, from its source.
const LTRACE: Spec<'static> = Spec::new(
    "+Cw:cfhiLrStTVba:A:D:e:F:l:n:o:p:s:u:x:",
    &[
        req("align", 'a'),
        req("config", 'F'),
        req("debug", 'D'),
        flag("demangle", 'C'),
        req("indent", 'n'),
        flag("help", 'h'),
        req("library", 'l'),
        req("output", 'o'),
        flag("version", 'V'),
        flag("no-signals", 'b'),
        req("where", 'w'),
    ],
);

/// systemd 258 `systemd-run`.
const SYSTEMD_RUN: Spec<'static> = Spec::new(
    "+hrC:H:M:E:p:tTPqvGdRSu:",
    &[
        flag("help", 'h'),
        flag("version", '\0'),
        flag("user", '\0'),
        flag("system", '\0'),
        req("capsule", 'C'),
        flag("scope", '\0'),
        req("unit", 'u'),
        req("description", '\0'),
        req("slice", '\0'),
        flag("slice-inherit", '\0'),
        flag("remain-after-exit", 'r'),
        req("expand-environment", '\0'),
        flag("send-sighup", '\0'),
        req("host", 'H'),
        req("machine", 'M'),
        req("service-type", '\0'),
        flag("wait", '\0'),
        req("uid", '\0'),
        req("gid", '\0'),
        req("nice", '\0'),
        req("setenv", 'E'),
        req("property", 'p'),
        flag("tty", 't'),
        flag("pty", 't'),
        flag("pty-late", 'T'),
        flag("pipe", 'P'),
        flag("quiet", 'q'),
        flag("verbose", 'v'),
        req("on-active", '\0'),
        req("on-boot", '\0'),
        req("on-startup", '\0'),
        req("on-unit-active", '\0'),
        req("on-unit-inactive", '\0'),
        req("on-calendar", '\0'),
        flag("on-timezone-change", '\0'),
        flag("on-clock-change", '\0'),
        req("timer-property", '\0'),
        req("path-property", '\0'),
        req("socket-property", '\0'),
        flag("no-block", '\0'),
        flag("no-ask-password", '\0'),
        flag("collect", 'G'),
        req("working-directory", '\0'),
        flag("same-dir", 'd'),
        flag("shell", 'S'),
        req("job-mode", '\0'),
        flag("ignore-failure", '\0'),
        req("background", '\0'),
        flag("no-pager", '\0'),
        req("json", '\0'),
        req("root-directory", '\0'),
        flag("same-root-dir", 'R'),
        req("output", '\0'),
    ],
);

/// `fakeroot` 1.
const FAKEROOT: Spec<'static> = Spec::new(
    "+l:f:i:s:ub:hv",
    &[
        req("lib", 'l'),
        req("faked", 'f'),
        flag("unknown-is-real", 'u'),
        req("fd-base", 'b'),
        flag("help", 'h'),
        flag("version", 'v'),
    ],
);

/// util-linux 2.42 `nsenter`.
const NSENTER: Spec<'static> = Spec::new(
    "+ahVt:m::u::i::n::N:p::C::U::T::S:G:r::w::W::ecFZ",
    &[
        flag("all", 'a'),
        flag("help", 'h'),
        flag("version", 'V'),
        req("target", 't'),
        opt("mount", 'm'),
        opt("uts", 'u'),
        opt("ipc", 'i'),
        opt("net", 'n'),
        req("net-socket", 'N'),
        opt("pid", 'p'),
        opt("user", 'U'),
        opt("cgroup", 'C'),
        opt("time", 'T'),
        req("setuid", 'S'),
        req("setgid", 'G'),
        opt("root", 'r'),
        opt("wd", 'w'),
        opt("wdns", 'W'),
        flag("env", 'e'),
        flag("no-fork", 'F'),
        flag("join-cgroup", 'c'),
        flag("preserve-credentials", '\0'),
        flag("keep-caps", '\0'),
        flag("user-parent", '\0'),
        flag("follow-context", 'Z'),
    ],
);

/// macOS `caffeinate`.
const CAFFEINATE: Spec<'static> = Spec::new("+mdhisut:w:", &[]);

/// util-linux 2.42 `script [options] [FILE] [-- COMMAND…]`, and the letters of BSD's and
/// macOS's `script [options] [FILE [COMMAND…]]`, whose `-t` takes the next word.
const SCRIPT: Spec<'static> = Spec::new(
    "aB:c:deE:fFI:kO:o:pqrm:T:t::Vh",
    &[
        flag("append", 'a'),
        req("command", 'c'),
        req("echo", 'E'),
        flag("return", 'e'),
        flag("flush", 'f'),
        flag("force", '\0'),
        req("log-in", 'I'),
        req("log-out", 'O'),
        req("log-io", 'B'),
        req("log-timing", 'T'),
        req("logging-format", 'm'),
        req("output-limit", 'o'),
        flag("quiet", 'q'),
        opt("timing", 't'),
        flag("version", 'V'),
        flag("help", 'h'),
    ],
);

/// `seg` with the first launcher in front of its command left out, in each way its
/// options can be read. What stands before it stays: `A=b sudo strace cmd` is
/// `A=b sudo cmd`. One more than `MAX_READINGS` at most.
pub(crate) fn readings(seg: &[Word]) -> Vec<Vec<Word>> {
    let (from, words) = command_words(seg);
    let Some(launcher) = words.first().and_then(launcher) else {
        return Vec::new();
    };
    let without = |n: usize| {
        let rest = seg.iter().skip(from + n);
        seg.iter().take(from).chain(rest).cloned().collect()
    };
    launcher.starts(words).into_iter().map(without).collect()
}

/// The commands a segment may run in the end, behind its wrappers and launchers. Not
/// all of them where there are more than `MAX_READINGS`: such a line is denied.
pub(crate) fn commands(seg: &[Word]) -> Vec<&[Word]> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut todo = vec![0];
    // Looked for once: a line may hold very many launchers.
    let end = words_end(seg);
    while let Some(start) = todo.pop() {
        let Some(rest) = seg.get(start..end) else {
            // Not to be: then the whole line counts.
            out.push(seg);
            continue;
        };
        let words = command_of(rest);
        let from = end - words.len();
        if out.len() > MAX_READINGS || !seen.insert(from) {
            continue;
        }
        let starts = match words.first().and_then(launcher) {
            Some(l) => l.starts(words),
            None => Vec::new(),
        };
        if words.is_empty() {
            out.push(words);
        } else if starts.is_empty() {
            // With its redirections.
            out.push(seg.get(from..).unwrap_or(seg));
        }
        todo.extend(starts.into_iter().map(|n| from + n));
    }
    out
}

/// A program that starts the command behind it.
enum Launcher {
    Plain(Options),
    /// Only with `-u`; without, it is `su`.
    Runuser,
    Script,
    Gdb,
}

fn launcher(head: &Word) -> Option<Launcher> {
    let head = head.text.to_ascii_lowercase();
    Some(Launcher::Plain(
        match head.rsplit('/').next().unwrap_or(&head) {
            "runuser" => return Some(Launcher::Runuser),
            "script" => return Some(Launcher::Script),
            "gdb" => return Some(Launcher::Gdb),
            "doas" => Options::Getopt(&DOAS, ""),
            "pkexec" => Options::Words(|w| matches!(w, "--user" | "-u")),
            "strace" => Options::Getopt(&STRACE, ""),
            "ltrace" => Options::Getopt(&LTRACE, ""),
            "systemd-run" => Options::Getopt(&SYSTEMD_RUN, ""),
            "fakeroot" => Options::Getopt(&FAKEROOT, ""),
            // `-S`, `-G` and `-W` took a value or none, by version.
            "nsenter" => Options::Getopt(&NSENTER, "SGW"),
            "caffeinate" => Options::Getopt(&CAFFEINATE, ""),
            "torsocks" => Options::Words(|w| {
                matches!(
                    w,
                    "-u" | "--user" | "-p" | "--pass" | "-a" | "--address" | "-P" | "--port"
                )
            }),
            "proxychains" | "proxychains3" | "proxychains4" => {
                Options::Words(|w| w.starts_with("-f"))
            }
            // macOS.
            "arch" => Options::Words(|w| matches!(w, "-arch" | "-d" | "-e")),
            // The applet is the command. `--list` and `--install` are their own.
            "busybox" | "toybox" | "firejail" | "unbuffer" | "valgrind" => {
                Options::Words(|_| false)
            }
            _ => return None,
        },
    ))
}

impl Launcher {
    /// Where the command may start in `words`, the launcher first. Empty: there is none.
    fn starts(&self, words: &[Word]) -> Vec<usize> {
        match self {
            Launcher::Plain(options) => options.starts(words, 1, &mut |_| {}),
            Launcher::Runuser => {
                let mut user = false;
                let found = Options::Getopt(&RUNUSER, "").starts(words, 1, &mut |o| {
                    user |= matches!(o, Opt::Known { short: 'u', .. });
                });
                if user {
                    found
                } else {
                    Vec::new()
                }
            }
            Launcher::Script => script(words),
            Launcher::Gdb => gdb(words),
        }
    }
}

impl Options {
    /// The words from `from` on that may be the first one that is no option and no value
    /// of one. One pass: each word is looked at once.
    fn starts<'w>(
        &self,
        words: &'w [Word],
        from: usize,
        visit: &mut dyn FnMut(Opt<'static, 'w>),
    ) -> Vec<usize> {
        let mut found = BTreeSet::new();
        let mut todo = BTreeSet::from([from]);
        while let Some(at) = todo.pop_first() {
            let Some(w) = words.get(at) else { break };
            if found.len() > MAX_READINGS {
                break;
            }
            if w.text == "--" {
                found.extend((at + 1 < words.len()).then_some(at + 1));
            } else if w.text == "-" || !w.text.starts_with('-') {
                found.insert(at);
            } else {
                let (alone, with_next) = self.takes(words, at, visit);
                todo.extend(alone.then_some(at + 1));
                todo.extend(with_next.then_some(at + 2));
            }
        }
        found.into_iter().collect()
    }

    /// Whether the option `words[at]` may stand alone, and whether it may take the next
    /// word.
    fn takes<'w>(
        &self,
        words: &'w [Word],
        at: usize,
        visit: &mut dyn FnMut(Opt<'static, 'w>),
    ) -> (bool, bool) {
        let text = words[at].text.as_str();
        let (spec, by_version) = match self {
            Options::Words(value) => return (!value(text), value(text)),
            Options::Getopt(spec, by_version) => (*spec, *by_version),
        };
        let mut unclear = false;
        let next = spec.option_at(words, at, &mut |o| {
            unclear |= match &o {
                Opt::Unknown { .. } => true,
                Opt::Known {
                    short,
                    long,
                    value,
                    separate,
                    ..
                } => {
                    let version = by_version.contains(*short) && (value.is_none() || *separate);
                    version || (long.is_none() && spec.short_arg(*short).is_none())
                }
            };
            visit(o);
        });
        // The beginning of a name may be that of an option the table does not have.
        if let Some(name) = text.strip_prefix("--") {
            let exact = |o: &&crate::getopt::LongOpt| o.name == name;
            unclear = !name.contains('=')
                && (unclear || !matches!(spec.resolve_long(name), Resolved::Known(o) if exact(&o)));
        }
        let with_next = next == Some(at + 2);
        (unclear || !with_next, unclear || with_next)
    }
}

/// `gdb [options] --args COMMAND`, also as `-args` and shortened. gdb stops there, so
/// the next word is the command. After an option it may be that one's value: then the
/// one after it counts too.
fn gdb(words: &[Word]) -> Vec<usize> {
    let mut found = Vec::new();
    for (at, w) in words.iter().enumerate().skip(1) {
        let name = w.text.strip_prefix('-').unwrap_or_default();
        let name = name.strip_prefix('-').unwrap_or(name);
        if !matches!(name, "ar" | "arg" | "args") {
            continue;
        }
        found.extend((at + 1 < words.len()).then_some(at + 1));
        if words.get(at - 1).is_none_or(|w| !w.text.starts_with('-')) || found.len() > MAX_READINGS
        {
            break;
        }
    }
    found
}

/// util-linux takes the command behind `--`, BSD and macOS behind FILE.
fn script(words: &[Word]) -> Vec<usize> {
    let options = Options::Getopt(&SCRIPT, "t");
    let mut found = BTreeSet::new();
    for at in options.starts(words, 1, &mut |_| {}) {
        if words.get(at - 1).is_some_and(|w| w.text == "--") {
            found.insert(at);
            found.extend((at + 1 < words.len()).then_some(at + 1));
        } else {
            found.extend(options.starts(words, at + 1, &mut |_| {}));
        }
    }
    found.into_iter().take(MAX_READINGS + 1).collect()
}

/// The command line that `script -c LINE` or `sg GROUP [-c] LINE` hands to a shell.
pub(crate) fn shell_line(argv: &[String]) -> Option<String> {
    let (program, args) = argv.split_first()?;
    match program.as_str() {
        "script" => {
            let mut line = None;
            SCRIPT.all(args, &mut |o| {
                if let Opt::Known {
                    short: 'c',
                    value: Some(v),
                    ..
                } = o
                {
                    line = Some(v.to_string());
                }
            });
            line
        }
        "sg" => {
            let mut line = args
                .iter()
                .skip_while(|a| a.starts_with('-'))
                .skip(1)
                .peekable();
            line.next_if(|a| a.as_str() == "-c");
            line.next().cloned()
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::getopt::Arg;
    use crate::lexer::split_segments;

    fn behind(line: &str) -> Vec<String> {
        let words = split_segments(line).remove(0);
        readings(&words)
            .iter()
            .map(|r| {
                let texts: Vec<&str> = r.iter().map(|w| w.text.as_str()).collect();
                texts.join(" ")
            })
            .collect()
    }

    #[test]
    fn a_launcher_is_left_out_with_its_own_options() {
        for (line, want) in [
            ("doas -u a cmd -x", "cmd -x"),
            ("runuser -u a -- cmd -u b", "cmd -u b"),
            ("pkexec --user a --keep-cwd cmd", "cmd"),
            ("pkexec -u a cmd", "cmd"),
            ("/usr/bin/STRACE -fo f -e trace=x --user a cmd", "cmd"),
            ("strace 2>f -o g cmd", "cmd 2> f"),
            ("strace --summary --stack-trace cmd", "cmd"),
            ("strace --not-known=a cmd", "cmd"),
            ("ltrace -L -o f cmd", "cmd"),
            ("gdb -batch -ex run --args cmd a", "cmd a"),
            ("gdb cmd -ar -x --args", "-x --args"),
            ("valgrind --tool=x -q cmd", "cmd"),
            ("systemd-run --user -p A=b --unit u cmd", "cmd"),
            ("fakeroot -l a -- cmd", "cmd"),
            ("nsenter --target 1 -r/x -S0 cmd", "cmd"),
            ("caffeinate -it 5 cmd", "cmd"),
            ("arch -arch x86_64 -e A=b cmd", "cmd"),
            ("proxychains -fx f cmd", "cmd"),
            ("script -q f cmd a", "cmd a"),
            ("script f -q -- cmd", "cmd"),
            ("script -- cmd", "cmd"),
            ("busybox cmd -l", "cmd -l"),
            ("A=b sudo strace cmd", "A=b sudo cmd"),
            ("strace nice doas cmd", "nice doas cmd"),
        ] {
            assert_eq!(behind(line), [want], "{line}");
        }
    }

    #[test]
    fn an_unclear_option_gives_both_readings() {
        for (line, want) in [
            ("strace --not-known a cmd", ["a cmd", "cmd"]),
            ("strace --colu a cmd", ["a cmd", "cmd"]),
            ("strace -8 a cmd", ["a cmd", "cmd"]),
            ("nsenter -S 0 cmd", ["0 cmd", "cmd"]),
            ("script -- a cmd", ["a cmd", "cmd"]),
            ("script -t 0 f cmd", ["f cmd", "cmd"]),
            ("gdb -ex --args --args cmd", ["--args cmd", "cmd"]),
        ] {
            assert_eq!(behind(line), want, "{line}");
        }
    }

    /// Every option of every table, with and without its value in the same word.
    #[test]
    fn known_options_have_one_reading() {
        for (name, spec, by_version) in [
            ("strace", &STRACE, ""),
            ("ltrace", &LTRACE, ""),
            ("systemd-run", &SYSTEMD_RUN, ""),
            ("fakeroot", &FAKEROOT, ""),
            ("nsenter", &NSENTER, "SGW"),
        ] {
            for o in spec
                .long
                .iter()
                .filter(|o| !by_version.contains(o.short) || o.short == '\0')
            {
                let value = if o.arg == Arg::Required { " v" } else { "" };
                let line = format!("{name} --{}{value} cmd", o.name);
                assert_eq!(behind(&line), ["cmd"], "{line}");
            }
        }
    }

    #[test]
    fn without_a_command_there_is_nothing_behind_it() {
        for line in [
            "strace -p 12",
            "gdb cmd -p 12",
            "gdb --args",
            "runuser a -c cmd",
            "script f",
            "busybox --list",
            "arch",
            "doas -s",
            "cmd strace x",
        ] {
            assert!(behind(line).is_empty(), "{line}");
        }
    }

    #[test]
    fn the_commands_in_the_end() {
        let of = |line: &str| -> Vec<String> {
            let words = split_segments(line).remove(0);
            let first = |c: &[Word]| c.first().map_or(String::new(), |w| w.text.clone());
            commands(&words).into_iter().map(first).collect()
        };
        assert_eq!(of("sudo cmd"), ["cmd"]);
        assert_eq!(of("sudo"), [""]);
        assert_eq!(of(&format!("{}cmd", "strace ".repeat(100))), ["cmd"]);
        assert_eq!(of("strace --not-known a doas cmd"), ["cmd", "a"]);
        assert!(of(&"strace --not-known ".repeat(1000)).len() <= MAX_READINGS + 1);
    }

    #[test]
    fn the_line_for_a_shell() {
        let line = |s: &str| {
            let argv: Vec<String> = s.split(' ').map(str::to_string).collect();
            shell_line(&argv)
        };
        for s in [
            "script -c cmd",
            "script f -qc cmd",
            "script --comm=cmd f",
            "sg a -c cmd",
            "sg - a cmd",
        ] {
            assert_eq!(line(s).as_deref(), Some("cmd"), "{s}");
        }
        for s in ["script f", "sg a", "tool -c cmd"] {
            assert_eq!(line(s), None, "{s}");
        }
    }
}
