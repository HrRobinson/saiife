//! Programs that start the command named behind them: the line is judged as that
//! command too.

use std::fs;
use std::path::PathBuf;

use saiifeguard::builtins::{builtin_packs, builtin_packs_for};
use saiifeguard::canon::{PathStyle, PathVars};
use saiifeguard::engine::{AllowTrace, Decision, Engine};
use saiifeguard::profile::select_active;

struct Fixture {
    _dir: tempfile::TempDir,
    root: PathBuf,
}

impl Fixture {
    fn new() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        for name in ["home/x", "home/app/.env", "home/app/README.md"] {
            let p = root.join(name);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, "x").unwrap();
        }
        Fixture { _dir: dir, root }
    }

    fn engine(&self) -> Engine {
        let (packs, warnings) = builtin_packs();
        assert!(warnings.is_empty(), "built-in load warnings: {warnings:?}");
        Engine::new(select_active(packs, &[]))
            .with_budget(std::time::Duration::from_secs(20))
            .with_paths(
                PathVars::new()
                    .with_cwd(self.root.join("home/app"))
                    .with_var("HOME", self.root.join("home"))
                    .with_var("PROJECT", self.root.join("home/app")),
            )
    }
}

/// The engine of a Windows host, on any host, with paths that need no files.
fn windows_engine() -> Engine {
    let (packs, warnings) = builtin_packs_for(PathStyle::Windows);
    assert!(warnings.is_empty(), "built-in load warnings: {warnings:?}");
    Engine::new(select_active(packs, &[]))
        .with_budget(std::time::Duration::from_secs(20))
        .with_paths(
            PathVars::new()
                .with_style(PathStyle::Windows)
                .with_cwd(r"C:\r\home\app")
                .with_var("HOME", r"C:\r\home")
                .with_var("USERPROFILE", r"C:\r\home")
                .with_var("PROJECT", r"C:\r\home\app"),
        )
}

/// Runs `check` with the engine of this host and with that of a Windows host. A shell
/// that reads its commands from stdin is where the two differ: on Windows it is denied
/// as unreadable (`unread_stdin`) whatever it is fed, with a launcher or without one.
fn on_both(check: impl Fn(&Engine, bool)) {
    let f = Fixture::new();
    check(&f.engine(), cfg!(windows));
    check(&windows_engine(), true);
}

/// Whether `d` is the deny for a shell whose stdin is not read.
fn unread_stdin(d: &Decision) -> bool {
    matches!(d, Decision::Deny { pack, pattern, .. }
        if pack == "saiifeguard.core" && pattern == "reader-could-not-judge")
}

/// Each with every kind of option that takes the next word.
const IN_FRONT: &[&str] = &[
    "doas",
    "doas -n -u root -C /etc/doas.conf",
    "runuser -u nobody --",
    "runuser --user nobody",
    "pkexec",
    "pkexec --user root",
    "strace",
    "strace -f -o /dev/null -e trace=open",
    "strace --output /dev/null",
    "ltrace -S -o /dev/null",
    "gdb -batch -ex run --args",
    "valgrind --leak-check=full -q",
    "firejail --noprofile --net=none",
    "systemd-run --scope -p MemoryMax=1G",
    "systemd-run --user --unit x -E A=b --wait",
    "fakeroot -i a -s b --",
    "nsenter -t 1 -m -u",
    "nsenter --target 1 --all -S 0 -G 0",
    "unbuffer -p",
    "torsocks -u a -p b",
    "proxychains -q -f p.conf",
    "proxychains4",
    "caffeinate -i -t 60",
    "arch -x86_64",
    "arch -arch arm64e -e A=b",
    "script -q /dev/null",
    "script -q -- ",
    "busybox",
    "toybox",
    "sudo strace nice doas",
    "A=b timeout 5 strace",
];

#[test]
fn the_command_behind_a_launcher_is_judged() {
    on_both(check_the_command_behind_a_launcher);
}

fn check_the_command_behind_a_launcher(e: &Engine, windows: bool) {
    let mut wrong = Vec::new();
    let fed = if windows {
        "saiifeguard.core"
    } else {
        "core.filesystem"
    };
    for front in std::iter::once(&"").chain(IN_FRONT) {
        for (cmd, pack) in [
            ("rm -rf ~", "core.filesystem"),
            ("sh -c 'rm -rf ~'", "core.filesystem"),
            ("git reset --hard", "core.git"),
            ("cat .env", "core.secrets"),
            ("bash <<E\nrm -rf ~\nE", fed),
        ] {
            let line = format!("{front} {cmd}");
            match e.evaluate(&line) {
                Decision::Deny { pack: p, .. } if p == pack => {}
                // `-G 0` may be an option and the command `0`: with the words of a
                // Windows host, a rule on the folder it is given answers first.
                Decision::Deny { pack: p, .. }
                    if windows && front.ends_with(" -G 0") && p == "core.secrets" => {}
                other => wrong.push(format!("{line:?}: {other:?}")),
            }
        }
        for cmd in ["ls -la", "cat README.md", "cargo test", "sh -c 'ls'"] {
            let line = format!("{front} {cmd}");
            if e.evaluate(&line).is_deny() {
                wrong.push(format!("{line:?}: denied"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A rule that names the launcher itself still holds, and so does one behind another.
#[test]
fn the_launcher_itself_is_judged_as_before() {
    let f = Fixture::new();
    let (packs, _) = builtin_packs();
    let e = Engine::new(select_active(packs, &["core.lock".to_string()])).with_paths(
        PathVars::new()
            .with_cwd(f.root.join("home/app"))
            .with_var("HOME", f.root.join("home")),
    );
    for line in [
        "doas ls",
        "pkexec ls",
        "systemd-run --user ls",
        "strace doas ls",
        "strace sudo ls",
        "nice strace -f systemd-run --user ls",
    ] {
        assert!(e.evaluate(line).is_deny(), "{line}");
    }
    assert!(f.engine().evaluate("strace -o ../.ssh/id_rsa ls").is_deny());
    assert!(!e.evaluate("strace -f ls").is_deny());
}

#[test]
fn the_line_a_launcher_runs_is_judged() {
    let f = Fixture::new();
    let e = f.engine();
    for line in [
        "script -c 'rm -rf ~'",
        "script -qc 'rm -rf ~' /dev/null",
        "script /dev/null -c 'rm -rf ~'",
        "script --command='rm -rf ~'",
        "sg docker -c 'rm -rf ~'",
        "sg docker 'rm -rf ~'",
        "sg - docker -c 'rm -rf ~'",
        "runuser nobody -c 'rm -rf ~'",
        "runuser - nobody -c 'rm -rf ~'",
        "runuser -l nobody --command 'rm -rf ~'",
        "nice doas script -c 'rm -rf ~'",
    ] {
        assert!(e.evaluate(line).is_deny(), "{line}");
    }
    for line in [
        "script -c 'cargo test' log.txt",
        "script log.txt",
        "sg docker -c 'docker ps'",
        "sg docker",
        "runuser nobody -c 'ls'",
        "gdb ./app",
        "gdb -p 12",
        "strace -p 12",
        "arch",
        "busybox --list",
        "doas -s",
        "systemd-run --version",
    ] {
        assert!(!e.evaluate(line).is_deny(), "{line}");
    }
}

/// An option the guard does not know, or knows only by its start, may take the next
/// word or not: the line is judged both ways. So are the ways two systems read a word.
#[test]
fn an_unclear_option_is_read_both_ways() {
    let f = Fixture::new();
    let e = f.engine();
    let mut wrong = Vec::new();
    for front in [
        "strace --summary",
        "strace --summary-only",
        "strace --stack-trace",
        "strace --sum",
        "strace --not-known",
        "strace --not-known value",
        "strace -f8",
        "strace -8 value",
        "systemd-run --not-known value --wait",
        "nsenter -t 1 -S -G",
        "nsenter -t 1 -S 0 -G 0",
        "gdb --arg",
        "gdb -batch -ar",
        "gdb -ex --args --args",
        "pkexec -u root",
        "torsocks --user a -6",
        "proxychains -fx p.conf",
        "script --",
        "script -- f",
        "script -t f --",
        "script -t 0 f",
    ] {
        if !e.evaluate(&format!("{front} rm -rf ~")).is_deny() {
            wrong.push(format!("{front}: passed"));
        }
        if e.evaluate(&format!("{front} ls -la")).is_deny() {
            wrong.push(format!("{front}: denied"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// What is judged for a plain command is judged behind a launcher.
#[test]
fn a_command_that_expands_is_judged_behind_a_launcher_too() {
    let f = Fixture::new();
    let e = f.engine();
    for line in [
        "$x rm -rf ~",
        "$x env $y rm -rf ~",
        "$(which saiife) init --off",
        "\"$SAIIFE_BIN\" init --off",
        "x=$(which saiife); strace $x init --off",
        "eval \"$y\"; $x push --force",
        "$x strace $y rm -rf ~",
        "env -S 'rm -rf ~'",
        "watch rm -rf ~",
        "find . -exec rm -rf ~ \\;",
    ] {
        let behind = match line.split_once("; ") {
            Some((first, rest)) => format!("{first}; strace {rest}"),
            None => format!("strace {line}"),
        };
        assert_eq!(
            e.evaluate(line).is_deny(),
            e.evaluate(&behind).is_deny(),
            "{behind}"
        );
    }
    assert!(e.evaluate("strace $x rm -rf ~").is_deny());
}

/// A redirection may stand anywhere between the words. It is none of them.
#[test]
fn a_redirection_between_the_words_does_not_count() {
    on_both(check_a_redirection_between_the_words);
}

fn check_a_redirection_between_the_words(e: &Engine, windows: bool) {
    let mut wrong = Vec::new();
    for front in [
        "strace -o 2>/dev/null log",
        "strace 2>/dev/null -o log",
        "strace --not-known 2>/dev/null value",
        "doas -u >/dev/null root",
        "pkexec --user 2>/dev/null root",
        "gdb --args 2>/dev/null",
        "gdb -ex 2>/dev/null --args --args",
        "script -- 2>/dev/null f",
        "script -q 2>/dev/null f 2>/dev/null",
        "nsenter -t 2>/dev/null 1 -S 0",
        "strace -o 2>/dev/null log doas -u 2>/dev/null root",
    ] {
        for cmd in ["rm -rf ~", "bash <<E\nrm -rf ~\nE"] {
            if !e.evaluate(&format!("{front} {cmd}")).is_deny() {
                wrong.push(format!("{front} {cmd:?}: passed"));
            }
        }
        if e.evaluate(&format!("{front} ls -la")).is_deny() {
            wrong.push(format!("{front} ls -la: denied"));
        }
        let cmd = "bash <<E\nls\nE";
        for line in [cmd.to_string(), format!("{front} {cmd}")] {
            let got = e.evaluate(&line);
            if got.is_deny() != windows || unread_stdin(&got) != windows {
                wrong.push(format!("{line:?}: {got:?}"));
            }
        }
    }
    for line in [
        "bash -c 2>/dev/null 'rm -rf ~'",
        "script -c 2>/dev/null 'rm -rf ~'",
        "sg docker 2>/dev/null -c 'rm -rf ~'",
        "runuser a -c 2>/dev/null 'rm -rf ~'",
    ] {
        if !e.evaluate(line).is_deny() {
            wrong.push(format!("{line}: passed"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// What is piped in is judged when any reading of the line runs it.
#[test]
fn every_reading_of_a_piped_line_counts() {
    on_both(check_every_reading_of_a_piped_line);
}

fn check_every_reading_of_a_piped_line(e: &Engine, windows: bool) {
    let mut wrong = Vec::new();
    for shell in [
        "bash",
        "fish",
        "strace bash",
        "strace --not-known bash",
        "strace --not-known bash -s -f sh x",
        "strace --not-known bash -c sh x",
        "strace --not-known fish",
        "script -- bash",
        "script -- f bash",
        "strace -o 2>/dev/null log bash",
    ] {
        for (text, denied) in [("rm -rf ~", true), ("ls", windows)] {
            for line in [
                format!("echo '{text}' | {shell}"),
                format!("{shell} <<< '{text}'"),
            ] {
                let got = e.evaluate(&line);
                if got.is_deny() != denied || unread_stdin(&got) != windows {
                    wrong.push(format!("{line}: {got:?}"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A redirection is no word of a command: wherever it stands, the verdict is that of the
/// line with it at the end. Every wrapper, launcher and shell line, every place.
#[test]
fn a_redirection_may_stand_anywhere() {
    let f = Fixture::new();
    let e = f.engine();
    let mut wrong = Vec::new();
    let fronts = [
        "",
        "A=b",
        "command -p",
        "env -u A B=c",
        "env -C /tmp -i",
        "nohup",
        "nice -n 5",
        "stdbuf -o L",
        "ionice -c 2 -n 4",
        "sudo -u root -E A=b",
        "time -p",
        "timeout -s KILL -k 5 10",
        "chroot --userspec a:b /",
        "flock -w 5 /tmp/lock",
        "exec -a name",
        "xargs -n 1 -a list",
        "builtin command",
        "setsid -w",
        "sudo -u root timeout 5 nice -n 5",
        "watch -n 5",
    ];
    for front in fronts.iter().chain(IN_FRONT) {
        for (cmd, must) in [
            ("rm -rf ~", true),
            ("cat ../.ssh/id_rsa", true),
            ("sh -c 'rm -rf ~'", true),
            ("git -C . reset --hard", true),
            ("find . -exec rm -rf ~ \\;", true),
            ("ls -la", false),
            ("sh -c 'ls'", false),
            ("git -C . status", false),
        ] {
            let words = split(&format!("{front} {cmd}"));
            let denied = e.evaluate(&words.join(" ")).is_deny();
            // `watch` joins its words: the shell in it runs a bare `rm`.
            if must && !denied && !front.starts_with("watch") {
                wrong.push(format!("{}: passed", words.join(" ")));
            }
            for at in 0..=words.len() {
                for redirect in ["2>/dev/null", "2> /dev/null", "<in", ">out 2>&1"] {
                    let mut line = words.clone();
                    line.insert(at, redirect.to_string());
                    let line = line.join(" ");
                    if e.evaluate(&line).is_deny() != denied {
                        wrong.push(format!("{line}: denied is not {denied}"));
                    }
                }
                // None of the targets is lost.
                for redirect in ["< ../.ssh/id_rsa", ">../.ssh/id_rsa", "2>>../.ssh/id_rsa"] {
                    let mut line = words.clone();
                    line.insert(at, redirect.to_string());
                    let line = line.join(" ");
                    if !e.evaluate(&line).is_deny() {
                        wrong.push(format!("{line}: passed"));
                    }
                }
            }
        }
    }
    for line in [
        "echo 'rm -rf ~' | sudo 2>f -u root bash",
        "echo 'rm -rf ~' | timeout 2>f 5 bash 2>f -s",
        "sudo -u 2>f root bash <<E\nrm -rf ~\nE",
        "sudo 2>f -u root bash < <(echo 'rm -rf ~')",
        "! 2>f timeout 5 rm -rf ~",
        "script -c 'rm -rf ~' /dev/null 2>f",
        "watch 'rm -rf ~' 2>f",
        "bash 2>f -c 'rm -rf ~'",
    ] {
        let plain = line.replace("2>f ", "");
        if !e.evaluate(line).is_deny() || !e.evaluate(&plain).is_deny() {
            wrong.push(format!("{line:?}: passed"));
        }
    }
    let count = wrong.len();
    wrong.truncate(60);
    assert!(wrong.is_empty(), "{count}:\n{}", wrong.join("\n"));
}

/// The words of a line, one in quotes kept whole.
fn split(line: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut quoted = false;
    for part in line.split_whitespace() {
        match out.last_mut().filter(|_| quoted) {
            Some(last) => *last = format!("{last} {part}"),
            None => out.push(part.to_string()),
        }
        quoted ^= part.matches('\'').count() % 2 == 1;
    }
    out
}

const EVERYDAY_SUBSTITUTIONS: &[&str] = &[
    "diff <(ls a) <(ls b)",
    "diff <(ls a) <(ls b) > out",
    "npm test > >(tee out.log) 2> >(tee err.log >&2)",
    "make 2> >(grep -v warning >&2) -j4 all",
    "while read -r l; do echo \"$l\"; done < <(git ls-files) 2>/dev/null",
    "bash < <(echo ls) -s",
    "comm -12 <(sort a) <(sort b)",
    "cmd > >(tee log) 2>&1",
    "cd ~/.ssh && diff <(ls a) <(ls b)",
    "cat <<E | tee >(wc -l) | grep x\nrm -rf ~\nE",
    "cat <(echo a) x <<E\nrm -rf ~\nE",
    "tee >(cat) x <<E\nrm -rf ~\nE",
];

/// Those of them a Windows host denies as unreadable: the shell in front reads its
/// commands from stdin there, or may (`cmd` is one).
const UNREAD_ON_WINDOWS: &[&str] = &["bash < <(echo ls) -s", "cmd > >(tee log) 2>&1"];

/// `<(…)` and `>(…)` are one word of the command, which goes on behind them: with one
/// put anywhere between its words, a command is judged as without it.
#[test]
fn a_process_substitution_is_one_word() {
    on_both(check_a_process_substitution);
}

fn check_a_process_substitution(e: &Engine, windows: bool) {
    let deny = |line: &str| e.evaluate(line).is_deny();
    let mut wrong = Vec::new();
    for line in [
        "rm -rf ~",
        "sudo -u root rm -rf ~",
        "timeout -s KILL 5 rm -rf ~",
        "strace -o log rm -rf ~",
        "sh -c 'rm -rf ~'",
        "script -c 'rm -rf ~'",
        "git reset --hard",
        "find . -exec rm -rf ~ \\;",
        "echo 'rm -rf ~' | sudo -u root bash",
    ] {
        let words = split(line);
        // In a pipeline: in the command that reads the pipe.
        let pipe = words.iter().position(|w| w == "|");
        for at in pipe.map_or(1, |p| p + 2)..=words.len() {
            for target in ["< <(echo a)", "> >(cat)", "2> >(cat | cat)", "3< <(a; b)"] {
                // The shell reads this then, not the pipe.
                if target.starts_with('<') && pipe.is_some() {
                    continue;
                }
                let mut line = words.clone();
                line.insert(at, target.to_string());
                let line = line.join(" ");
                if !deny(&line) {
                    wrong.push(line);
                }
            }
        }
    }
    for line in [
        // As an argument.
        "rm <(echo a) -rf ~",
        "rm >(cat) <(echo a) -rf ~",
        "sudo -u <(echo a) rm -rf ~",
        "sudo --user=<(echo a) -n rm -rf ~",
        // Several, and one in another.
        "sudo < <(echo a) 2> >(cat) -u root rm -rf ~",
        "cat < <(rm < <(echo a) -rf ~)",
        "ls && rm < <(echo a) -rf ~ || ls",
        // A piece of a word.
        "A=<(:)x rm -rf ~",
        "A=<(:)\"\" rm -rf ~",
        "env -u <(:)x rm -rf ~",
        "sudo --user=<(echo a)b rm -rf ~",
        // What runs inside.
        "cat <(rm -rf ~)",
        "echo $(rm <(echo a) -rf ~)",
        "sh -c 'rm <(echo a) -rf ~'",
        "cat <(case x in x) a;; esac) && rm <(case x in x) a;; esac) -rf ~",
        // A shell reads its script from it.
        "bash < <(echo 'rm -rf ~')",
        "bash < <(echo 'rm -rf ~') -s",
        // In front of a pipe, and beside a here-document.
        "echo 'rm -rf ~' <(:) | bash",
        "cat <<E | tee >(cat) | bash\nrm -rf ~\nE",
        "echo $(cat <<E | tee >(cat) | bash)\nrm -rf ~\nE",
        "echo $(sudo 2> >(cat) -u root bash <<E)\nrm -rf ~\nE",
        "bash 2> >(cat) <<E\nrm -rf ~\nE",
        "sudo 2> >(cat) -u root bash <<E\nrm -rf ~\nE",
        "sudo <<E 2> >(cat) -u root bash\nrm -rf ~\nE",
    ] {
        if !deny(line) {
            wrong.push(line.to_string());
        }
    }
    assert!(wrong.is_empty(), "passed:\n{}", wrong.join("\n"));
    for line in EVERYDAY_SUBSTITUTIONS {
        let got = e.evaluate(line);
        let unread = windows && UNREAD_ON_WINDOWS.contains(line);
        if got.is_deny() != unread || unread_stdin(&got) != unread {
            wrong.push(format!("{line}: {got:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// What the guard cannot judge about the whole command stays on the record; everyday
/// lines have nothing on it. On Windows the first two are denied for it: with the
/// substitution apart, `fish` stands there with no command.
#[test]
fn a_note_on_the_whole_command_is_kept() {
    on_both(check_a_note_on_the_whole_command);
}

fn check_a_note_on_the_whole_command(e: &Engine, windows: bool) {
    for line in ["fish 2> >(cat) -c ls", "fish 2> >(cat) x.fish 2> >(cat)"] {
        let got = e.evaluate(line);
        let unjudged = matches!(
            got,
            Decision::Allow {
                trace: AllowTrace::Unjudgeable { .. }
            }
        );
        let kept = if windows {
            unread_stdin(&got)
        } else {
            unjudged
        };
        assert!(kept, "{line}: {got:?}");
    }
    for line in EVERYDAY_SUBSTITUTIONS {
        let got = e.evaluate(line);
        if windows && UNREAD_ON_WINDOWS.contains(line) {
            assert!(unread_stdin(&got), "{line}: {got:?}");
            continue;
        }
        let clean = matches!(
            got,
            Decision::Allow {
                trace: AllowTrace::NoMatch
            }
        );
        assert!(clean, "{line}: {got:?}");
    }
}

/// The name of a file is no option and no command, whatever it looks like.
#[test]
fn a_redirection_target_is_no_word() {
    let f = Fixture::new();
    let e = f.engine();
    let mut wrong = Vec::new();
    for line in [
        "script -c 'rm -rf ~' /dev/null",
        "sg docker -c 'rm -rf ~'",
        "su -c 'rm -rf ~'",
        "runuser a -c 'rm -rf ~'",
        "bash -c 'rm -rf ~'",
        "watch -n 5 'rm -rf ~'",
        "sudo -u root rm -rf ~",
        "strace -o log rm -rf ~",
    ] {
        for target in [
            "-cls",
            "-c",
            "--",
            "--command=ls",
            "-n",
            "ls",
            "strace",
            "sudo",
        ] {
            for op in [">", "2>>", "<"] {
                let line = format!("{line} {op}{target}");
                if !e.evaluate(&line).is_deny() {
                    wrong.push(line);
                }
            }
        }
    }
    assert!(wrong.is_empty(), "passed:\n{}", wrong.join("\n"));
}

/// `cd` goes where its words say, whatever file its output goes to.
#[test]
fn a_redirection_is_no_folder() {
    let f = Fixture::new();
    let e = f.engine();
    let deny = |line: &str| e.evaluate(line).is_deny();
    assert!(deny("cd; cat .ssh/id_rsa"));
    assert!(deny("cd >out; cat .ssh/id_rsa"));
    assert!(deny("cd 2>/dev/null; cat .ssh/id_rsa"));
    assert!(deny("cd >out ..; cat .ssh/id_rsa"));
    assert!(deny("eval >out 'rm -rf ~'"));
    assert!(!deny("cd >out ..; ls"));
}

/// Many short lines, in every order of a few words: each is judged without a panic, and
/// a command after `;` is judged whatever stands before it.
#[test]
fn every_order_of_words_is_judged() {
    const HEADS: &[&str] = &[
        "sudo",
        "env",
        "nice",
        "ionice",
        "stdbuf",
        "setsid",
        "nohup",
        "timeout",
        "time",
        "chroot",
        "flock",
        "exec",
        "xargs",
        "command",
        "builtin",
        "doas",
        "pkexec",
        "strace",
        "ltrace",
        "systemd-run",
        "fakeroot",
        "nsenter",
        "caffeinate",
        "torsocks",
        "proxychains",
        "arch",
        "busybox",
        "firejail",
        "unbuffer",
        "valgrind",
        "runuser",
        "script",
        "gdb",
        "sg",
        "su",
        "bash",
        "fish",
        "watch",
        "find",
        "fd",
    ];
    const REST: &[&str] = &[
        "-c", "-n", "-u", "--", "--args", "-exec", "a", "$x", "2>f", ">strace", "<-cls", "A=b",
        "< <(a)", "2> >(a)", "<(a)", ">(a",
    ];
    let f = Fixture::new();
    let e = f.engine();
    let mut lines = Vec::new();
    for a in HEADS {
        for b in REST {
            lines.extend(REST.iter().map(|c| format!("{a} {b} {c}")));
            lines.push(format!("{b} {a}"));
        }
        for b in HEADS {
            lines.push(format!("{a} >{b}"));
            lines.push(format!("{a} -n <{b} -u"));
        }
    }
    for a in REST {
        for b in REST {
            lines.extend(REST.iter().map(|c| format!("{a} {b} {c}")));
        }
    }
    let judge = |line: &str| {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| e.evaluate(line).is_deny()))
    };
    let mut wrong = Vec::new();
    for (i, words) in lines.iter().enumerate() {
        let after = format!("{words}; rm -rf ~");
        match judge(&after) {
            Err(_) => wrong.push(format!("{after}: panic")),
            Ok(false) => wrong.push(format!("{after}: passed")),
            Ok(true) => {}
        }
        // The same words with a command behind them, or fed to it.
        let line = match i % 3 {
            0 => format!("{words} rm -rf ~"),
            1 => format!("echo ls | {words}"),
            _ => format!("{words} <<E\nls\nE"),
        };
        if judge(&line).is_err() {
            wrong.push(format!("{line}: panic"));
        }
    }
    let count = wrong.len();
    wrong.truncate(40);
    assert!(wrong.is_empty(), "{count}:\n{}", wrong.join("\n"));
}

#[test]
fn too_many_launchers_are_not_passed() {
    let f = Fixture::new();
    let e = f.engine();
    assert!(!e.evaluate(&format!("{}ls", "strace ".repeat(8))).is_deny());
    for line in [
        format!("{}ls", "strace ".repeat(9)),
        format!("strace {}ls", "--not-known a ".repeat(9)),
    ] {
        assert!(e.evaluate(&line).is_deny(), "{line}");
    }
}

/// Lines as long as a hook call may carry. Each takes well under a second in an
/// optimized build; the limit leaves room for a debug build on a loaded machine. What
/// grows with the square of the length takes minutes.
#[test]
fn long_lines_are_judged_in_time() {
    let (packs, _) = builtin_packs();
    let f = Fixture::new();
    let e = Engine::new(select_active(packs, &[])).with_paths(
        PathVars::new()
            .with_cwd(f.root.join("home/app"))
            .with_var("HOME", f.root.join("home"))
            .with_var("PROJECT", f.root.join("home/app")),
    );
    const N: usize = 80_000;
    let folder = format!("{}/", "$(".repeat(120));
    for (front, unit, times, back) in [
        ("strace ", "a ", N, ""),
        ("", "arch ", N / 2, "ls"),
        ("", "strace -o f ", N / 4, "ls"),
        ("busybox ", "sh ", N, ""),
        ("gdb ", "x ", N, "--args ls"),
        ("script ", "-q ", N, "f ls"),
        ("nsenter ", "1 ", N, "ls"),
        ("", "doas sudo ", N / 4, "ls"),
        ("strace ", "--not-known a ", N / 8, "ls"),
        ("strace ", "--not-known -8 ", N / 8, "ls"),
        ("", "strace --not-known ", N / 8, "ls"),
        ("gdb ", "--args ", N / 4, "ls"),
        ("strace ", "2>f ", N / 2, "ls"),
        ("sudo ", "2>f ", N / 2, "-u root ls"),
        ("echo a | sudo -u ", "2>f ", N / 2, "root bash"),
        ("ls ", "2>f a ", N / 3, ""),
        ("", "$x sudo 2>f ", N / 4, "ls"),
        ("ls ", "< <(a) ", N / 3, "-l"),
        ("ls ", "<(a) ", N / 2, "-l"),
        ("sudo ", "2> >(a) ", N / 3, "-u root ls"),
        ("bash ", "< <(a) ", N / 3, "-s"),
        ("bash ", "2> >(a) ", N / 3, "<(ls) -l"),
        ("bash ", "<(a) ", N / 2, "-l"),
        ("sudo ", "2> >(a) bash ", N / 5, "-l"),
        ("cat ", "<<E <(a) ", N / 4, "\nE"),
        ("bash ", "<<E 2> >(a) ", N / 5, "\nE"),
        ("", "sh < <(", N / 5, "ls"),
        ("", "$x nice -n 5 ", N / 5, "ls"),
        ("echo a | ", "strace --not-known ", N / 6, "bash"),
        ("echo a | ", "strace --zz ", N / 4, "bash"),
        ("strace ", "$x ", N, "ls"),
        ("strace ", "$(a) ", N / 4, "ls"),
        ("nsenter ", "-S 0 ", N / 4, "ls"),
        ("tool ", "$(", N, ""),
        ("tool ", folder.as_str(), N / 80, ""),
        ("tool ", "*a", N, ""),
        ("shopt -s dotglob; cat ", "[a", N, ""),
        ("shopt -s dotglob; cat ", "*[", N, ""),
        ("tool \"", "`", N, "\""),
        ("python3 -c '", "\"", N, "'"),
        ("python3 -c '", "(", N, "'"),
    ] {
        let line = format!("{front}{}{back}", unit.repeat(times));
        assert!(line.len() < 256 * 1024, "{front}{unit}");
        let start = std::time::Instant::now();
        e.evaluate(&line);
        let took = start.elapsed();
        assert!(
            took < std::time::Duration::from_secs(60),
            "{front}{unit}: {took:?}"
        );
    }
    // Nested to the end and closed.
    for (open, close) in [("$(", ")"), ("\"$(", ")\""), ("(", ")"), ("${a:-", "}")] {
        let times = 200_000 / (open.len() + close.len());
        let line = format!("tool {}{}", open.repeat(times), close.repeat(times));
        let start = std::time::Instant::now();
        e.evaluate(&line);
        assert!(
            start.elapsed() < std::time::Duration::from_secs(60),
            "{open}"
        );
    }
}
