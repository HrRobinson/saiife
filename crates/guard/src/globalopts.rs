//! A tool's global options, the ones between its name and its subcommand
//! (`git -C dir -c k=v reset --hard`, `docker -H tcp://h volume rm v`).
//!
//! Pack rules anchor at the subcommand (`^git\s+reset`), so a global option
//! in front of it would hide it. Before the rules are matched, each tool
//! named here has its leading global options removed, with their values, by
//! the rules of the tool's own parser; the rules then match that canonical
//! form as well as the command as written, and a deny on either counts.
//!
//! The options are an allowlist per tool, from its manual. An option the
//! table does not know, or one written in a form the tool would not accept,
//! leaves the subcommand unknown: `Parsed::Unknown`, which the engine
//! answers with a deny (fail closed) when an active pack guards the tool.

/// How a tool reads its options.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Style {
    /// git.c `handle_options`: every option is compared whole. `-C` and
    /// `-c` take the next word; a long option's value is `--name=V` or the
    /// next word (`--name V`); no bundling, no abbreviation, no `--`.
    Git,
    /// Go's pflag with interspersed flags off (docker): `--name=V`,
    /// `--name V`, `-xV`, `-x=V`, `-x V`, bundled short flags (`-Dl V`), a
    /// bool long flag also as `--name=BOOL`; `--` ends the options.
    Pflag,
    /// Python argparse (aws, az, gcloud): as pflag, but a flag takes no
    /// `=VALUE`.
    Argparse,
    /// Python `getopt.getopt` (gsutil): short options as POSIX getopt
    /// (`-oV`, `-o V`, bundles), long options exact or a unique prefix.
    Getopt,
}

/// One tool's global options.
struct Tool {
    name: &'static str,
    style: Style,
    /// Short options that take a value.
    short_value: &'static str,
    /// Short options that take none.
    short_flag: &'static str,
    /// Long options that take a value (without the leading `--`).
    long_value: &'static [&'static str],
    /// Long options that take none.
    long_flag: &'static [&'static str],
    /// Long options whose value is only ever attached (`--name=V`) and
    /// optional (git's `--exec-path[=PATH]`).
    long_optional: &'static [&'static str],
    /// Long options that need an attached value (git's `--list-cmds=LIST`).
    long_attached: &'static [&'static str],
}

/// The tools whose global options are known. Each list is the tool's
/// documented global options, nothing more: an option it does not name
/// fails closed.
const TOOLS: &[Tool] = &[
    // git(1) SYNOPSIS and git.c `handle_options`.
    Tool {
        name: "git",
        style: Style::Git,
        short_value: "Cc",
        short_flag: "pPhv",
        long_value: &[
            "git-dir",
            "work-tree",
            "namespace",
            "config-env",
            "super-prefix",
            "attr-source",
        ],
        long_flag: &[
            "paginate",
            "no-pager",
            "no-replace-objects",
            "no-lazy-fetch",
            "no-optional-locks",
            "no-advice",
            "bare",
            "literal-pathspecs",
            "glob-pathspecs",
            "noglob-pathspecs",
            "icase-pathspecs",
            "html-path",
            "man-path",
            "info-path",
            "help",
            "version",
        ],
        long_optional: &["exec-path"],
        long_attached: &["list-cmds"],
    },
    // `docker --help` (Options): docker's root command.
    Tool {
        name: "docker",
        style: Style::Pflag,
        short_value: "cHl",
        short_flag: "Dvh",
        long_value: &[
            "config",
            "context",
            "host",
            "log-level",
            "tlscacert",
            "tlscert",
            "tlskey",
        ],
        long_flag: &["debug", "tls", "tlsverify", "version", "help"],
        long_optional: &[],
        long_attached: &[],
    },
    // `gcloud topic flags`: the flags every gcloud command takes.
    Tool {
        name: "gcloud",
        style: Style::Argparse,
        short_value: "",
        short_flag: "qh",
        long_value: &[
            "access-token-file",
            "account",
            "billing-project",
            "configuration",
            "flags-file",
            "flatten",
            "format",
            "impersonate-service-account",
            "project",
            "trace-token",
            "verbosity",
        ],
        long_flag: &[
            "help",
            "version",
            "log-http",
            "no-log-http",
            "quiet",
            "user-output-enabled",
            "no-user-output-enabled",
        ],
        long_optional: &[],
        long_attached: &[],
    },
    // `gsutil help options`, and gsutil's `getopt` spec `dDvo:?h:i:u:mq`.
    Tool {
        name: "gsutil",
        style: Style::Getopt,
        short_value: "ohiu",
        short_flag: "dDvmq?",
        long_value: &["trace-token", "perf-trace-token"],
        long_flag: &[
            "debug",
            "detailedDebug",
            "version",
            "option",
            "help",
            "header",
            "multithreaded",
            "quiet",
            "testexceptiontraces",
        ],
        long_optional: &[],
        long_attached: &[],
    },
    // `az --help` (Global Arguments).
    Tool {
        name: "az",
        style: Style::Argparse,
        short_value: "o",
        short_flag: "hv",
        long_value: &["output", "query", "subscription"],
        long_flag: &["debug", "verbose", "only-show-errors", "help", "version"],
        long_optional: &[],
        long_attached: &[],
    },
    // `aws help` (GLOBAL OPTIONS).
    Tool {
        name: "aws",
        style: Style::Argparse,
        short_value: "",
        short_flag: "",
        long_value: &[
            "endpoint-url",
            "output",
            "query",
            "profile",
            "region",
            "color",
            "ca-bundle",
            "cli-read-timeout",
            "cli-connect-timeout",
            "cli-binary-format",
        ],
        long_flag: &[
            "debug",
            "no-verify-ssl",
            "no-paginate",
            "no-sign-request",
            "no-cli-pager",
            "cli-auto-prompt",
            "no-cli-auto-prompt",
            "version",
        ],
        long_optional: &[],
        long_attached: &[],
    },
];

/// A command's arguments read for its tool's global options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Parsed {
    /// Not a tool named here, or no global option in front of the
    /// subcommand: the command as written is its canonical form.
    Plain,
    /// The arguments with the leading global options (and their values)
    /// removed: the subcommand first.
    Stripped(Vec<String>),
    /// The subcommand cannot be told: an option the tool's table does not
    /// know, a malformed one, or a git setting off the inert allowlist
    /// (`git -c core.pager=…`, `git -c alias.x=…`). The text says why.
    Unknown(String),
}

/// Whether `program` (argv[0] as the rules see it) is a tool whose global
/// options are read here.
pub fn knows(program: &str) -> bool {
    tool(program).is_some()
}

fn tool(program: &str) -> Option<&'static Tool> {
    TOOLS.iter().find(|t| t.name == program)
}

/// `args` (argv without the program and its redirections) with the leading
/// global options of `program` removed.
pub fn strip(program: &str, args: &[String]) -> Parsed {
    read(program, args).0
}

/// `strip`, and whether the leading options turn git's pager off for good:
/// `-P`/`--no-pager` with no later `-p`/`--paginate` (the last one wins).
/// Then `GIT_PAGER` and `PAGER` run nothing.
pub fn read(program: &str, args: &[String]) -> (Parsed, bool) {
    let Some(tool) = tool(program) else {
        return (Parsed::Plain, false);
    };
    let mut pager_off = false;
    let parsed = read_tool(tool, args, &mut pager_off);
    let pager_off = pager_off && matches!(parsed, Parsed::Stripped(_));
    (parsed, pager_off)
}

fn read_tool(tool: &Tool, args: &[String], pager_off: &mut bool) -> Parsed {
    let mut i = 0;
    while let Some(word) = args.get(i) {
        if word == "--" {
            if tool.style == Style::Git {
                return unknown(tool, word);
            }
            // pflag, argparse and getopt end their options here; what
            // follows is the subcommand.
            i += 1;
            break;
        }
        if !word.starts_with('-') || word == "-" {
            break;
        }
        let used = if let Some(long) = word.strip_prefix("--") {
            long_option(tool, long, args.get(i + 1))
        } else {
            short_option(tool, &word[1..], args.get(i + 1))
        };
        match used {
            Ok((n, value)) => {
                if let Some(why) = value.and_then(|v| unsafe_value(tool, word, v)) {
                    return Parsed::Unknown(why);
                }
                if tool.style == Style::Git {
                    match word.as_str() {
                        "-P" | "--no-pager" => *pager_off = true,
                        "-p" | "--paginate" => *pager_off = false,
                        _ => {}
                    }
                }
                i += n;
            }
            Err(()) => return unknown(tool, word),
        }
    }
    if i == 0 {
        Parsed::Plain
    } else {
        Parsed::Stripped(args[i..].to_vec())
    }
}

fn unknown(tool: &Tool, word: &str) -> Parsed {
    Parsed::Unknown(format!(
        "{} global option `{word}` is not one saiife knows (or is malformed), so it cannot \
         tell which subcommand runs; it fails safe and blocks",
        tool.name
    ))
}

/// git configuration keys a `-c`/`--config-env` may set without the guard
/// losing track of what runs: they change text git prints or records, or
/// how it signs and keeps its own objects (`commit.gpgsign` runs
/// `gpg.program`, which cannot be set here). Keys that change what a
/// subcommand does to refs or remotes (`fetch.prune`, `push.default`) or
/// may open an editor (`pull.rebase=interactive`) are left out.
/// Many keys run a program (`core.pager`, `core.sshCommand`,
/// `core.fsmonitor`, `diff.external`, `credential.helper`, …), pull in
/// more configuration (`include.path`) or rename a subcommand (`alias.*`),
/// so any key not named here fails closed. Left out on purpose, though
/// they run nothing themselves: `safe.directory` (it lets a repository's own
/// configuration, which may run programs, take effect) and the `http.*`
/// checks. Compared in lower case: section and key names ignore case in git.
const GIT_INERT_KEYS: &[&str] = &[
    "user.name",
    "user.email",
    "init.defaultbranch",
    "commit.gpgsign",
    "tag.gpgsign",
    "core.quotepath",
    "core.autocrlf",
    "core.safecrlf",
    "core.longpaths",
    "core.abbrev",
    "pull.ff",
    "merge.ff",
    "push.autosetupremote",
    "rebase.autosquash",
    "rebase.autostash",
    "protocol.version",
    "gc.auto",
    "maintenance.auto",
    "diff.noprefix",
    "diff.renames",
];

/// Sections all of whose keys are inert (`color.ui`, `color.diff.meta`,
/// `advice.detachedHead`).
const GIT_INERT_SECTIONS: &[&str] = &["color", "advice"];

/// Environment variables that may be set for git (in front of it, or
/// exported earlier on the line) without the guard losing track of what
/// runs: they only change text git prints, records or traces. Every other
/// variable fails closed: many make git run a program (`GIT_PAGER`,
/// `PAGER`, `EDITOR`, `VISUAL`, `GIT_SSH_COMMAND`, `SSH_ASKPASS`), load
/// configuration that may (`HOME`, `XDG_CONFIG_HOME`, `GIT_CONFIG_*`) or
/// point it at another repository (`GIT_DIR`, `GIT_COMMON_DIR`). Compared
/// in upper case: Windows reads environment names that way.
const GIT_INERT_ENV: &[&str] = &[
    "LANG",
    "LANGUAGE",
    "TZ",
    "NO_COLOR",
    "TERM",
    "COLUMNS",
    "LINES",
    "GIT_TERMINAL_PROMPT",
    "GIT_AUTHOR_NAME",
    "GIT_AUTHOR_EMAIL",
    "GIT_AUTHOR_DATE",
    "GIT_COMMITTER_NAME",
    "GIT_COMMITTER_EMAIL",
    "GIT_COMMITTER_DATE",
    "GIT_OPTIONAL_LOCKS",
    "GIT_FLUSH",
    "GIT_PROGRESS_DELAY",
    "GIT_MERGE_VERBOSITY",
    "GIT_ADVICE",
    "GIT_REDACT_COOKIES",
];

/// Prefixes of inert variables (`LC_ALL`, `GIT_TRACE2_PERF`).
const GIT_INERT_ENV_PREFIXES: &[&str] = &["LC_", "GIT_TRACE"];

/// Variables that only choose git's pager: inert when the options turn the
/// pager off (`GIT_PAGER=x git --no-pager log`).
const GIT_PAGER_ENV: &[&str] = &["GIT_PAGER", "PAGER"];

/// `name` as git's environment compares it: upper case, without a `+` of
/// `NAME+=value`.
pub fn env_name(name: &str) -> String {
    name.strip_suffix('+').unwrap_or(name).to_ascii_uppercase()
}

/// Why the variable `name`, set for `program`, leaves the subcommand
/// unjudgeable, if it does: for git, any name off `GIT_INERT_ENV` (the pager
/// variables pass when `pager_off`).
pub fn unsafe_env_name(program: &str, name: &str, pager_off: bool) -> Option<String> {
    if program != "git" {
        return None;
    }
    let upper = env_name(name);
    let inert = GIT_INERT_ENV.contains(&upper.as_str())
        || GIT_INERT_ENV_PREFIXES.iter().any(|p| upper.starts_with(p))
        || (pager_off && GIT_PAGER_ENV.contains(&upper.as_str()));
    (!inert).then(|| {
        format!(
            "`{name}` set for git is not on saiife's list of inert variables: it may run a \
             program or change what the subcommand does; it fails safe and blocks"
        )
    })
}

/// `unsafe_env_name` for an assignment (`NAME=value`) in front of `program`.
pub fn unsafe_env(program: &str, assignment: &str, pager_off: bool) -> Option<String> {
    let name = assignment.split('=').next().unwrap_or(assignment);
    unsafe_env_name(program, name, pager_off)
}

/// A git option value the rules cannot judge past: `--exec-path=DIR`
/// (git runs its subcommands from DIR; the bare `--exec-path` only prints),
/// and `-c KEY[=VALUE]` / `--config-env KEY=ENVVAR` with a key off the inert
/// allowlist (the setting may run a program, load more configuration or
/// rename a subcommand).
fn unsafe_value(tool: &Tool, option: &str, value: &str) -> Option<String> {
    if tool.style != Style::Git {
        return None;
    }
    if option.starts_with("--exec-path=") {
        return Some(format!(
            "git `--exec-path=` makes git run its subcommands from `{value}`; it fails safe \
             and blocks"
        ));
    }
    let is_config =
        option == "-c" || option == "--config-env" || option.starts_with("--config-env=");
    if !is_config {
        return None;
    }
    let key = value
        .split('=')
        .next()
        .unwrap_or(value)
        .to_ascii_lowercase();
    let section = key.split('.').next().unwrap_or("");
    let inert = GIT_INERT_KEYS.contains(&key.as_str())
        || (GIT_INERT_SECTIONS.contains(&section) && key.len() > section.len() + 1);
    (!inert).then(|| {
        format!(
            "git `{option}` sets `{key}`, which is not on saiife's list of inert settings: \
             it may run a program or change what the subcommand does; it fails safe and \
             blocks"
        )
    })
}

/// A long option (`long` without its `--`): how many words it takes, and
/// its value when it has one.
fn long_option<'a>(
    tool: &Tool,
    long: &'a str,
    next: Option<&'a String>,
) -> Result<(usize, Option<&'a str>), ()> {
    let (name, attached) = match long.split_once('=') {
        Some((n, v)) => (n, Some(v)),
        None => (long, None),
    };
    let name = resolve_long(tool, name)?;
    if tool.long_optional.contains(&name) {
        return Ok((1, attached));
    }
    if tool.long_attached.contains(&name) {
        return match attached {
            Some(v) => Ok((1, Some(v))),
            None => Err(()),
        };
    }
    if tool.long_value.contains(&name) {
        return match (attached, next) {
            (Some(v), _) => Ok((1, Some(v))),
            (None, Some(v)) => Ok((2, Some(v.as_str()))),
            (None, None) => Err(()),
        };
    }
    // A flag. Only pflag takes a value on a (bool) flag: `--debug=true`.
    match attached {
        None => Ok((1, None)),
        Some(_) if tool.style == Style::Pflag => Ok((1, None)),
        Some(_) => Err(()),
    }
}

/// The long option `name` names: exact, or for getopt a unique prefix.
fn resolve_long(tool: &Tool, name: &str) -> Result<&'static str, ()> {
    let all = || {
        tool.long_value
            .iter()
            .chain(tool.long_flag)
            .chain(tool.long_optional)
            .chain(tool.long_attached)
    };
    if let Some(exact) = all().find(|n| **n == name) {
        return Ok(exact);
    }
    if tool.style != Style::Getopt || name.is_empty() {
        return Err(());
    }
    let mut hits = all().filter(|n| n.starts_with(name));
    match (hits.next(), hits.next()) {
        (Some(one), None) => Ok(one),
        _ => Err(()),
    }
}

/// A short option word (`short` without its `-`): how many words it
/// takes, and the value of its last option when that takes one.
fn short_option<'a>(
    tool: &Tool,
    short: &'a str,
    next: Option<&'a String>,
) -> Result<(usize, Option<&'a str>), ()> {
    if tool.style == Style::Git {
        // Compared whole: `-C`, `-c`, `-p`, `-P`, `-h`, `-v`.
        let mut chars = short.chars();
        let (Some(c), None) = (chars.next(), chars.next()) else {
            return Err(());
        };
        if tool.short_flag.contains(c) {
            return Ok((1, None));
        }
        if tool.short_value.contains(c) {
            return next.map(|v| (2, Some(v.as_str()))).ok_or(());
        }
        return Err(());
    }
    if short.is_empty() {
        return Err(());
    }
    for (at, c) in short.char_indices() {
        if tool.short_flag.contains(c) {
            continue;
        }
        if !tool.short_value.contains(c) {
            return Err(());
        }
        let rest = &short[at + c.len_utf8()..];
        // pflag and argparse read `-H=V` as the value `V`, and `-H=` as a
        // value of its own (empty, or `=`): never the next word.
        if let (Style::Pflag | Style::Argparse, Some(v)) = (tool.style, rest.strip_prefix('=')) {
            return Ok((1, Some(v)));
        }
        if !rest.is_empty() {
            return Ok((1, Some(rest)));
        }
        return next.map(|v| (2, Some(v.as_str()))).ok_or(());
    }
    Ok((1, None))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    fn stripped(program: &str, line: &str) -> Parsed {
        strip(program, &args(line))
    }

    #[test]
    fn an_unknown_tool_or_no_option_is_plain() {
        assert_eq!(stripped("rm", "-rf /"), Parsed::Plain);
        assert_eq!(stripped("git", "reset --hard"), Parsed::Plain);
        assert_eq!(stripped("git", ""), Parsed::Plain);
    }

    #[test]
    fn git_options_and_their_values_are_removed() {
        let want = Parsed::Stripped(args("reset --hard"));
        for line in [
            "-C dir reset --hard",
            "-c user.name=b reset --hard",
            "--git-dir=.git reset --hard",
            "--git-dir .git reset --hard",
            "--exec-path reset --hard",
            "--list-cmds=main reset --hard",
            "-C a -c color.ui=never -P --bare reset --hard",
        ] {
            assert_eq!(stripped("git", line), want, "{line}");
        }
    }

    #[test]
    fn git_takes_no_bundles_attachments_or_terminator() {
        for line in [
            "-Cdir reset",
            "-pP reset",
            "--bare=1 reset",
            "--list-cmds main",
            "-C",
            "--work-tree",
            "-- reset",
            "--git-d=.git reset",
        ] {
            assert!(
                matches!(stripped("git", line), Parsed::Unknown(_)),
                "{line}"
            );
        }
    }

    #[test]
    fn git_settings_off_the_inert_list_are_unknown() {
        for key in [
            "alias.x",
            "ALIAS.x",
            "core.fsmonitor",
            "core.pager",
            "core.sshCommand",
            "core.editor",
            "core.hooksPath",
            "diff.external",
            "diff.foo.command",
            "credential.helper",
            "include.path",
            "includeIf.gitdir:/x/.path",
            "protocol.ext.allow",
            "uploadpack.packObjectsHook",
            "a",
            "color",
            "user.name.x",
            "safe.directory",
            "pager.log",
            "gpg.program",
            "sequence.editor",
            "filter.x.clean",
            "merge.x.driver",
            "url.x.insteadOf",
        ] {
            for line in [
                format!("-c {key}=x status"),
                format!("-c {key} status"),
                format!("--config-env={key}=V status"),
                format!("--config-env {key}=V status"),
            ] {
                assert!(
                    matches!(stripped("git", &line), Parsed::Unknown(_)),
                    "{line}"
                );
            }
        }
    }

    #[test]
    fn git_environment_off_the_inert_list_is_named() {
        for a in [
            "GIT_CONFIG_PARAMETERS='core.pager'='x'",
            "GIT_CONFIG_COUNT=1",
            "GIT_CONFIG_KEY_0=alias.x",
            "GIT_CONFIG_VALUE_0=reset",
            "GIT_CONFIG_GLOBAL=/x",
            "GIT_PAGER=x",
            "PAGER=x",
            "EDITOR=x",
            "VISUAL=x",
            "GIT_SSH_COMMAND=x",
            "SSH_ASKPASS=x",
            "GIT_EXEC_PATH=/x",
            "HOME=/x",
            "XDG_CONFIG_HOME=/x",
            "GIT_DIR=/x",
            "GIT_COMMON_DIR=/x",
            "FOO=1",
            // Windows reads names in any case.
            "git_pager=x",
            "Git_Config_Parameters=x",
        ] {
            assert!(unsafe_env("git", a, false).is_some(), "{a}");
        }
        for a in [
            "GIT_TRACE=1",
            "GIT_TRACE2_PERF=1",
            "LANG=C",
            "LC_ALL=C",
            "lc_all=C",
            "TZ=UTC",
            "NO_COLOR=1",
            "GIT_TERMINAL_PROMPT=0",
            "GIT_AUTHOR_NAME=x",
        ] {
            assert!(unsafe_env("git", a, false).is_none(), "{a}");
        }
        assert!(unsafe_env("docker", "GIT_PAGER=x", false).is_none());
        // The pager variables only with the pager off.
        assert!(unsafe_env("git", "GIT_PAGER=x", true).is_none());
        assert!(unsafe_env("git", "pager=x", true).is_none());
        assert!(unsafe_env("git", "EDITOR=x", true).is_some());
    }

    #[test]
    fn git_pager_off_needs_the_last_pager_option_to_turn_it_off() {
        let off = |line: &str| read("git", &args(line)).1;
        assert!(off("--no-pager log"));
        assert!(off("-P log"));
        assert!(off("-p -P log"));
        assert!(!off("log"));
        assert!(!off("-P -p log"));
        assert!(!off("--no-pager --paginate log"));
        // A value that reads `--no-pager` is no option.
        assert!(!off("-C --no-pager log"));
        assert!(!off("--frobnicate --no-pager log"));
        assert!(!read("docker", &args("--no-pager ps")).1);
    }

    #[test]
    fn git_exec_path_with_a_directory_is_unknown() {
        for line in [
            "--exec-path=/tmp/x status",
            "--exec-path= status",
            "-C d --exec-path=/usr/lib/git-core status",
        ] {
            assert!(
                matches!(stripped("git", line), Parsed::Unknown(_)),
                "{line}"
            );
        }
        // Alone it prints the directory.
        assert_eq!(stripped("git", "--exec-path"), Parsed::Stripped(vec![]));
    }

    #[test]
    fn an_empty_attached_value_is_its_own_value() {
        // pflag's `-H=` is the value `=`; never the next word.
        assert_eq!(
            stripped("docker", "-H= volume rm v"),
            Parsed::Stripped(args("volume rm v"))
        );
        assert_eq!(
            stripped("az", "-o= role list"),
            Parsed::Stripped(args("role list"))
        );
    }

    #[test]
    fn git_inert_settings_are_removed() {
        for line in [
            "-c user.name=x status",
            "-c User.Email=x status",
            "-c init.defaultBranch=main status",
            "-c color.ui=never status",
            "-c color.diff.meta=blue status",
            "-c advice.detachedHead=false status",
            "-c commit.gpgsign=false status",
            "-c core.quotepath=off status",
            "-c merge.ff=false status",
            "-c protocol.version=2 status",
            "-c color.ui status",
            "--config-env=user.name=NAME status",
            "--config-env user.email=EMAIL status",
            // A value that only contains a dangerous key.
            "-c user.name=alias.x status",
        ] {
            assert_eq!(
                stripped("git", line),
                Parsed::Stripped(args("status")),
                "{line}"
            );
        }
    }

    #[test]
    fn pflag_reads_attached_bundled_and_bool_values() {
        let want = Parsed::Stripped(args("volume rm v"));
        for line in [
            "-Htcp://h volume rm v",
            "-H=tcp://h volume rm v",
            "-H tcp://h volume rm v",
            "--host=h volume rm v",
            "--host h volume rm v",
            "-Dl debug volume rm v",
            "-Dldebug volume rm v",
            "--debug=true volume rm v",
            "-- volume rm v",
            "-D -- volume rm v",
        ] {
            assert_eq!(stripped("docker", line), want, "{line}");
        }
        for line in ["-Z ps", "-H", "--hos=h ps", "--frob ps"] {
            assert!(
                matches!(stripped("docker", line), Parsed::Unknown(_)),
                "{line}"
            );
        }
    }

    #[test]
    fn argparse_flags_take_no_value() {
        assert_eq!(
            stripped("az", "-ojson role list"),
            Parsed::Stripped(args("role list"))
        );
        assert_eq!(
            stripped("az", "-o=json role list"),
            Parsed::Stripped(args("role list"))
        );
        assert!(matches!(
            stripped("az", "--debug=1 role list"),
            Parsed::Unknown(_)
        ));
        // No abbreviations: the subcommand is unknown.
        assert!(matches!(
            stripped("aws", "--prof p s3 ls"),
            Parsed::Unknown(_)
        ));
    }

    #[test]
    fn getopt_takes_a_unique_long_prefix() {
        assert_eq!(
            stripped("gsutil", "--trace=t rb gs://b"),
            Parsed::Stripped(args("rb gs://b"))
        );
        assert_eq!(
            stripped("gsutil", "-mq -oGSUtil:x=1 -u p rb gs://b"),
            Parsed::Stripped(args("rb gs://b"))
        );
        // `--de` is `--debug` or `--detailedDebug`.
        assert!(matches!(
            stripped("gsutil", "--de rb gs://b"),
            Parsed::Unknown(_)
        ));
    }
}
