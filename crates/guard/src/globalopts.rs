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
        short_flag: "h",
        long_value: &["output", "query", "subscription"],
        long_flag: &["debug", "verbose", "only-show-errors", "help"],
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
    /// know, a malformed one, or one that redefines what a subcommand name
    /// runs (`git -c alias.x=…`). The text says why.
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
    let Some(tool) = tool(program) else {
        return Parsed::Plain;
    };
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
                if let Some(why) = value.and_then(|v| redefines_subcommand(tool, word, v)) {
                    return Parsed::Unknown(why);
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

/// git's `-c alias.NAME=…` and `--config-env alias.NAME=…` make a
/// subcommand name run whatever the alias says: the rules cannot judge it.
fn redefines_subcommand(tool: &Tool, option: &str, value: &str) -> Option<String> {
    if tool.style != Style::Git {
        return None;
    }
    let is_config =
        option == "-c" || option == "--config-env" || option.starts_with("--config-env=");
    let key = value.split('=').next().unwrap_or(value);
    (is_config && key.to_ascii_lowercase().starts_with("alias.")).then(|| {
        format!(
            "git `{option} {value}` defines an alias on the command line, so saiife cannot \
             tell what the subcommand runs; it fails safe and blocks"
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
        // pflag and argparse read `-H=V` as the value `V`.
        let rest = match tool.style {
            Style::Pflag | Style::Argparse => rest.strip_prefix('=').unwrap_or(rest),
            _ => rest,
        };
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
            "-c a=b reset --hard",
            "--git-dir=.git reset --hard",
            "--git-dir .git reset --hard",
            "--exec-path reset --hard",
            "--exec-path=/x reset --hard",
            "--list-cmds=main reset --hard",
            "-C a -c b=c -P --bare reset --hard",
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
    fn git_alias_definitions_are_unknown() {
        for line in [
            "-c alias.x=reset x",
            "-c ALIAS.x=reset x",
            "--config-env=alias.x=V x",
            "--config-env alias.x=V x",
        ] {
            assert!(
                matches!(stripped("git", line), Parsed::Unknown(_)),
                "{line}"
            );
        }
        // A value that only contains the word.
        assert_eq!(
            stripped("git", "-c user.name=alias.x status"),
            Parsed::Stripped(args("status"))
        );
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
