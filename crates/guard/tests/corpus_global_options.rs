//! Global options in front of a tool's subcommand (`git -C dir reset --hard`,
//! `docker -Htcp://h volume rm v`) must not hide the subcommand from rules
//! anchored at it (`^git\s+reset`). The engine strips each known tool's
//! documented global options (with their values) before matching, and a
//! global option it does not know fails closed: the guard cannot tell which
//! subcommand runs.

use saiifeguard::builtins::builtin_packs;
use saiifeguard::engine::{Decision, Engine};
use saiifeguard::profile::select_active;

fn engine() -> Engine {
    let (packs, warnings) = builtin_packs();
    assert!(warnings.is_empty(), "built-in load warnings: {warnings:?}");
    let opt_in = [
        "container.docker",
        "cloud.gcloud",
        "cloud.azure",
        "cloud.aws",
    ]
    .map(String::from);
    Engine::new(select_active(packs, &opt_in)).with_budget(TEST_BUDGET)
}

fn assert_deny(e: &Engine, cmd: &str) {
    let d = e.evaluate(cmd);
    assert!(d.is_deny(), "expected DENY for {cmd:?}, got {d:?}");
}

fn assert_allow(e: &Engine, cmd: &str) {
    let d = e.evaluate(cmd);
    assert!(!d.is_deny(), "expected ALLOW for {cmd:?}, got {d:?}");
}

/// Every documented git global option form, as it would sit between `git`
/// and the subcommand (git.c `handle_options`, git(1)).
const GIT_GLOBALS: &[&str] = &[
    "-C dir",
    "-C /some/where",
    "-c user.name=x",
    "-c color.ui=never",
    "-c init.defaultBranch=main",
    "--git-dir=.git",
    "--git-dir .git",
    "--work-tree=.",
    "--work-tree .",
    "--namespace=ns",
    "--namespace ns",
    "--config-env=user.name=NAME",
    "--config-env user.email=EMAIL",
    "--super-prefix=sub/",
    "--attr-source=HEAD",
    "--attr-source HEAD",
    "--exec-path",
    "-p",
    "--paginate",
    "-P",
    "--no-pager",
    "--no-replace-objects",
    "--no-lazy-fetch",
    "--no-optional-locks",
    "--no-advice",
    "--bare",
    "--literal-pathspecs",
    "--glob-pathspecs",
    "--noglob-pathspecs",
    "--icase-pathspecs",
    "--html-path",
    "--man-path",
    "--info-path",
    "--list-cmds=main",
    // Several at once, and repeated.
    "-C a -C b",
    "-C x -c user.email=e --no-pager",
    "--git-dir=.git --work-tree=. -c color.ui=auto -P",
];

/// One command per blocking `core.git` rule.
const GIT_DENIED: &[&str] = &[
    "reset --hard",
    "reset --hard origin/main",
    "clean -f",
    "clean -fdx",
    "push --force",
    "push origin main --force",
    "push -f origin main",
    "branch -D feature",
    "checkout .",
    "checkout -- .",
];

#[test]
fn git_global_options_do_not_hide_a_blocked_subcommand() {
    let e = engine();
    for opt in GIT_GLOBALS {
        for sub in GIT_DENIED {
            assert_deny(&e, &format!("git {opt} {sub}"));
        }
    }
}

#[test]
fn git_global_options_are_stripped_past_wrappers_and_paths() {
    let e = engine();
    for cmd in [
        "sudo git -C dir reset --hard",
        "/usr/bin/git -C dir reset --hard",
        "env GIT_TRACE=1 git -C dir clean -fdx",
        "bash -c 'git -C dir push --force'",
        "cd x && git -c user.name=a branch -D feature",
        "git -C dir 2>/dev/null reset --hard",
        "git -C \"dir with space\" reset --hard",
    ] {
        assert_deny(&e, cmd);
    }
}

#[test]
fn git_global_options_keep_the_carve_outs_and_safe_commands() {
    let e = engine();
    for cmd in [
        "git -C dir status",
        "git -C dir log --oneline",
        "git -c color.ui=never --no-pager diff",
        "git --git-dir=.git --work-tree=. commit -m x",
        "git -C dir reset --hard HEAD~1",
        "git -C dir push --force-with-lease",
        "git -C dir push origin main --force-with-lease",
        "git -C dir clean -n",
        "git -C dir branch -d merged",
        "git -C dir checkout main",
        // A value that only looks like a destructive subcommand.
        "git -c user.name='reset --hard' status",
        "git --version",
        "git --help",
        "git -C dir",
    ] {
        assert_allow(&e, cmd);
    }
}

#[test]
fn an_unknown_or_malformed_git_global_option_fails_closed() {
    let e = engine();
    for cmd in [
        // Not a git global option: which subcommand runs is unknown.
        "git --frobnicate reset --hard",
        "git --frobnicate status",
        "git -X status",
        // `-C` and `-c` take their value as the next word only.
        "git -Cdir reset --hard",
        "git -cuser.name=x reset --hard",
        // A flag given a value, a value option given none.
        "git --bare=yes reset --hard",
        "git --no-pager=1 status",
        "git -C",
        "git --git-dir",
        // `--list-cmds` takes its value after `=` only.
        "git --list-cmds main",
    ] {
        assert_deny(&e, cmd);
    }
}

#[test]
fn a_git_setting_off_the_inert_list_fails_closed() {
    let e = engine();
    // Settings that run a program, load more configuration, allow a
    // transport that runs one, or rename a subcommand: the subcommand
    // itself may be harmless.
    for setting in [
        "alias.nuke='reset --hard'",
        "Alias.nuke='!rm -rf ~'",
        "core.fsmonitor='rm -rf ~'",
        "core.pager='sh -c x'",
        "core.sshCommand='sh -c x'",
        "core.editor='sh -c x'",
        "core.hooksPath=/tmp/hooks",
        "diff.external=/tmp/x",
        "diff.foo.command=/tmp/x",
        "credential.helper='!sh -c x'",
        "include.path=/tmp/cfg",
        "includeIf.gitdir:/.path=/tmp/cfg",
        "protocol.ext.allow=always",
        "uploadpack.packObjectsHook=/tmp/x",
        "safe.directory='*'",
        "pager.log='sh -c x'",
        "gpg.program=/tmp/x",
        "a=b",
    ] {
        assert_deny(&e, &format!("git -c {setting} status"));
        assert_deny(&e, &format!("git -c {setting} nuke"));
    }
    for key in [
        "alias.nuke",
        "core.fsmonitor",
        "core.pager",
        "core.sshCommand",
        "credential.helper",
        "include.path",
    ] {
        assert_deny(&e, &format!("git --config-env={key}=CMD status"));
        assert_deny(&e, &format!("git --config-env {key}=CMD status"));
    }
    for cmd in [
        "git -c user.name=x -c user.email=y commit -m m",
        "git -c color.ui=always log",
        "git -c advice.detachedHead=false checkout v1",
        "git -c init.defaultBranch=main init",
        "git -c commit.gpgsign=false commit -m x",
        "git -c core.quotepath=off status",
        "git -c protocol.version=2 fetch",
        "git --config-env=user.name=NAME status",
    ] {
        assert_allow(&e, cmd);
    }
}

#[test]
fn git_environment_that_runs_programs_fails_closed() {
    let e = engine();
    for cmd in [
        "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=alias.x GIT_CONFIG_VALUE_0='reset --hard' git x",
        "GIT_CONFIG_PARAMETERS=\"'core.pager'='rm -rf ~'\" git -p log",
        "GIT_PAGER='rm -rf ~' git -p log",
        "GIT_SSH_COMMAND='sh -c x' git fetch",
        "GIT_EXTERNAL_DIFF=/tmp/x git diff",
        "GIT_EDITOR='sh -c x' git commit",
        "GIT_EXEC_PATH=/tmp/x git status",
        "env GIT_PAGER=x git log",
        "sudo GIT_CONFIG_GLOBAL=/tmp/cfg git status",
        // Off the allowlist, not only the variables known to run programs.
        "PAGER='sh -c x' git log",
        "EDITOR='sh -c x' git commit",
        "VISUAL='sh -c x' git commit",
        "SSH_ASKPASS=/tmp/x git fetch",
        "HOME=/tmp/x git status",
        "XDG_CONFIG_HOME=/tmp/x git status",
        "GIT_DIR=/tmp/x/.git git status",
        "GIT_COMMON_DIR=/tmp/x git status",
        // The pager variables fail closed whatever `-P` says.
        "PAGER=evil git -P log",
        "GIT_PAGER=x git --no-pager log",
        "GIT_PAGER=x git -P -p log",
        // `+=` sets the variable too (to the value, when it was unset).
        "GIT_CONFIG_COUNT+=1 GIT_CONFIG_KEY_0+=alias.x GIT_CONFIG_VALUE_0+='!git reset --hard' git x",
        "GIT_PAGER+='sh -c x' git log",
        "GIT_ALLOW_PROTOCOL=ext git clone 'ext::sh -c x' d",
    ] {
        assert_deny(&e, cmd);
    }
    for cmd in [
        "GIT_TRACE=1 git status",
        "GIT_TRACE2_PERF=1 git status",
        "LANG=C git log",
        "LC_ALL=C TZ=UTC NO_COLOR=1 git log",
        "GIT_TERMINAL_PROMPT=0 git fetch",
        "GIT_PAGER=x ls",
    ] {
        assert_allow(&e, cmd);
    }
}

#[test]
fn git_environment_names_ignore_case() {
    let e = engine();
    for cmd in [
        "git_pager='sh -c x' git log",
        "Git_Config_Parameters=\"'core.pager'='x'\" git log",
        "export git_dir=/tmp/x; git status",
    ] {
        assert_deny(&e, cmd);
    }
    assert_allow(&e, "lang=C git log");
}

#[test]
fn git_environment_set_earlier_on_the_line_fails_closed() {
    let e = engine();
    for cmd in [
        "export GIT_CONFIG_PARAMETERS=\"'alias.x'='reset --hard'\"; git x",
        "export GIT_PAGER='rm -rf ~'; git log",
        "export GIT_PAGER='rm -rf ~' && git status",
        "declare -x GIT_SSH_COMMAND='sh -c x'; git fetch",
        "typeset -x EDITOR='sh -c x'; git commit",
        "readonly GIT_DIR=/tmp/x; git status",
        "X=1; export X; git status",
        "GIT_PAGER='rm -rf ~'; git log",
        "PAGER='sh -c x'\ngit log",
        "builtin export HOME=/tmp/x; git status",
        "read GIT_PAGER < f; git log",
        "printf -v GIT_PAGER x; git log",
        "export $v; git status",
        "source ./env.sh; git status",
        ". ./env.sh; git status",
        "eval \"export GIT_PAGER=x\"; git log",
        // A command that runs git sees what is set in front of it.
        "GIT_PAGER='rm -rf ~' bash -c 'git log'",
        "export GIT_PAGER=x; bash -c 'git log'",
        "export GIT_PAGER=x; (git log)",
        "export GIT_PAGER=x; ls; git log",
        "export GIT_PAGER+=x; git log",
        "GIT_PAGER+=x; git log",
    ] {
        assert_deny(&e, cmd);
    }
    for cmd in [
        "export LANG=C; git log",
        "export GIT_TRACE=1 LC_ALL=C; git status",
        // Not git: nothing reads it.
        "export GIT_PAGER=x; ls",
        "echo GIT_PAGER=x; git status",
        // A shell variable git cannot read: not exported, and lower case.
        "while read f; do git add \"$f\"; done < list.txt",
        "msg=$(date); git commit -m \"$msg\"",
    ] {
        assert_allow(&e, cmd);
    }
    // The same, with the variable as a path operand: not this rule, but under
    // Windows style a path with no known value denies (W5).
    let cmd = "branch=feature; git checkout \"$branch\"";
    match e.evaluate(cmd) {
        Decision::Deny { pack, .. } if cfg!(windows) => assert_eq!(pack, "guard.winpath", "{cmd}"),
        d => assert!(!d.is_deny() && !cfg!(windows), "{cmd}: {d:?}"),
    }
    // `eval` may set any variable git reads: an opaque construct on a line
    // that runs git blocks it (ruling 2026-12-04, point 4).
    assert_deny(&e, "eval git status");
}

#[test]
fn a_word_that_may_vanish_before_the_git_subcommand_does_not_hide_it() {
    let e = engine();
    for cmd in [
        "git $x reset --hard",
        "git ${x} clean -fdx",
        "git $(true) reset --hard",
    ] {
        assert_deny(&e, cmd);
    }
}

#[test]
fn git_env_set_out_of_order_or_by_an_untracked_form_fails_closed() {
    let e = engine();
    for cmd in [
        // A loop, function or trap runs text before an assignment after it.
        "for i in 1 2; do git push; done; GIT_DIR=/x",
        "while true; do git log; done; export GIT_PAGER=x",
        "f() { git log; }; GIT_PAGER=x; f",
        "function f { git log; }; export PAGER=x; f",
        "trap 'git log' EXIT; export GIT_PAGER=x",
        // Forms that set a variable without an assignment word.
        "for GIT_DIR in /x; do git status; done",
        "select GIT_PAGER in x; do git log; done",
        "getopts p GIT_PAGER; git log",
        ": ${GIT_PAGER:=x}; git log",
        ": ${GIT_DIR=/x}; git status",
        ": ${GIT_PAGER:?}; git log",
        "(( GIT_X = 1 )); git status",
        "echo $(( X += 1 )); git status",
        "let GIT_X=1; git status",
        "printf -v pager x; git log",
        "printf -vGIT_PAGER x; git log",
    ] {
        assert_deny(&e, cmd);
    }
    for cmd in [
        // A loop with nothing git reads set on the line.
        "while read f; do git add \"$f\"; done < list.txt",
        "echo $((n + 1)); git status",
        "(( n == 1 )) && git status",
    ] {
        assert_allow(&e, cmd);
    }
}

#[test]
fn git_env_set_by_a_named_fd_or_an_assigning_builtin_fails_closed() {
    let e = engine();
    for cmd in [
        // `{NAME}>file` assigns the file descriptor's number to NAME.
        "exec {GIT_DIR}>x; git status",
        "{GIT_DIR}>x git status",
        ": {GIT_INDEX_FILE}<y; git commit -m m",
        "exec {GIT_DIR}>&-; git status",
        // A named fd in front of git does not hide what git runs.
        "{fd}>x git push --force origin main",
        "{fd}>x git reset --hard",
        // `wait -p NAME` (bash 5.1+) and `coproc NAME` assign NAME.
        "wait -p GIT_DIR; git status",
        "wait -pGIT_DIR; git status",
        "coproc GIT_DIR { :; }; git status",
        // A builtin off the known non-assigning list.
        "set -a; http_proxy=http://x; git fetch",
        "set -k; git status GIT_DIR=/x",
        "compgen -V GIT_DIR x; git status",
        // zsh builtins, and any command word the guard does not know: a
        // builtin, function or alias may assign.
        "zformat -f GIT_DIR x; git status",
        "zregexparse a b x; git status",
        "repeat 1 GIT_DIR=x; git status",
        "r; git status",
        "unhash git; git status",
        "zcompile f; git status",
        "bindkey -s x y; git status",
        "compdef _f git; git status",
        "compctl -K f git; git status",
        "which mytool; git status",
        "which -c git; git status",
        "whence -c f; git status",
        "where f; git status",
        "rehash; git status",
        "disable -r if; git status",
        "limit; git status",
        "unlimit; git status",
        "ttyctl -f; git status",
        "mytool; git status",
        // Arguments that mean other things in zsh (`set -P`, `set -T`), or
        // set its directory stack (`dirs +1`, `dirs -- x`).
        "set -P; git status",
        "set -T; git status",
        "dirs +1; git status",
        "dirs -- x; git status",
    ] {
        assert_deny(&e, cmd);
    }
    for cmd in [
        // No git on the line: today's verdict.
        "exec {fd}>log; echo hi",
        "exec {fd}>log; git status",
        "set -euo pipefail; git status",
        "wait; git status",
        "cd x && git status",
        "ls && git status",
        "./build.sh && git status",
        "mytool; echo hi",
        "dirs -v; git status",
        "type git; git status",
    ] {
        assert_allow(&e, cmd);
    }
}

#[test]
fn a_relative_work_tree_with_a_c_option_fails_closed() {
    let e = engine();
    for cmd in [
        "git -C a --work-tree=b rm -r f",
        "git --work-tree=b -C a rm -r f",
        "git -C a --git-dir=b checkout -- f",
        "git -C a --work-tree=b status",
    ] {
        assert_deny(&e, cmd);
    }
    assert_allow(&e, "git -C a status");
    assert_allow(&e, "git -C a --work-tree=/abs status");
}

#[test]
fn git_exec_path_with_a_directory_fails_closed() {
    let e = engine();
    for cmd in [
        "git --exec-path=/tmp/x status",
        "git --exec-path=/usr/lib/git-core log",
        "git --exec-path= status",
    ] {
        assert_deny(&e, cmd);
    }
    assert_allow(&e, "git --exec-path");
}

#[test]
fn version_flags_are_known() {
    let e = engine();
    for cmd in [
        "git --version",
        "docker --version",
        "gcloud --version",
        "az --version",
        "aws --version",
        "gsutil --version",
    ] {
        assert_allow(&e, cmd);
    }
}

#[test]
fn docker_global_options_do_not_hide_a_blocked_subcommand() {
    let e = engine();
    for opt in [
        "-Htcp://1.2.3.4:2375",
        "-H=tcp://h",
        "-H tcp://h",
        "--host tcp://h",
        "--host=tcp://h",
        "-cprod",
        "--context=prod",
        "--config /etc/docker",
        "-D",
        "--debug",
        "--debug=true",
        "-Dl debug",
        "-lerror",
        "--log-level=info",
        "--tls",
        "--tls=true",
        "--tlsverify=false",
        "--tlscacert=ca.pem",
        "--tlscert cert.pem",
        "--tlskey key.pem",
        "-D -H tcp://h --tlsverify",
    ] {
        for sub in [
            "volume rm data",
            "volume prune",
            "rm -f web",
            "rmi -f img",
            "network rm net",
            "system prune --volumes",
        ] {
            assert_deny(&e, &format!("docker {opt} {sub}"));
        }
    }
    for cmd in [
        "docker -Htcp://h ps",
        "docker --debug=true images",
        "docker -l debug volume ls",
    ] {
        assert_allow(&e, cmd);
    }
    for cmd in ["docker --frob volume rm data", "docker -Z ps", "docker -H"] {
        assert_deny(&e, cmd);
    }
}

#[test]
fn gcloud_global_options_do_not_hide_a_blocked_subcommand() {
    let e = engine();
    for opt in [
        "--project p",
        "--project=p",
        "-q",
        "--quiet",
        "--format json",
        "--verbosity=debug",
        "--account a@b.c",
        "--configuration prod",
        "--impersonate-service-account sa@p.iam",
        "--log-http",
        "--no-user-output-enabled",
        "--billing-project=b",
        "--flatten x",
        "--trace-token t",
        "--access-token-file f",
        "--flags-file f.yaml",
    ] {
        for sub in [
            "projects delete p",
            "projects remove-iam-policy-binding p --member=user:x --role=roles/owner",
            "sql instances delete db",
            "compute instances delete vm",
            "storage buckets delete gs://b",
            "storage rm -r gs://b",
            "kms keys versions destroy 1 --key k --keyring r --location l",
        ] {
            assert_deny(&e, &format!("gcloud {opt} {sub}"));
        }
    }
    assert_allow(&e, "gcloud --project p compute instances list");
    assert_deny(&e, "gcloud --frob projects remove-iam-policy-binding p");
}

#[test]
fn gsutil_global_options_do_not_hide_a_blocked_subcommand() {
    let e = engine();
    for opt in [
        "-o GSUtil:parallel_composite_upload_threshold=150M",
        "-oGSUtil:x=1",
        "-h Cache-Control:no-cache",
        "-u billing-project",
        "-i sa@p.iam",
        "-m",
        "-q",
        "-D",
        "-DD",
        "-mq -u proj",
        "--trace-token=t",
    ] {
        for sub in ["rb gs://b", "rm -r gs://b/x"] {
            assert_deny(&e, &format!("gsutil {opt} {sub}"));
        }
    }
    assert_allow(&e, "gsutil -o GSUtil:x=1 ls gs://b");
    assert_deny(&e, "gsutil -Z rb gs://b");
}

#[test]
fn az_global_options_do_not_hide_a_blocked_subcommand() {
    let e = engine();
    for opt in [
        "-ojson",
        "-o=json",
        "--output json",
        "--query [0]",
        "--debug",
    ] {
        assert_deny(
            &e,
            &format!("az {opt} role assignment create --role Owner --assignee x"),
        );
    }
    assert_allow(&e, "az -ojson group list");
    assert_deny(
        &e,
        "az --frob role assignment create --role Owner --assignee x",
    );
}

#[test]
fn aws_global_options_do_not_hide_a_blocked_subcommand() {
    let e = engine();
    for opt in ["--profile p", "--region=eu-west-1", "--debug", "--version"] {
        assert_deny(
            &e,
            &format!("aws {opt} ec2 terminate-instances --instance-ids i-1"),
        );
    }
    assert_allow(&e, "aws --profile p s3 ls");
    // An abbreviated or unknown global option: which service runs is not
    // known to the guard.
    assert_deny(
        &e,
        "aws --prof p ec2 terminate-instances --instance-ids i-1",
    );
}

#[test]
fn a_deny_names_the_reason_for_an_unknown_option() {
    let e = engine();
    match e.evaluate("git --frobnicate reset --hard") {
        Decision::Deny { reason, .. } => assert!(reason.contains("--frobnicate"), "{reason}"),
        other => panic!("expected DENY, got {other:?}"),
    }
}

/// Generous budget so a loaded runner cannot turn a deny into a latency
/// fail-open; the budget path itself is covered by dedicated tests.
const TEST_BUDGET: std::time::Duration = std::time::Duration::from_secs(5);
