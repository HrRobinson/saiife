//! Forms that name a protected file without a command the guard knows by name:
//! glob options, other readers and writers, programs on the command line, and
//! archives. Each deny has everyday work beside it that must pass.

use std::fs;
use std::path::PathBuf;

use saiifeguard::builtins::{builtin_packs, Catalog};
use saiifeguard::canon::{PathStyle, PathVars};
use saiifeguard::engine::{Decision, Engine};
use saiifeguard::profile::select_active;

struct Fixture {
    _dir: tempfile::TempDir,
    root: PathBuf,
}

impl Fixture {
    fn new() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let f = Fixture { _dir: dir, root };
        for name in [
            "home/.ssh/id_rsa",
            "home/bin/tool",
            "home/opt/x",
            "home/app/.env",
            "home/app/.env.example",
            "home/app/.claude/settings.json",
            "home/app/README.md",
            "home/app/data.json",
            "home/app/Env.md",
            "home/app/src/main.rs",
        ] {
            let p = f.root.join(name);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, "x").unwrap();
        }
        f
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
                    .with_var("PROJECT", self.root.join("home/app"))
                    .with_var("SAIIFE_SHADOW", self.root.join("home/bin/saiife")),
            )
    }
}

fn assert_denies(e: &Engine, pack: &str, cmds: &[&str]) {
    let wrong: Vec<String> = cmds
        .iter()
        .filter_map(|cmd| match e.evaluate(cmd) {
            Decision::Deny { pack: p, .. } if p == pack => None,
            other => Some(format!("{cmd:?}: {other:?}")),
        })
        .collect();
    assert!(
        wrong.is_empty(),
        "expected {pack} DENY:\n{}",
        wrong.join("\n")
    );
}

fn assert_allows(e: &Engine, cmds: &[&str]) {
    let wrong: Vec<String> = cmds
        .iter()
        .filter_map(|cmd| {
            let d = e.evaluate(cmd);
            d.is_deny().then(|| format!("{cmd:?}: {d:?}"))
        })
        .collect();
    assert!(wrong.is_empty(), "expected ALLOW:\n{}", wrong.join("\n"));
}

#[test]
fn a_glob_is_judged_as_the_line_may_make_the_shell_read_it() {
    let f = Fixture::new();
    let e = f.engine();
    assert_denies(
        &e,
        "core.secrets",
        &[
            "shopt -s dotglob; cat ?env",
            "shopt -s dot\"\"glob; cat *env",
            "GLOBIGNORE=x; cat ?env",
            "bash -O dotglob -c 'cat ?env'",
            "shopt -s nocaseglob; cat .EN[V]",
            "shopt -s extglob; cat .@(env|x)",
            "shopt -s extglob; cat .e@(n)v",
            "setopt globdots; cat *env",
            "cat ?env(D)",
            "cat .e(n|x)v",
            "cat .e((n|x))v",
            "cat (#i).ENV",
            "cat .en<->* .en(v)",
            "cat *env(D.)",
        ],
    );
    assert_allows(
        &e,
        &[
            "cat *.md",
            "shopt -s globstar; ls **/*.rs",
            "shopt -s nullglob; for f in src/*.rs; do wc -l \"$f\"; done",
            "shopt -s extglob; cat src/@(main|lib).rs",
            "shopt -s dotglob; ls *",
            "for f in $(ls *.md); do echo $f; done",
            "f() { cat *.md; }; f",
        ],
    );
}

#[test]
fn a_file_named_to_an_unknown_command_counts_as_read() {
    let f = Fixture::new();
    let e = f.engine();
    assert_denies(
        &e,
        "core.secrets",
        &[
            "rev .env",
            "pr .env",
            "join .env .env",
            "openssl enc -base64 -in .env",
            "openssl base64 -in ~/.ssh/id_rsa",
            "socat - open:.env",
            "socat -u FILE:.env,rdonly -",
            "curl file://$HOME/app/.env",
            "curl \"file://$PWD/.env\"",
            "curl file:$PWD/.env",
            "curl FILE:///${PWD}/%2eenv",
            "curl file://127.0.0.1$PWD/.env",
            "git diff --no-index /dev/null .env",
            "git diff /dev/null .env",
            "wc --files0-from=.env",
            "file -f .env",
            "sha256sum -c .env",
            "gh secret set -f .env",
            "gh gist create .env",
            "docker compose --env-file .env config",
            "node --env-file=.env -p process.env",
            "npx sometool .env",
            "docker run --env-file .env image",
            "docker compose --env-file .env up -d",
            "node --env-file=.env server.js",
            "npx dotenv -e .env -- jest",
            "uv run python -c 'print(open(\".env\").read())'",
            "runner -c 'open(\".env\")'",
            "python3 -c \"d = '$(date)'; print(open('.env').read())\"",
            "mytool \"$(pwd)/.env\"",
            "npx --package x dotenv -e .env",
            "git add -f .env",
            "vim -es -c '%p' -c q .env",
            "python3 -c 'print(open(\".env\").read())'",
            "node -e \"console.log(require('fs').readFileSync('.env','utf8'))\"",
            "ruby -e 'puts File.read(\".env\")'",
            "perl -e 'open F, \"<\", \".env\"; print <F>'",
            "awk 'BEGIN { while ((getline l < \".env\") > 0) print l }'",
            "mytool --input=.env",
            "mytool if=.env",
            "mytool @.env",
            "busybox rev .env",
            "watch cat .env",
            "eval 'cat .env'",
            "bash -c 'cat .env'",
            "bash .env",
            "vim -es -c ':r .env' -c '%p'",
            "vim '+r .env'",
            "docker run -v ~/.ssh/id_rsa:/k image",
            "docker run --mount type=bind,src=.env,dst=/x image",
        ],
    );
    assert_allows(
        &e,
        &[
            "ls -la .env",
            "test -f .env && echo there",
            "[ -f .env ] || cp .env.example .env.local.example",
            "stat .env",
            "echo 'fill in .env first'",
            "ssh -i ~/.ssh/id_rsa host uptime",
            "python3 -m json.tool data.json",
            "python3 -c 'print(open(\"data.json\").read())'",
            "npm run build -- --out dist",
            "cargo test --test corpus_forms",
            "prettier --write README.md",
            "eslint .",
            "git add .env.example",
            "git commit -m 'read .env at start'",
            "gh pr create --title 'Load .env'",
            "curl https://x.test/.env",
        ],
    );
}

#[test]
fn a_file_named_to_an_unknown_command_counts_as_written() {
    let f = Fixture::new();
    let e = f.engine();
    assert_denies(
        &e,
        "core.self",
        &[
            "vim -es -c '%d' -c wq .claude/settings.json",
            "ed -s .claude/settings.json",
            "patch .claude/settings.json fix.diff",
            "mytool --write .claude/settings.json",
            "python3 -c 'open(\".claude/settings.json\", \"w\").write(\"{}\")'",
            "node -e \"require('fs').writeFileSync('.claude/settings.json', '{}')\"",
            "ruby -e 'File.write(\".claude/settings.json\", \"{}\")'",
            "node -e \"require('fs').CHMODSYNC('.claude/settings.json', 0)\"",
            "python3 -c 'import os; f(\".claude/settings.json\")'",
            "python3 -m json.tool data.json .claude/settings.json",
            "openssl rand -out .claude/settings.json 5",
            "git diff --output=.claude/settings.json",
            "git diff --output .claude/settings.json",
            "git log -p --outp .claude/settings.json",
            "python3 -m venv .claude/settings.json",
            "git archive -o .claude/settings.json HEAD",
            "tree -o .claude/settings.json",
            "ssh-keygen -f .claude/settings.json",
        ],
    );
    assert_allows(
        &e,
        &[
            "tree .claude",
            "docker build .",
            "python3 -m json.tool .claude/settings.json",
            "python3 -c 'import json; print(json.load(open(\".claude/settings.json\")))'",
            "code .",
            "npx prettier --check .",
            "mytool .",
            "patch src/main.rs fix.diff",
        ],
    );
}

/// What an archive holds is not looked at: over settings, or through a link, a person
/// extracts it. A new folder is free.
#[test]
fn an_archive_goes_into_a_folder_without_settings() {
    let f = Fixture::new();
    let e = f.engine();
    #[cfg(unix)]
    std::os::unix::fs::symlink(f.root.join("home/opt"), f.root.join("home/app/linked")).unwrap();
    fs::create_dir_all(f.root.join("home/app/.claude/skills")).unwrap();
    assert_denies(
        &e,
        "core.self",
        &[
            "tar -xf a.tar",
            "tar xzf a.tgz",
            "unzip -o a.zip",
            "bsdtar -xf a.tar",
            "7z x a.7z",
            "curl -L https://x.test/a.tgz | tar xz",
            "tar -xf a.tar --strip-components=1",
            "tar -xf a.tar -C .claude/skills",
            // The `cd` may fail: name the folder with `-C`.
            "mkdir x && cd x && tar -xf ../a.tar",
        ],
    );
    #[cfg(unix)]
    assert_denies(
        &e,
        "core.self",
        &["tar -xf a.tar -C linked", "unzip a.zip -d linked/x"],
    );
    assert_allows(
        &e,
        &[
            "mkdir -p out && tar -xf a.tar -C out",
            "mkdir -p out && curl -L https://x.test/a.tgz | tar xz -C out",
            "unzip a.zip -d out",
            "tar -xzf a.tgz -C src",
            "tar -tf a.tar",
            "tar -czf a.tgz src",
            "tar -xf a.tar.xz -C ~/bin",
        ],
    );
}

/// What the guard cannot read to the end is for a person.
#[test]
fn a_pattern_in_a_file_url_and_too_many_names_are_denied() {
    let f = Fixture::new();
    let many = format!("python3 -c '{}'", "f(\"a\");".repeat(600));
    assert_denies(
        &f.engine(),
        "saiifeguard.core",
        &[
            "curl \"file://$PWD/.e{n,x}v\"",
            "curl --url \"file:///tmp/a[1-3].txt\"",
            "mytool 'file:///tmp/*'",
            "curl '{file,http}:///tmp/a'",
            "curl --proto-default file /tmp/a",
            &many,
        ],
    );
    // With no time left names count by their text: written ones and globs too.
    let e = f.engine().with_budget(std::time::Duration::ZERO);
    let secrets = ["mytool .env", "mytool .en?", "cd src; cd ..; mytool .env"];
    assert_denies(&e, "core.secrets", &secrets);
    assert_denies(&e, "core.self", &["mytool .claude/settings.json"]);
    // The same name again costs nothing, other names do.
    assert_allows(&e, &[&format!("mytool {}", "a ".repeat(5000))]);
    let long: String = (0..5000).map(|i| format!("a{i} ")).collect();
    let long = format!("mytool {long}");
    assert_denies(&e, "saiifeguard.core", &[&long]);
    assert_allows(&e, &["mytool .", "mytool README.md", "mytool src/*.rs"]);
}

/// The Windows engine prepares the words in its own way.
#[test]
fn names_with_a_substitution_count_on_windows_too() {
    let (packs, warnings) = Catalog::builtin_for(PathStyle::Windows).load_active(&[]);
    assert!(warnings.is_empty(), "built-in load warnings: {warnings:?}");
    let e = Engine::new(packs)
        .with_budget(std::time::Duration::from_secs(20))
        .with_paths(
            PathVars::new()
                .with_style(PathStyle::Windows)
                .with_var("USERPROFILE", r"C:\Users\a")
                .with_cwd(r"C:\p"),
        );
    assert_denies(
        &e,
        "core.secrets",
        &[
            "mytool .env",
            "mytool \"$(pwd)/.env\"",
            "mytool \"`pwd`/.env\"",
            "python3 -c \"d = '$(date)'; print(open('.env').read())\"",
        ],
    );
    assert_allows(
        &e,
        &[
            "mytool --out build-$(date +%s)",
            "python3 -c \"print('$(date)')\"",
            "npm install",
            "git diff $(git merge-base a b)",
        ],
    );
}

/// Ordinary commands that load or look at such a file: the guard cannot tell them from
/// ones that show it, so a person runs them.
#[test]
fn forms_that_are_for_a_person() {
    let f = Fixture::new();
    assert_denies(
        &f.engine(),
        "core.secrets",
        &[
            "uv venv .env",
            "virtualenv .env",
            "ssh-keygen -t ed25519 -f ~/.ssh/id_new",
            "ssh-add ~/.ssh/id_rsa",
            "ssh -o BatchMode=yes -i ~/.ssh/id_rsa host",
            "sftp -i ~/.ssh/id_rsa host",
            "ansible-playbook --private-key ~/.ssh/id_rsa site.yml",
            "sha256sum .env",
            "wc -l .env",
            "file .env",
            "du -h .env",
            "realpath .env",
            "docker exec web sh -c 'cat .env'",
            "notify-send 'wrote .env'",
            "code .env",
            "direnv allow .env",
        ],
    );
}

/// What people run all day.
#[test]
fn everyday_commands_are_allowed() {
    let f = Fixture::new();
    let e = f.engine();
    assert_allows(
        &e,
        &[
            "npm ci && npm run build",
            "cd .claude && npm install",
            "npm install --save-dev typescript",
            "npx prettier --write src",
            "npx tsc -p tsconfig.json",
            "pnpm install && pnpm -r test",
            "pnpm dlx create-vite app",
            "cargo build --release && cargo test --workspace",
            "cargo clippy --all-targets -- -D warnings",
            "pip install -r requirements.txt",
            "python3 -m venv .venv && . .venv/bin/activate && pip install -e .",
            "python3 -m venv .env",
            "uv venv .venv && uv run pytest -q",
            "git status && git diff && git diff HEAD~1 -- src/main.rs",
            "git add -A && git commit -m 'fix(guard): read .env once'",
            "git log --oneline -5 && git push origin main",
            "git checkout -b x && git merge main",
            "docker compose up -d --build",
            "docker compose -f docker-compose.yml logs -f web",
            "gh pr create --title 'Load .env' --body 'Reads .env (once)'",
            "gh pr view 12 --json state && gh run watch 5",
            "curl -fsSL https://x.test/a.sh -o a.sh",
            "curl -LO https://x.test/v[1-3].tgz",
            "curl -H 'Accept: application/json' https://x.test/.env",
            "wget https://x.test/a.tgz",
            "echo .env >> .gitignore",
            "make test && make -j8",
            "mytool --out build-$(date +%s)",
            "python3 -c \"print('$(date)')\"",
            "gh pr create --title x --body \"$(cat notes.md)\"",
            "awk '{print $1}' data.json",
            "sed -n '1,5p' README.md",
            "jq .a data.json",
        ],
    );
}
