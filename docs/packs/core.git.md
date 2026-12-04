# Core: git (core.git)

This pack stops git commands that throw away work for good: discarding
uncommitted changes, deleting untracked files, overwriting a shared branch,
or force-deleting a branch that was never merged.

## On by default

Yes. It is always on. It cannot be turned off in `.saiife/config.toml`: the
`packs` list there only adds opt-in packs.

## Blocked

- `git reset --hard` (except the rewind below). It discards all uncommitted
  changes, and they cannot be recovered.
- `git clean` with the short `-f` flag, alone or joined with others (`-f`, `-fd`,
  `-xfd`). It permanently deletes untracked files.
- `git push --force` or `git push -f`. A force-push can overwrite the history
  of a shared branch.
- `git branch -D`. It force-deletes a branch even if it was never merged.
- `git checkout .` and `git checkout -- .`. They discard every unstaged change
  in the project at once.

These rules also apply with git's global options before the subcommand
(`git -C dir reset --hard`, `git -c user.name=x --no-pager push --force`). A
global option saiife does not know, or one written in a form git would not
accept, is blocked, because saiife cannot tell which subcommand runs. So is a
setting given with `-c` or `--config-env` that is not on a short list of
harmless ones (`user.name`, `user.email`, `init.defaultBranch`, `color.*`,
`advice.*`): many settings run a program (`core.pager`, `core.sshCommand`,
`credential.helper`) or rename a subcommand (`alias.*`). `--exec-path=DIR`
is blocked too: git would run its subcommands from DIR.

Environment variables work the same way. A variable set for git, in front of
it or earlier on the line (`export GIT_PAGER=…; git log`), is blocked unless
it is on a short list of harmless ones (`LANG`, `LC_*`, `TZ`, `NO_COLOR`,
`GIT_TRACE*`, `GIT_TERMINAL_PROMPT`, the author and committer names, emails
and dates). `GIT_PAGER` and `PAGER` pass only with `--no-pager`. Names are
compared without regard to case, as Windows reads them. So `FOO=1 git status`,
`source env.sh; git status` and `eval …; git log` are blocked, because saiife
cannot see what they set for git.

A word up to the subcommand that the shell expands (`git $x reset --hard`,
`git -C "$dir" status`) is blocked as well: it may vanish, split, or turn
into an option, so the subcommand cannot be told.

## Allowed on purpose

- `git reset --hard HEAD~1` (any `HEAD~N`). This is a deliberate rewind, and
  git's reflog can bring the commits back.
- `git push --force-with-lease`. This is the safe force-push: it refuses when
  someone else has pushed in the meantime.
- `git branch -d` (lower-case). Git refuses to delete an unmerged branch.
- Everyday commands: `git status`, `git commit`, `git push`, `git diff`,
  `git checkout main`, `git clean -n` (a dry run).

## Not covered

- Other ways to lose uncommitted work are not judged, for example
  `git restore .`, `git stash drop` or `git checkout -- <file>`.
- `git push --force` to a branch name with a `+` prefix
  (`git push origin +main`) is not judged.
- The long spellings `git clean --force` and `git branch --delete --force` are
  allowed. The rules look only for the short flags `-f` and `-D`.
- An alias defined in a git config file (`git config alias.x 'reset --hard'`,
  then `git x`) is not resolved.
- Options of a subcommand that run a program (`git rebase -x`,
  `git clone --upload-pack`, `git fetch --upload-pack`, `git grep -O`,
  `git difftool -x`, `git submodule foreach`, `git bisect run`) are not
  judged, and neither is `git clone -c` (only the `-c` before the subcommand
  is).
- Rewriting history with `git rebase` or `git filter-branch` is allowed.
- Reading a secret from git history (`git show HEAD:.env`) is a `core.secrets`
  topic and is not seen there either.

## Examples

```saiife-examples
deny git reset --hard
deny git reset --hard origin/main
deny git clean -fd
deny git push --force origin main
deny git push -f origin main
deny git branch -D feature
deny git checkout .
allow git reset --hard HEAD~1
allow git push --force-with-lease
allow git branch -d merged
allow git status
allow git clean -n
deny git -C dir reset --hard
deny git -c user.name=x --no-pager push --force
deny git --frobnicate status
deny git -c alias.nuke=status nuke
deny git -c core.pager=less log
allow git -c color.ui=never log
allow git -C dir status
allow git -C dir reset --hard HEAD~1
deny GIT_PAGER=less git log
deny git --exec-path=/tmp/x status
allow LANG=C git log
```
