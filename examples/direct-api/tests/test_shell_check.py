import json
import os
import subprocess
import time

import pytest

import shell_check

DENY_JSON = json.dumps({"hookSpecificOutput": {
    "hookEventName": "PreToolUse", "permissionDecision": "deny"}})


def test_exit_0_without_output_is_the_only_yes(fake_saiife, tmp_path):
    yes = fake_saiife("cat > /dev/null; exit 0")
    verdict, done = shell_check.run("echo hi", tmp_path, "s1", saiife=yes)
    assert verdict.allowed and done.stdout == "hi\n"


@pytest.mark.parametrize("script", [
    f"echo '{DENY_JSON}'; exit 0",  # a deny with exit code 0
    "echo 'could not judge; failing open (allow)' >&2; exit 0",
    "echo allow; exit 0",
    "echo; exit 0",
    "exit 1",
    "echo 'saiife: BLOCKED by core.git' >&2; exit 2",
    "exit 127",
    "kill -9 $$",
    "printf '\\377\\376'; exit 0",
])
def test_every_other_answer_is_a_no(fake_saiife, tmp_path, script):
    verdict, done = shell_check.run("touch ran", tmp_path, "s1", saiife=fake_saiife(script))
    assert not verdict.allowed and verdict.reason and done is None
    assert not (tmp_path / "ran").exists()


def test_missing_binary_and_timeout_are_a_no(fake_saiife, tmp_path, monkeypatch):
    missing = str(tmp_path / "nothing-here")
    assert not shell_check.check("echo hi", str(tmp_path), "s1", saiife=missing).allowed
    not_a_program = tmp_path / "text"
    not_a_program.write_text("x")
    assert not shell_check.check("echo hi", str(tmp_path), "s1", saiife=not_a_program).allowed
    monkeypatch.setattr(shell_check, "CHECK_TIMEOUT", 0.2)
    slow = fake_saiife("exec sleep 5")
    assert not shell_check.check("echo hi", str(tmp_path), "s1", saiife=slow).allowed


def test_a_command_that_runs_too_long_is_stopped_with_its_children(fake_saiife, tmp_path):
    command = "(sleep 2; touch late) & wait"
    with pytest.raises(subprocess.TimeoutExpired):
        shell_check.run(command, tmp_path, "s1", saiife=fake_saiife("exit 0"), timeout=0.5)
    time.sleep(2.5)
    assert not (tmp_path / "late").exists()


def test_a_missing_folder_is_a_no(fake_saiife, tmp_path):
    verdict, done = shell_check.run("echo hi", tmp_path / "no", "s1", saiife=fake_saiife("exit 0"))
    assert not verdict.allowed and done is None


@pytest.mark.parametrize("command", ["", "echo a\0b", "echo \udc80", None, 5, ["ls"]])
def test_a_command_that_is_not_plain_text_is_a_no(fake_saiife, tmp_path, command):
    verdict, done = shell_check.run(command, tmp_path, "s1", saiife=fake_saiife("exit 0"))
    assert not verdict.allowed and done is None


@pytest.mark.parametrize("agent", ["claude", "codex", "gemini", "Claude", " claude", "--managed", ""])
def test_names_of_hooked_agents_are_refused(agent):
    with pytest.raises(ValueError):
        shell_check.check("echo hi", "/", "s1", agent=agent)


def test_what_saiife_is_asked_is_what_runs(fake_saiife, tmp_path, monkeypatch):
    saiife = fake_saiife(f'echo "$@" > {tmp_path}/args; cat > {tmp_path}/asked')
    (tmp_path / "real").mkdir()
    (tmp_path / "link").symlink_to("real")
    (tmp_path / "env.sh").write_text("echo injected\n")
    monkeypatch.setenv("BASH_ENV", str(tmp_path / "env.sh"))
    monkeypatch.setenv("ANTHROPIC_API_KEY", "fake-model-key")
    command = "pwd; echo \"$BASH_ENV$ANTHROPIC_API_KEY.\""
    _, done = shell_check.run(command, tmp_path / "link", "s1", saiife=saiife)
    asked = json.loads((tmp_path / "asked").read_text())
    assert asked["tool_name"] == "Bash" and asked["tool_input"] == {"command": command}
    assert asked["session_id"] == "s1"
    assert asked["cwd"] == os.path.realpath(tmp_path / "real")
    assert done.stdout == asked["cwd"] + "\n.\n"
    assert (tmp_path / "args").read_text() == "check --hook-exit --agent support-bot\n"


# --- with a real saiife ---


def test_real_allow_and_deny(world):
    (world.project / ".env").write_text("TOKEN=fake\n")
    verdict, done = shell_check.run("echo hi", world.project, "s1", saiife=world.saiife)
    assert verdict.allowed and done.stdout == "hi\n"
    verdict, done = shell_check.run("cat .env", world.project, "s1", saiife=world.saiife)
    assert not verdict.allowed and "core.secrets" in verdict.reason and done is None
    assert [d for _, _, d in world.decisions()] == ["allow", "deny"]


def test_real_approval_is_for_one_run(world):
    def ask():
        return shell_check.run("echo needs-a-person 1", world.project, "s1", saiife=world.saiife)

    verdict, done = ask()
    assert not verdict.allowed and verdict.request and done is None
    assert ask()[0].request == verdict.request  # asking again makes no second request
    world.approve(verdict.request)
    assert ask()[1].stdout == "needs-a-person 1\n"
    again, done = ask()
    assert not again.allowed and again.request != verdict.request and done is None


def test_real_approval_is_for_one_folder_session_and_name(world):
    def ask(folder=world.project, session="s1", **options):
        return shell_check.run(
            "echo needs-a-person 1", folder, session, saiife=world.saiife, **options)

    (world.project / "sub").mkdir()
    first = ask()[0].request
    world.approve(first)
    others = [ask(folder=world.project / "sub"), ask(session="s2"), ask(agent="other-bot")]
    assert all(not verdict.allowed and done is None for verdict, done in others)
    assert len({first, *(verdict.request for verdict, _ in others)}) == 4  # each its own request
    assert ask()[0].allowed  # and the approval is still there for the call it was for


def test_real_rejection(world):
    def ask():
        return shell_check.run("echo needs-a-person 1", world.project, "s1", saiife=world.saiife)

    first = ask()[0].request
    world.reject(first)
    verdict, done = ask()
    assert not verdict.allowed and verdict.request not in (None, first) and done is None


def test_real_approval_without_a_broker_is_a_no(world):
    world.stop()
    verdict, done = shell_check.run(
        "echo needs-a-person 1", world.project, "s1", saiife=world.saiife)
    assert not verdict.allowed and verdict.request is None and done is None


def test_the_known_limit_a_silent_yes(world):
    """The IFS case from docs/threats.md, "Limits of the guard as a whole". In
    developer mode the answer is a silent yes, and only the log tells. If this
    test fails because the answer became a no: good, change the text in
    shell_check.py and in the README."""
    command = "IFS=x; echo $(echo hi)"
    verdict = shell_check.check(command, str(world.project), "s1", saiife=world.saiife)
    assert verdict.allowed
    assert world.decisions() == [("support-bot", "Bash", "error_allowed")]
