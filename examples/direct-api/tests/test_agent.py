"""The whole program against a fake Claude API."""

import os

import pytest

pytest.importorskip("anthropic")
import agent  # noqa: E402
import anthropic  # noqa: E402
from conftest import Server  # noqa: E402


@pytest.fixture
def claude():
    """A fake Messages API: `turns` is what the model asks for, one per turn."""
    servers = []

    def start(*turns):
        left = list(turns)

        def answer(method, path, headers, body):
            assert path == "/v1/messages" and body["model"] == agent.MODEL
            stop, content = left.pop(0)
            return 200, {"id": "msg_1", "type": "message", "role": "assistant",
                         "model": body["model"], "content": content, "stop_reason": stop,
                         "stop_sequence": None, "usage": {"input_tokens": 1, "output_tokens": 1}}

        server = Server(answer)
        servers.append(server)
        server.client = anthropic.Anthropic(
            api_key="fake-model-key", base_url=f"http://127.0.0.1:{server.port}", max_retries=0)
        return server

    yield start
    for server in servers:
        server.close()


def wants(*tools):
    return "tool_use", [
        {"type": "tool_use", "id": f"toolu_{i}", "name": name, "input": given}
        for i, (name, given) in enumerate(tools)]


REFUND = {"order": "1001", "amount": "20.00"}
DONE = ("end_turn", [{"type": "text", "text": "done"}])


def results(api):
    """The tool results the model got, as (is_error, text)."""
    return [(r["is_error"], r["content"]) for r in api.requests[-1][2]["messages"][-1]["content"]]


@pytest.fixture
def use_saiife(monkeypatch, tmp_path):
    def use(path):
        (tmp_path / "bin").mkdir(exist_ok=True)
        (tmp_path / "bin" / "saiife").symlink_to(path)
        monkeypatch.setenv("PATH", f"{tmp_path}/bin:{os.environ['PATH']}")
    return use


def test_nothing_is_refunded_when_saiife_is_broken(claude, fake_saiife, use_saiife):
    use_saiife(fake_saiife("exit 5"))
    api = claude(wants(("refund", REFUND), ("get_order", {"order": "1001"}), ("refund", {}),
                       ("delete_everything", {})), DONE)
    assert agent.ask("go", api.client).stop_reason == "end_turn"
    assert len(results(api)) == 4 and all(is_error for is_error, _ in results(api))
    assert "not known" in results(api)[0][1] and "Do not repeat" in results(api)[0][1]


def test_a_tool_that_breaks_is_an_error_for_the_model(claude, monkeypatch):
    monkeypatch.setattr(agent.connector, "call", lambda *a, **k: 1 / 0)
    api = claude(wants(("refund", REFUND)), DONE)
    agent.ask("go", api.client)
    assert results(api) == [(True, "The tool failed (ZeroDivisionError). It may have run in part.")]


@pytest.mark.parametrize("stop", ["max_tokens", "refusal"])
def test_a_reply_that_was_cut_off_runs_nothing(claude, monkeypatch, stop):
    used = []
    monkeypatch.setattr(agent, "use_tool", used.append)
    _, content = wants(("refund", REFUND))
    assert agent.ask("go", claude((stop, content)).client).stop_reason == stop
    assert used == []


def test_it_stops_after_a_number_of_turns(claude, fake_saiife, use_saiife, monkeypatch):
    use_saiife(fake_saiife("exit 2"))
    monkeypatch.setattr(agent, "MAX_TURNS", 2)
    with pytest.raises(RuntimeError):
        agent.ask("go", claude(*[wants(("get_order", {"order": "1"}))] * 3).client)


def test_real_run(world, claude, use_saiife, capsys):
    use_saiife(world.saiife)
    api = claude(wants(("get_order", {"order": "1001"}), ("refund", REFUND)), DONE)
    agent.ask("go", api.client)
    order, refunded = results(api)
    assert not order[0] and "20.00" in order[1]
    assert refunded[0] and "Do not repeat" in refunded[1] and world.refunds() == []
    assert "request #1" in capsys.readouterr().err
    assert "fake-shop-key" not in repr(api.requests)
