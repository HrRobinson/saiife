import http.server
import socketserver
import tempfile
import threading
import time

import pytest

import connector

REFUND = {"order": "1001", "amount": "20.00"}


# --- the command line, with a stand-in for saiife ---


@pytest.mark.parametrize("script, state", [
    ("echo '{\"status\": 200, \"body\": {\"a\": 1}}'", "done"),
    ("echo '{\"status\": 500, \"body\": {}}'", "unknown"),
    ("echo '{\"body\": {}}'", "unknown"),
    ("echo 'not json'", "unknown"),
    ("exit 0", "unknown"),
    ("echo '{\"status\": 404, \"body\": {}}'; exit 1", "failed"),
    ("echo 'saiife: denied (default_deny)' >&2; exit 2", "denied"),
    ("echo 'saiife: pending approval #7 (saiife api result 7)' >&2; exit 3", "waiting"),
    ("exit 3", "unknown"),
    ("exit 4", "limited"),
    ("exit 5", "unknown"),
    ("exit 99", "unknown"),
    ("kill -9 $$", "unknown"),
])
def test_exit_codes(fake_saiife, script, state):
    answer = connector.call("shop", "orders.get", saiife=fake_saiife(script))
    assert answer.state == state
    assert answer.request == (7 if state == "waiting" else None)
    assert answer.may_have_happened == (state in ("failed", "unknown"))


def test_missing_binary_and_timeout(fake_saiife, tmp_path):
    assert connector.call("a", "b", saiife=str(tmp_path / "none")).state == "unknown"
    assert connector.call("a", "b", saiife=fake_saiife("exec sleep 5"), timeout=0.2).state == "unknown"


def test_bad_input_and_a_file_that_cannot_run(fake_saiife, tmp_path):
    (tmp_path / "text").write_text("x")
    assert connector.call("a", "b", saiife=str(tmp_path / "text")).state == "unknown"
    assert connector.call("a", "b", {"c": "\0"}, saiife=fake_saiife("exit 0")).state == "unknown"


def test_options_end_before_the_names(fake_saiife, tmp_path):
    saiife = fake_saiife(f'echo "$@" > {tmp_path}/args')
    connector.call("--wait", "b", {"c": "d"}, body={}, saiife=saiife)
    assert (tmp_path / "args").read_text() == "api --json --body - -- --wait b c=d\n"


@pytest.mark.parametrize("text, state", [
    ("request #7 was rejected", "denied"),
    ("request #7 was expired", "denied"),
    ("request #8 was rejected", "unknown"),
    ("denied (interrupted)", "unknown"),  # it may have been sent
    ("request #7: send failed", "unknown"),
    ("no approval request #7 (or not yours)", "unknown"),  # also when deleted
])
def test_only_a_clear_no_means_that_nothing_was_sent(fake_saiife, text, state):
    answer = connector.result(7, saiife=fake_saiife(f"echo 'saiife: {text}' >&2; exit 2"))
    assert answer.state == state


def test_a_part_of_the_answer_is_marked(fake_saiife):
    answer = connector.call("a", "b", saiife=fake_saiife(
        """echo '{"status": 200, "body": [1], "truncated": true, "next": {"page": "2"}}'"""))
    assert answer.state == "done" and answer.truncated and answer.next == {"page": "2"}


# --- the gateway, with a stand-in for saiife ---


@pytest.fixture
def gateway():
    with tempfile.TemporaryDirectory(prefix="sg") as folder:
        reply = {}

        class Handler(http.server.BaseHTTPRequestHandler):
            def address_string(self):
                return "test"

            def log_message(self, *args):
                pass

            def do_POST(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                self.send_response(reply["status"])
                for name, value in reply["headers"].items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(reply["body"])

        path = folder + "/g.sock"
        server = socketserver.ThreadingUnixStreamServer(path, Handler)
        threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True).start()

        def ask(status, body=b"{}", **headers):
            reply.update(status=status, headers=headers, body=body)
            return connector.http_call("shop", "orders.get", path=path)

        yield ask
        server.shutdown()
        server.server_close()


@pytest.mark.parametrize("status, body, headers, state", [
    (200, b'{"a": 1}', {"X-Saiife-Upstream-Status": "200"}, "done"),
    (200, b"plain text", {"X-Saiife-Upstream-Status": "200"}, "done"),
    (200, b"{}", {"X-Saiife-Upstream-Status": "500"}, "failed"),
    (200, b"{}", {"X-Saiife-Upstream-Status": "ok"}, "unknown"),
    (200, b"{}", {}, "unknown"),
    (202, b'{"pending": 7}', {}, "waiting"),
    (202, b"{}", {}, "unknown"),
    (201, b"{}", {}, "unknown"),
    (400, b"{}", {}, "denied"),
    (403, b'{"error": "denied", "rule": "default_deny"}', {}, "denied"),
    (410, b'{"state": "rejected"}', {}, "denied"),
    (410, b'{"state": "expired"}', {}, "denied"),
    (410, b'{"state": "sent"}', {}, "unknown"),
    (410, b'{"state": "send_failed"}', {}, "unknown"),
    (429, b"{}", {}, "limited"),
    (502, b"{}", {}, "failed"),
    (503, b"not json", {}, "unknown"),
])
def test_http_answers(gateway, status, body, headers, state):
    answer = gateway(status, body, **headers)
    assert answer.state == state
    assert answer.request == (7 if state == "waiting" else None)


def test_http_part_of_the_answer_is_marked(gateway):
    ok = {"X-Saiife-Upstream-Status": "200"}
    answer = gateway(200, b"[1", **ok, **{"X-Saiife-Truncated": "true", "X-Saiife-Next": "page=a%20b"})
    assert answer.state == "done" and answer.truncated and answer.next == {"page": "a b"}
    answer = gateway(200, b"[1]", **ok)
    assert not answer.truncated and answer.next is None


def test_no_gateway(tmp_path, monkeypatch):
    assert connector.http_call("a", "b", path=str(tmp_path / "none")).state == "unknown"
    monkeypatch.delenv("XDG_RUNTIME_DIR", raising=False)
    assert connector.http_call("a", "b").state == "unknown"


# --- with a real saiife and a fake shop ---


@pytest.fixture(params=["cli", "http"])
def ways(request, world):
    if request.param == "http":
        return connector.http_call, connector.http_result
    return (
        lambda *a, **k: connector.call(*a, saiife=world.saiife, **k),
        lambda number: connector.result(number, saiife=world.saiife),
    )


def until_decided(result, number):
    deadline = time.monotonic() + 30
    while (answer := result(number)).state == "waiting" and time.monotonic() < deadline:
        time.sleep(0.1)
    return answer


def test_real_allowed_denied_failed(world, ways):
    call, _ = ways
    answer = call("shop", "orders.get", {"order": "1001"})
    assert answer.state == "done" and answer.data == {"order": "1001", "total": "20.00"}
    assert "fake-shop-key" not in repr(answer)
    assert call("shop", "orders.get", {"order": "9"}).state == "failed"

    before = len(world.shop.requests)
    assert call("shop", "customers.delete", {"customer": "1"}).state == "denied"
    assert call("shop", "no.such.operation").state == "denied"
    assert call("--help", "--wait", {"a": "b"}).state == "denied"  # text, not an option
    assert len(world.shop.requests) == before  # nothing reached the shop


def test_real_waiting_then_approved(world, ways):
    call, result = ways
    first = call("shop", "refunds.create", body=REFUND)
    assert first.state == "waiting"
    # While it waits, the same call gives the same request, not a second one.
    assert call("shop", "refunds.create", body=REFUND).request == first.request
    assert result(first.request).state == "waiting" and world.refunds() == []

    world.approve(first.request)
    answer = until_decided(result, first.request)
    assert answer.state == "done" and answer.data["refund"] == "r-1"
    assert result(first.request).state == "done"
    assert world.refunds() == [REFUND]  # one refund, however often we ask


def test_real_waiting_then_rejected(world, ways):
    call, result = ways
    assert result(999).state == "unknown"
    first = call("shop", "refunds.create", body=REFUND)
    world.reject(first.request)
    assert until_decided(result, first.request).state == "denied"
    assert world.refunds() == []


def test_real_broker_is_gone(world, ways):
    call, _ = ways
    world.stop()
    assert call("shop", "orders.get", {"order": "1001"}).state == "unknown"
