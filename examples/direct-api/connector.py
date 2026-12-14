"""Let saiife make an API call for your program, so your code needs no key.

Two ways to the same checks: the `saiife api` command and the HTTP gateway.
Both return an `Answer`. Only `state == "done"` means the call worked.

In personal mode (`saiife daemon --user`) a program running as you can still
reach the key, and can approve its own requests. It keeps the key out of your
code; it is not a wall. For a wall, use locked mode, give the program its own OS
account and let another account approve.

Python 3.10 or later, standard library only. The gateway socket needs Linux or
macOS.
"""

import http.client
import json
import os
import re
import socket
import subprocess
from dataclasses import dataclass, replace
from typing import Any
from urllib.parse import parse_qsl, quote


@dataclass(frozen=True)
class Answer:
    # done      the service answered with a status below 400; see `data`
    # waiting   a person must approve first; keep `request` and ask again later
    # denied    the policy or a person said no, or the request was not valid
    # limited   a limit was reached
    # failed    the service said no, or the call broke on the way
    # unknown   saiife gave no usable answer
    state: str
    data: Any = None
    request: int | None = None
    reason: str = ""
    truncated: bool = False  # `data` was cut off: not the whole answer
    next: dict | None = None  # more pages: the params for the next call

    @property
    def may_have_happened(self):
        """True: the service may have acted. Look there before you try again."""
        return self.state in ("failed", "unknown")


# --- 1. The command line ----------------------------------------------------


def call(service, operation, params=None, body=None, saiife="saiife", timeout=90):
    """Ask saiife to call one operation. Does not wait for an approval."""
    args = [f"{key}={value}" for key, value in (params or {}).items()]
    options = [] if body is None else ["--body", "-"]
    # After `--` nothing is read as an option, also when a model chose it.
    return _cli([*options, "--", service, operation, *args], body, saiife, timeout)


def result(request, saiife="saiife", timeout=90):
    """What became of a call that had to wait. Safe to ask again and again."""
    answer = _cli(["--", "result", str(int(request))], None, saiife, timeout)
    number = re.escape(str(int(request)))
    if answer.state == "denied" and not re.search(
        rf"request #{number} was (rejected|expired)", answer.reason
    ):
        # For example the broker stopped during the send, or the request is so
        # old that it was deleted. It may have been sent.
        return replace(answer, state="unknown")
    return answer


def _cli(args, body, saiife, timeout):
    try:
        done = subprocess.run(
            [saiife, "api", "--json", *args],  # no shell: the parts stay separate
            input=b"" if body is None else json.dumps(body).encode(),
            capture_output=True, timeout=timeout,
        )
    except FileNotFoundError:
        return Answer("unknown", reason="saiife is not installed")
    except subprocess.TimeoutExpired:
        return Answer("unknown", reason="saiife did not answer in time")
    except (OSError, ValueError, TypeError) as e:
        return Answer("unknown", reason=f"saiife could not be asked ({type(e).__name__})")
    reason = done.stderr.decode("utf-8", "replace").strip()
    answer = _json(done.stdout)
    answer = answer if isinstance(answer, dict) else {}

    if done.returncode == 0:
        status = answer.get("status")
        if isinstance(status, int) and 200 <= status < 400:
            return Answer("done", data=answer.get("body"),
                          truncated=answer.get("truncated") is True,
                          next=answer.get("next") or None)
        return Answer("unknown", reason="saiife's answer could not be read")
    if done.returncode == 3:
        waiting = re.search(r"pending approval #(\d+)", reason)
        if waiting:
            return Answer("waiting", request=int(waiting[1]), reason=reason)
    state = {1: "failed", 2: "denied", 4: "limited"}.get(done.returncode, "unknown")
    return Answer(state, data=answer.get("body"), reason=reason)


# --- 2. The HTTP gateway ----------------------------------------------------


def gateway_socket():
    """The personal broker's gateway on Linux. Elsewhere give `path` yourself:
    /run/saiife/gateway.sock in locked mode on Linux,
    ~/Library/Caches/saiife/run/gateway.sock for a personal broker on macOS."""
    return os.path.join(os.environ["XDG_RUNTIME_DIR"], "saiife", "gateway.sock")


def http_call(service, operation, params=None, body=None, path=None, timeout=90):
    """The same call over HTTP. A project's own `.saiife/config.toml` rules do
    not apply here, only saiife's main policy."""
    route = f"/v1/api/{quote(service, safe='')}/{quote(operation, safe='')}"
    return _http("POST", route, {"params": params or {}, "body": body}, path, timeout)


def http_result(request, path=None, timeout=90):
    answer = _http("GET", f"/v1/requests/{int(request)}", None, path, timeout)
    if answer.state == "denied" and not answer.reason.startswith("the request was "):
        return replace(answer, state="unknown")  # as in result()
    return answer


class _UnixConnection(http.client.HTTPConnection):
    def __init__(self, path, timeout):
        super().__init__("saiife", timeout=timeout)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


def _http(method, route, payload, path, timeout):
    try:
        connection = _UnixConnection(path or gateway_socket(), timeout)
        try:
            sent = None if payload is None else json.dumps(payload)
            connection.request(method, route, sent, {"Content-Type": "application/json"})
            response = connection.getresponse()
            raw = response.read()
        finally:
            connection.close()
    except (OSError, KeyError, ValueError, TypeError, http.client.HTTPException) as e:
        return Answer("unknown", reason=f"no answer from saiife ({type(e).__name__})")

    data = _json(raw)
    info = data if isinstance(data, dict) else {}
    reason = raw.decode("utf-8", "replace")
    if response.status == 200:
        # 200 says that saiife did its part. The service's own status is here:
        upstream = response.getheader("X-Saiife-Upstream-Status", "")
        if not re.fullmatch(r"[1-5]\d\d", upstream):
            return Answer("unknown", reason="saiife's answer could not be read")
        if int(upstream) < 400:
            return Answer("done", data=data if data is not None else reason,
                          truncated=response.getheader("X-Saiife-Truncated") == "true",
                          next=dict(parse_qsl(response.getheader("X-Saiife-Next", ""))) or None)
        return Answer("failed", data=data, reason=f"the service answered {upstream}")
    if response.status == 202 and isinstance(info.get("pending"), int):
        return Answer("waiting", request=info["pending"], reason="waiting for approval")
    if response.status == 410 and info.get("state") in ("rejected", "expired"):
        return Answer("denied", reason=f"the request was {info['state']}")
    state = {400: "denied", 403: "denied", 429: "limited", 502: "failed"}
    return Answer(state.get(response.status, "unknown"), reason=reason)


def _json(raw):
    try:
        return json.loads(raw)
    except ValueError:
        return None
