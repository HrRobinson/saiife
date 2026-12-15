"""Test helpers: a fake shop, a fake saiife and a real saiife broker.

The tests that need saiife run only when SAIIFE_BIN names a DEBUG build (for
example target/debug/saiife). Only a debug build can keep its key in a test
folder; a release build would use your own keychain, so it is refused here.
Every path is in a temporary folder, and nothing leaves this machine.
"""

import json
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

SHOP_KEY = "fake-shop-key-4711"
# A user rule that asks a person before `echo needs-a-person ...` runs.
ASK_RULE = """[pack]
id = "user.demo"
triggers = ["needs-a-person"]
[[deny]]
id = "asked"
pattern = '^echo\\s+needs-a-person\\b'
reason = "a person decides"
ask = true
"""


class Server:
    """A small HTTP server. `answer(method, path, headers, body)` returns
    (status, JSON value)."""

    def __init__(self, answer, tls=None):
        self.requests = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def handle_one(self):
                raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                body = json.loads(raw) if raw else None
                outer.requests.append((self.command, self.path, body))
                status, value = answer(self.command, self.path, self.headers, body)
                out = json.dumps(value).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

            do_GET = do_POST = do_DELETE = handle_one

        self.http = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        if tls:
            self.http.socket = tls.wrap_socket(self.http.socket, server_side=True)
        self.port = self.http.server_address[1]
        threading.Thread(target=self.http.serve_forever, args=(0.05,), daemon=True).start()

    def close(self):
        self.http.shutdown()
        self.http.server_close()


def shop_answer(method, path, headers, body):
    if headers.get("X-Api-Key") != SHOP_KEY:
        return 401, {"error": "bad key"}
    if method == "GET" and path == "/api/orders/1001":
        return 200, {"order": "1001", "total": "20.00"}
    if method == "POST" and path == "/api/refunds":
        return 201, {"refund": "r-1", **body}
    return 404, {"error": "not found"}


def make_certificates(folder):
    """A throwaway CA and a certificate for 127.0.0.1."""

    def openssl(*args):
        subprocess.run(["openssl", *args], cwd=folder, check=True, capture_output=True)

    new = ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
           "-nodes", "-days", "2"]
    openssl(*new, "-keyout", "ca.key", "-out", "ca.pem", "-subj", "/CN=test-ca",
            "-addext", "keyUsage=critical,keyCertSign")
    openssl(*new, "-keyout", "shop.key", "-out", "shop.pem", "-subj", "/CN=shop",
            "-CA", "ca.pem", "-CAkey", "ca.key", "-addext", "subjectAltName=IP:127.0.0.1",
            "-addext", "basicConstraints=critical,CA:FALSE")


class World:
    """A personal broker with its own home, and the fake shop behind it."""

    def __init__(self, binary, folder):
        self.saiife, self.folder, self.broker, self.shop = binary, folder, None, None
        for name in ("home", "config", "state", "data", "run", "keys", "project"):
            (folder / name).mkdir(mode=0o700)
        self.project = folder / "project"
        (self.project / ".saiife").mkdir()
        (self.project / ".saiife" / "config.toml").write_text("")
        self.env = {
            "PATH": os.environ["PATH"],
            "HOME": str(folder / "home"),
            "XDG_CONFIG_HOME": str(folder / "config"),
            "XDG_STATE_HOME": str(folder / "state"),
            "XDG_DATA_HOME": str(folder / "data"),
            "XDG_RUNTIME_DIR": str(folder / "run"),
            # Debug-build test settings: never this machine's keychain, and more
            # time, so that a busy machine does not fail a test.
            "SAIIFE_TEST_KEYCHAIN": str(folder / "keys"),
            "SAIIFE_TEST_SYSTEM_CONFIG": str(folder / "no-system-config.toml"),
            "SAIIFE_TEST_DEADLINE_SCALE": "20",
            "DBUS_SESSION_BUS_ADDRESS": f"unix:path={folder}/no-bus",
        }

    def start(self):
        make_certificates(self.folder)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(self.folder / "shop.pem", self.folder / "shop.key")
        self.shop = Server(shop_answer, tls)

        config = self.folder / "config" / "saiife" / "broker"
        (config / "ca").mkdir(parents=True)
        (config / "policy.d" / "packs").mkdir(parents=True)
        policy = (ROOT / "policy.example.toml").read_text()
        policy = policy.replace("https://shop.example", f"https://127.0.0.1:{self.shop.port}")
        (config / "config.toml").write_text(policy)
        (config / "policy.d" / "packs" / "demo.toml").write_text(ASK_RULE)
        shutil.copy(self.folder / "ca.pem", config / "ca" / "test.pem")
        for path in [config.parent, *config.parent.rglob("*")]:
            path.chmod(0o700 if path.is_dir() else 0o600)

        with open(self.folder / "broker.log", "wb") as log:
            self.broker = subprocess.Popen(
                [self.saiife, "daemon", "--user",
                 "--locked-marker", str(self.folder / "absent")],
                env=self.env, stdin=subprocess.DEVNULL, stdout=log, stderr=log,
            )
        sockets = [self.folder / "run" / "saiife" / s for s in ("saiife.sock", "gateway.sock")]
        deadline = time.monotonic() + 60
        while not all(s.exists() for s in sockets):
            if self.broker.poll() is not None or time.monotonic() > deadline:
                pytest.fail("no broker:\n" + (self.folder / "broker.log").read_text())
            time.sleep(0.05)
        self.run("secret", "add", "shop-key", "--kind", "header", "--service", "shop",
                 "--from-file", "/dev/stdin", text=SHOP_KEY + "\n")

    def stop(self):
        if self.broker:
            self.broker.terminate()
            self.broker.wait(30)
            self.broker = None

    def run(self, *args, text=""):
        done = subprocess.run([self.saiife, *args], env=self.env, cwd=self.project,
                              input=text, capture_output=True, text=True, timeout=60)
        assert done.returncode == 0, done.stderr
        return done.stdout

    def approve(self, request):
        self.run("approve", str(request))

    def reject(self, request):
        self.run("reject", str(request))

    def refunds(self):
        """The refunds that reached the shop."""
        return [body for method, path, body in self.shop.requests if path == "/api/refunds"]

    def decisions(self):
        """What `saiife check` wrote in its log, oldest first."""
        found = []
        for path in (self.folder / "data").rglob("*.jsonl"):
            for line in path.read_text().splitlines():
                record = json.loads(line)
                if record.get("kind") == "guard" and "broker" not in path.parts:
                    found.append((record["agent"], record["tool"], record["decision"]))
        return found


@pytest.fixture(scope="session")
def saiife():
    binary = os.environ.get("SAIIFE_BIN")
    if not binary:
        pytest.skip("SAIIFE_BIN is not set")
    if os.path.exists("/etc/saiife"):
        pytest.skip("this machine has its own /etc/saiife, which saiife would read")
    binary = os.path.abspath(binary)
    # `--locked-marker` exists in debug builds only. This starts nothing.
    probe = [binary, "daemon", "--user", "--locked-marker", "/x", "--print-unit", "systemd"]
    if subprocess.run(probe, capture_output=True, timeout=60).returncode != 0:
        pytest.fail("SAIIFE_BIN must be a debug build: a release build would use your keychain")
    return binary


@pytest.fixture
def world(saiife, monkeypatch):
    folder = Path(tempfile.mkdtemp(prefix="sd"))  # short: socket paths have a limit
    w = World(saiife, folder)
    for name in list(os.environ):
        if name.startswith(("SAIIFE_", "XDG_", "ANTHROPIC_", "CLAUDE")):
            monkeypatch.delenv(name)
    for name, value in w.env.items():
        monkeypatch.setenv(name, value)
    monkeypatch.chdir(w.project)
    try:
        w.start()
        yield w
    finally:
        w.stop()
        if w.shop:
            w.shop.close()
        shutil.rmtree(folder, ignore_errors=True)


@pytest.fixture
def fake_saiife(tmp_path):
    """Makes a stand-in `saiife` from a few lines of shell."""

    def make(script):
        path = tmp_path / "saiife"
        path.write_text("#!/bin/sh\n" + script + "\n")
        path.chmod(0o755)
        return str(path)

    return make
