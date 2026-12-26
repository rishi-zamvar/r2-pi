import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from r2core import approvals


@pytest.fixture
def ntfy(monkeypatch):
    """Fake ntfy. `mode` is what the owner's phone answers: approve, deny or nothing."""
    posts, replies = [], []
    state = {"mode": "approve"}

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
            posts.append((self.path, dict(self.headers), body))
            m = re.search(r"approve (\w+)", self.headers.get("Actions", ""))
            if m and state["mode"] != "none":
                replies.append(json.dumps({"event": "message", "message": f"{state['mode']} {m.group(1)}"}))
            self.send_response(200)
            self.end_headers()

        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write("\n".join(replies).encode())

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    monkeypatch.setenv("R2_NTFY_URL", f"http://127.0.0.1:{srv.server_port}")
    monkeypatch.setenv("R2_NTFY_TOPIC", "t")
    monkeypatch.setattr(approvals, "POLL_SECONDS", 0.05)
    yield state, posts
    srv.shutdown()


def test_ask_approve(ntfy):
    state, posts = ntfy
    assert approvals.ask("send $5", timeout=3) is True
    path, headers, body = posts[0]
    assert path == "/t" and body == "send $5"
    assert headers["Actions"].count("http,") == 2 and "t-reply" in headers["Actions"]


def test_ask_deny(ntfy):
    ntfy[0]["mode"] = "deny"
    assert approvals.ask("send $5", timeout=3) is False


def test_ask_timeout_is_deny(ntfy):
    ntfy[0]["mode"] = "none"
    assert approvals.ask("send $5", timeout=0.5) is False


def test_notify_posts_title_and_body(ntfy):
    approvals.notify("Blocked", "API_KEY_1")
    path, headers, body = ntfy[1][0]
    assert path == "/t" and headers["Title"] == "Blocked" and body == "API_KEY_1"
