import json
import socket
import threading
import time

import pytest

from app import ai, db, main
from tests.test_app import make
from tests.test_intel_engine import client  # noqa: F401  (fixture with stubbed connectors)
from tests.test_local_ai import clean_env, local  # noqa: F401


class SlowServer:
    """A loopback 'model server' that accepts a request and then never answers until released.
    Records whether the client hung up (what Ollama relies on to stop generating)."""

    def __init__(self, reply: dict | None = None):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(5)
        self.port = self.sock.getsockname()[1]
        self.got_request = threading.Event()
        self.client_hung_up = threading.Event()
        self.release = threading.Event()
        self.reply = reply
        self.requests = 0
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn):
        conn.settimeout(0.2)
        data = b""
        try:
            while b"\r\n\r\n" not in data:
                data += conn.recv(65536)
            self.requests += 1
            self.got_request.set()
            deadline = time.time() + 20
            while time.time() < deadline and not self.release.is_set():
                try:
                    if conn.recv(1) == b"":
                        self.client_hung_up.set()
                        return
                except socket.timeout:
                    continue
                except OSError:
                    self.client_hung_up.set()
                    return
            if self.reply is not None:
                body = json.dumps(self.reply).encode()
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(body) + body)
        except OSError:
            self.client_hung_up.set()
        finally:
            conn.close()

    def close(self):
        self.release.set()
        self.sock.close()


@pytest.fixture()
def slow(monkeypatch):
    srv = SlowServer()
    local(monkeypatch, AI_OSINT_LOCAL_URL=f"http://127.0.0.1:{srv.port}")
    yield srv
    srv.close()


def prepared(client):
    inv = make(client)
    client.post(f"/api/investigations/{inv}/run")
    return inv


def start(client, path, out):
    def go():
        out["r"] = client.post(path, json={"confirm_send": False})
        out["t"] = time.time()
    t = threading.Thread(target=go)
    t.start()
    return t


def count(table):
    with db.conn() as c:
        return c.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]


def test_cancel_stops_a_running_local_analysis_and_hangs_up(client, slow):
    inv = prepared(client)
    out = {}
    t = start(client, f"/api/investigations/{inv}/analyse", out)
    assert slow.got_request.wait(5)
    t0 = time.time()
    assert client.post(f"/api/investigations/{inv}/ai/cancel").json() == {"cancelled": True}
    t.join(10)
    assert not t.is_alive(), "the request should return promptly after cancel"
    assert out["r"].status_code == 409 and "Cancelled" in out["r"].json()["detail"]
    assert out["t"] - t0 < 5
    assert slow.client_hung_up.wait(5), "the connection to the model server must be closed so it can stop work"
    assert count("analyses") == 0
    with db.conn() as c:
        assert c.execute("SELECT 1 FROM audit_log WHERE action='ai_cancelled'").fetchone()
        assert not c.execute("SELECT 1 FROM audit_log WHERE action='ai_analysis'").fetchone()


def test_cancel_stops_task_suggestions_and_adds_nothing(client, slow):
    inv = prepared(client)
    before = count("tasks")
    out = {}
    t = start(client, f"/api/investigations/{inv}/ai/suggest-tasks", out)
    assert slow.got_request.wait(5)
    client.post(f"/api/investigations/{inv}/ai/cancel")
    t.join(10)
    assert out["r"].status_code == 409 and count("tasks") == before
    assert slow.client_hung_up.wait(5)


def test_a_cancelled_request_is_not_retried(client, slow):
    inv = prepared(client)
    out = {}
    t = start(client, f"/api/investigations/{inv}/analyse", out)
    assert slow.got_request.wait(5)
    client.post(f"/api/investigations/{inv}/ai/cancel")
    t.join(10)
    time.sleep(0.5)
    assert slow.requests == 1


def test_second_request_while_one_runs_is_refused(client, slow):
    inv = prepared(client)
    out = {}
    t = start(client, f"/api/investigations/{inv}/analyse", out)
    assert slow.got_request.wait(5)
    r = client.post(f"/api/investigations/{inv}/ai/suggest-tasks", json={"confirm_send": False})
    assert r.status_code == 409 and "already running" in r.json()["detail"]
    client.post(f"/api/investigations/{inv}/ai/cancel")
    t.join(10)


def test_can_analyse_again_after_a_cancel(client, slow, monkeypatch):
    inv = prepared(client)
    out = {}
    t = start(client, f"/api/investigations/{inv}/analyse", out)
    assert slow.got_request.wait(5)
    client.post(f"/api/investigations/{inv}/ai/cancel")
    t.join(10)
    assert main._ai_jobs == {}
    ids = [e["id"] for e in client.get(f"/api/investigations/{inv}/evidence").json()]
    monkeypatch.setattr(ai, "call_model", lambda s, u: json.dumps(
        {"summary": "ok", "claims": [{"text": "Resolves.", "evidence_ids": ids[:1], "confidence": "high"}], "gaps": [], "next_steps": []}))
    r = client.post(f"/api/investigations/{inv}/analyse", json={"confirm_send": False})
    assert r.status_code == 200 and count("analyses") == 1


def test_cancel_with_nothing_running_is_harmless(client):
    inv = prepared(client)
    assert client.post(f"/api/investigations/{inv}/ai/cancel").json() == {"cancelled": False}


def test_cloud_late_answer_after_cancel_is_discarded(client, monkeypatch):
    inv = prepared(client)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test")
    ids = [e["id"] for e in client.get(f"/api/investigations/{inv}/evidence").json()]
    started, go = threading.Event(), threading.Event()

    def slow_model(system, user):
        started.set()
        go.wait(10)
        return json.dumps({"summary": "late", "claims": [{"text": "x", "evidence_ids": ids[:1], "confidence": "low"}], "gaps": [], "next_steps": []})
    monkeypatch.setattr(ai, "call_model", slow_model)
    out = {}

    def go_post():
        out["r"] = client.post(f"/api/investigations/{inv}/analyse", json={"confirm_send": True})
    t = threading.Thread(target=go_post)
    t.start()
    assert started.wait(5)
    assert client.post(f"/api/investigations/{inv}/ai/cancel").json()["cancelled"] is True
    go.set()
    t.join(10)
    assert out["r"].status_code == 409 and "Cancelled" in out["r"].json()["detail"]
    assert count("analyses") == 0


def test_ai_layer_discards_an_answer_that_arrives_after_cancel(client, monkeypatch):
    """Window 1: cancelled while call_model runs; the ai layer itself must refuse the late text."""
    inv = prepared(client)
    ev = client.get(f"/api/investigations/{inv}/evidence").json()
    tok = ai.CancelToken()
    good = json.dumps({"summary": "late", "claims": [], "gaps": [], "next_steps": []})
    monkeypatch.setattr(ai, "call_model", lambda s, u: (tok.cancel(), good)[1])
    with ai.cancellable(tok), pytest.raises(ai.AICancelled):
        ai.analyse({"target": "example.com", "title": "t", "purpose": "p"}, ev)


def test_endpoint_stores_nothing_if_cancelled_after_the_ai_layer_returned(client, monkeypatch):
    """Window 2: ai.analyse already returned, then the cancel lands before the row is written."""
    inv = prepared(client)
    def finishing(inv_, ev):
        main._ai_jobs[inv].cancel()
        return {"summary": "x", "claims": [], "gaps": [], "next_steps": [], "dropped_claims": 0}, "prompt"
    monkeypatch.setattr(ai, "analyse", finishing)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test")
    r = client.post(f"/api/investigations/{inv}/analyse", json={"confirm_send": True})
    assert r.status_code == 409 and count("analyses") == 0
