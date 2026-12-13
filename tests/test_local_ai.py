import json
from urllib.parse import urlparse

import pytest
import requests

from app import ai, connectors, db
from tests.test_app import make
from tests.test_intel_engine import client, tasks  # noqa: F401  (fixtures/helpers; client has stubbed connectors)

LOCAL_ENV = {"AI_OSINT_PROVIDER": "ollama", "AI_OSINT_MODEL": "qwen2.5:14b"}


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for k in ("ANTHROPIC_API_KEY", "AI_OSINT_ANTHROPIC_API_KEY", "AI_OSINT_PROVIDER", "AI_OSINT_MODEL", "AI_OSINT_LOCAL_URL",
              "AI_OSINT_LOCAL_CTX", "AI_OSINT_ALLOW_REMOTE_LOCAL", "AI_OSINT_LOCAL_API_KEY"):
        monkeypatch.delenv(k, raising=False)


def local(monkeypatch, **extra):
    for k, v in (LOCAL_ENV | extra).items():
        monkeypatch.setenv(k, v)


class R:
    def __init__(self, status=200, body=None):
        self.status_code, self._b = status, body if body is not None else {}
    def json(self): return self._b


def record(monkeypatch, responder):
    calls = []
    def post(self, url, **k):
        calls.append({"method": "POST", "url": url, "trust_env": self.trust_env, **k})
        return responder(url, k)
    def get(self, url, **k):
        calls.append({"method": "GET", "url": url, "trust_env": self.trust_env, **k})
        return responder(url, k)
    monkeypatch.setattr(requests.Session, "post", post)
    monkeypatch.setattr(requests.Session, "get", get)
    monkeypatch.setattr(requests, "post", lambda *a, **k: pytest.fail("requests.post (the cloud path) must not be used for local providers"))
    return calls


# ------------------------------------------------------------------ configuration
def test_default_is_anthropic_and_off_without_key():
    c = ai.config()
    assert c["provider"] == "anthropic" and c["enabled"] is False and c["leaves_machine"] is True


def test_local_requires_explicit_choice_and_model(monkeypatch):
    monkeypatch.setenv("AI_OSINT_PROVIDER", "ollama")
    c = ai.config()
    assert not c["enabled"] and "AI_OSINT_MODEL" in c["reason"]
    monkeypatch.setenv("AI_OSINT_MODEL", "llama3")
    c = ai.config()
    assert c["enabled"] and c["leaves_machine"] is False and c["url"] == ai.DEFAULT_OLLAMA_URL


def test_openai_compatible_needs_a_url(monkeypatch):
    local(monkeypatch, AI_OSINT_PROVIDER="openai-compatible")
    assert not ai.config()["enabled"] and "AI_OSINT_LOCAL_URL" in ai.config()["reason"]
    monkeypatch.setenv("AI_OSINT_LOCAL_URL", "http://127.0.0.1:8080/")
    assert ai.config()["enabled"] and ai.config()["url"] == "http://127.0.0.1:8080"


def test_unknown_provider_is_disabled_not_silently_cloud(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test")
    monkeypatch.setenv("AI_OSINT_PROVIDER", "olama")                     # typo
    c = ai.config()
    assert c["enabled"] is False and "Unknown" in c["reason"] and c["leaves_machine"] is False


def test_anthropic_key_is_ignored_when_a_local_provider_is_selected(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test")
    local(monkeypatch)
    assert ai.config()["provider"] == "ollama" and ai.config()["leaves_machine"] is False


@pytest.mark.parametrize("url,loop", [("http://127.0.0.1:11434", True), ("http://localhost:11434", True), ("http://[::1]:11434", True),
                                      ("http://127.0.0.2:9", True), ("http://10.0.0.5:11434", False), ("http://192.168.1.9:11434", False),
                                      ("http://ollama.internal:11434", False), ("http://localhost.evil.com:11434", False),
                                      ("http://127.0.0.1.evil.com", False), ("ftp://127.0.0.1", False), ("", False), ("http://169.254.169.254", False)])
def test_loopback_detection(url, loop):
    assert ai._is_loopback(url) is loop


def test_non_loopback_url_is_refused_unless_explicitly_allowed(monkeypatch):
    local(monkeypatch, AI_OSINT_LOCAL_URL="http://10.0.0.5:11434")
    c = ai.config()
    assert c["enabled"] is False and "leave this computer" in c["reason"]
    with pytest.raises(ai.AIError):
        ai.call_model("s", "u")
    monkeypatch.setenv("AI_OSINT_ALLOW_REMOTE_LOCAL", "1")
    c = ai.config()
    assert c["enabled"] is True and c["leaves_machine"] is True           # allowed, but then consent is required again


# ------------------------------------------------------------------ status probe
def test_status_probe_lists_models(monkeypatch):
    local(monkeypatch)
    calls = record(monkeypatch, lambda url, k: R(200, {"models": [{"name": "qwen2.5:14b"}, {"name": "llama3:8b"}]}))
    s = ai.status()
    assert s["reachable"] is True and s["model_installed"] is True and s["models"] == ["llama3:8b", "qwen2.5:14b"]
    assert calls[0]["url"] == "http://127.0.0.1:11434/api/tags" and calls[0]["trust_env"] is False


def test_status_model_missing_and_server_down(monkeypatch):
    local(monkeypatch, AI_OSINT_MODEL="mistral")
    record(monkeypatch, lambda url, k: R(200, {"models": [{"name": "llama3:8b"}]}))
    assert ai.status()["model_installed"] is False
    def down(url, k): raise requests.ConnectionError("refused")
    record(monkeypatch, down)
    s = ai.status()
    assert s["reachable"] is False and s["enabled"] is True                  # enabled by config; the UI shows it is unreachable


def test_status_does_not_probe_a_remote_host_when_disabled(monkeypatch):
    local(monkeypatch, AI_OSINT_LOCAL_URL="http://10.0.0.5:11434")
    calls = record(monkeypatch, lambda url, k: R(200, {}))
    assert ai.status()["reachable"] is None and calls == []


# ------------------------------------------------------------------ backends
def test_ollama_request_shape_and_parse(monkeypatch):
    local(monkeypatch, AI_OSINT_LOCAL_CTX="8192")
    calls = record(monkeypatch, lambda url, k: R(200, {"message": {"content": '{"ok": true}'}}))
    assert ai.call_model("SYS", "USR") == '{"ok": true}'
    c = calls[0]
    assert c["url"] == "http://127.0.0.1:11434/api/chat" and c["trust_env"] is False
    j = c["json"]
    assert j["model"] == "qwen2.5:14b" and j["stream"] is False and j["format"] == "json"
    assert j["options"] == {"temperature": 0, "num_ctx": 8192}
    assert j["messages"] == [{"role": "system", "content": "SYS"}, {"role": "user", "content": "USR"}]
    assert "x-api-key" not in {k.lower() for k in c["headers"]}


def test_openai_compatible_request_shape_and_auth(monkeypatch):
    local(monkeypatch, AI_OSINT_PROVIDER="openai-compatible", AI_OSINT_LOCAL_URL="http://localhost:1234", AI_OSINT_LOCAL_API_KEY="local-key")
    calls = record(monkeypatch, lambda url, k: R(200, {"choices": [{"message": {"content": "{}"}}]}))
    assert ai.call_model("S", "U") == "{}"
    assert calls[0]["url"] == "http://localhost:1234/v1/chat/completions" and calls[0]["headers"]["Authorization"] == "Bearer local-key"
    assert calls[0]["json"]["messages"][1]["content"] == "U"


@pytest.mark.parametrize("responder,needle", [
    (lambda u, k: (_ for _ in ()).throw(requests.ConnectionError("x")), "ollama serve"),
    (lambda u, k: R(404, {}), "ollama pull qwen2.5:14b"),
    (lambda u, k: R(500, {}), "HTTP 500"),
    (lambda u, k: R(200, {"unexpected": 1}), "Unexpected response"),
    (lambda u, k: (_ for _ in ()).throw(requests.Timeout("t")), "too long"),
])
def test_ollama_errors_are_actionable(monkeypatch, responder, needle):
    local(monkeypatch)
    record(monkeypatch, responder)
    with pytest.raises(ai.AIError) as e:
        ai.call_model("s", "u")
    assert needle in str(e.value)


# ------------------------------------------------------------------ budget and retry
def test_evidence_budget_follows_context_window(monkeypatch):
    assert ai.evidence_budget() == ai.MAX_EVIDENCE_CHARS                   # cloud default
    local(monkeypatch, AI_OSINT_LOCAL_CTX="4096")
    small = ai.evidence_budget()
    local(monkeypatch, AI_OSINT_LOCAL_CTX="32768")
    assert 4000 <= small < ai.evidence_budget() <= ai.MAX_EVIDENCE_CHARS
    monkeypatch.setenv("AI_OSINT_LOCAL_CTX", "garbage")
    assert ai.local_ctx() == 16384
    monkeypatch.setenv("AI_OSINT_LOCAL_CTX", "10")
    assert ai.local_ctx() == 2048


def test_prompt_is_truncated_visibly_for_small_contexts(monkeypatch):
    local(monkeypatch, AI_OSINT_LOCAL_CTX="2048")
    ev = [{"id": 1, "connector": "certificate_transparency", "subject": "example.com", "status": "completed", "observed_at": "t",
           "data": {"subdomains": [f"host{i}.example.com" for i in range(300)]}}]
    _, user = ai.build_prompt({"target": "example.com", "purpose": "p"}, ev)
    assert "[TRUNCATED" in user and len(user) < ai.evidence_budget() + 600


def test_one_retry_on_malformed_json_then_success(monkeypatch):
    local(monkeypatch)
    replies = iter(["Sure! Here is my analysis...", '{"summary": "fixed", "claims": []}'])
    seen = []
    monkeypatch.setattr(ai, "call_model", lambda s, u: (seen.append(u), next(replies))[1])
    out, _ = ai.analyse({"target": "example.com", "purpose": "p"}, [{"id": 1, "connector": "dns", "subject": "example.com", "status": "completed", "observed_at": "t", "data": {}}])
    assert out["summary"] == "fixed" and len(seen) == 2 and "not valid JSON" in seen[1] and "not valid JSON" not in seen[0]


def test_gives_up_after_one_retry_and_does_not_retry_other_errors(monkeypatch):
    n = {"c": 0}
    def bad(s, u):
        n["c"] += 1
        return "nope"
    monkeypatch.setattr(ai, "call_model", bad)
    ev = [{"id": 1, "connector": "dns", "subject": "example.com", "status": "completed", "observed_at": "t", "data": {}}]
    with pytest.raises(ai.AIFormatError):
        ai.analyse({"target": "example.com", "purpose": "p"}, ev)
    assert n["c"] == 2
    n["c"] = 0
    def down(s, u):
        n["c"] += 1
        raise ai.AIError("server down")
    monkeypatch.setattr(ai, "call_model", down)
    with pytest.raises(ai.AIError):
        ai.analyse({"target": "example.com", "purpose": "p"}, ev)
    assert n["c"] == 1                                                      # connection errors are not retried


# ------------------------------------------------------------------ end to end: nothing leaves the machine
def good_answer(ids):
    return json.dumps({"summary": "Local summary.", "claims": [{"text": "Apex resolves.", "evidence_ids": ids[:1], "confidence": "medium"}],
                       "gaps": [], "next_steps": []})


def test_local_analysis_end_to_end_no_consent_and_no_external_traffic(client, monkeypatch):
    local(monkeypatch)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-must-not-be-used")
    inv = make(client)
    client.post(f"/api/investigations/{inv}/run")
    ids = [e["id"] for e in client.get(f"/api/investigations/{inv}/evidence").json()]
    calls = record(monkeypatch, lambda url, k: R(200, {"message": {"content": good_answer(ids)}}))
    r = client.post(f"/api/investigations/{inv}/analyse", json={})            # no confirm_send: nothing leaves the computer
    assert r.status_code == 200 and r.json()["claims"][0]["evidence_ids"] == [ids[0]]
    assert calls and all(urlparse(c["url"]).hostname in ("127.0.0.1", "localhost") for c in calls)
    assert all("sk-must-not-be-used" not in json.dumps(c, default=str) for c in calls)
    a = client.get(f"/api/investigations/{inv}/analyses").json()[0]
    assert a["model"] == "ollama:qwen2.5:14b"
    audit = [x for x in client.get(f"/api/investigations/{inv}/audit").json() if x["action"] == "ai_analysis"][0]["detail"]
    assert "ran locally, evidence not sent anywhere" in audit and "consented" not in audit
    assert "ollama:qwen2.5:14b" in client.get(f"/api/investigations/{inv}/report.md").text


def test_consent_still_required_when_a_remote_url_is_explicitly_allowed(client, monkeypatch):
    local(monkeypatch, AI_OSINT_LOCAL_URL="http://10.0.0.5:11434", AI_OSINT_ALLOW_REMOTE_LOCAL="1")
    inv = make(client)
    client.post(f"/api/investigations/{inv}/run")
    calls = record(monkeypatch, lambda url, k: R(200, {"message": {"content": '{"summary":"s","claims":[]}'}}))
    assert client.post(f"/api/investigations/{inv}/analyse", json={}).status_code == 400 and calls == []
    assert client.post(f"/api/investigations/{inv}/analyse", json={"confirm_send": True}).status_code == 200


def test_cloud_provider_still_requires_consent(client, monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test")
    inv = make(client)
    client.post(f"/api/investigations/{inv}/run")
    assert client.post(f"/api/investigations/{inv}/analyse", json={}).status_code == 400


def test_local_task_suggestions_grounded_and_no_consent(client, monkeypatch):
    local(monkeypatch)
    inv = make(client)
    client.post(f"/api/investigations/{inv}/run")
    answer = json.dumps({"tasks": [{"connector": "dns", "subject": "a.example.com", "reason": "in CT"}, {"connector": "dns", "subject": "evil.com", "reason": "x"}]})
    calls = record(monkeypatch, lambda url, k: R(200, {"message": {"content": answer}}))
    r = client.post(f"/api/investigations/{inv}/ai/suggest-tasks", json={}).json()
    assert r["added"] == 1 and r["discarded"] == 1 and all(urlparse(c["url"]).hostname == "127.0.0.1" for c in calls)
    t = tasks(client, inv)[("dns", "a.example.com")]
    assert t["origin"] == "ai" and t["status"] == "proposed"                  # local origin does not weaken the approval rule


def test_small_model_returning_invented_citations_is_still_filtered(client, monkeypatch):
    local(monkeypatch)
    inv = make(client)
    client.post(f"/api/investigations/{inv}/run")
    answer = json.dumps({"summary": "s", "claims": [{"text": "Hallucinated", "evidence_ids": [424242], "confidence": "high"}]})
    record(monkeypatch, lambda url, k: R(200, {"message": {"content": answer}}))
    out = client.post(f"/api/investigations/{inv}/analyse", json={}).json()
    assert out["claims"] == [] and out["dropped_claims"] == 1


def test_status_endpoint_exposes_provider_info(client, monkeypatch):
    local(monkeypatch)
    record(monkeypatch, lambda url, k: R(200, {"models": [{"name": "qwen2.5:14b"}]}))
    s = client.get("/api/ai/status").json()
    assert s["provider"] == "ollama" and s["leaves_machine"] is False and s["reachable"] is True and s["model_installed"] is True
