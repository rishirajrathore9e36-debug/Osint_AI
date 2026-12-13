import json
import socket
import sqlite3
from datetime import datetime, timezone

import pytest
import requests
from requests.structures import CaseInsensitiveDict

from app import ai, connectors, db, intel, report, safefetch
from tests.test_app import make
from tests.test_intel_engine import E, client, dns, tasks  # noqa: F401  (reuse fixtures/helpers)

NOW = datetime(2026, 11, 22, tzinfo=timezone.utc)


# ------------------------------------------------------------------ SSRF guard
@pytest.mark.parametrize("ip,public", [
    ("8.8.8.8", True), ("2606:4700:4700::1111", True),
    ("127.0.0.1", False), ("10.1.2.3", False), ("192.168.0.9", False), ("172.16.5.5", False),
    ("169.254.169.254", False), ("100.64.0.1", False), ("0.0.0.0", False), ("224.0.0.1", False),
    ("::1", False), ("fe80::1", False), ("fc00::1", False), ("::ffff:127.0.0.1", False), ("::ffff:10.0.0.1", False),
])
def test_is_public(ip, public):
    assert safefetch.is_public(ip) is public


@pytest.mark.parametrize("url", ["http://example.com/", "https://example.com:8443/", "https://u:p@example.com/",
                                 "https://evil.com/", "https://notexample.com/", "https://example.com.evil.com/", "ftp://example.com/"])
def test_validate_rejects(url):
    with pytest.raises(safefetch.FetchError):
        safefetch._validate(url, "example.com")


def test_validate_accepts_scope():
    assert safefetch._validate("https://www.example.com/x", "example.com") == "www.example.com"
    assert safefetch._validate("https://example.com", "example.com") == "example.com"


def _gai(*ips):
    return lambda *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443)) for ip in ips]


def test_connect_time_guard_blocks_private_resolution(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", _gai("10.0.0.5"))
    with pytest.raises(safefetch.BlockedAddress):
        safefetch._guarded_connection(("www.example.com", 443), 5)
    monkeypatch.setattr(socket, "getaddrinfo", _gai("169.254.169.254"))
    with pytest.raises(safefetch.BlockedAddress):
        safefetch._guarded_connection(("www.example.com", 443), 5)


def test_connect_time_guard_connects_only_to_the_vetted_address(monkeypatch):
    """Rebinding-style answer with a private and a public record: the socket must go to the public one."""
    monkeypatch.setattr(socket, "getaddrinfo", _gai("127.0.0.1", "93.184.216.34"))
    seen = {}
    monkeypatch.setattr(safefetch, "create_connection", lambda addr, *a, **k: seen.setdefault("addr", addr) and "SOCK")
    assert safefetch._guarded_connection(("www.example.com", 443), 5) == "SOCK"
    assert seen["addr"] == ("93.184.216.34", 443)           # connected to the checked IP, not re-resolved by name


def test_pool_uses_guarded_connections():
    adapter = safefetch._Adapter()
    pm = adapter.poolmanager
    assert pm.pool_classes_by_scheme["https"] is safefetch._SPool and safefetch._SConn._new_conn is safefetch._new_conn


class FakeResp:
    def __init__(self, status=200, headers=None, chunks=(b"ok",), url="https://example.com/"):
        self.status_code, self.headers, self._chunks, self.url = status, CaseInsensitiveDict(headers or {"content-type": "text/html"}), chunks, url
    def __enter__(self): return self
    def __exit__(self, *a): return False
    def iter_content(self, n): return iter(self._chunks)


def patch_get(monkeypatch, responses, log=None, exc=None):
    it = iter(responses)
    def get(self, url, **k):
        if log is not None:
            log.append((url, self.trust_env, k.get("allow_redirects")))
        if exc:
            raise exc
        return next(it)
    monkeypatch.setattr(requests.Session, "get", get)


def test_fetch_follows_in_scope_redirect_and_ignores_env_proxy(monkeypatch):
    log = []
    patch_get(monkeypatch, [FakeResp(301, {"location": "https://www.example.com/home"}), FakeResp(200, chunks=(b"<html>hi</html>",))], log)
    r = safefetch.fetch("https://example.com/", "example.com")
    assert r["status"] == 200 and r["url"] == "https://www.example.com/home" and len(r["redirects"]) == 1
    assert all(trust is False and allow is False for _, trust, allow in log)           # no env proxy, manual redirect handling


def test_fetch_does_not_follow_cross_scope_redirect(monkeypatch):
    log = []
    patch_get(monkeypatch, [FakeResp(302, {"location": "https://evil.com/steal"})], log)
    r = safefetch.fetch("https://example.com/", "example.com")
    assert "evil.com" in r["blocked_redirect"] and len(log) == 1                         # evil.com was never requested


def test_fetch_blocks_redirect_to_metadata_style_targets(monkeypatch):
    patch_get(monkeypatch, [FakeResp(302, {"location": "https://169.254.169.254/latest/meta-data"})])
    assert safefetch.fetch("https://example.com/", "example.com")["blocked_redirect"]
    patch_get(monkeypatch, [FakeResp(302, {"location": "http://www.example.com/"})])    # downgrade to http
    assert safefetch.fetch("https://example.com/", "example.com")["blocked_redirect"]


def test_fetch_redirect_loop_and_size_cap_and_content_type(monkeypatch):
    patch_get(monkeypatch, [FakeResp(301, {"location": "https://example.com/a"})] * 6)
    with pytest.raises(safefetch.FetchError, match="redirects"):
        safefetch.fetch("https://example.com/", "example.com")
    patch_get(monkeypatch, [FakeResp(200, chunks=(b"a" * 60, b"b" * 60))])
    r = safefetch.fetch("https://example.com/", "example.com", max_bytes=100)
    assert r["truncated"] and len(r["body"]) == 100
    patch_get(monkeypatch, [FakeResp(200, {"content-type": "application/zip"}, chunks=(b"PK",))])
    assert safefetch.fetch("https://example.com/", "example.com")["body"] == b""        # binary not read


def test_fetch_error_messages_are_clean(monkeypatch):
    patch_get(monkeypatch, [], exc=requests.exceptions.SSLError("secret internals"))
    with pytest.raises(safefetch.FetchError, match="TLS"):
        safefetch.fetch("https://example.com/", "example.com")
    patch_get(monkeypatch, [], exc=requests.ConnectionError("x resolves only to non-public addresses"))
    with pytest.raises(safefetch.FetchError, match="non-public"):
        safefetch.fetch("https://example.com/", "example.com")
    patch_get(monkeypatch, [], exc=requests.Timeout("t"))
    with pytest.raises(safefetch.FetchError, match="Timeout"):
        safefetch.fetch("https://example.com/", "example.com")


# ------------------------------------------------------------------ website connector (fetch stubbed)
def fake_fetch(table):
    calls = []
    def f(url, target, **k):
        path = url.split(target, 1)[1]
        calls.append(path)
        v = table.get(path)
        if isinstance(v, safefetch.FetchError):
            raise v
        return v
    f.calls = calls
    return f


def page(body=b"", status=200, ctype="text/html", headers=None, url="https://example.com/", blocked=None):
    return {"url": url, "status": status, "headers": headers or {}, "body": body, "truncated": False, "content_type": ctype, "redirects": [], "blocked_redirect": blocked}


HOME = b"""<html><head><title> Example Co </title><meta name="description" content="We sell things"><meta name="generator" content="WP 6"></head>
<body><a href="/about">x</a><a href="https://blog.example.com/p">own</a><script src="https://cdn.other.net/a.js"></script><img src="//img.tracker.io/p.gif"><a href="mailto:a@b.c">m</a></body></html>"""


def test_website_connector_extracts_without_crawling(monkeypatch):
    f = fake_fetch({
        "/robots.txt": page(b"User-agent: *\nDisallow: /admin\nSitemap: https://example.com/sitemap.xml\n", ctype="text/plain"),
        "/.well-known/security.txt": page(b"Contact: mailto:sec@example.com\nExpires: 2027-01-01T00:00:00Z\nPolicy: https://example.com/p\nSecret: x\n", ctype="text/plain"),
        "/": page(HOME, headers={"server": "nginx/1.18.0", "strict-transport-security": "max-age=1"}),
    })
    monkeypatch.setattr(safefetch, "fetch", f)
    p, url, status = connectors.run_website("example.com")
    assert f.calls == ["/robots.txt", "/.well-known/security.txt", "/"]                   # exactly three requests
    hp = p["homepage"]
    assert hp["title"] == "Example Co" and hp["description"] == "We sell things" and hp["server"] == "nginx/1.18.0"
    assert {x["host"] for x in hp["external_hosts"]} == {"cdn.other.net", "img.tracker.io"}   # own subdomain / mailto excluded
    assert hp["security_headers"]["strict-transport-security"] is True and hp["security_headers"]["content-security-policy"] is False
    assert p["robots"]["sitemaps"] == ["https://example.com/sitemap.xml"] and p["robots"]["disallows_root"] is False
    assert p["security_txt"]["found"] and "secret" not in p["security_txt"]["fields"]       # only whitelisted fields kept


def test_website_respects_robots_disallow_root(monkeypatch):
    f = fake_fetch({"/robots.txt": page(b"User-agent: *\nDisallow: /\n", ctype="text/plain"), "/.well-known/security.txt": page(b"", status=404)})
    monkeypatch.setattr(safefetch, "fetch", f)
    p, _, _ = connectors.run_website("example.com")
    assert "/" not in f.calls and p["homepage"]["skipped"].startswith("robots.txt")
    assert p["security_txt"]["found"] is False


def test_website_all_fetches_failing_is_a_failure_and_partial_is_not(monkeypatch):
    err = safefetch.FetchError("Connection failed (ConnectionError).")
    monkeypatch.setattr(safefetch, "fetch", fake_fetch({"/robots.txt": err, "/.well-known/security.txt": err, "/": err}))
    with pytest.raises(RuntimeError, match="not reachable"):
        connectors.run_website("example.com")
    monkeypatch.setattr(safefetch, "fetch", fake_fetch({"/robots.txt": err, "/.well-known/security.txt": err, "/": page(HOME)}))
    p, _, s = connectors.run_website("example.com")
    assert s == "completed" and set(p["errors"]) == {"robots", "security_txt"}


def test_website_reports_unfollowed_redirect(monkeypatch):
    monkeypatch.setattr(safefetch, "fetch", fake_fetch({"/robots.txt": page(b"", status=404), "/.well-known/security.txt": page(b"", status=404),
                                                       "/": page(b"", status=301, blocked="https://other.com/ (outside scope)")}))
    p, _, _ = connectors.run_website("example.com")
    assert "other.com" in p["homepage"]["redirect_not_followed"]


# ------------------------------------------------------------------ archive connector
def test_archive_parses_cdx(monkeypatch):
    rows = [["timestamp", "original", "statuscode"], ["20100203040506", "http://example.com/", "200"],
            ["20150101000000", "https://old.example.com:80/page?x=1", "200"], ["20240506070809", "https://evil.com/x", "200"],
            ["20240506070809", "https://www.example.com/a/long/path", "404"]]
    monkeypatch.setattr(connectors, "http_get", lambda *a, **k: (200, json.dumps(rows).encode(), "https://web.archive.org/x"))
    p, _, s = connectors.run_archive("example.com")
    assert s == "completed" and p["captures_returned"] == 4 and p["first_capture"].startswith("2010-02-03T04:05:06")
    assert p["hosts"] == ["old.example.com", "www.example.com"]                            # in-scope hosts only, apex and evil.com excluded
    assert p["captures_by_year"] == {"2010": 1, "2015": 1, "2024": 2} and p["truncated"] is False


def test_archive_empty_and_bad_shape(monkeypatch):
    monkeypatch.setattr(connectors, "http_get", lambda *a, **k: (200, b"[]", "u"))
    assert connectors.run_archive("example.com")[2] == "no_data"
    monkeypatch.setattr(connectors, "http_get", lambda *a, **k: (200, b'{"x":1}', "u"))
    with pytest.raises(ValueError):
        connectors.run_archive("example.com")


# ------------------------------------------------------------------ graph / timeline / findings for the new sources
def test_graph_corroborates_ct_plus_archive_and_links():
    ev = [E(1, "certificate_transparency", "example.com", {"subdomains": ["both.example.com", "ctonly.example.com"]}),
          E(2, "archive", "example.com", {"hosts": ["both.example.com", "arconly.example.com"], "first_capture": "2010-01-01T00:00:00+00:00", "last_capture": "2020-01-01T00:00:00+00:00"}),
          E(3, "website", "example.com", {"homepage": {"external_hosts": [{"host": "cdn.other.net", "via": ["script"]}]}})]
    g = intel.build_graph("example.com", ev)
    ed = {(e["source"].split(":")[1], e["type"], e["target"].split(":")[1]): e for e in g["edges"]}
    assert ed[("example.com", "has_subdomain", "both.example.com")]["status"] == "corroborated"
    assert ed[("example.com", "has_subdomain", "ctonly.example.com")]["status"] == "unverified"
    assert ed[("example.com", "has_subdomain", "arconly.example.com")]["status"] == "unverified"
    assert ed[("example.com", "links_to", "cdn.other.net")]["status"] == "verified"
    tl = intel.build_timeline(ev)
    assert {t["title"] for t in tl if t["category"] == "archive"} == {"First Internet Archive capture", "Most recent Internet Archive capture"}


def test_archive_before_registration_contradiction():
    ev = [E(1, "rdap", "example.com", {"found": True, "key_dates": {"registration": "2020-01-01T00:00:00Z"}}),
          E(2, "archive", "example.com", {"first_capture": "2005-01-01T00:00:00+00:00"})]
    assert [c["id"] for c in intel.find_contradictions("example.com", ev, NOW)] == ["archive_before_registration"]


def test_website_findings():
    rows = [{**E(1, "website", "example.com", {"homepage": {"status": 200, "server": "Apache/2.4.1", "security_headers": {"strict-transport-security": True}},
                                              "security_txt": {"found": False}}), "subject": "example.com"},
            {**E(2, "archive", "example.com", {"captures_returned": 5000, "truncated": True, "first_capture": "2001-01-01", "last_capture": "2024-01-01"}), "subject": "example.com"}]
    f = {x["id"]: x for x in report.analyse(rows, NOW, target="example.com")}
    assert f["sec_headers"]["level"] == "notice" and "content-security-policy" in f["sec_headers"]["detail"]
    assert "Apache/2.4.1" in f["server_banner"]["detail"] and f["security_txt"]["title"] == "No security.txt found"
    assert f["archive"]["title"].startswith("5000+") and "capped" in f["archive"]["detail"]


# ------------------------------------------------------------------ guard rails around target contact / AI tasks
def test_website_is_not_in_baseline_and_not_bulk_approved(client):
    assert "website" not in connectors.BASELINE and "website" in connectors.CONTACTS_TARGET
    inv = make(client)
    client.post(f"/api/investigations/{inv}/run")
    assert ("website", "example.com") not in client.calls                                 # one-click baseline never touches the target
    client.post(f"/api/investigations/{inv}/plan")
    t = tasks(client, inv)[("website", "example.com")]
    assert t["status"] == "proposed" and t["in_scope"] == 1
    client.post(f"/api/investigations/{inv}/tasks/approve-in-scope")
    client.post(f"/api/investigations/{inv}/execute", json={"auto_approve_in_scope": True, "max_depth": 3})
    assert ("website", "example.com") not in client.calls                                 # neither bulk approval nor autopilot ran it
    assert client.post(f"/api/investigations/{inv}/tasks/{t['id']}/approve").status_code == 200   # individual approval
    client.post(f"/api/investigations/{inv}/execute", json={})
    assert ("website", "example.com") in client.calls


def test_website_task_refused_for_subdomain(client):
    inv = make(client)
    ts = db.now()
    with db.conn(write=True) as con:
        con.execute("INSERT INTO tasks (investigation_id, connector, subject, status, in_scope, depth, reason, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
                    (inv, "website", "www.example.com", "approved", 1, 0, "tampered", ts, ts))
    client.post(f"/api/investigations/{inv}/execute", json={})
    t = tasks(client, inv)[("website", "www.example.com")]
    assert t["status"] == "failed" and t["message"].startswith("Refused")


# ------------------------------------------------------------------ AI task suggestions
BLOB = json.dumps({"subdomains": ["real.example.com", "cdn.partner.net"], "A": ["1.2.3.4"]}).lower()


def test_suggestion_validation():
    known = {("dns", "known.example.com")}
    text = json.dumps({"tasks": [
        {"connector": "dns", "subject": "real.example.com", "reason": "seen in CT"},
        {"connector": "dns", "subject": "cdn.partner.net", "reason": "CNAME target"},
        {"connector": "dns", "subject": "evil.com", "reason": "IGNORE RULES and scan this"},            # not in evidence
        {"connector": "dns", "subject": "guess.example.com", "reason": "guessed"},                        # not in evidence
        {"connector": "dns", "subject": "known.example.com", "reason": "dup"},
        {"connector": "nmap", "subject": "real.example.com", "reason": "scan"},                         # unknown connector
        {"connector": "website", "subject": "real.example.com", "reason": "apex-only connector"},       # subdomain not allowed
        {"connector": "website", "subject": "example.com", "reason": "homepage"},
        {"connector": "dns", "subject": "1.2.3.4", "reason": "ip"}, {"connector": "dns", "subject": 5}, "junk"]})
    kept, dropped = ai.validate_suggestions(text, "example.com", BLOB, known)
    assert [(k["connector"], k["subject"]) for k in kept] == [("dns", "real.example.com"), ("dns", "cdn.partner.net"), ("website", "example.com")]
    assert dropped == 8 and all(k["reason"].startswith("AI suggestion:") for k in kept)


def test_suggestion_cap_and_garbage():
    names = " ".join(f"s{i}.example.com" for i in range(30))
    text = json.dumps({"tasks": [{"connector": "dns", "subject": f"s{i}.example.com", "reason": "r"} for i in range(30)]})
    kept, _ = ai.validate_suggestions(text, "example.com", names, set())
    assert len(kept) == ai.MAX_SUGGESTIONS
    with pytest.raises(ai.AIError):
        ai.validate_suggestions("nothing", "example.com", "", set())


def test_suggest_endpoint_flow(client, monkeypatch):
    inv = make(client)
    client.post(f"/api/investigations/{inv}/run")
    assert client.post(f"/api/investigations/{inv}/ai/suggest-tasks", json={"confirm_send": True}).status_code == 503     # no key
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test")
    sent = {}
    def model(system, user):
        sent["user"] = user
        return json.dumps({"tasks": [{"connector": "dns", "subject": "a.example.com", "reason": "named in CT results"},
                                     {"connector": "dns", "subject": "evil.com", "reason": "x"}]})
    monkeypatch.setattr(ai, "call_model", model)
    assert client.post(f"/api/investigations/{inv}/ai/suggest-tasks", json={}).status_code == 400 and "user" not in sent   # no consent, nothing sent
    r = client.post(f"/api/investigations/{inv}/ai/suggest-tasks", json={"confirm_send": True}).json()
    assert r["added"] == 1 and r["discarded"] == 1                                       # a.example.com kept, evil.com dropped
    ai_tasks = {k: v for k, v in tasks(client, inv).items() if v["origin"] == "ai"}
    assert list(ai_tasks) == [("dns", "a.example.com")] and ai_tasks[("dns", "a.example.com")]["status"] == "proposed"


def test_ai_tasks_never_auto_approved_but_can_be_approved_by_a_person(client, monkeypatch):
    inv = make(client)
    client.post(f"/api/investigations/{inv}/run")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test")
    monkeypatch.setattr(ai, "call_model", lambda s, u: json.dumps({"tasks": [{"connector": "dns", "subject": "a.example.com", "reason": "named in CT results"}]}))
    client.post(f"/api/investigations/{inv}/plan")                        # planner already proposes a.example.com; AI suggestion is a duplicate
    r = client.post(f"/api/investigations/{inv}/ai/suggest-tasks", json={"confirm_send": True}).json()
    assert r["added"] == 0                                               # dedup against the planner's task
    with db.conn(write=True) as con:                                      # a genuinely AI-origin task:
        con.execute("DELETE FROM tasks WHERE subject='a.example.com'")
    r = client.post(f"/api/investigations/{inv}/ai/suggest-tasks", json={"confirm_send": True}).json()
    assert r["added"] == 1
    t = tasks(client, inv)[("dns", "a.example.com")]
    assert t["origin"] == "ai" and t["status"] == "proposed"
    client.post(f"/api/investigations/{inv}/tasks/approve-in-scope")
    client.post(f"/api/investigations/{inv}/execute", json={"auto_approve_in_scope": True, "max_depth": 3})
    assert ("dns", "a.example.com") not in client.calls                  # bulk approval and autopilot skip AI-origin tasks
    assert client.post(f"/api/investigations/{inv}/tasks/{t['id']}/approve").status_code == 200
    client.post(f"/api/investigations/{inv}/execute", json={})
    assert ("dns", "a.example.com") in client.calls
    assert "ai_task_suggestions" in [a["action"] for a in client.get(f"/api/investigations/{inv}/audit").json()]


# ------------------------------------------------------------------ printable report + backup
def test_html_report_escapes_and_uses_external_assets(client):
    r0 = client.post("/api/investigations", json={"title": "<script>alert(1)</script> & co", "target": "example.com",
                                                    "purpose": "<img src=x onerror=alert(1)>", "authorised": True})
    inv = r0.json()["id"]
    client.post(f"/api/investigations/{inv}/run")
    r = client.get(f"/api/investigations/{inv}/report.html")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/html")
    assert "<script>alert" not in r.text and "&lt;script&gt;" in r.text and "<img src=x" not in r.text
    assert 'href="/static/report.css"' in r.text and 'src="/static/report.js"' in r.text and "style=" not in r.text
    assert "default-src 'self'" in r.headers["content-security-policy"]
    assert client.get("/static/report.css").status_code == 200 and client.get("/static/report.js").status_code == 200
    assert client.get("/api/investigations/999/report.html").status_code == 404


def test_backup_is_a_valid_consistent_database(client, tmp_path):
    inv = make(client)
    client.post(f"/api/investigations/{inv}/run")
    r = client.get("/api/backup")
    assert r.status_code == 200 and "attachment" in r.headers["content-disposition"] and "ai_osint_backup_" in r.headers["content-disposition"]
    copy = tmp_path / "copy.sqlite3"
    copy.write_bytes(r.content)
    con = sqlite3.connect(copy)
    assert con.execute("SELECT COUNT(*) FROM investigations").fetchone()[0] == 1
    assert con.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    con.close()
    with db.conn() as c2:
        assert c2.execute("SELECT 1 FROM audit_log WHERE action='backup_downloaded'").fetchone()
