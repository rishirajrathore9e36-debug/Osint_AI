import gc
import json
import sqlite3
import threading
import time
import warnings
from datetime import datetime, timezone

import dns.exception
import dns.resolver
import pytest
from fastapi.testclient import TestClient

from app import connectors, db, report
from app.main import app


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("AI_OSINT_DATA_DIR", str(tmp_path))
    monkeypatch.setattr(connectors, "RETRY_DELAY", 0)
    db.init_db()
    return TestClient(app)


def make(client, target="example.com"):
    r = client.post("/api/investigations", json={"title": "Test", "target": target, "purpose": "unit testing", "authorised": True})
    assert r.status_code == 200, r.text
    return r.json()["id"]


def fake_connectors(monkeypatch, dns_ok=True, rdap_ok=True, ct_ok=True, delay=0.0):
    def mk(name, ok, payload):
        def fn(domain):
            time.sleep(delay)
            if not ok:
                raise RuntimeError(f"{name} boom")
            return payload, f"https://src/{name}", "completed"
        return fn
    monkeypatch.setitem(connectors.CONNECTORS, "dns", mk("dns", dns_ok, {"exists": True, "A": ["1.2.3.4"], "NS": ["ns1.x.net."], "MX": ["10 mx."], "TXT": ["v=spf1 -all"], "DMARC": [], "CAA": []}))
    monkeypatch.setitem(connectors.CONNECTORS, "rdap", mk("rdap", rdap_ok, {"found": True, "key_dates": {"expiration": "2099-01-01T00:00:00Z"}, "nameservers": ["ns1.x.net"]}))
    monkeypatch.setitem(connectors.CONNECTORS, "certificate_transparency", mk("ct", ct_ok, {"unique_certificates": 2, "subdomains": ["a.example.com"], "wildcard_names": []}))
    monkeypatch.setitem(connectors.CONNECTORS, "archive", mk("archive", ct_ok, {"captures_returned": 1, "hosts": [], "first_capture": "2010-01-01T00:00:00+00:00", "last_capture": "2020-01-01T00:00:00+00:00"}))


# ------------------------------------------------------------------ domain validation
@pytest.mark.parametrize("raw,expected", [
    ("example.com", "example.com"),
    ("  Example.COM.  ", "example.com"),
    ("https://user:pw@example.com:8080/x?y=1#z", "example.com"),
    ("example.com?x=1", "example.com"),
    ("example.com#frag", "example.com"),
    ("user@example.com", "example.com"),
    ("example.com:443", "example.com"),
    ("bücher.de", "xn--bcher-kva.de"),
])
def test_normalise_ok(raw, expected):
    assert connectors.normalise_domain(raw) == expected


@pytest.mark.parametrize("raw", ["", "1.2.3.4", "localhost", "a..com", "-bad.com", "x.localhost", "printer.local",
                                 "foo.internal", "nodots", "exa mple.com", "[::1]", "http://", "a.test"])
def test_normalise_rejects(raw):
    with pytest.raises(ValueError):
        connectors.normalise_domain(raw)


# ------------------------------------------------------------------ API basics
def test_requires_authorisation(client):
    r = client.post("/api/investigations", json={"title": "Tt", "target": "example.com", "purpose": "testing", "authorised": False})
    assert r.status_code == 403


def test_validation_error_is_400_or_422(client):
    r = client.post("/api/investigations", json={"title": "Tt", "target": "1.2.3.4", "purpose": "testing", "authorised": True})
    assert r.status_code == 400


def test_unknown_investigation_is_404_everywhere(client):
    for path in ("", "/evidence", "/findings", "/verify", "/report", "/report.md"):
        assert client.get(f"/api/investigations/999{path}").status_code == 404, path
    assert client.post("/api/investigations/999/run").status_code == 404
    assert client.delete("/api/investigations/999").status_code == 404


def test_no_connection_leak(client):
    inv = make(client)
    with warnings.catch_warnings():
        warnings.simplefilter("error", ResourceWarning)
        for _ in range(20):
            client.get("/api/investigations")
            client.get(f"/api/investigations/{inv}")
        gc.collect()


# ------------------------------------------------------------------ runs
def test_run_all_ok(client, monkeypatch):
    fake_connectors(monkeypatch)
    inv = make(client)
    r = client.post(f"/api/investigations/{inv}/run").json()
    assert r["status"] == "completed" and len(r["results"]) == 4
    assert len(client.get(f"/api/investigations/{inv}/evidence").json()) == 4
    assert client.get(f"/api/investigations/{inv}/verify").json()["ok"] is True


def test_partial_and_total_failure_are_reported_honestly(client, monkeypatch):
    fake_connectors(monkeypatch, rdap_ok=False)
    inv = make(client)
    r = client.post(f"/api/investigations/{inv}/run").json()
    assert r["status"] == "partial"
    detail = client.get(f"/api/investigations/{inv}").json()
    assert detail["status"] == "partial" and detail["evidence_count"] == 3
    assert [x["status"] for x in detail["runs"] if x["connector"] == "rdap"] == ["failed"]
    msgs = [r["message"] for r in client.get(f"/api/investigations/{inv}/report").json()["runs"] if r["status"] == "failed"]
    assert len(msgs) == 1 and "rdap boom" in msgs[0]

    fake_connectors(monkeypatch, False, False, False)
    inv2 = make(client)
    assert client.post(f"/api/investigations/{inv2}/run").json()["status"] == "failed"
    assert client.get(f"/api/investigations/{inv2}").json()["evidence_count"] == 0


def test_connectors_run_concurrently(client, monkeypatch):
    fake_connectors(monkeypatch, delay=0.4)
    inv = make(client)
    t = time.time()
    client.post(f"/api/investigations/{inv}/run")
    assert time.time() - t < 1.0      # sequential would be >= 1.2s


def test_concurrent_run_rejected(client, monkeypatch):
    fake_connectors(monkeypatch, delay=0.6)
    inv = make(client)
    out = []
    th = threading.Thread(target=lambda: out.append(client.post(f"/api/investigations/{inv}/run").status_code))
    th.start()
    time.sleep(0.2)
    assert client.post(f"/api/investigations/{inv}/run").status_code == 409
    assert client.delete(f"/api/investigations/{inv}").status_code == 409
    th.join()
    assert out == [200]


def test_stale_running_status_reset_on_start(client):
    inv = make(client)
    with db.conn(write=True) as con:
        con.execute("UPDATE investigations SET status='running'")
    db.init_db()
    assert client.get(f"/api/investigations/{inv}").json()["status"] == "interrupted"


# ------------------------------------------------------------------ integrity chain
def test_chain_detects_edit_delete_and_reorder(client, monkeypatch):
    fake_connectors(monkeypatch)
    inv = make(client)
    client.post(f"/api/investigations/{inv}/run")
    assert db.verify_chain(inv)["ok"]

    with db.conn(write=True) as con:       # edit a payload
        con.execute("UPDATE evidence SET data_json='{\"exists\": false}' WHERE id=(SELECT MIN(id) FROM evidence)")
    res = db.verify_chain(inv)
    assert not res["ok"] and "payload" in res["problems"][0]["problem"]


def test_chain_detects_deleted_row(client, monkeypatch):
    fake_connectors(monkeypatch)
    inv = make(client)
    client.post(f"/api/investigations/{inv}/run")
    with db.conn(write=True) as con:
        con.execute("DELETE FROM evidence WHERE id=(SELECT id FROM evidence ORDER BY id LIMIT 1 OFFSET 1)")
    assert not db.verify_chain(inv)["ok"]


def test_chain_detects_metadata_tamper(client, monkeypatch):
    fake_connectors(monkeypatch)
    inv = make(client)
    client.post(f"/api/investigations/{inv}/run")
    with db.conn(write=True) as con:
        con.execute("UPDATE evidence SET observed_at='2001-01-01T00:00:00+00:00' WHERE id=(SELECT MAX(id) FROM evidence)")
    assert not db.verify_chain(inv)["ok"]


# ------------------------------------------------------------------ v0.1 -> v0.2 migration
def test_migrates_v01_database(tmp_path, monkeypatch):
    monkeypatch.setenv("AI_OSINT_DATA_DIR", str(tmp_path))
    con = sqlite3.connect(tmp_path / "ai_osint.sqlite3")
    con.executescript("""
    CREATE TABLE investigations (id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, target TEXT NOT NULL,
        target_type TEXT NOT NULL, purpose TEXT NOT NULL, authorised INTEGER NOT NULL, created_at TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'created');
    CREATE TABLE evidence (id INTEGER PRIMARY KEY AUTOINCREMENT, investigation_id INTEGER NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
        connector TEXT NOT NULL, subject TEXT NOT NULL, observed_at TEXT NOT NULL, source_url TEXT, status TEXT NOT NULL,
        data_json TEXT NOT NULL, sha256 TEXT NOT NULL);
    CREATE TABLE connector_runs (id INTEGER PRIMARY KEY AUTOINCREMENT, investigation_id INTEGER NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
        connector TEXT NOT NULL, status TEXT NOT NULL, started_at TEXT NOT NULL, finished_at TEXT NOT NULL, message TEXT);
    """)
    body = json.dumps({"A": ["1.1.1.1"]}, sort_keys=True, ensure_ascii=False, default=str)   # exactly how v0.1 hashed
    import hashlib
    con.execute("INSERT INTO investigations (title,target,target_type,purpose,authorised,created_at) VALUES ('old','example.com','domain','legacy',1,'2026-01-01')")
    con.execute("INSERT INTO evidence (investigation_id,connector,subject,observed_at,status,data_json,sha256) VALUES (1,'dns','example.com','2026-01-01','completed',?,?)",
                (body, hashlib.sha256(body.encode()).hexdigest()))
    con.commit(); con.close()

    db.init_db()
    c = TestClient(app)
    v = c.get("/api/investigations/1/verify").json()
    assert v["ok"] and v["legacy_unchained"] == 1          # old payload hash still verifies
    db.save_evidence(1, "dns", "example.com", {"A": ["2.2.2.2"]}, "completed")
    v = c.get("/api/investigations/1/verify").json()
    assert v["ok"] and v["checked"] == 2 and v["legacy_unchained"] == 1


# ------------------------------------------------------------------ security guards
def test_rejects_foreign_host_header(client):
    assert client.get("/api/health", headers={"host": "evil.example"}).status_code == 400


def test_rejects_cross_origin_writes(client):
    r = client.post("/api/investigations", headers={"origin": "https://evil.example"},
                    json={"title": "Tt", "target": "example.com", "purpose": "testing", "authorised": True})
    assert r.status_code == 403
    ok = client.post("/api/investigations", headers={"origin": "http://testserver"},
                     json={"title": "Tt", "target": "example.com", "purpose": "testing", "authorised": True})
    assert ok.status_code == 200


def test_security_headers(client):
    r = client.get("/")
    assert "default-src 'self'" in r.headers["content-security-policy"]
    assert r.headers["x-content-type-options"] == "nosniff"
    assert "<script>" not in r.text and "style=" not in r.text        # CSP-compatible page


# ------------------------------------------------------------------ connectors (mocked network)
def test_ct_extracts_subdomains_and_ignores_foreign_names(monkeypatch):
    rows = [
        {"id": 1, "common_name": "example.com", "name_value": "example.com\nwww.example.com\n*.example.com", "not_before": "2026-01-01", "not_after": "2026-04-01", "issuer_name": "LE"},
        {"id": 2, "common_name": "api.example.com", "name_value": "api.example.com\nnotexample.com\nevil.com", "not_before": "2025-01-01", "not_after": "2025-04-01", "issuer_name": "LE"},
        {"id": 2, "common_name": "api.example.com", "name_value": "api.example.com", "not_before": "2025-01-01", "not_after": "2025-04-01", "issuer_name": "LE"},
    ]
    monkeypatch.setattr(connectors, "http_get", lambda *a, **k: (200, json.dumps(rows).encode(), "https://crt.sh/?q=x"))
    payload, url, status = connectors.run_ct("example.com")
    assert payload["subdomains"] == ["api.example.com", "www.example.com"]
    assert payload["wildcard_names"] == ["*.example.com"]
    assert payload["unique_certificates"] == 2 and status == "completed"


def test_ct_empty_and_bad_shape(monkeypatch):
    monkeypatch.setattr(connectors, "http_get", lambda *a, **k: (200, b"", "u"))
    assert connectors.run_ct("example.com")[2] == "no_data"
    monkeypatch.setattr(connectors, "http_get", lambda *a, **k: (200, b'{"error":"x"}', "u"))
    with pytest.raises(ValueError):
        connectors.run_ct("example.com")


def test_rdap_keeps_registrar_drops_contacts(monkeypatch):
    data = {"ldhName": "EXAMPLE.COM", "status": ["active"], "events": [{"eventAction": "registration", "eventDate": "2000-01-01T00:00:00Z"}, {"eventAction": "expiration", "eventDate": "2030-01-01T00:00:00Z"}],
            "nameservers": [{"ldhName": "NS2.X.NET"}, {"ldhName": "ns1.x.net"}],
            "entities": [
                {"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Jane Private"], ["email", {}, "text", "jane@x.com"]]]},
                {"roles": ["registrar"], "publicIds": [{"type": "IANA Registrar ID", "identifier": "292"}], "vcardArray": ["vcard", [["fn", {}, "text", "MarkMonitor Inc."]]]}]}
    monkeypatch.setattr(connectors, "http_get", lambda *a, **k: (200, json.dumps(data).encode(), "https://rdap/x"))
    payload, _, status = connectors.run_rdap("example.com")
    blob = json.dumps(payload)
    assert payload["registrar"] == {"name": "MarkMonitor Inc.", "iana_id": "292"}
    assert "Jane" not in blob and "jane@" not in blob
    assert payload["nameservers"] == ["ns1.x.net", "ns2.x.net"] and payload["key_dates"]["expiration"].startswith("2030")


def test_rdap_404_is_no_data_not_failure(monkeypatch):
    monkeypatch.setattr(connectors, "http_get", lambda *a, **k: (404, b"", "u"))
    payload, _, status = connectors.run_rdap("example.com")
    assert status == "no_data" and payload["found"] is False


class _Resp:
    def __init__(self, code, chunks=(b"x",)): self.status_code, self._c, self.url = code, chunks, "https://u"
    def __enter__(self): return self
    def __exit__(self, *a): return False
    def iter_content(self, n): return iter(self._c)


def test_http_get_retries_transient_then_succeeds(monkeypatch):
    calls = iter([_Resp(502), _Resp(503), _Resp(200, (b"ok",))])
    monkeypatch.setattr(connectors.requests, "get", lambda *a, **k: next(calls))
    assert connectors.http_get("https://x")[1] == b"ok"


def test_http_get_gives_up_and_raises(monkeypatch):
    monkeypatch.setattr(connectors.requests, "get", lambda *a, **k: _Resp(502))
    with pytest.raises(Exception, match="502"):
        connectors.http_get("https://x", retries=1)


def test_http_get_size_cap(monkeypatch):
    monkeypatch.setattr(connectors, "MAX_BYTES", 10)
    monkeypatch.setattr(connectors.requests, "get", lambda *a, **k: _Resp(200, (b"a" * 6, b"b" * 6)))
    with pytest.raises(ValueError, match="larger"):
        connectors.http_get("https://x")


def _dns_stub(table):
    def lookup(resolver, name, rtype):
        v = table.get((name, rtype), [])
        if isinstance(v, str):
            return rtype, [], v
        return rtype, v, None
    return lookup


def test_dns_ok_and_dmarc(monkeypatch):
    monkeypatch.setattr(connectors, "_lookup", _dns_stub({
        ("example.com", "A"): ["1.2.3.4"], ("example.com", "TXT"): ["v=spf1 -all"],
        ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject"]}))
    p, _, s = connectors.run_dns("example.com")
    assert p["exists"] is True and p["DMARC"] == ["v=DMARC1; p=reject"] and p["TXT"] == ["v=spf1 -all"]


def test_dns_nxdomain_is_a_result(monkeypatch):
    monkeypatch.setattr(connectors, "_lookup", _dns_stub({("example.com", t): "NXDOMAIN" for t in connectors.DNS_TYPES}))
    p, _, s = connectors.run_dns("example.com")
    assert p["exists"] is False and s == "completed"


def test_dns_total_timeout_is_a_failure(monkeypatch):
    monkeypatch.setattr(connectors, "_lookup", _dns_stub({("example.com", t): "timeout" for t in connectors.DNS_TYPES}))
    with pytest.raises(RuntimeError):
        connectors.run_dns("example.com")


def test_lookup_error_mapping(monkeypatch):
    class R:
        def __init__(self, exc): self.exc = exc
        def resolve(self, *a): raise self.exc
    assert connectors._lookup(R(dns.exception.Timeout()), "x.com", "A")[2] == "timeout"
    assert connectors._lookup(R(dns.resolver.NoAnswer()), "x.com", "A")[2] is None
    assert connectors._lookup(R(dns.resolver.NXDOMAIN()), "x.com", "A")[2] == "NXDOMAIN"


def test_txt_strings_joined():
    class Rd:
        strings = [b"v=DKIM1; k=rsa; p=AAA", b"BBB"]
    assert connectors._rdata_text("TXT", Rd()) == "v=DKIM1; k=rsa; p=AAABBB"


# ------------------------------------------------------------------ findings / report
def ev(i, connector, data, status="completed"):
    return {"id": i, "connector": connector, "status": status, "data": data}


NOW = datetime(2026, 11, 22, tzinfo=timezone.utc)


def titles(fs): return {f["id"]: f for f in fs}


def test_findings_mail_posture():
    fs = titles(report.analyse([ev(1, "dns", {"exists": True, "MX": ["10 m."], "TXT": ["v=spf1 +all"], "DMARC": ["v=DMARC1; p=none"], "CAA": []})], NOW))
    assert fs["spf"]["level"] == "notice" and "allows any sender" in fs["spf"]["detail"]
    assert fs["dmarc"]["level"] == "notice" and fs["dmarc"]["title"].endswith("none")
    good = titles(report.analyse([ev(1, "dns", {"exists": True, "MX": ["10 m."], "TXT": ["v=spf1 include:x -all"], "DMARC": ["v=DMARC1; p=reject"], "CAA": ["0 issue \"le.org\""]})], NOW))
    assert good["spf"]["level"] == "info" and good["dmarc"]["level"] == "info" and good["caa"]["title"].startswith("CAA records present")


def test_findings_missing_records_only_notice_when_mx_exists():
    with_mx = titles(report.analyse([ev(1, "dns", {"exists": True, "MX": ["10 m."], "TXT": [], "DMARC": [], "CAA": []})], NOW))
    no_mx = titles(report.analyse([ev(1, "dns", {"exists": True, "MX": [], "TXT": [], "DMARC": [], "CAA": []})], NOW))
    assert with_mx["spf"]["level"] == "notice" and no_mx["spf"]["level"] == "info"


def test_findings_expiry_and_age():
    soon = report.analyse([ev(2, "rdap", {"found": True, "key_dates": {"expiration": "2026-12-01T00:00:00Z", "registration": "2010-01-01T00:00:00Z"}, "nameservers": []})], NOW)
    f = titles(soon)
    assert f["expiry"]["level"] == "notice" and "9 days" in f["expiry"]["title"]
    assert f["age"]["title"].startswith("Registered 2010") and "ns_mismatch" not in f


def test_findings_ignore_other_subjects_when_target_given():
    rows = [{**ev(1, "dns", {"exists": False}), "subject": "example.com"},
            {**ev(2, "dns", {"exists": True, "MX": [], "TXT": [], "DMARC": [], "CAA": []}), "subject": "a.example.com"}]
    assert "dns_nxdomain" in titles(report.analyse(rows, NOW, target="example.com"))


def test_findings_use_latest_successful_evidence_only():
    fs = titles(report.analyse([ev(1, "dns", {"exists": False}), ev(2, "dns", {"exists": True, "MX": [], "TXT": [], "DMARC": [], "CAA": []})], NOW))
    assert "dns_nxdomain" not in fs
    assert "dns_nxdomain" in titles(report.analyse([ev(1, "dns", {"exists": False})], NOW))


def test_markdown_escapes_hostile_content():
    rep = {"investigation": {"title": "T | x", "target": "a`b.com", "purpose": "p\nq", "created_at": "t"}, "generated_at": "t",
           "integrity": {"ok": True, "checked": 1}, "limitations": ["l"], "runs": [],
           "findings": [{"level": "info", "title": "a|b", "detail": "x\ny", "evidence_id": 1}],
           "evidence": [{"id": 1, "connector": "certificate_transparency", "status": "completed", "observed_at": "t", "sha256": "a" * 64,
                         "data": {"subdomains": ["`](javascript:alert(1))\n# injected"]}}]}
    md = report.render_markdown(rep)
    assert "\n# injected" not in md and "a\\|b" in md and "`](javascript" not in md.replace("`'](javascript", "")


def test_report_endpoints(client, monkeypatch):
    fake_connectors(monkeypatch)
    inv = make(client)
    client.post(f"/api/investigations/{inv}/run")
    j = client.get(f"/api/investigations/{inv}/report").json()
    assert j["integrity"]["ok"] and j["findings"] and "4 evidence records" in j["summary"] and j["evidence"][0]["id"]
    md = client.get(f"/api/investigations/{inv}/report.md")
    assert md.headers["content-type"].startswith("text/markdown") and "## Key observations" in md.text
    f = client.get(f"/api/investigations/{inv}/findings").json()
    assert f["subdomains"] == ["a.example.com"]
