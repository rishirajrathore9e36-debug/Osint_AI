from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from app import connectors, db, engine, intel
from app.main import app
from tests.test_app import make

NOW = datetime(2026, 11, 22, tzinfo=timezone.utc)


def E(i, connector, subject, data, status="completed", observed="2026-11-01T00:00:00+00:00"):
    return {"id": i, "connector": connector, "subject": subject, "data": data, "status": status, "observed_at": observed,
            "sha256": "x" * 64, "chain_sha256": None}


def dns(**k):
    base = {"exists": True, "A": [], "AAAA": [], "CNAME": [], "MX": [], "NS": [], "TXT": [], "CAA": [], "DMARC": []}
    return base | k


# ------------------------------------------------------------------ graph
def edges(g, typ=None):
    nv = {n["key"]: n["value"] for n in g["nodes"]}
    return {(nv[e["source"]], e["type"], nv[e["target"]]): e for e in g["edges"] if typ in (None, e["type"])}


def test_graph_statuses():
    ev = [
        E(1, "dns", "example.com", dns(A=["1.1.1.1"], NS=["ns1.x.net."], MX=["10 mx.example.com."])),
        E(2, "rdap", "example.com", {"found": True, "nameservers": ["ns1.x.net"], "registrar": {"name": "Reg Inc"}}),
        E(3, "certificate_transparency", "example.com", {"subdomains": ["live.example.com", "dead.example.com", "unknown.example.com"]}),
        E(4, "dns", "live.example.com", dns(A=["1.1.1.1"], CNAME=["edge.cdn-other.net."])),
        E(5, "dns", "dead.example.com", {"exists": False}),
    ]
    g = intel.build_graph("example.com", ev)
    ed = edges(g)
    assert ed[("example.com", "resolves_to", "1.1.1.1")]["status"] == "verified"
    assert ed[("example.com", "delegated_to", "ns1.x.net")]["status"] == "corroborated"          # DNS + RDAP agree
    assert ed[("example.com", "registered_via", "Reg Inc")]["status"] == "verified"
    assert ed[("example.com", "mail_handled_by", "mx.example.com")]["status"] == "verified"
    assert ed[("example.com", "has_subdomain", "live.example.com")]["status"] == "corroborated"  # CT + DNS
    assert ed[("example.com", "has_subdomain", "dead.example.com")]["status"] == "contradicted"  # CT says yes, DNS says no
    assert ed[("example.com", "has_subdomain", "unknown.example.com")]["status"] == "unverified"  # CT only
    hyp = ed[("example.com", "shares_ip_with", "live.example.com")]
    assert hyp["status"] == "hypothesis" and "ownership" in hyp["note"]
    nodes = {n["value"]: n for n in g["nodes"]}
    assert nodes["edge.cdn-other.net"]["in_scope"] is False and nodes["live.example.com"]["in_scope"] is True
    assert nodes["dead.example.com"]["resolves"] is False
    assert all(e["evidence_ids"] for e in g["edges"])                       # provenance on every edge
    assert g["counts"]["contradicted"] == 1 and g["counts"]["hypothesis"] == 1


def test_graph_uses_latest_evidence_only_and_ignores_failed():
    ev = [E(1, "dns", "example.com", dns(A=["9.9.9.9"])), E(2, "dns", "example.com", dns(A=["1.1.1.1"])),
          E(3, "dns", "example.com", {"error": "x"}, status="failed")]
    assert set(edges(intel.build_graph("example.com", ev), "resolves_to")) == {("example.com", "resolves_to", "1.1.1.1")}


def test_graph_hypothesis_cap():
    ev = [E(i + 1, "dns", f"h{i}.example.com", dns(A=["1.1.1.1"])) for i in range(20)]
    assert intel.build_graph("example.com", ev)["counts"]["hypothesis"] == intel.MAX_HYPOTHESES


# ------------------------------------------------------------------ timeline / contradictions
def test_timeline_sorted_and_categorised():
    ev = [E(1, "rdap", "example.com", {"found": True, "events": [{"eventAction": "registration", "eventDate": "2010-05-01T00:00:00Z"}, {"eventAction": "expiration", "eventDate": "2027-05-01T00:00:00Z"}]}),
          E(2, "certificate_transparency", "example.com", {"certificates": [{"id": 7, "common_name": "a.example.com", "not_before": "2026-01-01T00:00:00", "not_after": "2026-04-01T00:00:00"}]}),
          E(3, "dns", "example.com", {}, status="failed")]
    tl = intel.build_timeline(ev)
    assert [t["date"] for t in tl] == sorted([t["date"] for t in tl], reverse=True)
    cats = {t["category"] for t in tl}
    assert cats == {"registration", "certificate", "collection"}          # failed run is not a collection event
    assert any(t["title"] == "Domain registration" and t["date"].startswith("2010-05-01") for t in tl)
    assert all(t["evidence_id"] for t in tl)


def test_contradictions():
    ev = [E(1, "dns", "example.com", dns(NS=["a.x.net."], exists=True)),
          E(2, "rdap", "example.com", {"found": True, "nameservers": ["b.x.net"], "status": ["active"],
                                       "key_dates": {"registration": "2020-01-01T00:00:00Z", "expiration": "2025-01-01T00:00:00Z"}}),
          E(3, "certificate_transparency", "example.com", {"first_not_before": "2015-01-01T00:00:00", "subdomains": []})]
    ids = {c["id"] for c in intel.find_contradictions("example.com", ev, NOW)}
    assert ids == {"ns_mismatch", "cert_before_registration", "expired_but_resolving"}
    c = next(c for c in intel.find_contradictions("example.com", ev, NOW) if c["id"] == "ns_mismatch")
    assert len(c["versions"]) == 2 and {v["evidence_id"] for v in c["versions"]} == {1, 2}      # both sides reported
    ev2 = [E(1, "dns", "example.com", {"exists": False}), E(2, "rdap", "example.com", {"found": True, "status": ["active"], "key_dates": {}})]
    assert {c["id"] for c in intel.find_contradictions("example.com", ev2, NOW)} == {"registered_but_not_resolving"}


def test_no_contradictions_when_consistent():
    ev = [E(1, "dns", "example.com", dns(NS=["A.x.net."])), E(2, "rdap", "example.com", {"found": True, "nameservers": ["a.x.net"], "key_dates": {"registration": "2000-01-01T00:00:00Z", "expiration": "2030-01-01T00:00:00Z"}, "status": ["active"]})]
    assert intel.find_contradictions("example.com", ev, NOW) == []


# ------------------------------------------------------------------ engine
@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("AI_OSINT_DATA_DIR", str(tmp_path))
    monkeypatch.setattr(connectors, "RETRY_DELAY", 0)
    db.init_db()
    calls = []

    def fake_dns(subject):
        calls.append(("dns", subject))
        table = {
            "example.com": dns(A=["1.1.1.1"]),
            "a.example.com": dns(A=["1.1.1.2"], CNAME=["b.example.com."]),
            "b.example.com": dns(A=["1.1.1.3"], CNAME=["cdn.other.net."]),
            "cdn.other.net": dns(A=["8.8.8.8"]),
        }
        return table.get(subject, {"exists": False}), None, "completed"

    def fake_rdap(subject):
        calls.append(("rdap", subject))
        return {"found": True, "nameservers": [], "key_dates": {}}, "https://r", "completed"

    def fake_ct(subject):
        calls.append(("certificate_transparency", subject))
        return {"unique_certificates": 1, "subdomains": ["a.example.com"], "wildcard_names": []}, "https://c", "completed"

    def fake_archive(subject):
        calls.append(("archive", subject))
        return {"captures_returned": 2, "hosts": [], "first_capture": "2010-01-01T00:00:00+00:00", "last_capture": "2020-01-01T00:00:00+00:00"}, "https://a", "completed"

    def fake_website(subject):
        calls.append(("website", subject))
        return {"homepage": {"status": 200, "external_hosts": []}, "robots": {"fetched": True}, "security_txt": {"found": False}}, "https://example.com/", "completed"

    monkeypatch.setitem(connectors.CONNECTORS, "archive", fake_archive)
    monkeypatch.setitem(connectors.CONNECTORS, "website", fake_website)
    monkeypatch.setitem(connectors.CONNECTORS, "dns", fake_dns)
    monkeypatch.setitem(connectors.CONNECTORS, "rdap", fake_rdap)
    monkeypatch.setitem(connectors.CONNECTORS, "certificate_transparency", fake_ct)
    c = TestClient(app)
    c.calls = calls
    return c


def tasks(c, inv):
    return {(t["connector"], t["subject"]): t for t in c.get(f"/api/investigations/{inv}/tasks").json()["tasks"]}


def test_plan_proposes_but_runs_nothing(client):
    inv = make(client)
    r = client.post(f"/api/investigations/{inv}/plan").json()
    assert r["proposed"] == 5 and all(t["status"] == "proposed" and t["in_scope"] for t in r["tasks"])
    assert client.post(f"/api/investigations/{inv}/plan").json()["proposed"] == 0          # idempotent
    res = client.post(f"/api/investigations/{inv}/execute", json={}).json()
    assert res["executed"] == 0 and client.calls == []                                       # nothing approved -> nothing ran


def test_recursive_flow_with_limits_scope_and_approval(client):
    inv = make(client)
    client.post(f"/api/investigations/{inv}/plan")
    assert client.post(f"/api/investigations/{inv}/tasks/approve-in-scope").json()["approved"] == 4     # website (contacts the target) is excluded

    r = client.post(f"/api/investigations/{inv}/execute", json={"max_depth": 1}).json()
    assert r["executed"] == 4 and "no approved" in r["stopped_because"]
    t = tasks(client, inv)
    assert t[("website", "example.com")]["status"] == "proposed" and ("website", "example.com") not in client.calls
    assert t[("dns", "a.example.com")]["status"] == "proposed" and t[("dns", "a.example.com")]["depth"] == 1   # follow-up proposed, not run

    client.post(f"/api/investigations/{inv}/tasks/approve-in-scope")
    r = client.post(f"/api/investigations/{inv}/execute", json={"max_depth": 1, "auto_approve_in_scope": True}).json()
    assert r["executed"] == 1                                                      # a.example.com
    t = tasks(client, inv)
    assert t[("dns", "b.example.com")]["depth"] == 2 and t[("dns", "b.example.com")]["status"] == "approved"
    assert "depth limit" in r["stopped_because"]                                    # b is approved but too deep

    r = client.post(f"/api/investigations/{inv}/execute", json={"max_depth": 3, "auto_approve_in_scope": True}).json()
    assert r["executed"] == 1 and ("dns", "cdn.other.net") not in [c for c in client.calls]
    t = tasks(client, inv)
    out = t[("dns", "cdn.other.net")]
    assert out["in_scope"] == 0 and out["status"] == "proposed" and out["depth"] == 3      # NEVER auto-approved

    assert client.post(f"/api/investigations/{inv}/tasks/{out['id']}/approve").status_code == 200
    r = client.post(f"/api/investigations/{inv}/execute", json={"max_depth": 3}).json()
    assert r["executed"] == 1 and ("dns", "cdn.other.net") in client.calls
    actions = [a["action"] for a in client.get(f"/api/investigations/{inv}/audit").json()]
    assert "scope_expansion_approved" in actions and "engine_executed" in actions and "investigation_created" in actions
    g = client.get(f"/api/investigations/{inv}/graph").json()
    assert any(e["type"] == "cname_to" for e in g["edges"])
    assert client.get(f"/api/investigations/{inv}/verify").json()["ok"]                     # engine evidence is chained too


def test_task_limit_and_hard_caps(client):
    inv = make(client)
    client.post(f"/api/investigations/{inv}/plan")
    client.post(f"/api/investigations/{inv}/tasks/approve-in-scope")
    r = client.post(f"/api/investigations/{inv}/execute", json={"max_tasks": 1}).json()
    assert r["executed"] == 1 and "task limit" in r["stopped_because"]
    assert engine.clamp_limits({"max_depth": 99, "max_tasks": 10_000, "max_seconds": 10_000}) == engine.HARD_CAPS
    assert engine.clamp_limits({"max_depth": 0, "max_tasks": -5, "max_seconds": True}) == {"max_depth": 1, "max_tasks": 1, "max_seconds": engine.DEFAULTS["max_seconds"]}


def test_time_limit(client, monkeypatch):
    inv = make(client)
    client.post(f"/api/investigations/{inv}/plan")
    client.post(f"/api/investigations/{inv}/tasks/approve-in-scope")
    with db.conn() as con:
        invrow = dict(con.execute("SELECT * FROM investigations WHERE id=?", (inv,)).fetchone())
    r = engine.execute(inv, invrow, {"max_depth": 3, "max_tasks": 10, "max_seconds": 0})
    assert r["executed"] == 0 and "time limit" in r["stopped_because"]


def test_rejected_tasks_never_run_or_return(client):
    inv = make(client)
    client.post(f"/api/investigations/{inv}/plan")
    t = tasks(client, inv)[("rdap", "example.com")]
    assert client.post(f"/api/investigations/{inv}/tasks/{t['id']}/reject").status_code == 200
    client.post(f"/api/investigations/{inv}/tasks/approve-in-scope")
    client.post(f"/api/investigations/{inv}/execute", json={"auto_approve_in_scope": True, "max_depth": 3})
    assert ("rdap", "example.com") not in client.calls
    assert tasks(client, inv)[("rdap", "example.com")]["status"] == "rejected"
    assert client.post(f"/api/investigations/{inv}/plan").json()["proposed"] == 0          # not re-proposed


def test_execution_refuses_tampered_tasks(client):
    """Defence in depth: even a hand-edited, 'approved' task row cannot escape scope or connector rules."""
    inv = make(client)
    ts = db.now()
    with db.conn(write=True) as con:
        for conn_, subj, in_scope in [("dns", "evil.com", 1), ("rdap", "a.example.com", 1), ("dns", "Bad Name", 1), ("whois", "example.com", 1)]:
            con.execute("INSERT INTO tasks (investigation_id, connector, subject, status, in_scope, depth, reason, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
                        (inv, conn_, subj, "approved", in_scope, 0, "tampered", ts, ts))
    client.post(f"/api/investigations/{inv}/execute", json={"max_depth": 3})
    assert client.calls == [] or all(c[1] == "example.com" for c in client.calls)         # only legit baseline calls could appear
    t = tasks(client, inv)
    for k in [("dns", "evil.com"), ("rdap", "a.example.com"), ("dns", "Bad Name"), ("whois", "example.com")]:
        assert t[k]["status"] == "failed" and t[k]["message"].startswith("Refused"), k
    assert ("dns", "evil.com") not in client.calls


def test_task_endpoints_errors(client):
    inv = make(client)
    assert client.post(f"/api/investigations/{inv}/tasks/999/approve").status_code == 404
    assert client.post("/api/investigations/999/plan").status_code == 404
    client.post(f"/api/investigations/{inv}/plan")
    t = tasks(client, inv)[("dns", "example.com")]
    client.post(f"/api/investigations/{inv}/tasks/approve-in-scope")
    client.post(f"/api/investigations/{inv}/execute", json={})
    assert client.post(f"/api/investigations/{inv}/tasks/{t['id']}/reject").status_code == 409     # already done


def test_audit_survives_deletion_and_holds_no_evidence(client):
    inv = make(client)
    client.post(f"/api/investigations/{inv}/run")
    client.delete(f"/api/investigations/{inv}")
    with db.conn() as con:
        rows = [dict(r) for r in con.execute("SELECT * FROM audit_log WHERE investigation_id=?", (inv,))]
        assert con.execute("SELECT COUNT(*) FROM evidence").fetchone()[0] == 0 and con.execute("SELECT COUNT(*) FROM tasks").fetchone()[0] == 0
    assert {"investigation_created", "baseline_run", "investigation_deleted"} <= {r["action"] for r in rows}
    assert "1.1.1.1" not in " ".join(str(r["detail"]) for r in rows)


def test_new_views_and_report_sections(client):
    inv = make(client)
    client.post(f"/api/investigations/{inv}/run")
    client.post(f"/api/investigations/{inv}/plan")
    for p in ("graph", "timeline", "contradictions", "audit", "tasks"):
        assert client.get(f"/api/investigations/{inv}/{p}").status_code == 200, p
        assert client.get(f"/api/investigations/999/{p}").status_code == 404, p
    j = client.get(f"/api/investigations/{inv}/report").json()
    assert {"graph", "timeline", "contradictions", "tasks"} <= set(j)
    md = client.get(f"/api/investigations/{inv}/report.md").text
    assert "## Relationships" in md and "## Investigation plan and tasks" in md and "Status key" in md


def test_concurrent_execute_rejected(client, monkeypatch):
    import threading, time
    inv = make(client)
    slow = connectors.CONNECTORS["dns"]
    monkeypatch.setitem(connectors.CONNECTORS, "dns", lambda s: (time.sleep(0.6), slow(s))[1])
    client.post(f"/api/investigations/{inv}/plan")
    client.post(f"/api/investigations/{inv}/tasks/approve-in-scope")
    th = threading.Thread(target=lambda: client.post(f"/api/investigations/{inv}/execute", json={}))
    th.start(); time.sleep(0.25)
    assert client.post(f"/api/investigations/{inv}/execute", json={}).status_code == 409
    th.join()
