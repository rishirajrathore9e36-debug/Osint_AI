import json
import sqlite3

import pytest

from app import db, entities, restore
from tests.test_app import make
from tests.test_intel_engine import client  # noqa: F401  (fixture with stubbed connectors)

T = "example.com"


def ev(i, connector, subject, data, status="completed"):
    return {"id": i, "connector": connector, "subject": subject, "status": status, "data": data}


def values(cands):
    return {(c["kind"], c["value"]) for c in cands}


DNS = {"MX": ["10 aspmx.l.google.com."], "NS": ["ns1.dnsprovider.net."], "CNAME": [],
       "TXT": ['"v=spf1 include:_spf.google.com include:mailer.sendgrid.net redirect=spf.other.org -all"'],
       "DMARC": ["v=DMARC1; p=none; rua=mailto:jane.doe@reports.dmarcvendor.com,mailto:x@example.com; ruf=mailto:dmarc@forensic.vendor.io"]}


def test_domains_come_from_dns_structured_fields():
    got = values(entities.extract(T, [ev(1, "dns", T, DNS)]))
    assert {("domain", "aspmx.l.google.com"), ("domain", "ns1.dnsprovider.net"), ("domain", "google.com"),
            ("domain", "mailer.sendgrid.net"), ("domain", "spf.other.org"),
            ("domain", "reports.dmarcvendor.com"), ("domain", "forensic.vendor.io")} <= got


def test_mailbox_local_parts_are_never_stored():
    cands = entities.extract(T, [ev(1, "dns", T, DNS)])
    blob = json.dumps(cands).lower()
    for leaked in ("jane", "doe", "dmarc@", "x@", "@"):
        assert leaked not in blob
    assert not any("@" in c["value"] for c in cands)


def test_security_txt_contact_is_ignored_but_url_hosts_are_used():
    data = {"security_txt": {"found": True, "fields": {
        "contact": ["mailto:alice.smith@example.com", "https://contact-platform.io/report"],
        "policy": ["https://hackerone.com/example"], "acknowledgments": ["https://thanks.example.net/hall"],
        "encryption": ["https://keys.openpgp.org/x"]}}}
    cands = entities.extract(T, [ev(1, "website", T, data)])
    got = values(cands)
    assert {("domain", "hackerone.com"), ("domain", "thanks.example.net"), ("domain", "keys.openpgp.org")} <= got
    blob = json.dumps(cands).lower()
    assert "alice" not in blob and "contact-platform.io" not in blob


def test_in_scope_names_and_the_target_are_not_candidates():
    data = {"MX": ["10 mail.example.com."], "NS": ["ns.example.com."], "CNAME": ["example.com."], "TXT": [], "DMARC": []}
    assert entities.extract(T, [ev(1, "dns", T, data)]) == []


def test_lookalike_of_the_target_is_not_treated_as_in_scope():
    data = {"MX": ["10 mail.notexample.com."], "NS": [], "CNAME": [], "TXT": [], "DMARC": []}
    assert ("domain", "mail.notexample.com") in values(entities.extract(T, [ev(1, "dns", T, data)]))


def test_organisations_from_registrar_and_certificate_issuers():
    rd = {"registrar": {"name": "Example Registrar, Inc.", "iana_id": "1"}}
    ct = {"issuers": [["C=US, O=Let's Encrypt, CN=R3", 5], ["CN=Weird CA without org", 1]], "subdomains": ["a.example.com"]}
    got = values(entities.extract(T, [ev(1, "rdap", T, rd), ev(2, "certificate_transparency", T, ct)]))
    assert ("organisation", "Example Registrar, Inc.") in got and ("organisation", "Let's Encrypt") in got
    assert not any(v == "Weird CA without org" for _, v in got)


@pytest.mark.parametrize("bad", ["admin@evil.com", "https://x.org", "Call 0123456789", "x", "A" * 90, "www.thing.com", "mailto:a@b.c"])
def test_organisation_labels_that_look_like_contact_data_are_rejected(bad):
    assert entities.extract(T, [ev(1, "rdap", T, {"registrar": {"name": bad}})]) == []


def test_there_is_no_person_kind():
    assert entities.KINDS == ("domain", "organisation")
    kinds = {c["kind"] for c in entities.extract(T, [ev(1, "dns", T, DNS), ev(2, "rdap", T, {"registrar": {"name": "Reg Co"}})])}
    assert kinds <= set(entities.KINDS)


def test_only_newest_evidence_and_failed_records_are_used():
    old = ev(1, "dns", T, {"MX": ["10 old.mailhost.net."], "NS": [], "CNAME": [], "TXT": [], "DMARC": []})
    new = ev(2, "dns", T, {"MX": ["10 new.mailhost.net."], "NS": [], "CNAME": [], "TXT": [], "DMARC": []})
    failed = ev(3, "dns", T, {"MX": ["10 failed.mailhost.net."]}, status="failed")
    got = values(entities.extract(T, [old, new, failed]))
    assert got == {("domain", "new.mailhost.net")}


def test_sources_cite_evidence_ids_and_basis():
    c = entities.extract(T, [ev(7, "dns", T, DNS)])[0]
    assert c["sources"] and all(isinstance(s["evidence_id"], int) and s["basis"] for s in c["sources"])


# ------------------------------------------------------------------ API: review workflow
@pytest.fixture()
def rich(client, monkeypatch):
    """Collector stubs that return third-party names, so there is something to extract."""
    from app import connectors
    data = dict(DNS, A=["1.1.1.1"], AAAA=[], CAA=[], exists=True)
    monkeypatch.setitem(connectors.CONNECTORS, "dns", lambda s: (data if s == T else {"exists": False}, None, "completed"))
    monkeypatch.setitem(connectors.CONNECTORS, "rdap", lambda s: (
        {"found": True, "registrar": {"name": "Example Registrar, Inc."}, "nameservers": [], "key_dates": {}}, "https://r", "completed"))
    return client


def prepared(client):
    inv = make(client)
    client.post(f"/api/investigations/{inv}/run")
    return inv


def test_extract_proposes_and_nothing_is_confirmed_automatically(rich):
    inv = prepared(rich)
    r = rich.post(f"/api/investigations/{inv}/entities/extract").json()
    assert r["added"] >= 1 and all(e["status"] == "proposed" for e in r["entities"])
    # idempotent
    assert rich.post(f"/api/investigations/{inv}/entities/extract").json()["added"] == 0


def test_unconfirmed_candidates_do_not_appear_in_reports(rich):
    inv = prepared(rich)
    ents = rich.post(f"/api/investigations/{inv}/entities/extract").json()["entities"]
    assert ents
    rep = rich.get(f"/api/investigations/{inv}/report").json()
    assert rep["entities"] == [] and rep["entities_pending"] == len(ents)
    md = rich.get(f"/api/investigations/{inv}/report.md").text
    section = md.split("## Related organisations", 1)[1].split("\n## ", 1)[0]
    assert "None confirmed" in section and "awaiting review" in section
    for e in ents:
        assert e["value"] not in section


def test_confirmed_entities_appear_in_both_reports_and_rejected_ones_do_not(rich):
    inv = prepared(rich)
    ents = rich.post(f"/api/investigations/{inv}/entities/extract").json()["entities"]
    assert len(ents) >= 2
    keep, drop = ents[0], ents[1]
    assert rich.post(f"/api/investigations/{inv}/entities/{keep['id']}/confirm").json()["status"] == "confirmed"
    assert rich.post(f"/api/investigations/{inv}/entities/{drop['id']}/reject").json()["status"] == "rejected"
    md = rich.get(f"/api/investigations/{inv}/report.md").text
    section = md.split("## Related organisations", 1)[1].split("\n## ", 1)[0]
    assert keep["value"] in section and drop["value"] not in section
    html = rich.get(f"/api/investigations/{inv}/report.html").text
    section = html.split("Related organisations", 1)[1].split("<h2>", 1)[0]
    assert keep["value"] in section and drop["value"] not in section


def test_rejected_candidates_are_never_proposed_again(rich):
    inv = prepared(rich)
    ents = rich.post(f"/api/investigations/{inv}/entities/extract").json()["entities"]
    rich.post(f"/api/investigations/{inv}/entities/{ents[0]['id']}/reject")
    again = rich.post(f"/api/investigations/{inv}/entities/extract").json()
    assert again["added"] == 0
    assert next(e for e in again["entities"] if e["id"] == ents[0]["id"])["status"] == "rejected"


def test_reset_returns_a_decision_to_proposed(rich):
    inv = prepared(rich)
    e = rich.post(f"/api/investigations/{inv}/entities/extract").json()["entities"][0]
    rich.post(f"/api/investigations/{inv}/entities/{e['id']}/confirm")
    rich.post(f"/api/investigations/{inv}/entities/{e['id']}/reset")
    got = next(x for x in rich.get(f"/api/investigations/{inv}/entities").json()["entities"] if x["id"] == e["id"])
    assert got["status"] == "proposed" and got["reviewed_at"] is None


def test_clients_cannot_create_entities_and_bad_actions_or_ids_fail(rich):
    inv = prepared(rich)
    assert rich.post(f"/api/investigations/{inv}/entities", json={"kind": "person", "value": "Jane Doe"}).status_code in (404, 405)
    assert rich.put(f"/api/investigations/{inv}/entities", json={"kind": "person", "value": "x"}).status_code in (404, 405)
    e = rich.post(f"/api/investigations/{inv}/entities/extract").json()["entities"][0]
    assert rich.post(f"/api/investigations/{inv}/entities/{e['id']}/delete").status_code == 404
    assert rich.post(f"/api/investigations/{inv}/entities/9999/confirm").status_code == 404
    assert rich.get("/api/investigations/9999/entities").status_code == 404
    assert rich.post("/api/investigations/9999/entities/extract").status_code == 404


def test_entity_cannot_be_reviewed_through_another_investigation(rich):
    a = prepared(rich)
    b = make(rich, "other.org")
    e = rich.post(f"/api/investigations/{a}/entities/extract").json()["entities"][0]
    assert rich.post(f"/api/investigations/{b}/entities/{e['id']}/confirm").status_code == 404


def test_decisions_are_audited_and_deleting_an_investigation_removes_its_entities(rich):
    inv = prepared(rich)
    e = rich.post(f"/api/investigations/{inv}/entities/extract").json()["entities"][0]
    rich.post(f"/api/investigations/{inv}/entities/{e['id']}/confirm")
    with db.conn() as c:
        acts = {r["action"] for r in c.execute("SELECT action FROM audit_log WHERE investigation_id=?", (inv,))}
    assert {"entities_extracted", "entity_confirmed"} <= acts
    rich.delete(f"/api/investigations/{inv}")
    with db.conn() as c:
        assert c.execute("SELECT COUNT(*) FROM entities").fetchone()[0] == 0


# ------------------------------------------------------------------ interaction with backup/restore and migration
def post_restore(client, data, confirm=True):
    return client.post("/api/restore" + ("?confirm=replace" if confirm else ""), content=data,
                       headers={"content-type": "application/octet-stream"})


def test_entities_survive_backup_and_restore(rich):
    inv = prepared(rich)
    e = rich.post(f"/api/investigations/{inv}/entities/extract").json()["entities"][0]
    rich.post(f"/api/investigations/{inv}/entities/{e['id']}/confirm")
    data = rich.get("/api/backup").content
    rich.delete(f"/api/investigations/{inv}")
    assert post_restore(rich, data).status_code == 200
    got = rich.get(f"/api/investigations/{inv}/entities").json()["entities"]
    assert any(x["id"] == e["id"] and x["status"] == "confirmed" for x in got)


def test_backup_from_before_entities_existed_still_restores(rich, tmp_path):
    inv = prepared(rich)
    f = tmp_path / "old.sqlite3"
    f.write_bytes(rich.get("/api/backup").content)
    c = sqlite3.connect(f)
    c.execute("DROP TABLE entities")
    c.execute("PRAGMA user_version=2")
    c.commit(); c.close()
    r = post_restore(rich, f.read_bytes())
    assert r.status_code == 200, r.text
    assert rich.get(f"/api/investigations/{inv}/entities").json()["entities"] == []


def test_other_unexpected_tables_are_still_refused(rich, tmp_path):
    prepared(rich)
    f = tmp_path / "t.sqlite3"
    f.write_bytes(rich.get("/api/backup").content)
    c = sqlite3.connect(f); c.execute("CREATE TABLE people (name)"); c.commit(); c.close()
    assert post_restore(rich, f.read_bytes()).status_code == 422


# ------------------------------------------------------------------ graph
def graph(rich, inv):
    return rich.get(f"/api/investigations/{inv}/graph").json()


def find(rich, inv, kind, value):
    ents = rich.get(f"/api/investigations/{inv}/entities").json()["entities"]
    return next(e for e in ents if e["kind"] == kind and e["value"] == value)


def test_proposed_and_rejected_entities_are_not_in_the_graph(rich):
    inv = prepared(rich)
    before = graph(rich, inv)
    rich.post(f"/api/investigations/{inv}/entities/extract")
    e = find(rich, inv, "domain", "google.com")
    assert graph(rich, inv) == before                              # proposed: no change at all
    rich.post(f"/api/investigations/{inv}/entities/{e['id']}/reject")
    assert graph(rich, inv) == before


def test_confirmed_new_domain_becomes_a_node_with_a_cited_edge(rich):
    inv = prepared(rich)
    rich.post(f"/api/investigations/{inv}/entities/extract")
    e = find(rich, inv, "domain", "google.com")
    rich.post(f"/api/investigations/{inv}/entities/{e['id']}/confirm")
    g = graph(rich, inv)
    node = next(n for n in g["nodes"] if n["key"] == "domain:google.com")
    assert node["analyst_confirmed"] is True and node["in_scope"] is False
    edge = next(x for x in g["edges"] if x["type"] == "related_to" and x["target"] == "domain:google.com")
    assert edge["source"] == f"domain:{T}" and edge["status"] == "verified"
    assert edge["evidence_ids"] == sorted(s["evidence_id"] for s in e["sources"]) and edge["evidence_ids"]
    assert "confirmed by a person" in edge["basis"] and "does not prove" in edge["note"]
    assert g["counts"]["verified"] >= 1


def test_confirming_an_entity_the_graph_already_has_only_flags_it(rich):
    inv = prepared(rich)
    base = graph(rich, inv)
    rich.post(f"/api/investigations/{inv}/entities/extract")
    mx = find(rich, inv, "domain", "aspmx.l.google.com")
    reg = find(rich, inv, "organisation", "Example Registrar, Inc.")
    for x in (mx, reg):
        rich.post(f"/api/investigations/{inv}/entities/{x['id']}/confirm")
    g = graph(rich, inv)
    assert len(g["edges"]) == len(base["edges"]) and len(g["nodes"]) == len(base["nodes"])
    flagged = {n["key"] for n in g["nodes"] if n.get("analyst_confirmed")}
    assert flagged == {"host:aspmx.l.google.com", "organisation:Example Registrar, Inc."}


def test_undoing_a_confirmation_removes_it_from_the_graph(rich):
    inv = prepared(rich)
    before = graph(rich, inv)
    rich.post(f"/api/investigations/{inv}/entities/extract")
    e = find(rich, inv, "domain", "google.com")
    rich.post(f"/api/investigations/{inv}/entities/{e['id']}/confirm")
    assert graph(rich, inv) != before
    rich.post(f"/api/investigations/{inv}/entities/{e['id']}/reset")
    assert graph(rich, inv) == before


def test_graph_without_entities_is_unchanged_for_other_callers(client):
    from app import intel
    assert intel.build_graph(T, []) == intel.build_graph(T, [], None) == intel.build_graph(T, [], [])


@pytest.mark.parametrize("status", ["proposed", "rejected", "", None, "CONFIRMED"])
def test_graph_builder_itself_ignores_anything_not_confirmed(client, status):
    from app import intel
    ents = [{"kind": "domain", "value": "thirdparty.net", "status": status, "sources": [{"evidence_id": 1, "basis": "x"}]}]
    assert intel.build_graph(T, [], ents) == intel.build_graph(T, [])


def test_graph_builder_ignores_unknown_entity_kinds(client):
    from app import intel
    ents = [{"kind": "person", "value": "Jane Doe", "status": "confirmed", "sources": []}]
    assert intel.build_graph(T, [], ents) == intel.build_graph(T, [])
