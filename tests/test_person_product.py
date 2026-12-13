import json

import pytest
from fastapi.testclient import TestClient

from app import db, engine, entities, intel, person_connectors, report
from app.main import app


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("AI_OSINT_DATA_DIR", str(tmp_path))
    monkeypatch.setattr(person_connectors, "RETRY_DELAY", 0)
    db.init_db()
    return TestClient(app)


def _stub_public_connectors(monkeypatch):
    monkeypatch.setitem(
        person_connectors.PERSON_CONNECTORS,
        "wikipedia",
        lambda q: (
            {
                "found": True,
                "query": q,
                "result_count": 1,
                "articles": [{"title": q, "snippet": "Public bio", "url": "https://en.wikipedia.org/wiki/Test"}],
                "top_summary": {"title": q, "extract": "Public summary for " + q},
            },
            "https://en.wikipedia.org/w/api.php",
            "completed",
        ),
    )
    monkeypatch.setitem(
        person_connectors.PERSON_CONNECTORS,
        "wikidata",
        lambda q: (
            {"found": True, "query": q, "entities": [{"id": "Q1", "label": q, "description": "Software engineer"}]},
            "https://www.wikidata.org/w/api.php",
            "completed",
        ),
    )
    monkeypatch.setitem(
        person_connectors.PERSON_CONNECTORS,
        "web_mentions",
        lambda q: (
            {
                "found": True,
                "query": q,
                "result_count": 2,
                "domains": ["kernel.org", "github.com"],
                "results": [{"title": q, "url": "https://kernel.org/x", "domain": "kernel.org", "snippet": "Mention"}],
            },
            "https://html.duckduckgo.com/html/",
            "completed",
        ),
    )
    monkeypatch.setitem(
        person_connectors.PERSON_CONNECTORS,
        "github",
        lambda q: (
            {
                "found": True,
                "query": q,
                "users": [{"login": "torvalds", "url": "https://github.com/torvalds"}],
                "repos": [{"name": "torvalds/linux", "stars": 1000, "updated": "2026-11-01T00:00:00Z", "homepage": "https://kernel.org"}],
            },
            "https://github.com/search",
            "completed",
        ),
    )
    monkeypatch.setitem(
        person_connectors.PERSON_CONNECTORS,
        "gleif",
        lambda q: (
            {
                "found": True,
                "query": q,
                "total_results": 1,
                "entities": [{"lei": "123456", "legal_name": "Acme Foundation", "jurisdiction": "US", "initial_registration": "2018-01-01T00:00:00Z"}],
            },
            "https://api.gleif.org/api/v1/lei-records",
            "completed",
        ),
    )
    for k in ("duckduckgo", "hackernews", "archive_org", "crossref", "pubmed"):
        monkeypatch.setitem(
            person_connectors.PERSON_CONNECTORS,
            k,
            lambda q, _k=k: ({"found": False, "query": q}, None, "no_data"),
        )
    monkeypatch.setitem(
        person_connectors.PERSON_CONNECTORS,
        "social_media",
        lambda q: (
            {
                "found": True,
                "query": q,
                "match_count": 1,
                "matches": [
                    {
                        "platform": "Bluesky",
                        "category": "social",
                        "title": f"{q} (@test.bsky.social)",
                        "url": "https://bsky.app/profile/test.bsky.social",
                        "detail": "Public bio",
                    }
                ],
                "platforms": [
                    {"platform": "LinkedIn", "category": "professional", "search_url": f"https://www.linkedin.com/search/results/all/?keywords={q}"},
                    {"platform": "X (Twitter)", "category": "social", "search_url": f"https://x.com/search?q={q}"},
                ],
            },
            "https://www.linkedin.com/search/results/all/?keywords=" + q,
            "completed",
        ),
    )

    for k, fn in person_connectors.PERSON_CONNECTORS.items():
        if k in person_connectors.PRODUCT_CONNECTORS:
            monkeypatch.setitem(person_connectors.PRODUCT_CONNECTORS, k, fn)
    monkeypatch.setitem(
        person_connectors.PRODUCT_CONNECTORS,
        "pypi",
        lambda q: (
            {"found": True, "query": q, "name": q.lower(), "version": "1.0.0", "summary": "A test package", "home_page": "https://fastapi.tiangolo.com"},
            "https://pypi.org/pypi/test/json",
            "completed",
        ),
    )
    monkeypatch.setitem(
        person_connectors.PRODUCT_CONNECTORS,
        "npm",
        lambda q: (
            {"found": True, "query": q, "total": 1, "packages": [{"name": q.lower(), "version": "2.0.0", "homepage": "https://example.org"}]},
            "https://registry.npmjs.org/-/v1/search",
            "completed",
        ),
    )


def test_create_and_run_person_investigation(client, monkeypatch):
    _stub_public_connectors(monkeypatch)
    r = client.post(
        "/api/investigations",
        json={"title": "Person check", "target": "Linus Torvalds", "purpose": "Public research", "authorised": True, "target_type": "person"},
    )
    assert r.status_code == 200, r.text
    inv_id = r.json()["id"]
    assert r.json()["target_type"] == "person"

    run = client.post(f"/api/investigations/{inv_id}/run")
    assert run.status_code == 200, run.text
    assert run.json()["status"] == "completed"

    findings = client.get(f"/api/investigations/{inv_id}/findings").json()["findings"]
    sources = {f["source"] for f in findings}
    assert {"wikipedia", "wikidata", "web_mentions", "social_media", "github", "gleif"} <= sources
    sm_finding = next(f for f in findings if f["source"] == "social_media")
    assert any(lk["url"].startswith("https://bsky.app/") for lk in sm_finding["links"])
    assert any(lk["url"].startswith("https://www.linkedin.com/") for lk in sm_finding["links"])

    html_rep = client.get(f"/api/investigations/{inv_id}/report.html").text
    assert 'target="_blank"' in html_rep and "https://bsky.app/profile/test.bsky.social" in html_rep

    graph = client.get(f"/api/investigations/{inv_id}/graph").json()
    assert graph["root_key"] == "person:Linus Torvalds"
    assert len(graph["edges"]) >= 5

    tl = client.get(f"/api/investigations/{inv_id}/timeline").json()
    assert any(t["category"] == "repository" for t in tl)
    assert any(t["category"] == "registration" for t in tl)

    ents = client.post(f"/api/investigations/{inv_id}/entities/extract").json()["entities"]
    assert any(e["kind"] == "domain" and e["value"] == "kernel.org" for e in ents)
    assert any(e["kind"] == "organisation" and e["value"] == "Acme Foundation" for e in ents)
    assert all(e["kind"] in ("domain", "organisation") for e in ents)

    rep = client.get(f"/api/investigations/{inv_id}/report").json()
    assert rep["integrity"]["ok"] is True
    assert rep["findings"]


def test_create_and_run_product_investigation(client, monkeypatch):
    _stub_public_connectors(monkeypatch)
    r = client.post(
        "/api/investigations",
        json={"title": "Product check", "target": "FastAPI", "purpose": "Open-source supply chain review", "authorised": True, "target_type": "product"},
    )
    assert r.status_code == 200, r.text
    inv_id = r.json()["id"]

    run = client.post(f"/api/investigations/{inv_id}/run")
    assert run.status_code == 200
    assert run.json()["status"] == "completed"

    findings = client.get(f"/api/investigations/{inv_id}/findings").json()["findings"]
    assert any(f["source"] == "pypi" and "1.0.0" in f["title"] for f in findings)
    assert any(f["source"] == "npm" for f in findings)

    # Plan should propose out-of-scope RDAP checks for discovered web mention domains, never invalid domain tasks on "FastAPI"
    plan = client.post(f"/api/investigations/{inv_id}/plan").json()
    assert all(t["connector"] != "dns" or t["subject"] != "FastAPI" for t in plan["tasks"])
    assert any(t["connector"] == "rdap" and t["subject"] == "kernel.org" and not t["in_scope"] for t in plan["tasks"])


def test_connectors_endpoint_supports_target_type(client):
    assert any(c["id"] == "dns" for c in client.get("/api/connectors").json())
    assert any(c["id"] == "pubmed" for c in client.get("/api/connectors?target_type=person").json())
    assert any(c["id"] == "pypi" for c in client.get("/api/connectors?target_type=product").json())


def test_ddg_parser_handles_clean_titles_and_urls():
    html = '<div class="result"><a class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.org%2Fbio">Jane   <b>Doe</b></a><a class="result__snippet">Public profile</a></div>'
    p = person_connectors._DDGParser()
    p.feed(html)
    assert len(p.results) == 1
    assert p.results[0]["title"] == "Jane Doe"
    assert p.results[0]["snippet"] == "Public profile"


def test_index_has_quick_investigation_input(client):
    html = client.get("/").text
    assert 'id="quickTarget"' in html
    assert 'id="quickType"' in html
    assert 'id="quickStartBtn"' in html
    assert 'name="targetType"' in html
    assert 'id="chatFab"' in html
    assert 'id="chatPanel"' in html
    assert 'id="chatInput"' in html


def test_chatbot_local_assistant_help_and_investigation_summary(client, monkeypatch):
    # Without any investigation selected -> general help
    r_help = client.post("/api/chat", json={"message": "How do I use this workbench?"})
    assert r_help.status_code == 200
    d_help = r_help.json()
    assert d_help["used_llm"] is False
    assert "Quick Investigate" in d_help["reply"]

    # With a completed person investigation -> summarizes findings and social links
    _stub_public_connectors(monkeypatch)
    inv_id = client.post(
        "/api/investigations",
        json={"title": "Person Chat", "target": "Linus Torvalds", "purpose": "Verify chat context", "authorised": True, "target_type": "person"},
    ).json()["id"]
    client.post(f"/api/investigations/{inv_id}/run")

    r_sum = client.post("/api/chat", json={"message": "Summarize findings", "investigation_id": inv_id})
    assert r_sum.status_code == 200
    assert "Linus Torvalds" in r_sum.json()["reply"]
    assert "evidence #" in r_sum.json()["reply"]

    r_soc = client.post("/api/chat", json={"message": "What social media links were found?", "investigation_id": inv_id})
    assert r_soc.status_code == 200
    assert "Bluesky" in r_soc.json()["reply"]
    assert "https://bsky.app/" in r_soc.json()["reply"]
