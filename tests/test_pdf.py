import io
import json

import pytest

from app import ai, db, pdf
from tests.test_app import make
from tests.test_entities import rich  # noqa: F401  (stubs that return third-party names)
from tests.test_intel_engine import client  # noqa: F401

pypdf = pytest.importorskip("pypdf")
pytest.importorskip("reportlab")


def text_of(resp):
    assert resp.status_code == 200, resp.text
    reader = pypdf.PdfReader(io.BytesIO(resp.content))
    return "\n".join(page.extract_text() for page in reader.pages), len(reader.pages)


def prepared(c):
    inv = make(c)
    c.post(f"/api/investigations/{inv}/run")
    return inv


def test_pdf_is_a_real_download_with_the_expected_sections(rich):
    inv = prepared(rich)
    r = rich.get(f"/api/investigations/{inv}/report.pdf")
    assert r.headers["content-type"] == "application/pdf"
    assert r.headers["content-disposition"] == f'attachment; filename="ai-osint-report-{inv}.pdf"'
    assert r.content.startswith(b"%PDF-")
    text, pages = text_of(r)
    for needle in ("Key observations", "Evidence index", "Limitations", "example.com", "verified (", "Page 1"):
        assert needle in text


def test_only_confirmed_entities_are_listed(rich):
    inv = prepared(rich)
    ents = rich.post(f"/api/investigations/{inv}/entities/extract").json()["entities"]
    keep = next(e for e in ents if e["value"] == "mailer.sendgrid.net")
    rich.post(f"/api/investigations/{inv}/entities/{keep['id']}/confirm")
    text, _ = text_of(rich.get(f"/api/investigations/{inv}/report.pdf"))
    section = text.split("Related organisations", 1)[1].split("Timeline", 1)[0]
    assert "mailer.sendgrid.net" in section
    for e in ents:
        if e["id"] != keep["id"]:
            assert e["value"] not in section
    assert "awaiting review" in section


def test_hostile_text_is_shown_literally_and_cannot_break_the_file(rich):
    nasty = '<b>bold</b> & <font color="red">x</font> <para> </i> "quotes"'
    r = rich.post("/api/investigations", json={"title": nasty, "target": "example.com", "purpose": "unit testing", "authorised": True})
    assert r.status_code == 200, r.text
    inv = r.json()["id"]
    rich.post(f"/api/investigations/{inv}/run")
    text, _ = text_of(rich.get(f"/api/investigations/{inv}/report.pdf"))
    assert "<b>bold</b>" in text and "& " in text and "<font" in text


def test_non_latin_text_is_replaced_not_a_crash(rich):
    inv = prepared(rich)
    rich.post(f"/api/investigations/{inv}/analyse", json={"confirm_send": True})        # no model configured: 503 is fine
    assert "?" == pdf._t("中")                                                        # CJK becomes ?
    assert pdf._t("’ — …") == "' - ..."
    assert pdf._t("a\x00b\x07c") == "a b c"
    assert len(pdf._t("x" * 2000, 50)) <= 50


def test_markup_characters_are_escaped(client):
    assert pdf._t("<b>&</b>") == "&lt;b&gt;&amp;&lt;/b&gt;"


def test_ai_analysis_is_labelled_unverified_and_stale_is_flagged(rich, monkeypatch):
    inv = prepared(rich)
    ids = [e["id"] for e in rich.get(f"/api/investigations/{inv}/evidence").json()]
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test")
    monkeypatch.setattr(ai, "call_model", lambda s, u: json.dumps(
        {"summary": "Short summary.", "claims": [{"text": "Resolves.", "evidence_ids": ids[:1], "confidence": "high"}], "gaps": [], "next_steps": []}))
    assert rich.post(f"/api/investigations/{inv}/analyse", json={"confirm_send": True}).status_code == 200
    text, _ = text_of(rich.get(f"/api/investigations/{inv}/report.pdf"))
    assert "AI-assisted analysis (unverified)" in text and "has not been checked by a person" in text
    assert "stale" not in text
    rich.post(f"/api/investigations/{inv}/run")                                           # new evidence -> analysis is stale
    text, _ = text_of(rich.get(f"/api/investigations/{inv}/report.pdf"))
    assert "stale" in text


def test_empty_investigation_and_large_report_both_render(rich):
    inv = make(rich)
    text, _ = text_of(rich.get(f"/api/investigations/{inv}/report.pdf"))
    assert "run the passive collection first" in text
    big = prepared(rich)
    with db.conn(write=True) as con:                                                      # many evidence rows -> multi-page table
        for i in range(400):
            body = db.serialize({"n": i})
            con.execute("INSERT INTO evidence (investigation_id, connector, subject, observed_at, source_url, status, data_json, sha256) "
                        "VALUES (?,?,?,?,?,?,?,?)", (big, "dns", f"s{i}.example.com", "2026-01-01T00:00:00+00:00", None, "completed", body, db.sha256_text(body)))
    text, pages = text_of(rich.get(f"/api/investigations/{big}/report.pdf"))
    assert pages >= 5 and "Evidence index" in text


def test_missing_library_gives_a_clear_501_and_other_reports_still_work(rich, monkeypatch):
    inv = prepared(rich)
    monkeypatch.setattr(pdf, "AVAILABLE", False)
    r = rich.get(f"/api/investigations/{inv}/report.pdf")
    assert r.status_code == 501 and "pip install reportlab" in r.json()["detail"]
    assert rich.get(f"/api/investigations/{inv}/report.md").status_code == 200


def test_unknown_investigation_is_404(rich):
    assert rich.get("/api/investigations/9999/report.pdf").status_code == 404


def _titled(c, title):
    r = c.post("/api/investigations", json={"title": title, "target": "example.com", "purpose": "authorised review", "authorised": True})
    assert r.status_code in (200, 201), r.text
    return r.json()["id"]


def test_unicode_font_is_embedded_when_available(client):
    if pdf._find_font() is None:
        pytest.skip("DejaVu Sans not installed")
    inv = _titled(client, "Café Ωmega Привет 中")
    r = client.get(f"/api/investigations/{inv}/report.pdf")
    text, _ = text_of(r)
    assert "Café Ωmega Привет ?" in text.replace("\n", " ")                 # font covers Greek/Cyrillic, not CJK
    assert b"DejaVuSans" in r.content or b"AIOSINT" in r.content
    assert pdf._cmap is None                                                # state does not leak between reports


def test_falls_back_to_latin1_without_the_font(client, monkeypatch):
    monkeypatch.setattr(pdf, "_FONT_DIRS", ())
    monkeypatch.delenv("AI_OSINT_PDF_FONT_DIR", raising=False)
    inv = _titled(client, "Café Ωmega")
    text, _ = text_of(client.get(f"/api/investigations/{inv}/report.pdf"))
    assert "Café ?mega" in text.replace("\n", " ")


def test_broken_font_file_falls_back(client, monkeypatch, tmp_path):
    (tmp_path / "DejaVuSans.ttf").write_bytes(b"not a font")
    (tmp_path / "DejaVuSans-Bold.ttf").write_bytes(b"not a font")
    monkeypatch.setattr(pdf, "_FONT_DIRS", ())
    monkeypatch.setenv("AI_OSINT_PDF_FONT_DIR", str(tmp_path))
    inv = _titled(client, "Café Ωmega")
    text, _ = text_of(client.get(f"/api/investigations/{inv}/report.pdf"))
    assert "Café ?mega" in text.replace("\n", " ")
