"""Native PDF report (optional: needs `pip install reportlab`).

Same content and caps as the Markdown report, built from the same report dict. Everything that came from outside
(titles, DNS text, model output) is escaped before it reaches reportlab's mini-markup, so a record containing
`<b>` or `&` cannot change the layout or break the file.

Fonts: if DejaVu Sans (regular + bold) is installed, or AI_OSINT_PDF_FONT_DIR points at a folder holding
DejaVuSans.ttf and DejaVuSans-Bold.ttf, it is embedded and covers Latin, Greek, Cyrillic and more; characters the font
lacks become "?". Otherwise the built-in fonts are used, which cover Latin-1 only (everything else becomes "?").
The JSON, Markdown and HTML reports always keep every character; domain names are already ASCII (punycode).
"""
from __future__ import annotations

import io
import os
from pathlib import Path
from xml.sax.saxutils import escape

try:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
    AVAILABLE = True
except ImportError:      # optional dependency
    AVAILABLE = False

_MAP = {"‘": "'", "’": "'", "“": '"', "”": '"', "–": "-", "—": "-", "…": "...", " ": " ", "→": "->"}


class PDFUnavailable(RuntimeError):
    pass


_FONT_DIRS = ("/usr/share/fonts/truetype/dejavu", "/usr/share/fonts/dejavu", "/usr/share/fonts/TTF",
              "/Library/Fonts", "/System/Library/Fonts/Supplemental", "C:/Windows/Fonts")
_cmap: set | None = None          # code points the embedded font can draw; None = built-in Latin-1 fonts


def _find_font() -> tuple[Path, Path] | None:
    dirs = ([os.environ["AI_OSINT_PDF_FONT_DIR"]] if os.environ.get("AI_OSINT_PDF_FONT_DIR") else []) + list(_FONT_DIRS)
    for d in dirs:
        reg, bold = Path(d) / "DejaVuSans.ttf", Path(d) / "DejaVuSans-Bold.ttf"
        if reg.is_file() and bold.is_file():
            return reg, bold
    return None


def _setup_font() -> tuple[str, str]:
    """Register the Unicode font if one is found. Returns (regular, bold) font names; sets _cmap."""
    global _cmap
    found = _find_font()
    if found:
        try:
            tag = "AIOSINT" + format(abs(hash(found)) % 10**8, "08d")          # one registration per font file
            if tag not in pdfmetrics.getRegisteredFontNames():
                pdfmetrics.registerFont(TTFont(tag, str(found[0])))
                pdfmetrics.registerFont(TTFont(tag + "B", str(found[1])))
                pdfmetrics.registerFontFamily(tag, normal=tag, bold=tag + "B", italic=tag, boldItalic=tag + "B")
            _cmap = set(pdfmetrics.getFont(tag).face.charToGlyph)
            return tag, tag + "B"
        except Exception:  # noqa: BLE001 - a broken font file must not break the report
            pass
    _cmap = None
    return "Helvetica", "Helvetica-Bold"


def _t(value, limit: int = 600) -> str:
    """Plain text -> safe reportlab markup text (Latin-1 only, escaped, bounded, no control characters)."""
    s = "" if value is None else str(value)
    for k, v in _MAP.items():
        s = s.replace(k, v)
    s = "".join(ch if ch in "\n\t" or ch >= " " else " " for ch in s).replace("\n", " ")
    if _cmap is None:
        s = s.encode("latin-1", "replace").decode("latin-1")
    else:
        s = "".join(ch if ord(ch) in _cmap else "?" for ch in s)
    if len(s) > limit:
        s = s[: limit - 3] + "..."
    return escape(s)


def _reset_font() -> None:
    global _cmap
    _cmap = None


def render_pdf(report: dict) -> bytes:
    if not AVAILABLE:
        raise PDFUnavailable("PDF export needs the optional 'reportlab' package. Install it with: pip install reportlab")
    inv, ev = report["investigation"], report["evidence"]
    reg, bold = _setup_font()
    ss = getSampleStyleSheet()
    base = ParagraphStyle("b", parent=ss["BodyText"], fontName=reg, fontSize=9.5, leading=13)
    small = ParagraphStyle("s", parent=base, fontSize=8, leading=10.5, textColor=colors.HexColor("#444444"))
    cell = ParagraphStyle("c", parent=base, fontSize=8, leading=10)
    h1 = ParagraphStyle("h1", parent=ss["Title"], fontName=bold, fontSize=20, leading=24, alignment=0, spaceAfter=6)
    h2 = ParagraphStyle("h2", parent=ss["Heading2"], fontName=bold, fontSize=13, spaceBefore=14, spaceAfter=6, textColor=colors.HexColor("#0B3D5C"))
    S: list = []

    def p(text, style=base):
        S.append(Paragraph(text, style))

    def bullet(text):
        S.append(Paragraph(text, base, bulletText="•"))

    def table(head, rows, widths):
        data = [[Paragraph(f"<b>{_t(h)}</b>", cell) for h in head]] + [[Paragraph(_t(c, 300), cell) for c in r] for r in rows]
        t = Table(data, colWidths=[w * mm for w in widths], repeatRows=1)
        t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E6EEF4")), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                               ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#B8C3D0")),
                               ("LEFTPADDING", (0, 0), (-1, -1), 4), ("RIGHTPADDING", (0, 0), (-1, -1), 4)]))
        S.append(t)

    p(_t(inv["title"], 200), h1)
    ok = report["integrity"]["ok"]
    for k, v in (("Target", inv["target"]), ("Objective", inv["purpose"]), ("Created", inv["created_at"]),
                 ("Report generated", report["generated_at"]),
                 ("Evidence integrity", f"{'verified' if ok else 'PROBLEMS FOUND'} ({report['integrity']['checked']} records checked)")):
        p(f"<b>{k}:</b> {_t(v)}")

    p("Key observations", h2)
    if report["findings"]:
        table(["Level", "Observation", "Detail", "Evidence"],
              [[f["level"], f["title"], f["detail"], f"#{f['evidence_id']}"] for f in report["findings"]], [18, 45, 90, 20])
    else:
        p("No observations: run the passive collection first.")

    subs = next((e["data"].get("subdomains") for e in sorted(ev, key=lambda e: -e["id"])
                 if e["connector"] == "certificate_transparency" and e["data"].get("subdomains")), [])
    if subs:
        p(f"Subdomain names seen in certificates ({len(subs)})", h2)
        p(_t(", ".join(subs[:300]), 6000), small)
        if len(subs) > 300:
            p(f"... and {len(subs) - 300} more (see JSON export)", small)

    ai_a = report.get("ai_analysis")
    if ai_a:
        a = ai_a["analysis"]
        p("AI-assisted analysis (unverified)", h2)
        p(f"Generated {_t(ai_a['created_at'])} by {_t(ai_a['model'])} from the stored evidence"
          + (" - <b>stale: evidence has changed since</b>" if ai_a.get("stale") else "")
          + ". Machine-written; every claim cites evidence ids but has not been checked by a person.", small)
        p(_t(a["summary"], 2000))
        for c in a["claims"]:
            bullet(f"({_t(c['confidence'])}) {_t(c['text'])} - evidence {', '.join('#' + str(i) for i in c['evidence_ids'])}")
        if a["gaps"]:
            p("<b>Gaps</b>")
            for g in a["gaps"]:
                bullet(_t(g))
        if a["next_steps"]:
            p("<b>Suggested passive next steps</b>")
            for s in a["next_steps"]:
                bullet(_t(s))
        if a.get("dropped_claims"):
            p(f"{int(a['dropped_claims'])} model claim(s) were discarded for citing no valid evidence.", small)

    if report.get("contradictions"):
        p("Contradictions between sources", h2)
        for c in report["contradictions"]:
            p(f"<b>{_t(c['title'])}</b>")
            for v in c["versions"]:
                bullet(f"{_t(v['claim'])} (evidence #{v['evidence_id']}, {_t(v['source'])})")
            if c.get("note"):
                p(_t(c["note"]), small)

    g = report.get("graph")
    if g and g["edges"]:
        p("Relationships", h2)
        p("Status key: verified = direct observation; corroborated = two connectors agree; unverified = single indirect source; "
          "contradicted = sources disagree; hypothesis = needs investigation.", small)
        nv = {n["key"]: n["value"] for n in g["nodes"]}
        rows = [[e["status"], f"{nv[e['source']]} {e['type'].replace('_', ' ')} {nv[e['target']]}", e["basis"],
                 ", ".join("#" + str(i) for i in e["evidence_ids"][:6])] for e in g["edges"][:150]]
        if len(g["edges"]) > 150:
            rows.append(["...", f"{len(g['edges']) - 150} more (see JSON export)", "", ""])
        table(["Status", "Relationship", "Basis", "Evidence"], rows, [24, 66, 62, 21])

    if report.get("entities") or report.get("entities_pending"):
        p("Related organisations and third-party domains (confirmed by a person)", h2)
        for x in report.get("entities", []):
            bullet(f"{_t(x['kind'])}: <b>{_t(x['value'], 200)}</b> - " + "; ".join(
                f"{_t(s['basis'])} (evidence #{s['evidence_id']})" for s in x["sources"][:3]))
        if not report.get("entities"):
            p("None confirmed.")
        if report.get("entities_pending"):
            p(f"{int(report['entities_pending'])} candidate(s) are still awaiting review and are not listed.", small)

    tl = [t for t in report.get("timeline", []) if t["category"] != "collection"][:25]
    if tl:
        p("Timeline (most recent 25 non-collection events)", h2)
        for t in tl:
            bullet(f"{_t(t['date'][:10])} - {_t(t['title'])} - {_t(t['entity'], 200)} - evidence #{t['evidence_id']}")

    p("Evidence index", h2)
    table(["#", "Connector", "Status", "Observed (UTC)", "SHA-256"],
          [[e["id"], e["connector"], e["status"], e["observed_at"], e["sha256"][:16] + "..."] for e in ev], [12, 38, 24, 56, 43])

    if report.get("tasks"):
        p("Investigation plan and tasks", h2)
        table(["Task", "Subject", "Depth", "Scope", "Status"],
              [[t["connector"], t["subject"], t["depth"], "in" if t["in_scope"] else "OUT", t["status"]] for t in report["tasks"][:100]],
              [38, 70, 14, 16, 35])

    p("Collection runs", h2)
    for r in report["runs"] or []:
        bullet(f"{_t(r['finished_at'])} - {_t(r['connector'])} - {_t(r['status'])}" + (f" - {_t(r['message'])}" if r.get("message") else ""))
    if not report["runs"]:
        p("None")

    p("Limitations", h2)
    for x in report["limitations"]:
        bullet(_t(x, 1000))

    title = _t(inv["title"], 80)

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont(reg, 7.5)
        canvas.setFillColor(colors.HexColor("#555555"))
        canvas.drawString(18 * mm, 10 * mm, f"AI-OSINT - {title.replace('&amp;', '&').replace('&lt;', '<').replace('&gt;', '>')}")
        canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc.page}")
        canvas.restoreState()

    buf = io.BytesIO()
    meta_title = inv["title"].encode("latin-1", "replace").decode("latin-1")       # PDF metadata stays Latin-1
    try:
        SimpleDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm, bottomMargin=18 * mm,
                          title=meta_title, author="AI-OSINT").build(S, onFirstPage=footer, onLaterPages=footer)
    finally:
        _reset_font()
    return buf.getvalue()
