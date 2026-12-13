from __future__ import annotations

import json
import os
import sqlite3
import tempfile
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager, contextmanager
from pathlib import Path
from typing import Annotated
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, StringConstraints
from starlette.background import BackgroundTask
from starlette.concurrency import run_in_threadpool
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import ai, connectors, db, engine, entities, intel, pdf, person_connectors, report, restore, vault

VERSION = "0.2.0"
STATIC = Path(__file__).resolve().parent / "static"
ALLOWED_HOSTS = [h.strip() for h in os.environ.get("AI_OSINT_ALLOWED_HOSTS", "127.0.0.1,localhost,testserver").split(",") if h.strip()]


@asynccontextmanager
async def lifespan(_: FastAPI):
    if not db.is_locked():
        db.init_db()
    yield


app = FastAPI(title="AI-OSINT Local Workbench", version=VERSION, lifespan=lifespan)
# Blocks DNS-rebinding: a hostile web page cannot reach this unauthenticated local API via its own hostname.
app.add_middleware(TrustedHostMiddleware, allowed_hosts=ALLOWED_HOSTS)
app.mount("/static", StaticFiles(directory=str(STATIC)), name="static")


LOCKED_OK = {"/api/vault/status", "/api/vault/unlock", "/api/health"}


@app.exception_handler(db.DatabaseLocked)
async def _locked(_: Request, exc: db.DatabaseLocked):
    return JSONResponse({"detail": str(exc), "locked": True}, status_code=423)


@app.middleware("http")
async def guard(request: Request, call_next):
    # Cross-site writes: browsers attach Origin to cross-origin POST/DELETE; reject if it is not us.
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        origin = request.headers.get("origin")
        if origin and urlparse(origin).netloc != request.headers.get("host"):
            return JSONResponse({"detail": "Cross-origin request refused."}, status_code=403)
    path = request.url.path
    if path.startswith("/api") and path not in LOCKED_OK and db.is_locked():
        return JSONResponse({"detail": "The workbench is locked. Unlock it with your passphrase.", "locked": True},
                            status_code=423)
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    if request.url.path.startswith("/api"):
        response.headers["Cache-Control"] = "no-store"
    if not request.url.path.startswith(("/docs", "/redoc", "/openapi.json")):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
    return response


Title = Annotated[str, StringConstraints(strip_whitespace=True, min_length=2, max_length=120)]
Target = Annotated[str, StringConstraints(strip_whitespace=True, min_length=2, max_length=2048)]
Purpose = Annotated[str, StringConstraints(strip_whitespace=True, min_length=5, max_length=500)]


class InvestigationIn(BaseModel):
    title: Title
    target: Target
    purpose: Purpose
    authorised: bool
    target_type: str = "domain"   # domain | person | product


def clean_domain(value: str) -> str:
    try:
        return connectors.normalise_domain(value)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from None


def _investigation(con, inv_id: int):
    row = con.execute("SELECT * FROM investigations WHERE id=?", (inv_id,)).fetchone()
    if not row:
        raise HTTPException(404, "Investigation not found")
    return row


def _evidence(con, inv_id: int, newest_first: bool = True) -> list[dict]:
    rows = con.execute(f"SELECT * FROM evidence WHERE investigation_id=? ORDER BY id {'DESC' if newest_first else ''}",
                       (inv_id,)).fetchall()
    out = []
    for r in rows:
        item = dict(r)
        item["data"] = json.loads(item.pop("data_json"))
        out.append(item)
    return out


# ----------------------------------------------------------------------------- pages / meta
@app.get("/")
def home():
    return FileResponse(STATIC / "index.html")


@app.get("/api/health")
def health():
    return {"ok": True, "app": "AI-OSINT Local Workbench", "version": VERSION, "time": db.now()}


@app.get("/api/connectors")
def list_connectors(target_type: str = "domain"):
    if target_type == "person":
        return person_connectors.PERSON_CONNECTOR_INFO
    if target_type == "product":
        return person_connectors.PRODUCT_CONNECTOR_INFO
    return connectors.CONNECTOR_INFO


# ----------------------------------------------------------------------------- investigations
VALID_TARGET_TYPES = {"domain", "person", "product"}


def clean_target(value: str, target_type: str) -> str:
    """Validate / normalise a target value depending on its type."""
    if target_type == "domain":
        return clean_domain(value)
    # Person and product targets are free-text strings: strip, length-check only.
    value = value.strip()
    if len(value) < 2:
        raise HTTPException(400, "Enter at least 2 characters for the investigation target.")
    if len(value) > 300:
        raise HTTPException(400, "Target name is too long (max 300 characters).")
    return value


@app.post("/api/investigations")
def create_investigation(body: InvestigationIn):
    if not body.authorised:
        raise HTTPException(403, "You must confirm that you own the asset or have authority to research it.")
    ttype = body.target_type if body.target_type in VALID_TARGET_TYPES else "domain"
    target = clean_target(body.target, ttype)
    scope_desc = {
        "domain": f"scope={target} and *.{target}",
        "person": f"person={target}; public data only",
        "product": f"product={target}; public data only",
    }[ttype]
    with db.conn(write=True) as con:
        cur = con.execute(
            "INSERT INTO investigations (title, target, target_type, purpose, authorised, created_at) "
            "VALUES (?, ?, ?, ?, 1, ?)", (body.title, target, ttype, body.purpose, db.now()))
        inv_id = int(cur.lastrowid)
    db.audit(inv_id, "investigation_created", f"target={target}; {scope_desc}; authorisation attested")
    return {"id": inv_id, "title": body.title, "target": target, "target_type": ttype, "status": "created"}


@app.get("/api/investigations")
def list_investigations():
    with db.conn() as con:
        rows = con.execute("""
            SELECT i.*,
              (SELECT COUNT(*) FROM evidence e WHERE e.investigation_id=i.id AND e.status!='failed') AS evidence_count
            FROM investigations i ORDER BY i.id DESC""").fetchall()
    return [dict(r) for r in rows]


@app.get("/api/investigations/{inv_id}")
def get_investigation(inv_id: int):
    with db.conn() as con:
        row = _investigation(con, inv_id)
        runs = con.execute("SELECT * FROM connector_runs WHERE investigation_id=? ORDER BY id DESC", (inv_id,)).fetchall()
        count = con.execute("SELECT COUNT(*) n FROM evidence WHERE investigation_id=? AND status!='failed'",
                            (inv_id,)).fetchone()["n"]
    return {**dict(row), "runs": [dict(r) for r in runs], "evidence_count": count}


_running: set[int] = set()
_running_lock = threading.Lock()


def _timed(fn, domain: str):
    started = db.now()
    try:
        payload, url, status = fn(domain)
        return {"started": started, "finished": db.now(), "ok": True, "payload": payload, "url": url, "status": status}
    except Exception as exc:  # noqa: BLE001 - surfaced to the user as a failed run
        return {"started": started, "finished": db.now(), "ok": False,
                "message": f"{type(exc).__name__}: {str(exc)[:350]}"}


def _timed_generic(fn, query: str):
    """Like _timed but for person/product connectors that accept a free-text query."""
    started = db.now()
    try:
        payload, url, status = fn(query)
        return {"started": started, "finished": db.now(), "ok": True, "payload": payload, "url": url, "status": status}
    except Exception as exc:  # noqa: BLE001
        return {"started": started, "finished": db.now(), "ok": False,
                "message": f"{type(exc).__name__}: {str(exc)[:350]}"}


@app.post("/api/investigations/{inv_id}/run")
def run_investigation(inv_id: int):
    with db.conn() as con:
        row = _investigation(con, inv_id)
    if not row["authorised"]:
        raise HTTPException(403, "Investigation is not authorised.")
    with _running_lock:
        if inv_id in _running:
            raise HTTPException(409, "A collection run is already in progress for this investigation.")
        _running.add(inv_id)
    run_id = uuid.uuid4().hex[:12]
    target_type = row["target_type"]
    try:
        with db.conn(write=True) as con:
            con.execute("UPDATE investigations SET status='running' WHERE id=?", (inv_id,))

        # Select the right connectors for this target type
        if target_type == "person":
            baseline = person_connectors.PERSON_BASELINE
            conn_map = person_connectors.PERSON_CONNECTORS
        elif target_type == "product":
            baseline = person_connectors.PRODUCT_BASELINE
            conn_map = person_connectors.PRODUCT_CONNECTORS
        else:
            baseline = connectors.BASELINE
            conn_map = connectors.CONNECTORS

        # The connectors are independent network calls: run them concurrently (wall time = slowest, not sum).
        with ThreadPoolExecutor(max_workers=len(baseline)) as ex:
            futures = {n: ex.submit(_timed_generic, conn_map[n], row["target"]) for n in baseline}
        results = []
        for name, fut in futures.items():
            r = fut.result()
            if r["ok"]:
                db.save_evidence(inv_id, name, row["target"], r["payload"], r["status"], r["url"],
                                 run_id=run_id, observed_at=r["finished"])
            with db.conn(write=True) as con:
                con.execute(
                    "INSERT INTO connector_runs (investigation_id, connector, status, started_at, finished_at, message, run_id) "
                    "VALUES (?,?,?,?,?,?,?)",
                    (inv_id, name, r["status"] if r["ok"] else "failed", r["started"], r["finished"],
                     (r.get("message") or "")[:500], run_id))
            results.append({"connector": name, "status": r["status"] if r["ok"] else "failed", "message": r.get("message", "")})
        failed = sum(x["status"] == "failed" for x in results)
        final = "failed" if failed == len(results) else "partial" if failed else "completed"
        with db.conn(write=True) as con:
            con.execute("UPDATE investigations SET status=? WHERE id=?", (final, inv_id))
        db.audit(inv_id, "baseline_run", f"run {run_id}: {final}")
        return {"id": inv_id, "run_id": run_id, "status": final, "results": results}
    except BaseException:
        with db.conn(write=True) as con:
            con.execute("UPDATE investigations SET status='failed' WHERE id=?", (inv_id,))
        raise
    finally:
        with _running_lock:
            _running.discard(inv_id)


@app.get("/api/investigations/{inv_id}/evidence")
def get_evidence(inv_id: int):
    with db.conn() as con:
        _investigation(con, inv_id)
        return _evidence(con, inv_id)


@app.get("/api/investigations/{inv_id}/findings")
def get_findings(inv_id: int):
    with db.conn() as con:
        inv = _investigation(con, inv_id)
        ev = _evidence(con, inv_id)
    ct = next((e for e in ev if e["connector"] == "certificate_transparency" and e["status"] == "completed"), None)
    return {"findings": report.analyse(ev, target=inv["target"]), "subdomains": (ct or {}).get("data", {}).get("subdomains", [])}


@app.get("/api/investigations/{inv_id}/verify")
def verify(inv_id: int):
    with db.conn() as con:
        _investigation(con, inv_id)
    return db.verify_chain(inv_id)


# ----------------------------------------------------------------------------- intelligence views
def _inv_ev(inv_id: int):
    with db.conn() as con:
        inv = _investigation(con, inv_id)
        return dict(inv), _evidence(con, inv_id, newest_first=False)


@app.get("/api/investigations/{inv_id}/graph")
def get_graph(inv_id: int):
    inv, ev = _inv_ev(inv_id)
    with db.conn() as con:
        confirmed = [x for x in _entity_rows(con, inv_id) if x["status"] == "confirmed"]
    return intel.build_graph(inv["target"], ev, confirmed, target_type=inv.get("target_type", "domain"))


@app.get("/api/investigations/{inv_id}/timeline")
def get_timeline(inv_id: int):
    _, ev = _inv_ev(inv_id)
    return intel.build_timeline(ev)


@app.get("/api/investigations/{inv_id}/contradictions")
def get_contradictions(inv_id: int):
    inv, ev = _inv_ev(inv_id)
    return intel.find_contradictions(inv["target"], ev)


@app.get("/api/investigations/{inv_id}/audit")
def get_audit(inv_id: int):
    with db.conn() as con:
        _investigation(con, inv_id)
        return [dict(r) for r in con.execute("SELECT * FROM audit_log WHERE investigation_id=? ORDER BY id DESC", (inv_id,))]


# ----------------------------------------------------------------------------- planner / recursive engine
class ExecuteIn(BaseModel):
    max_depth: int | None = None
    max_tasks: int | None = None
    max_seconds: int | None = None
    auto_approve_in_scope: bool = False


@contextmanager
def _exclusive(inv_id: int):
    with _running_lock:
        if inv_id in _running:
            raise HTTPException(409, "A collection run is already in progress for this investigation.")
        _running.add(inv_id)
    try:
        yield
    finally:
        with _running_lock:
            _running.discard(inv_id)


@app.get("/api/investigations/{inv_id}/tasks")
def get_tasks(inv_id: int):
    inv, _ = _inv_ev(inv_id)
    ttype = inv.get("target_type", "domain")
    scope = (
        "target domain and its subdomains"
        if ttype == "domain"
        else f"public-data sources for {inv['target']} ({ttype})"
    )
    return {"scope": scope, "tasks": engine.list_tasks(inv_id),
            "defaults": engine.DEFAULTS, "caps": engine.HARD_CAPS}


@app.post("/api/investigations/{inv_id}/plan")
def make_plan(inv_id: int):
    inv, ev = _inv_ev(inv_id)
    return engine.plan(inv_id, inv, ev) | {"tasks": engine.list_tasks(inv_id)}


def _task_action(inv_id: int, task_id: int, status: str):
    _inv_ev(inv_id)
    try:
        return engine.set_status(inv_id, task_id, status)
    except LookupError as exc:
        raise HTTPException(404, str(exc)) from None
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from None


@app.post("/api/investigations/{inv_id}/tasks/{task_id}/approve")
def approve_task(inv_id: int, task_id: int):
    return _task_action(inv_id, task_id, "approved")


@app.post("/api/investigations/{inv_id}/tasks/{task_id}/reject")
def reject_task(inv_id: int, task_id: int):
    return _task_action(inv_id, task_id, "rejected")


@app.post("/api/investigations/{inv_id}/tasks/approve-in-scope")
def approve_all_in_scope(inv_id: int):
    _inv_ev(inv_id)
    return {"approved": engine.approve_in_scope(inv_id)}


@app.post("/api/investigations/{inv_id}/execute")
def execute_plan(inv_id: int, body: ExecuteIn):
    inv, _ = _inv_ev(inv_id)
    limits = engine.clamp_limits(body.model_dump())
    with _exclusive(inv_id):
        with db.conn(write=True) as con:
            con.execute("UPDATE investigations SET status='running' WHERE id=?", (inv_id,))
        try:
            result = engine.execute(inv_id, inv, limits, body.auto_approve_in_scope)
        finally:
            with db.conn(write=True) as con:
                con.execute("UPDATE investigations SET status='completed' WHERE id=?", (inv_id,))
    return result | {"tasks": engine.list_tasks(inv_id)}


# ----------------------------------------------------------------------------- optional AI analysis
class AnalyseIn(BaseModel):
    confirm_send: bool = False


class ChatIn(BaseModel):
    message: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=2000)]
    investigation_id: int | None = None
    history: list[dict] = []
    confirm_send: bool = False


def _head(ev: list[dict]) -> str:
    """Identifies the exact evidence state an analysis was based on."""
    return next((e["chain_sha256"] or e["sha256"] for e in ev if e["chain_sha256"] or e["sha256"]), "") if ev else ""


def _analyses(con, inv_id: int, current_head: str) -> list[dict]:
    rows = con.execute("SELECT * FROM analyses WHERE investigation_id=? ORDER BY id DESC", (inv_id,)).fetchall()
    out = []
    for r in rows:
        item = dict(r)
        item["analysis"] = json.loads(item.pop("output_json"))
        item["stale"] = item["evidence_head"] != current_head      # evidence changed since this was written
        out.append(item)
    return out


_ai_jobs: dict[int, ai.CancelToken] = {}
_ai_lock = threading.Lock()


@contextmanager
def _ai_job(inv_id: int):
    """One AI request per investigation at a time, and one that another request can cancel."""
    tok = ai.CancelToken()
    with _ai_lock:
        if inv_id in _ai_jobs:
            raise HTTPException(409, "An AI request is already running for this investigation.")
        _ai_jobs[inv_id] = tok
    try:
        with ai.cancellable(tok):
            yield tok
    finally:
        with _ai_lock:
            _ai_jobs.pop(inv_id, None)


@app.post("/api/investigations/{inv_id}/ai/cancel")
def ai_cancel(inv_id: int):
    with _ai_lock:
        tok = _ai_jobs.get(inv_id)
    if tok:
        tok.cancel()
        db.audit(inv_id, "ai_cancelled", "person cancelled a running AI request; nothing was stored")
    return {"cancelled": bool(tok)}


@app.get("/api/ai/status")
def ai_status():
    return ai.status()


@app.post("/api/chat")
def ai_chat(body: ChatIn):
    inv = None
    ev: list[dict] = []
    fx: list[dict] = []
    if body.investigation_id is not None:
        with db.conn() as con:
            row = con.execute("SELECT * FROM investigations WHERE id=?", (body.investigation_id,)).fetchone()
            if row:
                inv = dict(row)
                ev = _evidence(con, body.investigation_id)
                fx = report.analyse(ev, target=inv["target"])
    return ai.chat(body.message, body.history, inv=inv, evidence=ev, findings=fx, confirm_send=body.confirm_send)


@app.post("/api/investigations/{inv_id}/analyse")
def analyse_investigation(inv_id: int, body: AnalyseIn):
    cfg = ai.config()
    if not cfg["enabled"]:
        raise HTTPException(503, "AI analysis is not configured. " + cfg["reason"])
    if cfg["leaves_machine"] and not body.confirm_send:      # a purely local model needs no third-party consent
        raise HTTPException(400, "Confirm that the stored evidence may be sent to the AI provider.")
    with db.conn() as con:
        inv = _investigation(con, inv_id)
        ev = _evidence(con, inv_id)                      # newest first
    try:
        with _ai_job(inv_id) as tok:
            result, prompt = ai.analyse(dict(inv), ev)
            tok.check()                                  # cancelled just as the answer arrived: store nothing
    except ai.AICancelled:
        raise HTTPException(409, "Cancelled. Nothing was saved.") from None
    except ai.AIError as exc:
        raise HTTPException(409 if "No collected evidence" in str(exc) else 502, str(exc)) from None
    with db.conn(write=True) as con:
        cur = con.execute(
            "INSERT INTO analyses (investigation_id, created_at, model, evidence_head, prompt_sha256, output_json) VALUES (?,?,?,?,?,?)",
            (inv_id, db.now(), ai.label(), _head(ev), db.sha256_text(prompt), json.dumps(result, ensure_ascii=False)))
        new_id = int(cur.lastrowid)
    db.audit(inv_id, "ai_analysis", f"model={ai.label()}; "
             + ("user consented to sending evidence off this machine" if cfg["leaves_machine"] else "ran locally, evidence not sent anywhere")
             + f"; analysis #{new_id}")
    return {"id": new_id, **result}


@app.post("/api/investigations/{inv_id}/ai/suggest-tasks")
def ai_suggest_tasks(inv_id: int, body: AnalyseIn):
    cfg = ai.config()
    if not cfg["enabled"]:
        raise HTTPException(503, "AI is not configured. " + cfg["reason"])
    if cfg["leaves_machine"] and not body.confirm_send:
        raise HTTPException(400, "Confirm that the stored evidence may be sent to the AI provider.")
    with db.conn() as con:
        inv = dict(_investigation(con, inv_id))
        ev = _evidence(con, inv_id)
    known = {(t["connector"], t["subject"]) for t in engine.list_tasks(inv_id)} | {(e["connector"], e["subject"]) for e in ev}
    try:
        with _ai_job(inv_id) as tok:
            kept, dropped = ai.suggest(inv, ev, known)
            tok.check()
    except ai.AICancelled:
        raise HTTPException(409, "Cancelled. Nothing was saved.") from None
    except ai.AIError as exc:
        raise HTTPException(409 if "No collected evidence" in str(exc) else 502, str(exc)) from None
    added = engine.add_ai_tasks(inv_id, inv, kept)
    db.audit(inv_id, "ai_task_suggestions", f"model={ai.label()}; "
             + ("user consented to sending evidence off this machine" if cfg["leaves_machine"] else "ran locally")
             + f"; {added} proposed, {dropped} discarded")
    return {"added": added, "discarded": dropped, "tasks": engine.list_tasks(inv_id)}


def _entity_rows(con, inv_id: int) -> list[dict]:
    out = []
    for r in con.execute("SELECT * FROM entities WHERE investigation_id=? ORDER BY kind, value", (inv_id,)):
        d = dict(r)
        d["sources"] = json.loads(d.pop("sources_json"))
        out.append(d)
    return out


@app.get("/api/investigations/{inv_id}/entities")
def list_entities(inv_id: int):
    with db.conn() as con:
        _investigation(con, inv_id)
        return {"note": "Organisations and third-party domains only. Candidates count for nothing until a person confirms them.",
                "entities": _entity_rows(con, inv_id)}


@app.post("/api/investigations/{inv_id}/entities/extract")
def extract_entities(inv_id: int):
    """Read the stored evidence and add NEW candidates as 'proposed'. Rejected ones are never re-proposed."""
    with db.conn() as con:
        inv = _investigation(con, inv_id)
        ev = _evidence(con, inv_id)
    cands = entities.extract(inv["target"], ev)
    added = 0
    with db.conn(write=True) as con:
        ts = db.now()
        for c in cands:
            added += con.execute(
                "INSERT OR IGNORE INTO entities (investigation_id, kind, value, status, sources_json, created_at) VALUES (?,?,?,?,?,?)",
                (inv_id, c["kind"], c["value"], "proposed", json.dumps(c["sources"]), ts)).rowcount
        rows = _entity_rows(con, inv_id)
    db.audit(inv_id, "entities_extracted", f"{added} new candidate(s) proposed; {len(cands)} found in current evidence")
    return {"added": added, "entities": rows}


@app.post("/api/investigations/{inv_id}/entities/{entity_id}/{decision}")
def review_entity(inv_id: int, entity_id: int, decision: str):
    if decision not in ("confirm", "reject", "reset"):
        raise HTTPException(404, "Unknown action")
    status = {"confirm": "confirmed", "reject": "rejected", "reset": "proposed"}[decision]
    with db.conn(write=True) as con:
        row = con.execute("SELECT * FROM entities WHERE id=? AND investigation_id=?", (entity_id, inv_id)).fetchone()
        if not row:
            raise HTTPException(404, "Entity not found")
        con.execute("UPDATE entities SET status=?, reviewed_at=? WHERE id=?",
                    (status, None if status == "proposed" else db.now(), entity_id))
    db.audit(inv_id, f"entity_{status}", f"{row['kind']} {row['value']}")
    return {"id": entity_id, "status": status}


@app.get("/api/investigations/{inv_id}/analyses")
def list_analyses(inv_id: int):
    with db.conn() as con:
        _investigation(con, inv_id)
        head = _head(_evidence(con, inv_id))
        return _analyses(con, inv_id, head)


def build_report(inv_id: int) -> dict:
    with db.conn() as con:
        inv = _investigation(con, inv_id)
        ev = _evidence(con, inv_id, newest_first=False)
        runs = [dict(r) for r in con.execute(
            "SELECT * FROM connector_runs WHERE investigation_id=? ORDER BY id", (inv_id,))]
        analyses = _analyses(con, inv_id, _head(list(reversed(ev))))
        ents = _entity_rows(con, inv_id)
    good = [e for e in ev if e["status"] != "failed"]
    failed_runs = sum(r["status"] == "failed" for r in runs)
    return {
        "generated_at": db.now(),
        "investigation": dict(inv),
        "summary": f"{len(good)} evidence records from passive public-source connectors; "
                   f"{failed_runs} connector run(s) failed.",
        "findings": report.analyse(ev, target=inv["target"]),
        "contradictions": intel.find_contradictions(inv["target"], ev),
        "graph": intel.build_graph(inv["target"], ev, target_type=inv["target_type"]),
        "timeline": intel.build_timeline(ev, limit=200),
        "tasks": engine.list_tasks(inv_id),
        "integrity": db.verify_chain(inv_id),
        "ai_analysis": analyses[0] if analyses else None,
        "entities": [x for x in ents if x["status"] == "confirmed"],     # only what a person confirmed
        "entities_pending": sum(x["status"] == "proposed" for x in ents),
        "evidence": ev,
        "runs": runs,
        "limitations": report.LIMITATIONS,
    }


@app.get("/api/investigations/{inv_id}/report")
def get_report(inv_id: int):
    return build_report(inv_id)


@app.get("/api/investigations/{inv_id}/report.md")
def get_report_md(inv_id: int):
    return PlainTextResponse(report.render_markdown(build_report(inv_id)), media_type="text/markdown; charset=utf-8")


@app.get("/api/investigations/{inv_id}/report.pdf")
def get_report_pdf(inv_id: int):
    data = build_report(inv_id)
    try:
        body = pdf.render_pdf(data)
    except pdf.PDFUnavailable as exc:
        raise HTTPException(501, str(exc)) from None
    return Response(body, media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="ai-osint-report-{inv_id}.pdf"'})


@app.get("/api/investigations/{inv_id}/report.html")
def get_report_html(inv_id: int):
    return HTMLResponse(report.render_html(build_report(inv_id)))


def _snapshot(dest: str) -> None:
    src, dst = sqlite3.connect(db.db_path()), sqlite3.connect(dest)
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()


class EncBackupIn(BaseModel):
    passphrase: str = ""
    confirm: str = ""


@app.post("/api/backup/encrypted")
def backup_encrypted(body: EncBackupIn):
    """Same backup, encrypted with a passphrase you choose here (independent of the workbench lock)."""
    if not vault.AVAILABLE:
        raise HTTPException(422, "Encrypted backups need the optional 'cryptography' package. Install it with: pip install cryptography")
    if body.passphrase != body.confirm:
        raise HTTPException(422, "The two passphrases do not match.")
    if len(body.passphrase) < vault.MIN_PASSPHRASE:
        raise HTTPException(422, f"Use a passphrase of at least {vault.MIN_PASSPHRASE} characters.")
    plain = tempfile.NamedTemporaryFile(suffix=".sqlite3", delete=False)
    plain.close()
    out = plain.name + ".enc"
    try:
        _snapshot(plain.name)
        vault.encrypt_file(Path(plain.name), Path(out), body.passphrase)
    except BaseException:
        Path(out).unlink(missing_ok=True)
        raise
    finally:
        vault.shred(Path(plain.name))
    db.audit(None, "backup_downloaded", "full database copy downloaded (encrypted)")
    return FileResponse(out, media_type="application/octet-stream", background=BackgroundTask(os.unlink, out),
                        filename=f"ai_osint_backup_{db.now()[:10]}.sqlite3.vault")


@app.get("/api/backup")
def backup():
    """Consistent copy of the whole database (all investigations and evidence). Store it somewhere safe."""
    tmp = tempfile.NamedTemporaryFile(suffix=".sqlite3", delete=False)
    tmp.close()
    _snapshot(tmp.name)
    db.audit(None, "backup_downloaded", "full database copy downloaded")
    return FileResponse(tmp.name, media_type="application/octet-stream", background=BackgroundTask(os.unlink, tmp.name),
                        filename=f"ai_osint_backup_{db.now()[:10]}.sqlite3")


MAX_RESTORE_BYTES = int(os.environ.get("AI_OSINT_MAX_RESTORE_MB", "512")) * 1024 * 1024


@app.post("/api/restore")
async def restore_backup(request: Request, confirm: str = ""):
    """Replace the whole database with an uploaded backup (raw file as the request body).

    Without ?confirm=replace this only checks the file and reports what is in it (a dry run).
    With it, the current database is first copied to pre_restore_*.sqlite3, then replaced atomically."""
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > MAX_RESTORE_BYTES:
        raise HTTPException(413, f"Backup is larger than the {MAX_RESTORE_BYTES // 2**20} MB limit.")
    db.data_dir().mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix="upload_", suffix=".tmp", dir=db.data_dir())
    tmp = Path(name)
    try:
        size = 0
        with os.fdopen(fd, "wb") as fh:
            async for chunk in request.stream():
                size += len(chunk)
                if size > MAX_RESTORE_BYTES:
                    raise HTTPException(413, f"Backup is larger than the {MAX_RESTORE_BYTES // 2**20} MB limit.")
                fh.write(chunk)
        if size == 0:
            raise HTTPException(400, "No file was received.")
        with open(tmp, "rb") as fh:
            encrypted = fh.read(len(vault.MAGIC)) == vault.MAGIC
        if encrypted:
            pw = request.headers.get("x-backup-passphrase", "")
            if not pw:
                raise HTTPException(422, "This backup is encrypted. Enter its passphrase.")
            dec = tmp.with_name(tmp.name + ".dec")
            try:
                await run_in_threadpool(vault.decrypt_file, tmp, dec, pw)
            except vault.VaultError as exc:
                vault.shred(dec)
                db.audit(None, "restore_refused", "encrypted backup could not be opened")
                raise HTTPException(422, str(exc)) from None
            vault.shred(tmp)
            tmp = dec
        try:
            if confirm != "replace":
                return {"restored": False, "dry_run": True, "current": restore.current_summary(),
                        **await run_in_threadpool(restore.validate, tmp)}
            # No collection may be running while the data underneath it is replaced; block new ones meanwhile.
            with _running_lock:
                if _running:
                    raise HTTPException(409, "A collection run is in progress. Wait for it to finish, then restore.")
                return await run_in_threadpool(restore.apply, tmp)
        except restore.RestoreError as exc:
            db.audit(None, "restore_refused", str(exc)[:300])
            raise HTTPException(422, str(exc)) from None
    finally:
        tmp.unlink(missing_ok=True)


class LockIn(BaseModel):
    passphrase: str = ""
    confirm: str = ""
    delete_safety_copies: bool = False


class UnlockIn(BaseModel):
    passphrase: str = ""


@app.get("/api/vault/status")
def vault_status():
    return vault.status()


@app.post("/api/vault/lock")
def vault_lock(body: LockIn):
    """Encrypt the database with a passphrase and remove the plain copy. Refused while work is running."""
    with _running_lock:
        if _running or _ai_jobs:
            raise HTTPException(409, "A collection run or AI request is in progress. Wait for it to finish, then lock.")
        try:
            return vault.lock(body.passphrase, body.confirm, body.delete_safety_copies)
        except vault.VaultError as exc:
            raise HTTPException(422, str(exc)) from None


@app.post("/api/vault/unlock")
def vault_unlock(body: UnlockIn):
    try:
        return vault.unlock(body.passphrase)
    except vault.VaultError as exc:
        raise HTTPException(422, str(exc)) from None


@app.delete("/api/investigations/{inv_id}")
def delete_investigation(inv_id: int):
    with _running_lock:
        if inv_id in _running:
            raise HTTPException(409, "Cannot delete while a collection run is in progress.")
    with db.conn(write=True) as con:
        if con.execute("DELETE FROM investigations WHERE id=?", (inv_id,)).rowcount == 0:
            raise HTTPException(404, "Investigation not found")
    db.audit(inv_id, "investigation_deleted", "investigation and its evidence removed")
    return {"deleted": True, "id": inv_id}
