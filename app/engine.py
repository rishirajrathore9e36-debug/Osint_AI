"""Investigation planner and bounded recursive execution engine.

Loop:  collect -> extract new leads from evidence -> propose tasks -> scope check -> (human) approval -> execute -> repeat.

Guard rails (spec: "scope management", "human approval", "configurable limits", "network restrictions"):
  * Tasks are plain rows {connector, subject}. The engine can only call registered connectors on a validated
    domain name; it cannot fetch arbitrary URLs.
  * Scope = the target domain and its subdomains. Anything else is proposed as out-of-scope and never runs
    until a person explicitly approves that single task (logged as a scope expansion).
  * Nothing runs unapproved. "auto_approve_in_scope" lets a person pre-approve the in-scope, depth-limited
    tail of the investigation; out-of-scope tasks are never auto-approved.
  * Hard server-side caps on depth, task count and wall-clock time, whatever the client asks for.
  * rdap and certificate_transparency only ever run on the target apex; dns may run on in-scope names or
    explicitly approved ones.

The planner is deterministic. An AI model may later *suggest* tasks, but they would pass through the same
validation, scope and approval path.
"""
from __future__ import annotations

import json
import time
from concurrent.futures import ThreadPoolExecutor

from . import connectors, db, person_connectors
from .intel import in_scope, latest_by_subject

DEFAULTS = {"max_depth": 2, "max_tasks": 25, "max_seconds": 120}
HARD_CAPS = {"max_depth": 3, "max_tasks": 100, "max_seconds": 600}
MAX_PROPOSALS = 100
BATCH = 8
APEX_ONLY = {"rdap", "certificate_transparency", "archive", "website"}


def clamp_limits(req: dict) -> dict:
    out = {}
    for k, default in DEFAULTS.items():
        v = req.get(k)
        out[k] = max(1, min(int(v), HARD_CAPS[k])) if isinstance(v, int) and not isinstance(v, bool) else default
    return out


def _tasks(con, inv_id: int) -> list[dict]:
    return [dict(r) for r in con.execute("SELECT * FROM tasks WHERE investigation_id=? ORDER BY depth, id", (inv_id,))]


def list_tasks(inv_id: int) -> list[dict]:
    with db.conn() as con:
        return _tasks(con, inv_id)


def _depth_of_evidence(tasks: list[dict]) -> dict[int, int]:
    return {t["result_evidence_id"]: t["depth"] for t in tasks if t["result_evidence_id"]}


def propose(inv: dict, evidence: list[dict], tasks: list[dict]) -> tuple[list[dict], int]:
    """New task candidates from current evidence. Never re-proposes anything seen before (incl. rejected)."""
    target = inv["target"]
    ttype = inv.get("target_type", "domain")
    known = {(t["connector"], t["subject"]) for t in tasks}
    latest = latest_by_subject(evidence)
    have = set(latest) | known
    ev_depth = _depth_of_evidence(tasks)
    out: list[dict] = []

    def want(connector: str, subject: str, depth: int, reason: str) -> None:
        if (connector, subject) in have or any(o["connector"] == connector and o["subject"] == subject for o in out):
            return
        scoped = (subject == target) if ttype in ("person", "product") else in_scope(subject, target)
        out.append({"connector": connector, "subject": subject, "depth": depth, "reason": reason,
                    "in_scope": scoped})

    if ttype in ("person", "product"):
        cmap = person_connectors.PERSON_CONNECTORS if ttype == "person" else person_connectors.PRODUCT_CONNECTORS
        for c in cmap:
            want(c, target, 0, "Public-data lookup for the target")
        # Propose passive DNS / RDAP checks on domains surfaced in web mentions or packages (outside scope -> manual approval).
        for (connector, _subject), e in sorted(latest.items(), key=lambda kv: kv[1]["id"]):
            if connector == "web_mentions" and e["data"].get("found"):
                d = ev_depth.get(e["id"], 0) + 1
                for dom in e["data"].get("domains", [])[:8]:
                    try:
                        norm = connectors.normalise_domain(dom)
                        want("rdap", norm, d, f"Domain mentioned in web search results (outside {ttype} scope)")
                    except ValueError:
                        continue
        omitted = max(0, len(out) - MAX_PROPOSALS)
        return out[:MAX_PROPOSALS], omitted

    for c in connectors.CONNECTORS:
        want(c, target, 0, "Baseline collection for the target")

    ct = latest.get(("certificate_transparency", target))
    if ct:
        d = ev_depth.get(ct["id"], 0) + 1
        for sub in ct["data"].get("subdomains", []):
            want("dns", sub, d, "Name seen in a public certificate: confirm whether it resolves")

    arc = latest.get(("archive", target))
    if arc:
        d = ev_depth.get(arc["id"], 0) + 1
        for sub in arc["data"].get("hosts", []):
            want("dns", sub, d, "Host seen in Internet Archive captures: confirm whether it resolves")

    for (connector, subject), e in sorted(latest.items(), key=lambda kv: kv[1]["id"]):
        if connector != "dns":
            continue
        d = ev_depth.get(e["id"], 0) + 1
        for cname in e["data"].get("CNAME", []):
            try:
                host = connectors.normalise_domain(cname)
            except ValueError:
                continue
            scoped = in_scope(host, target)
            want("dns", host, d, f"CNAME target of {subject}" + ("" if scoped else " (outside investigation scope)"))
    omitted = max(0, len(out) - MAX_PROPOSALS)
    return out[:MAX_PROPOSALS], omitted


def plan(inv_id: int, inv: dict, evidence: list[dict]) -> dict:
    with db.conn(write=True) as con:
        existing = _tasks(con, inv_id)
        new, omitted = propose(inv, evidence, existing)
        ts = db.now()
        for t in new:
            con.execute("INSERT OR IGNORE INTO tasks (investigation_id, connector, subject, status, in_scope, depth, reason, created_at, updated_at) "
                        "VALUES (?,?,?,?,?,?,?,?,?)",
                        (inv_id, t["connector"], t["subject"], "proposed", int(t["in_scope"]), t["depth"], t["reason"], ts, ts))
    if new:
        db.audit(inv_id, "plan_proposed", f"{len(new)} task(s), {sum(not t['in_scope'] for t in new)} out of scope")
    return {"proposed": len(new), "omitted": omitted}


def set_status(inv_id: int, task_id: int, status: str) -> dict:
    """approve / reject one task. Out-of-scope approval is an explicit, audited scope expansion."""
    with db.conn(write=True) as con:
        row = con.execute("SELECT * FROM tasks WHERE id=? AND investigation_id=?", (task_id, inv_id)).fetchone()
        if not row:
            raise LookupError("Task not found")
        if row["status"] not in ("proposed", "approved", "rejected"):
            raise ValueError(f"Task is {row['status']} and can no longer be changed.")
        con.execute("UPDATE tasks SET status=?, updated_at=? WHERE id=?", (status, db.now(), task_id))
        out = dict(row) | {"status": status}
    if status == "approved" and not row["in_scope"]:
        db.audit(inv_id, "scope_expansion_approved", f"{row['connector']} {row['subject']}")
    else:
        db.audit(inv_id, f"task_{status}", f"{row['connector']} {row['subject']}")
    return out


def approve_in_scope(inv_id: int) -> int:
    with db.conn(write=True) as con:
        # Never bulk-approve: tasks that contact the target's own servers, or that an AI model suggested.
        # Those need a person to approve them one by one.
        marks = ",".join("?" * len(connectors.CONTACTS_TARGET))
        cur = con.execute("UPDATE tasks SET status='approved', updated_at=? "
                          "WHERE investigation_id=? AND status='proposed' AND in_scope=1 AND origin='planner' "
                          f"AND connector NOT IN ({marks})", (db.now(), inv_id, *sorted(connectors.CONTACTS_TARGET)))
        n = cur.rowcount
    db.audit(inv_id, "tasks_approved_in_scope", f"{n} task(s)")
    return n


# ------------------------------------------------------------------ execution
def _permitted(task: dict, target: str, target_type: str = "domain") -> str | None:
    """Return a reason string if the task must NOT run (defence in depth: re-checked at execution time)."""
    if target_type in ("person", "product"):
        cmap = person_connectors.PERSON_CONNECTORS if target_type == "person" else person_connectors.PRODUCT_CONNECTORS
        if task["connector"] in cmap:
            if task["subject"] != target:
                return "public-data connector subject mismatch"
            return None
        # Allow explicitly approved out-of-scope domain checks (e.g. rdap/dns on a discovered domain)
        if task["connector"] not in connectors.CONNECTORS:
            return "unknown connector"
        if task["in_scope"]:
            return "scope mismatch"
        try:
            subject = connectors.normalise_domain(task["subject"])
        except ValueError:
            return "invalid subject"
        if subject != task["subject"]:
            return "subject not normalised"
        return None
    try:
        subject = connectors.normalise_domain(task["subject"])
    except ValueError:
        return "invalid subject"
    if subject != task["subject"]:
        return "subject not normalised"
    if task["connector"] not in connectors.CONNECTORS:
        return "unknown connector"
    if task["connector"] in APEX_ONLY and subject != target:
        return f"{task['connector']} is limited to the target domain"
    if not in_scope(subject, target) and task["in_scope"]:
        return "scope mismatch"
    return None


def _run_one(task: dict, target: str, target_type: str = "domain") -> dict:
    started = db.now()
    why = _permitted(task, target, target_type)
    if why:
        return {"ok": False, "message": f"Refused: {why}", "started": started, "finished": db.now()}
    try:
        fn = (connectors.CONNECTORS.get(task["connector"])
              or person_connectors.PERSON_CONNECTORS.get(task["connector"])
              or person_connectors.PRODUCT_CONNECTORS.get(task["connector"]))
        payload, url, status = fn(task["subject"])
        return {"ok": True, "payload": payload, "url": url, "status": status, "started": started, "finished": db.now()}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "message": f"{type(exc).__name__}: {str(exc)[:300]}", "started": started, "finished": db.now()}


def execute(inv_id: int, inv: dict, limits: dict, auto_approve_in_scope: bool = False) -> dict:
    target, ttype = inv["target"], inv.get("target_type", "domain")
    run_id = "eng-" + db.now()[11:19].replace(":", "")
    deadline = time.monotonic() + limits["max_seconds"]
    executed = succeeded = 0
    stop = "no approved tasks remaining"
    while True:
        if time.monotonic() >= deadline:
            stop = "time limit reached"
            break
        with db.conn() as con:
            tasks = _tasks(con, inv_id)
        approved = [t for t in tasks if t["status"] == "approved"]
        eligible = [t for t in approved if t["depth"] <= limits["max_depth"]]
        if not eligible:
            if approved:
                stop = f"depth limit reached ({len(approved)} approved task(s) are deeper than {limits['max_depth']})"
            break
        if executed >= limits["max_tasks"]:
            stop = f"task limit reached ({limits['max_tasks']})"
            break
        batch = eligible[:min(BATCH, limits["max_tasks"] - executed)]
        with db.conn(write=True) as con:
            for t in batch:
                con.execute("UPDATE tasks SET status='running', updated_at=? WHERE id=?", (db.now(), t["id"]))
        with ThreadPoolExecutor(max_workers=len(batch)) as ex:
            results = list(ex.map(lambda t: _run_one(t, target, ttype), batch))
        for t, r in zip(batch, results):
            ev_id = None
            if r["ok"]:
                ev_id = db.save_evidence(inv_id, t["connector"], t["subject"], r["payload"], r["status"], r["url"],
                                         run_id=run_id, observed_at=r["finished"])
            with db.conn(write=True) as con:
                con.execute("UPDATE tasks SET status=?, updated_at=?, result_evidence_id=?, message=? WHERE id=?",
                            ("done" if r["ok"] else "failed", db.now(), ev_id, r.get("message", "")[:300], t["id"]))
                con.execute("INSERT INTO connector_runs (investigation_id, connector, status, started_at, finished_at, message, run_id) "
                            "VALUES (?,?,?,?,?,?,?)",
                            (inv_id, t["connector"], r["status"] if r["ok"] else "failed", r["started"], r["finished"],
                             f"{t['subject']}: {r.get('message', '')}"[:500], run_id))
            executed += 1
            succeeded += bool(r["ok"])
        # Recursion step: learn from what was just collected, propose follow-ups.
        with db.conn() as con:
            ev = [dict(row) | {"data": json.loads(row["data_json"])} for row in
                  con.execute("SELECT * FROM evidence WHERE investigation_id=?", (inv_id,))]
        plan(inv_id, inv, ev)
        if auto_approve_in_scope:
            approve_in_scope(inv_id)
    db.audit(inv_id, "engine_executed",
             f"{executed} task(s), {succeeded} ok; stop: {stop}; limits {limits}; auto_in_scope={auto_approve_in_scope}")
    with db.conn() as con:
        left = con.execute("SELECT status, COUNT(*) n FROM tasks WHERE investigation_id=? GROUP BY status", (inv_id,)).fetchall()
    return {"executed": executed, "succeeded": succeeded, "stopped_because": stop, "limits": limits,
            "remaining": {r["status"]: r["n"] for r in left}}


def add_ai_tasks(inv_id: int, inv: dict, suggestions: list[dict]) -> int:
    """AI-suggested tasks enter the SAME pipeline as planner tasks: stored as 'proposed', scope-flagged, and
    never bulk- or auto-approved (origin='ai'); a person approves each one."""
    added = 0
    with db.conn(write=True) as con:
        ts = db.now()
        for t in suggestions:
            cur = con.execute(
                "INSERT OR IGNORE INTO tasks (investigation_id, connector, subject, status, in_scope, depth, reason, created_at, updated_at, origin) "
                "VALUES (?,?,?,?,?,?,?,?,?,'ai')",
                (inv_id, t["connector"], t["subject"], "proposed", int(in_scope(t["subject"], inv["target"])), 1, t["reason"], ts, ts))
            added += cur.rowcount
    return added
