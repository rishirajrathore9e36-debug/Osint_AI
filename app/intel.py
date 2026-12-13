"""Deterministic intelligence derivation from stored evidence: entities, relationships, timeline, contradictions.

Everything is computed on demand from the evidence table (never stored separately), so it cannot drift from the
evidence, and every node, edge and event carries the evidence ids it came from.

Claim statuses follow the platform spec:
  verified      a direct observation from a primary source (e.g. a DNS answer, registry record)
  corroborated  two independent connectors agree
  unverified    one indirect source only (e.g. a name seen in a certificate)
  contradicted  two sources disagree
  hypothesis    a possible link that needs investigation (e.g. shared IP address)
"""
from __future__ import annotations

from datetime import datetime, timezone
from itertools import combinations

STATUSES = ("verified", "corroborated", "unverified", "contradicted", "hypothesis")
MAX_HYPOTHESES = 50


def in_scope(name: str, target: str) -> bool:
    return name == target or name.endswith("." + target)


def _host(x) -> str:
    return str(x).strip().lower().rstrip(".")


def _mx_host(rdata: str) -> str:
    return _host(str(rdata).split()[-1]) if str(rdata).split() else ""


def _parse(ts):
    if not ts:
        return None
    try:
        d = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def latest_by_subject(evidence: list[dict]) -> dict[tuple[str, str], dict]:
    """Newest usable evidence record for each (connector, subject)."""
    best: dict[tuple[str, str], dict] = {}
    for e in evidence:
        if e["status"] not in ("completed", "no_data"):
            continue
        k = (e["connector"], e["subject"])
        if k not in best or e["id"] > best[k]["id"]:
            best[k] = e
    return best


# ------------------------------------------------------------------ graph
def build_graph(target: str, evidence: list[dict], confirmed: list[dict] | None = None,
                target_type: str = "domain") -> dict:
    latest = latest_by_subject(evidence)
    nodes: dict[str, dict] = {}
    edges: dict[tuple[str, str, str], dict] = {}
    root_kind = target_type if target_type in ("person", "product") else "domain"

    def node(kind: str, value: str, ev_id: int | None = None, url: str | None = None) -> str:
        key = f"{kind}:{value}"
        if not url and kind == "domain" and "." in value and not value.startswith("*"):
            url = f"https://{value}"
        elif not url and kind == "host" and "/" in value:
            url = f"https://{value}"
        n = nodes.setdefault(key, {"key": key, "type": kind, "value": value, "evidence_ids": [],
                                   "in_scope": root_kind == "domain" and kind == "domain" and in_scope(value, target)})
        if ev_id is not None and ev_id not in n["evidence_ids"]:
            n["evidence_ids"].append(ev_id)
        if url and str(url).startswith(("http://", "https://")) and not n.get("url"):
            n["url"] = url
        return key

    def edge(src: str, typ: str, dst: str, status: str, basis: str, ev: dict, note: str = "") -> None:
        e = edges.setdefault((src, typ, dst), {"source": src, "type": typ, "target": dst, "status": status,
                                               "basis": basis, "evidence_ids": [], "connectors": [], "note": note})
        if ev["id"] not in e["evidence_ids"]:
            e["evidence_ids"].append(ev["id"])
        if ev["connector"] not in e["connectors"]:
            e["connectors"].append(ev["connector"])

    root = node(root_kind, target)
    for (connector, subject), e in sorted(latest.items(), key=lambda kv: kv[1]["id"]):
        d = e["data"]
        if connector in ("dns", "rdap", "certificate_transparency", "archive", "website"):
            subj = node("domain", subject, e["id"])
        else:
            subj = root
            if e["id"] not in nodes[root]["evidence_ids"]:
                nodes[root]["evidence_ids"].append(e["id"])
        if connector == "dns":
            if d.get("exists") is False:
                nodes[subj]["resolves"] = False
            elif d.get("exists") is True:
                nodes[subj]["resolves"] = True
            for ip in d.get("A", []) + d.get("AAAA", []):
                edge(subj, "resolves_to", node("ip", ip, e["id"]), "verified", "direct DNS answer", e)
            for c in d.get("CNAME", []):
                edge(subj, "cname_to", node("domain", _host(c), e["id"]), "verified", "direct DNS answer", e)
            for ns in d.get("NS", []):
                edge(subj, "delegated_to", node("host", _host(ns), e["id"]), "verified", "direct DNS answer", e)
            for mx in d.get("MX", []):
                h = _mx_host(mx)
                if h:
                    edge(subj, "mail_handled_by", node("host", h, e["id"]), "verified", "direct DNS answer", e)
        elif connector == "rdap" and d.get("found"):
            for ns in d.get("nameservers", []):
                edge(subj, "delegated_to", node("host", _host(ns), e["id"]), "verified", "registry (RDAP) record", e)
            reg = (d.get("registrar") or {}).get("name")
            if reg:
                edge(subj, "registered_via", node("organisation", reg, e["id"]), "verified", "registry (RDAP) record", e)
        elif connector == "certificate_transparency":
            for sub in d.get("subdomains", []):
                edge(root, "has_subdomain", node("domain", sub, e["id"]), "unverified",
                     "name appears in a public certificate; existence not confirmed", e)
        elif connector == "archive":
            for sub in d.get("hosts", []):
                edge(root, "has_subdomain", node("domain", sub, e["id"]), "unverified",
                     "host appears in Internet Archive captures; current existence not confirmed", e)
        elif connector == "website":
            for x in (d.get("homepage") or {}).get("external_hosts", [])[:30]:
                edge(subj, "links_to", node("domain", x["host"], e["id"]), "verified",
                     f"referenced by the page at fetch time ({', '.join(x.get('via', []))})", e)
        elif connector == "wikipedia" and d.get("found"):
            for art in (d.get("articles") or [])[:3]:
                if art.get("title"):
                    edge(root, "documented_in", node("source", f"Wiki: {art['title']}", e["id"], art.get("url")), "unverified",
                         "Wikipedia search match", e)
        elif connector == "wikidata" and d.get("found"):
            for ent in (d.get("entities") or [])[:3]:
                if ent.get("label"):
                    edge(root, "matched_in", node("source", f"Wikidata: {ent['label']} ({ent.get('id', '')})", e["id"], ent.get("url")),
                         "unverified", ent.get("description") or "Wikidata entity match", e)
        elif connector == "social_media" and d.get("found"):
            for m in (d.get("matches") or [])[:8]:
                if m.get("title"):
                    edge(root, "social_profile_or_mention",
                         node("source", f"{m.get('platform', 'Social')}: {m['title'][:36]}", e["id"], m.get("url")),
                         "unverified", f"Public social search match ({m.get('category', 'social')})", e)
        elif connector == "github" and d.get("found"):
            for u in (d.get("users") or [])[:3]:
                if u.get("login"):
                    edge(root, "matched_account", node("host", f"github.com/{u['login']}", e["id"], u.get("url")), "unverified",
                         "GitHub user search match", e)
            for r in (d.get("repos") or [])[:3]:
                if r.get("name"):
                    edge(root, "matched_repo", node("source", f"GH: {r['name']}", e["id"], r.get("url")), "unverified",
                         "GitHub repository search match", e)
        elif connector == "gleif" and d.get("found"):
            for ent in (d.get("entities") or [])[:5]:
                if ent.get("legal_name"):
                    edge(root, "matched_legal_entity", node("organisation", ent["legal_name"], e["id"], ent.get("url")), "unverified",
                         f"GLEIF LEI {ent.get('lei', '')} ({ent.get('jurisdiction', '')})", e)
        elif connector == "web_mentions" and d.get("found"):
            for dom in (d.get("domains") or [])[:10]:
                edge(root, "mentioned_on", node("domain", dom, e["id"], f"https://{dom}"), "unverified",
                     "domain appeared in public web search results", e)
        elif connector == "pypi" and d.get("found") and d.get("name"):
            edge(root, "published_package", node("source", f"PyPI: {d['name']}", e["id"], d.get("package_url")), "verified",
                 "exact PyPI package record", e)
        elif connector == "npm" and d.get("found"):
            for pkg in (d.get("packages") or [])[:3]:
                if pkg.get("name"):
                    edge(root, "published_package", node("source", f"npm: {pkg['name']}", e["id"], pkg.get("url")), "unverified",
                         "npm registry search match", e)
        elif connector == "hackernews" and d.get("found"):
            for st in (d.get("stories") or [])[:3]:
                if st.get("title"):
                    edge(root, "discussed_in", node("source", f"HN: {st['title'][:40]}", e["id"], st.get("hn_url") or st.get("url")), "unverified",
                         f"Hacker News story ({st.get('points', 0)} pts)", e)
        elif connector in ("crossref", "pubmed") and d.get("found"):
            items = d.get("works") if connector == "crossref" else d.get("articles")
            for item in (items or [])[:3]:
                if item.get("title"):
                    edge(root, "cited_in", node("source", f"{connector}: {item['title'][:40]}", e["id"], item.get("url")), "unverified",
                         f"{connector} publication match", e)
        elif connector == "archive_org" and d.get("found"):
            for item in (d.get("items") or [])[:3]:
                if item.get("title"):
                    edge(root, "archived_item", node("source", f"Archive: {item['title'][:40]}", e["id"], item.get("url")), "unverified",
                         "Internet Archive catalog match", e)

    # Entities a PERSON confirmed (never merely proposed ones). A node the evidence already produced is just
    # flagged; a new one is attached to the target with an edge that cites the records that named it.
    for ent in confirmed or []:
        if ent.get("status") != "confirmed" or ent.get("kind") not in ("domain", "organisation"):
            continue
        cands = [f"{ent['kind']}:{ent['value']}"] + ([f"host:{ent['value']}"] if ent["kind"] == "domain" else [])
        key = next((k for k in cands if k in nodes), None)
        srcs = ent.get("sources") or []
        if key is None:
            key = node(ent["kind"], ent["value"], srcs[0]["evidence_id"] if srcs else None)
            ids = sorted({x["evidence_id"] for x in srcs})
            edges[(root, "related_to", key)] = {
                "source": root, "type": "related_to", "target": key, "status": "verified",
                "basis": (srcs[0]["basis"] if srcs else "named in collected records") + "; confirmed by a person",
                "evidence_ids": ids, "connectors": [], "note": "The record names this entity. A name in a record does not prove a business relationship."}
        nodes[key]["analyst_confirmed"] = True

    # Corroboration / contradiction between independent connectors.
    for (src, typ, dst), ed in edges.items():
        if typ == "delegated_to" and {"dns", "rdap"} <= set(ed["connectors"]):
            ed["status"], ed["basis"] = "corroborated", "DNS answer and registry (RDAP) record agree"
        if typ == "has_subdomain":
            if {"certificate_transparency", "archive"} <= set(ed["connectors"]):
                ed["status"], ed["basis"] = "corroborated", "named in both certificates and Internet Archive captures"
            sub = nodes[dst]["value"]
            dns_e = latest.get(("dns", sub))
            if dns_e:
                ed["evidence_ids"].append(dns_e["id"])
                if dns_e["data"].get("exists") is False:
                    ed["status"], ed["basis"] = "contradicted", "seen in a certificate, but DNS reports it does not exist"
                    ed["note"] = "May be a decommissioned host: certificates outlive DNS records."
                elif dns_e["data"].get("exists") is True:
                    ed["status"], ed["basis"] = "corroborated", "seen in a certificate and resolves in DNS"
                    if "dns" not in ed["connectors"]:
                        ed["connectors"].append("dns")

    # Hypotheses: shared infrastructure suggests, but never proves, a relationship.
    by_ip: dict[str, set[str]] = {}
    for ed in edges.values():
        if ed["type"] == "resolves_to":
            by_ip.setdefault(ed["target"], set()).add(ed["source"])
    hyp = 0
    for ip, doms in sorted(by_ip.items()):
        for a, b in combinations(sorted(doms), 2):
            if hyp >= MAX_HYPOTHESES:
                break
            ids = sorted({i for k in (a, b) for i in nodes[k]["evidence_ids"]})
            edges[(a, "shares_ip_with", b)] = {
                "source": a, "type": "shares_ip_with", "target": b, "status": "hypothesis",
                "basis": f"both resolve to {nodes[ip]['value']}", "evidence_ids": ids, "connectors": ["dns"],
                "note": "Shared hosting/CDN is common and does not imply common ownership."}
            hyp += 1

    edge_list = sorted(edges.values(), key=lambda e: (STATUSES.index(e["status"]), e["type"], e["source"], e["target"]))
    counts: dict[str, int] = {}
    for e in edge_list:
        counts[e["status"]] = counts.get(e["status"], 0) + 1
    return {"target": target, "root_key": root, "nodes": sorted(nodes.values(), key=lambda n: (n["type"], n["value"])),
            "edges": edge_list, "counts": counts}


# ------------------------------------------------------------------ timeline
def build_timeline(evidence: list[dict], limit: int = 400) -> list[dict]:
    latest = latest_by_subject(evidence)
    events: list[dict] = []

    def add(ts, category, title, entity, ev, url: str | None = None):
        d = _parse(ts)
        if d:
            item = {"date": d.isoformat(), "category": category, "title": title, "entity": entity,
                    "evidence_id": ev["id"], "source": ev["connector"]}
            if url and str(url).startswith(("http://", "https://")):
                item["url"] = url
            events.append(item)

    for (connector, subject), e in latest.items():
        d = e["data"]
        if connector == "rdap" and d.get("found"):
            for ev in d.get("events", []):
                add(ev.get("eventDate"), "registration", f"Domain {ev.get('eventAction', 'event')}", subject, e)
        elif connector == "archive":
            add(d.get("first_capture"), "archive", "First Internet Archive capture", subject, e)
            add(d.get("last_capture"), "archive", "Most recent Internet Archive capture", subject, e)
        elif connector == "certificate_transparency":
            for c in d.get("certificates", []):
                name = c.get("common_name") or subject
                add(c.get("not_before"), "certificate", f"Certificate issued (#{c.get('id')})", name, e)
                add(c.get("not_after"), "certificate", f"Certificate expires (#{c.get('id')})", name, e)
        elif connector == "github" and d.get("found"):
            for r in d.get("repos", []):
                add(r.get("updated"), "repository", f"GitHub repo updated: {r.get('name', '')}", subject, e, r.get("url"))
        elif connector == "hackernews" and d.get("found"):
            for st in d.get("stories", []):
                add(st.get("created_at"), "mention", f"Hacker News: {st.get('title', '')[:80]}", subject, e, st.get("hn_url") or st.get("url"))
        elif connector == "gleif" and d.get("found"):
            for ent in d.get("entities", []):
                add(ent.get("initial_registration"), "registration",
                    f"LEI registered: {ent.get('legal_name', '')}", subject, e, ent.get("url"))
        elif connector == "crossref" and d.get("found"):
            for w in d.get("works", []):
                pub = w.get("published") or ""
                if len(pub) == 4:
                    pub += "-01-01"
                elif len(pub) == 7:
                    pub += "-01"
                add(pub, "publication", f"Published: {w.get('title', '')[:80]}", subject, e, w.get("url"))
        elif connector == "archive_org" and d.get("found"):
            for it in d.get("items", []):
                dt = it.get("date") or ""
                if len(dt) == 4 and dt.isdigit():
                    dt += "-01-01"
                add(dt, "archive", f"Archived: {it.get('title', '')[:80]}", subject, e, it.get("url"))
    for e in evidence:
        if e["status"] != "failed":
            add(e["observed_at"], "collection", f"Collected via {e['connector']}", e["subject"], e)
    events.sort(key=lambda x: x["date"], reverse=True)
    return events[:limit]


# ------------------------------------------------------------------ contradictions
def find_contradictions(target: str, evidence: list[dict], today: datetime | None = None) -> list[dict]:
    """Cases where two sources disagree. Both versions are reported; neither is chosen."""
    today = today or datetime.now(timezone.utc)
    latest = latest_by_subject(evidence)
    dns_e, rdap_e, ct_e = (latest.get((c, target)) for c in ("dns", "rdap", "certificate_transparency"))
    out: list[dict] = []

    def add(cid, title, a, b, note=""):
        out.append({"id": cid, "title": title, "versions": [a, b], "note": note})

    def v(claim, e):
        return {"claim": claim, "evidence_id": e["id"], "source": e["connector"]}

    rd = rdap_e["data"] if rdap_e and rdap_e["data"].get("found") else None
    if dns_e and rd and dns_e["data"].get("NS") and rd.get("nameservers"):
        a = {_host(x) for x in dns_e["data"]["NS"]}
        b = {_host(x) for x in rd["nameservers"]}
        if a != b:
            add("ns_mismatch", "Nameservers differ between DNS and registry",
                v(f"DNS reports: {', '.join(sorted(a))}", dns_e), v(f"RDAP reports: {', '.join(sorted(b))}", rdap_e),
                "Can be benign: stale registry data, a provider migration in progress, or glue records.")
    if rd and ct_e:
        reg = _parse(rd.get("key_dates", {}).get("registration"))
        first = _parse(ct_e["data"].get("first_not_before"))
        if reg and first and first < reg:
            add("cert_before_registration", "Certificates predate the current registration",
                v(f"RDAP: registered {reg.date()}", rdap_e), v(f"CT: earliest certificate issued {first.date()}", ct_e),
                "Usually means the domain lapsed and was re-registered; earlier certificates may belong to a previous holder.")
    arc_e = latest.get(("archive", target))
    if rd and arc_e:
        reg = _parse(rd.get("key_dates", {}).get("registration"))
        first = _parse(arc_e["data"].get("first_capture"))
        if reg and first and first < reg:
            add("archive_before_registration", "Archive captures predate the current registration",
                v(f"RDAP: registered {reg.date()}", rdap_e), v(f"Archive: first capture {first.date()}", arc_e),
                "Usually means the domain lapsed and was re-registered; older captures may show a previous holder's site.")
    if dns_e and rd:
        exp = _parse(rd.get("key_dates", {}).get("expiration"))
        if dns_e["data"].get("exists") is False and "active" in [s.lower() for s in rd.get("status", [])]:
            add("registered_but_not_resolving", "Registered but not resolving",
                v("RDAP status includes 'active'", rdap_e), v("DNS reports the name does not exist", dns_e),
                "Common for parked or undelegated domains.")
        if exp and exp < today and dns_e["data"].get("exists") is True:
            add("expired_but_resolving", "Registration expired but still resolving",
                v(f"RDAP: expired {exp.date()}", rdap_e), v("DNS still answers for the name", dns_e),
                "Domains often keep resolving briefly during the registrar grace period.")
    return out
