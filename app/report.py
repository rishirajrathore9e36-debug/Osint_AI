"""Deterministic, rule-based observations and report rendering.

Everything here is derived from stored evidence and cites the evidence id it came from. These are
observations, not conclusions: nothing here asserts ownership, intent or identity.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone

LIMITATIONS = [
    "This report reflects only the connectors and sources shown.",
    "Absence of a result does not prove absence of an asset or relationship.",
    "A domain or certificate association does not establish personal identity or ownership.",
    "Public data can be inaccurate, incomplete or out of date; verify before relying on it.",
    "Integrity hashes make edits to stored evidence detectable; they do not prove the source's content was genuine.",
]


def _latest(evidence: list[dict], connector: str, target: str | None = None) -> dict | None:
    ok = [e for e in evidence if e["connector"] == connector and e["status"] in ("completed", "no_data")
          and (target is None or e.get("subject") == target)]
    return max(ok, key=lambda e: e["id"]) if ok else None


def _parse(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        d = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _norm_ns(items) -> set[str]:
    return {str(x).lower().rstrip(".") for x in items if x}


def analyse(evidence: list[dict], today: datetime | None = None, target: str | None = None) -> list[dict]:
    """evidence: rows with id, connector, status, data (parsed). Returns findings, notices first."""
    today = today or datetime.now(timezone.utc)
    out: list[dict] = []

    def add(fid, level, title, detail, ev, links=None):
        safe_links = [
            {"label": str(lk["label"])[:80], "url": lk["url"]}
            for lk in (links or [])
            if isinstance(lk, dict) and str(lk.get("url") or "").startswith(("https://", "http://"))
        ]
        out.append({"id": fid, "level": level, "title": title, "detail": detail,
                    "evidence_id": ev["id"], "source": ev["connector"], "links": safe_links})

    dns_e, rdap_e, ct_e = (_latest(evidence, c, target) for c in ("dns", "rdap", "certificate_transparency"))

    if dns_e:
        d = dns_e["data"]
        if d.get("exists") is False:
            add("dns_nxdomain", "notice", "Domain does not resolve", "DNS returned NXDOMAIN for the apex name.", dns_e)
        else:
            has_mx = bool(d.get("MX"))
            spf = [t for t in d.get("TXT", []) if t.lower().startswith("v=spf1")]
            dmarc = [t for t in d.get("DMARC", []) if t.lower().startswith("v=dmarc1")]
            if spf:
                m = re.findall(r"(?:^|\s)([+\-~?]?)all\b", spf[0].lower())
                qual = m[-1] if m else None
                meaning = {"-": "hard fail", "~": "soft fail", "?": "neutral", "+": "allows any sender", "": "allows any sender"}
                lvl = "notice" if qual in ("+", "", "?") or qual is None else "info"
                detail = (f"SPF ends in '{qual or '+'}all' ({meaning.get(qual, 'unknown')})." if qual is not None
                          else "SPF record has no explicit 'all' mechanism.")
                if len(spf) > 1:
                    lvl, detail = "notice", f"{len(spf)} SPF records published (only one is valid). " + detail
                add("spf", lvl, "SPF record present", detail, dns_e)
            else:
                add("spf", "notice" if has_mx else "info", "No SPF record observed",
                    "Domain publishes MX records but no SPF." if has_mx else "No MX records either.", dns_e)
            if dmarc:
                p = re.search(r"\bp=(\w+)", dmarc[0].lower())
                pol = p.group(1) if p else "unknown"
                add("dmarc", "notice" if pol == "none" else "info", f"DMARC policy: {pol}",
                    "p=none means monitoring only; spoofed mail is not rejected." if pol == "none" else dmarc[0][:200], dns_e)
            else:
                add("dmarc", "notice" if has_mx else "info", "No DMARC record observed", "Looked up the _dmarc TXT record.", dns_e)
            add("caa", "info", "CAA records present" if d.get("CAA") else "No CAA records observed",
                "; ".join(d["CAA"][:5]) if d.get("CAA") else "Any certificate authority may issue for this name.", dns_e)

    if rdap_e:
        r = rdap_e["data"]
        rdap_links = [{"label": "RDAP record", "url": f"https://rdap.org/domain/{target}"}] if target else []
        if r.get("found") is False:
            add("rdap_none", "info", "No RDAP record", r.get("note", ""), rdap_e, rdap_links)
        else:
            dates = r.get("key_dates", {})
            exp, reg = _parse(dates.get("expiration")), _parse(dates.get("registration"))
            if exp:
                days = (exp - today).days
                add("expiry", "notice" if days < 30 else "info",
                    "Registration expired" if days < 0 else f"Registration expires in {days} days",
                    f"Expiration date {exp.date()}.", rdap_e, rdap_links)
            if reg:
                add("age", "info", f"Registered {reg.date()}", f"About {(today - reg).days // 365} years ago.", rdap_e, rdap_links)
            if r.get("registrar", {}) and r["registrar"].get("name"):
                add("registrar", "info", f"Registrar: {r['registrar']['name']}", "", rdap_e, rdap_links)
            if r.get("dnssec_signed") is not None:
                add("dnssec", "info", "DNSSEC " + ("signed" if r["dnssec_signed"] else "not signed"), "", rdap_e)

    if ct_e and ct_e["data"].get("unique_certificates") is not None:
        c = ct_e["data"]
        subs = c.get("subdomains", [])
        ct_links = [{"label": "crt.sh certificates", "url": f"https://crt.sh/?q=%.{target}"}] if target else []
        add("ct_subdomains", "info", f"{len(subs)} distinct subdomain names in certificates",
            f"From {c['unique_certificates']} certificates; first issued {str(c.get('first_not_before'))[:10]}, "
            f"latest {str(c.get('latest_not_before'))[:10]}. Names seen in certificates may no longer exist.", ct_e, ct_links)
        if c.get("wildcard_names"):
            add("ct_wildcard", "info", f"{len(c['wildcard_names'])} wildcard name(s) in certificates",
                "Wildcards hide how many hosts actually exist beneath them.", ct_e, ct_links)
    arc_e = _latest(evidence, "archive", target)
    if arc_e and arc_e["data"].get("captures_returned"):
        a = arc_e["data"]
        arc_links = [{"label": "Wayback Machine", "url": f"https://web.archive.org/web/*/{target}"}] if target else []
        add("archive", "info", f"{a['captures_returned']}{'+' if a.get('truncated') else ''} distinct archived URLs",
            f"Internet Archive captures from {str(a.get('first_capture'))[:10]} to {str(a.get('last_capture'))[:10]}."
            + (" Result capped; history is longer." if a.get("truncated") else ""), arc_e, arc_links)
    web_e = _latest(evidence, "website", target)
    if web_e:
        w = web_e["data"]
        hp = w.get("homepage") or {}
        web_links = [{"label": f"https://{target}", "url": f"https://{target}/"}] if target else []
        if hp.get("status"):
            want = ("strict-transport-security", "content-security-policy", "x-content-type-options", "x-frame-options", "referrer-policy")
            missing = [h for h in want if not hp.get("security_headers", {}).get(h)]
            add("sec_headers", "notice" if missing else "info",
                f"{len(missing)} common security header(s) missing" if missing else "Common security headers present",
                ("Missing: " + ", ".join(missing) + ". ") if missing else "", web_e, web_links)
            if hp.get("server") and any(ch.isdigit() for ch in hp["server"]):
                add("server_banner", "info", "Server header discloses a version", hp["server"], web_e)
        if hp.get("redirect_not_followed"):
            add("redirect_out", "info", "Homepage redirects outside the scope", "Not followed: " + hp["redirect_not_followed"], web_e)
        st = w.get("security_txt") or {}
        add("security_txt", "info", "security.txt published" if st.get("found") else "No security.txt found",
            f"{len(st.get('fields', {}).get('contact', []))} contact entr(ies)." if st.get("found") else
            "No /.well-known/security.txt with a Contact field.", web_e)

    # ---- Public-data connectors (person / product investigations)
    wiki_e = _latest(evidence, "wikipedia", target)
    if wiki_e and wiki_e["data"].get("found"):
        wd = wiki_e["data"]
        ts = wd.get("top_summary") or {}
        arts = wd.get("articles") or []
        title = ts.get("title") or (arts[0]["title"] if arts else "")
        extract = ts.get("extract") or (arts[0].get("snippet", "") if arts else "")
        wlinks = [{"label": f"Wikipedia: {a.get('title')}", "url": a.get("url")} for a in arts[:3] if a.get("url")]
        if ts.get("url") and not any(l["url"] == ts["url"] for l in wlinks):
            wlinks.insert(0, {"label": f"Wikipedia: {title}", "url": ts["url"]})
        add("wikipedia", "info", f"Wikipedia: {title}" if title else f"Wikipedia: {len(arts)} matching article(s)",
            extract[:300] if extract else f"{len(arts)} matching Wikipedia article(s) found.", wiki_e, wlinks)

    wdata_e = _latest(evidence, "wikidata", target)
    if wdata_e and wdata_e["data"].get("found"):
        ents = wdata_e["data"].get("entities") or []
        top = ", ".join(f"{x.get('label')} ({x.get('id')})" for x in ents[:3] if x.get("label"))
        desc = next((x.get("description") for x in ents if x.get("description")), "")
        wdlinks = [{"label": f"{x.get('label')} ({x.get('id')})", "url": x.get("url")} for x in ents[:4] if x.get("url")]
        add("wikidata", "info", f"Wikidata: {len(ents)} matching entity record(s)",
            f"{top}. {desc}".strip(". "), wdata_e, wdlinks)

    ddg_e = _latest(evidence, "duckduckgo", target)
    if ddg_e and ddg_e["data"].get("found"):
        dd = ddg_e["data"]
        detail = dd.get("abstract") or f"{len(dd.get('related_topics') or [])} related topic(s) returned."
        dlinks = []
        if dd.get("source_url"):
            dlinks.append({"label": dd.get("source") or "DuckDuckGo Source", "url": dd["source_url"]})
        add("duckduckgo", "info", f"DuckDuckGo Instant Answer: {dd.get('heading') or target}",
            detail[:300], ddg_e, dlinks)

    wm_e = _latest(evidence, "web_mentions", target)
    if wm_e and wm_e["data"].get("found"):
        wm = wm_e["data"]
        doms = wm.get("domains") or []
        wmlinks = [{"label": r.get("domain") or r.get("title") or "Result", "url": r.get("url")}
                   for r in (wm.get("results") or [])[:5] if r.get("url")]
        add("web_mentions", "info", f"{wm.get('result_count', 0)} public web mention(s) found",
            ("Domains: " + ", ".join(doms[:8])) if doms else "Public search results collected.", wm_e, wmlinks)

    sm_e = _latest(evidence, "social_media", target)
    if sm_e and sm_e["data"].get("found"):
        sm = sm_e["data"]
        matches = sm.get("matches") or []
        platforms = sm.get("platforms") or []
        prof_links = [{"label": f"{m.get('platform')}: {m.get('title', '')[:30]}", "url": m.get("url")}
                      for m in matches[:6] if m.get("url")]
        plat_links = [{"label": f"Search {p.get('platform')}", "url": p.get("search_url")}
                      for p in platforms if p.get("search_url")]
        matched_plats = sorted({m.get("platform") for m in matches if m.get("platform")})
        detail = (f"Live public matches on: {', '.join(matched_plats[:6])}. " if matched_plats else "No unauthenticated API profile matches; ") + \
                 f"Direct search links generated for {len(platforms)} professional & social platforms."
        add("social_media", "info", f"Social media: {len(matches)} live match(es) across {len(platforms)} platforms",
            detail[:300], sm_e, prof_links + plat_links)

    gh_e = _latest(evidence, "github", target)
    if gh_e and gh_e["data"].get("found"):
        gh = gh_e["data"]
        users = gh.get("users") or []
        repos = gh.get("repos") or []
        parts = []
        if users:
            parts.append("Users: " + ", ".join(u["login"] for u in users[:4] if u.get("login")))
        if repos:
            parts.append("Top repos: " + ", ".join(f"{r['name']} (★{r.get('stars', 0)})" for r in repos[:3] if r.get("name")))
        glinks = ([{"label": f"@{u['login']}", "url": u["url"]} for u in users[:3] if u.get("url")]
                  + [{"label": r["name"], "url": r["url"]} for r in repos[:3] if r.get("url")])
        add("github", "info", f"GitHub: {len(users)} user(s), {len(repos)} repo(s) matched",
            "; ".join(parts)[:300], gh_e, glinks)

    hn_e = _latest(evidence, "hackernews", target)
    if hn_e and hn_e["data"].get("found"):
        hn = hn_e["data"]
        stories = hn.get("stories") or []
        top_t = stories[0]["title"] if stories else ""
        hlinks = [{"label": f"HN: {s.get('title', '')[:35]}", "url": s.get("hn_url") or s.get("url")}
                  for s in stories[:4] if s.get("hn_url") or s.get("url")]
        add("hackernews", "info", f"Hacker News: {hn.get('total_hits', len(stories))} story match(es)",
            f"Top: {top_t}" if top_t else "", hn_e, hlinks)

    gleif_e = _latest(evidence, "gleif", target)
    if gleif_e and gleif_e["data"].get("found"):
        gl = gleif_e["data"]
        ents = gl.get("entities") or []
        names = ", ".join(f"{e.get('legal_name')} ({e.get('jurisdiction')})" for e in ents[:3] if e.get("legal_name"))
        gllinks = [{"label": f"LEI: {e.get('legal_name', '')[:30]}", "url": e.get("url")}
                   for e in ents[:4] if e.get("url")]
        add("gleif", "info", f"GLEIF legal entity registry: {gl.get('total_results', len(ents))} record(s)",
            names[:300], gleif_e, gllinks)

    arc_org_e = _latest(evidence, "archive_org", target)
    if arc_org_e and arc_org_e["data"].get("found"):
        ao = arc_org_e["data"]
        alinks = [{"label": f"Archive: {it.get('title', '')[:30]}", "url": it.get("url")}
                  for it in (ao.get("items") or [])[:4] if it.get("url")]
        add("archive_org", "info", f"Internet Archive catalog: {ao.get('total_found', 0)} item(s)",
            ", ".join(it.get("title", "") for it in (ao.get("items") or [])[:3])[:300], arc_org_e, alinks)

    cr_e = _latest(evidence, "crossref", target)
    if cr_e and cr_e["data"].get("found"):
        cr = cr_e["data"]
        works = cr.get("works") or []
        clinks = [{"label": f"DOI: {w.get('title', '')[:30]}", "url": w.get("url")}
                  for w in works[:4] if w.get("url")]
        add("crossref", "info", f"Crossref scholarly works: {cr.get('total_results', len(works))} match(es)",
            (works[0].get("title") or "")[:300] if works else "", cr_e, clinks)

    pm_e = _latest(evidence, "pubmed", target)
    if pm_e and pm_e["data"].get("found"):
        pm = pm_e["data"]
        arts = pm.get("articles") or []
        plinks = [{"label": f"PubMed #{a.get('pmid')}", "url": a.get("url")} for a in arts[:4] if a.get("url")]
        add("pubmed", "info", f"PubMed publications: {pm.get('total_results', len(arts))} match(es)",
            (arts[0].get("title") or "")[:300] if arts else "", pm_e, plinks)

    pypi_e = _latest(evidence, "pypi", target)
    if pypi_e and pypi_e["data"].get("found"):
        py = pypi_e["data"]
        pylinks = []
        if py.get("package_url"):
            pylinks.append({"label": f"PyPI: {py.get('name')}", "url": py["package_url"]})
        if py.get("home_page") and str(py["home_page"]).startswith(("http://", "https://")):
            pylinks.append({"label": "Homepage", "url": py["home_page"]})
        add("pypi", "info", f"PyPI package: {py.get('name')} v{py.get('version')}",
            (py.get("summary") or "")[:300], pypi_e, pylinks)

    npm_e = _latest(evidence, "npm", target)
    if npm_e and npm_e["data"].get("found"):
        npd = npm_e["data"]
        pkgs = npd.get("packages") or []
        nlinks = [{"label": f"npm: {p.get('name')}", "url": p.get("url")} for p in pkgs[:4] if p.get("url")]
        add("npm", "info", f"npm registry: {npd.get('total', len(pkgs))} package match(es)",
            ", ".join(f"{p.get('name')}@{p.get('version')}" for p in pkgs[:4])[:300], npm_e, nlinks)

    order = {"notice": 0, "info": 1}
    return sorted(out, key=lambda f: order[f["level"]])


def _code(s) -> str:
    return "`" + str(s if s is not None else "").replace("`", "'").replace("\n", " ")[:300] + "`"


def _cell(s) -> str:
    return str(s if s is not None else "").replace("|", "\\|").replace("\n", " ")


def render_markdown(report: dict) -> str:
    inv, ev = report["investigation"], report["evidence"]
    L = [f"# {_cell(inv['title'])}", "",
         f"- **Target:** {_code(inv['target'])}", f"- **Objective:** {_cell(inv['purpose'])}",
         f"- **Created:** {inv['created_at']}", f"- **Report generated:** {report['generated_at']}",
         f"- **Evidence integrity:** {'verified' if report['integrity']['ok'] else 'PROBLEMS FOUND'} "
         f"({report['integrity']['checked']} records checked)", "", "## Key observations", ""]
    if report["findings"]:
        L += ["| Level | Observation | Detail | Evidence |", "|---|---|---|---|"]
        for f in report["findings"]:
            lks = " ".join(f"[{_cell(lk['label'])}]({lk['url']})" for lk in (f.get("links") or [])[:4])
            det = _cell(f["detail"]) + (f" ({lks})" if lks else "")
            L.append(f"| {f['level']} | {_cell(f['title'])} | {det} | #{f['evidence_id']} |")
    else:
        L.append("_No observations: run the passive collection first._")
    subs = next((e["data"].get("subdomains") for e in sorted(ev, key=lambda e: -e["id"])
                 if e["connector"] == "certificate_transparency" and e["data"].get("subdomains")), [])
    if subs:
        L += ["", f"## Subdomain names seen in certificates ({len(subs)})", ""]
        L += [f"- {_code(s)}" for s in subs[:300]]
        if len(subs) > 300:
            L.append(f"- … and {len(subs) - 300} more (see JSON export)")
    ai_a = report.get("ai_analysis")
    if ai_a:
        a = ai_a["analysis"]
        L += ["", "## AI-assisted analysis (unverified)", "",
              f"_Generated {ai_a['created_at']} by `{_cell(ai_a['model'])}` from the stored evidence"
              + (" — **stale: evidence has changed since**" if ai_a.get("stale") else "")
              + ". Machine-written; every claim cites evidence ids but has not been checked by a person._", "",
              _cell(a["summary"]), ""]
        L += [f"- ({c['confidence']}) {_cell(c['text'])} — evidence {', '.join('#' + str(i) for i in c['evidence_ids'])}"
              for c in a["claims"]]
        if a["gaps"]:
            L += ["", "**Gaps**", ""] + [f"- {_cell(g)}" for g in a["gaps"]]
        if a["next_steps"]:
            L += ["", "**Suggested passive next steps**", ""] + [f"- {_cell(s)}" for s in a["next_steps"]]
        if a.get("dropped_claims"):
            L += ["", f"_{a['dropped_claims']} model claim(s) were discarded for citing no valid evidence._"]
    if report.get("contradictions"):
        L += ["", "## Contradictions between sources", ""]
        for c in report["contradictions"]:
            L += [f"- **{_cell(c['title'])}**"] + [f"  - {_cell(v['claim'])} (evidence #{v['evidence_id']}, {v['source']})" for v in c["versions"]]
            if c.get("note"):
                L.append(f"  - _{_cell(c['note'])}_")
    g = report.get("graph")
    if g and g["edges"]:
        L += ["", "## Relationships", "", "Status key: verified = direct observation; corroborated = two connectors agree; "
              "unverified = single indirect source; contradicted = sources disagree; hypothesis = needs investigation.", "",
              "| Status | Relationship | Basis | Evidence |", "|---|---|---|---|"]
        nv = {n["key"]: n["value"] for n in g["nodes"]}
        for e in g["edges"][:150]:
            L.append(f"| {e['status']} | {_code(nv[e['source']])} {e['type'].replace('_', ' ')} {_code(nv[e['target']])} | "
                     f"{_cell(e['basis'])} | {', '.join('#' + str(i) for i in e['evidence_ids'][:6])} |")
        if len(g["edges"]) > 150:
            L.append(f"| … | {len(g['edges']) - 150} more (see JSON export) | | |")
    if report.get("entities") or report.get("entities_pending"):
        L += ["", "## Related organisations and third-party domains (confirmed by a person)", ""]
        L += [f"- {x['kind']}: {_code(x['value'])} — " + "; ".join(f"{_cell(s['basis'])} (evidence #{s['evidence_id']})" for s in x["sources"][:3])
              for x in report.get("entities", [])] or ["_None confirmed._"]
        if report.get("entities_pending"):
            L += ["", f"_{report['entities_pending']} candidate(s) are still awaiting review and are not listed._"]
    tl = [t for t in report.get("timeline", []) if t["category"] != "collection"][:25]
    if tl:
        L += ["", "## Timeline (most recent 25 non-collection events)", ""]
        L += [f"- {t['date'][:10]} · {_cell(t['title'])} · {_code(t['entity'])} · evidence #{t['evidence_id']}" for t in tl]
    L += ["", "## Evidence index", "", "| # | Connector | Status | Observed (UTC) | SHA-256 |", "|---|---|---|---|---|"]
    L += [f"| {e['id']} | {e['connector']} | {e['status']} | {e['observed_at']} | {e['sha256'][:16]}… |" for e in ev]
    if report.get("tasks"):
        L += ["", "## Investigation plan and tasks", "", "| Task | Subject | Depth | Scope | Status |", "|---|---|---|---|---|"]
        L += [f"| {t['connector']} | {_code(t['subject'])} | {t['depth']} | {'in' if t['in_scope'] else 'OUT'} | {t['status']} |"
              for t in report["tasks"][:100]]
    L += ["", "## Collection runs", ""]
    L += [f"- {r['finished_at']} · {r['connector']} · {r['status']}" + (f" · {_cell(r['message'])}" if r.get("message") else "")
          for r in report["runs"]] or ["_None_"]
    L += ["", "## Limitations", ""] + [f"- {x}" for x in report["limitations"]]
    return "\n".join(L) + "\n"


# ------------------------------------------------------------------ printable HTML (for "Print → Save as PDF")
def render_html(report: dict) -> str:
    from html import escape as h
    inv = report["investigation"]
    nv = {n["key"]: n["value"] for n in report.get("graph", {}).get("nodes", [])}

    def rows(items, cols):
        return "".join("<tr>" + "".join(f"<td>{c}</td>" for c in cols(i)) + "</tr>" for i in items)

    out = [f"<h1>{h(inv['title'])}</h1>", '<button id="printBtn" class="noprint">Print / Save as PDF</button>',
           "<dl>", f"<dt>Target</dt><dd><code>{h(inv['target'])}</code> (scope: the domain and its subdomains)</dd>",
           f"<dt>Objective</dt><dd>{h(inv['purpose'])}</dd><dt>Created</dt><dd>{h(inv['created_at'])}</dd>",
           f"<dt>Generated</dt><dd>{h(report['generated_at'])}</dd>",
           f"<dt>Evidence integrity</dt><dd>{'verified' if report['integrity']['ok'] else '<b>PROBLEMS FOUND</b>'} "
           f"({report['integrity']['checked']} records checked)</dd></dl>",
           f"<p>{h(report['summary'])}</p>", "<h2>Key observations</h2>"]
    out.append("<table><tr><th>Level</th><th>Observation</th><th>Detail</th><th>Evidence</th></tr>" + rows(
        report["findings"],
        lambda f: [
            h(f["level"]),
            h(f["title"]),
            h(f["detail"]) + (
                " <small>" + " ".join(
                    f'<a href="{h(lk["url"])}" target="_blank" rel="noopener noreferrer">{h(lk["label"])}</a>'
                    for lk in (f.get("links") or [])[:6]
                ) + "</small>"
                if f.get("links") else ""
            ),
            f"#{f['evidence_id']}",
        ]) + "</table>"
        if report["findings"] else "<p><i>None.</i></p>")
    if report.get("contradictions"):
        out.append("<h2>Contradictions between sources</h2>")
        for c in report["contradictions"]:
            out.append(f"<h3>{h(c['title'])}</h3><ul>" + "".join(
                f"<li>{h(v['claim'])} <small>(evidence #{v['evidence_id']}, {h(v['source'])})</small></li>" for v in c["versions"]) +
                "</ul>" + (f"<p><i>{h(c['note'])}</i></p>" if c.get("note") else ""))
    g = report.get("graph")
    if g and g["edges"]:
        out.append("<h2>Relationships</h2><p class='small'>verified = direct observation · corroborated = two connectors agree · "
                   "unverified = single indirect source · contradicted = sources disagree · hypothesis = needs investigation</p>"
                   "<table><tr><th>Status</th><th>Relationship</th><th>Basis</th><th>Evidence</th></tr>" + rows(
                       g["edges"][:200], lambda e: [f"<span class='st st-{h(e['status'])}'>{h(e['status'])}</span>",
                                                    f"<code>{h(nv.get(e['source'], ''))}</code> {h(e['type'].replace('_', ' '))} <code>{h(nv.get(e['target'], ''))}</code>",
                                                    h(e["basis"]), ", ".join("#" + str(i) for i in e["evidence_ids"][:6])]) + "</table>")
    if report.get("entities") or report.get("entities_pending"):
        out.append("<h2>Related organisations and third-party domains <small>(confirmed by a person)</small></h2>")
        out.append("<ul>" + "".join(
            f"<li>{h(x['kind'])}: <code>{h(x['value'])}</code> <small>— " + "; ".join(
                f"{h(sx['basis'])} (evidence #{sx['evidence_id']})" for sx in x["sources"][:3]) + "</small></li>"
            for x in report.get("entities", [])) + "</ul>" if report.get("entities") else "<p class='small'>None confirmed.</p>")
        if report.get("entities_pending"):
            out.append(f"<p class='small'>{int(report['entities_pending'])} candidate(s) are still awaiting review and are not listed.</p>")
    tl = [t for t in report.get("timeline", []) if t["category"] != "collection"][:30]
    if tl:
        out.append("<h2>Timeline</h2><ul>" + "".join(f"<li>{h(t['date'][:10])} — {h(t['title'])} <code>{h(t['entity'])}</code> <small>#{t['evidence_id']}</small></li>" for t in tl) + "</ul>")
    ai_a = report.get("ai_analysis")
    if ai_a:
        a = ai_a["analysis"]
        out.append(f"<h2>AI-assisted analysis <small>(unverified)</small></h2><p class='warn'>Machine-written by {h(ai_a['model'])} on {h(ai_a['created_at'])}"
                   f"{' — <b>stale: evidence has changed since</b>' if ai_a.get('stale') else ''}. Every claim cites evidence ids but has not been checked by a person.</p>"
                   f"<p>{h(a['summary'])}</p><ul>" + "".join(
                       f"<li>({h(c['confidence'])}) {h(c['text'])} <small>evidence {', '.join('#' + str(i) for i in c['evidence_ids'])}</small></li>" for c in a["claims"]) + "</ul>")
        for label, key in (("Gaps", "gaps"), ("Suggested passive next steps", "next_steps")):
            if a.get(key):
                out.append(f"<h3>{label}</h3><ul>" + "".join(f"<li>{h(x)}</li>" for x in a[key]) + "</ul>")
    out.append("<h2>Evidence index</h2><table><tr><th>#</th><th>Connector</th><th>Subject</th><th>Status</th><th>Observed (UTC)</th><th>SHA-256</th></tr>" + rows(
        report["evidence"], lambda e: [str(e["id"]), h(e["connector"]), h(e["subject"]), h(e["status"]), h(e["observed_at"]), f"<code>{h(e['sha256'][:16])}…</code>"]) + "</table>")
    if report.get("tasks"):
        out.append("<h2>Investigation plan and tasks</h2><table><tr><th>Task</th><th>Subject</th><th>Depth</th><th>Scope</th><th>Origin</th><th>Status</th></tr>" + rows(
            report["tasks"][:150], lambda t: [h(t["connector"]), f"<code>{h(t['subject'])}</code>", str(t["depth"]), "in" if t["in_scope"] else "<b>OUT</b>", h(t.get("origin", "planner")), h(t["status"])]) + "</table>")
    out.append("<h2>Limitations</h2><ul>" + "".join(f"<li>{h(x)}</li>" for x in report["limitations"]) + "</ul>")
    return ('<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            f'<title>{h(inv["title"])} — report</title><link rel="stylesheet" href="/static/report.css"></head><body><main>'
            + "".join(out) + '</main><script src="/static/report.js"></script></body></html>')
