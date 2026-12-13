"""Entity candidates (organisations and third-party domains) with mandatory human review.

What this is: a deterministic reader of the STRUCTURED fields the connectors already stored. It never calls a
model and never reads free text, so it cannot "discover" a person.

Hard limits, by construction:
  * Only two kinds exist: 'domain' (a third-party domain) and 'organisation'. There is no person kind.
  * Mailboxes are never kept. DMARC report addresses are reduced to the DOMAIN part and security.txt contacts
    are ignored entirely; the local part (which can be a person's name) is discarded before anything is stored.
  * Nothing is created from client input: the only way in is `extract()` over stored evidence.
  * Every candidate starts as 'proposed' and counts for nothing (reports) until a person confirms it.
    A rejected candidate is never proposed again.
"""
from __future__ import annotations

import re
from urllib.parse import urlparse

from . import connectors
from .intel import _host, _mx_host, in_scope, latest_by_subject

KINDS = ("domain", "organisation")
STATUSES = ("proposed", "confirmed", "rejected")
MAX_CANDIDATES = 200
_EMAIL_OR_URLISH = re.compile(r"[@:/\\]|https?|www\.", re.I)
_PHONEISH = re.compile(r"\d{5,}")


def _domain(value: str) -> str | None:
    # Service labels such as "_spf" in "_spf.google.com" are not hostnames; the organisation is the rest.
    value = re.sub(r"^(?:_[a-z0-9-]+\.)+", "", str(value).strip().lower())
    try:
        return connectors.normalise_domain(value)
    except ValueError:
        return None


def _org_ok(value: str) -> bool:
    """An organisation label must be short plain text: no addresses, URLs or long digit runs."""
    return 2 <= len(value) <= 80 and not _EMAIL_OR_URLISH.search(value) and not _PHONEISH.search(value)


def _url_host(url: str) -> str | None:
    p = urlparse(url if "://" in url else "//" + url)
    return _domain(p.hostname) if p.scheme in ("", "http", "https") and p.hostname else None


def _issuer_orgs(issuers) -> list[str]:
    out = []
    for item in issuers or []:
        name = item[0] if isinstance(item, (list, tuple)) and item else str(item)
        m = re.search(r"(?:^|,\s*)O=([^,]+)", str(name))
        if m:
            out.append(m.group(1).strip().strip('"'))
    return out


def extract(target: str, evidence: list[dict]) -> list[dict]:
    """Candidates from the newest evidence. Returns [{kind, value, sources: [{evidence_id, basis}]}]."""
    found: dict[tuple[str, str], dict] = {}

    def add(kind: str, value: str | None, ev: dict, basis: str) -> None:
        if not value:
            return
        if kind == "domain":
            value = _domain(value) or ""
            # in-scope names are the planner's business; the target itself is not a "related" entity
            if not value or in_scope(value, target):
                return
        elif not _org_ok(value):
            return
        c = found.setdefault((kind, value), {"kind": kind, "value": value, "sources": []})
        src = {"evidence_id": ev["id"], "basis": basis}
        if src not in c["sources"] and len(c["sources"]) < 6:
            c["sources"].append(src)

    for (conn, subject), e in sorted(latest_by_subject(evidence).items(), key=lambda kv: kv[1]["id"]):
        d = e["data"]
        if conn == "dns":
            for mx in d.get("MX", []):
                add("domain", _mx_host(mx), e, f"mail exchanger (MX) of {subject}")
            for ns in d.get("NS", []):
                add("domain", _host(ns), e, f"name server (NS) of {subject}")
            for cn in d.get("CNAME", []):
                add("domain", _host(cn), e, f"CNAME target of {subject}")
            for txt in d.get("TXT", []):
                if str(txt).lower().lstrip('" ').startswith("v=spf1"):
                    for m in re.finditer(r"(?:include:|redirect=)([^\s\"]+)", str(txt), re.I):
                        add("domain", m.group(1), e, f"SPF include/redirect in the TXT record of {subject}")
            for rec in d.get("DMARC", []):
                for m in re.finditer(r"\bru[af]=([^;]+)", str(rec), re.I):
                    for addr in m.group(1).split(","):
                        host = addr.strip().removeprefix("mailto:").rpartition("@")[2]      # domain part only; mailbox discarded
                        add("domain", host, e, f"DMARC report destination domain for {subject}")
        elif conn == "rdap":
            reg = (d.get("registrar") or {}).get("name")
            if reg:
                add("organisation", str(reg).strip(), e, "registrar named in the RDAP record")
        elif conn == "certificate_transparency":
            for org in _issuer_orgs(d.get("issuers")):
                add("organisation", org, e, "organisation that issued certificates for the target")
        elif conn == "archive":
            for h in d.get("hosts", []):
                add("domain", h, e, "host seen in Internet Archive captures")
        elif conn == "website":
            hp = d.get("homepage") or {}
            for item in hp.get("external_hosts", []):
                add("domain", item.get("host"), e, "referenced by the home page (" + ", ".join(item.get("via", [])) + ")")
            for field in ("policy", "canonical", "encryption", "acknowledgments"):
                for url in (d.get("security_txt") or {}).get("fields", {}).get(field, []):
                    add("domain", _url_host(url), e, f"host named in security.txt {field}")   # 'contact' is never read
            for sm in (d.get("robots") or {}).get("sitemaps", []):
                add("domain", _url_host(str(sm)), e, "sitemap listed in robots.txt")
        elif conn == "web_mentions" and d.get("found"):
            for dom in d.get("domains", []):
                add("domain", dom, e, "domain found in public web search results")
        elif conn == "github" and d.get("found"):
            for r in d.get("repos", []):
                if r.get("homepage"):
                    add("domain", _url_host(r["homepage"]), e, f"homepage of GitHub repo {r.get('name', '')}")
        elif conn == "hackernews" and d.get("found"):
            for st in d.get("stories", []):
                if st.get("url"):
                    add("domain", _url_host(st["url"]), e, "domain linked from Hacker News story")
        elif conn == "gleif" and d.get("found"):
            for ent in d.get("entities", []):
                if ent.get("legal_name"):
                    add("organisation", str(ent["legal_name"]).strip(), e,
                        f"legal entity in GLEIF LEI registry ({ent.get('lei', '')})")
        elif conn == "pypi" and d.get("found"):
            if d.get("home_page"):
                add("domain", _url_host(d["home_page"]), e, f"homepage listed on PyPI for {d.get('name', '')}")
        elif conn == "npm" and d.get("found"):
            for pkg in d.get("packages", []):
                if pkg.get("homepage"):
                    add("domain", _url_host(pkg["homepage"]), e, f"homepage listed on npm for {pkg.get('name', '')}")
        elif conn == "crossref" and d.get("found"):
            for w in d.get("works", []):
                if w.get("publisher"):
                    add("organisation", str(w["publisher"]).strip(), e, "publisher named in Crossref metadata")
    return sorted(found.values(), key=lambda c: (c["kind"], c["value"]))[:MAX_CANDIDATES]
