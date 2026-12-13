"""Passive, public-source connectors. Each returns (payload, source_url, status).

status is 'completed' or 'no_data'. A failure raises, and the caller records it as a failed run.
"""
from __future__ import annotations

import json
import re
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from typing import Any
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

import dns.exception
import dns.resolver
import requests

USER_AGENT = "AI-OSINT-LocalWorkbench/0.2 (passive research; contact: local-user)"
RETRY_DELAY = 1.5            # seconds, multiplied by attempt number; tests set this to 0
MAX_BYTES = 25_000_000       # refuse absurdly large responses (huge domains on crt.sh)
RETRY_STATUS = {429, 500, 502, 503, 504}

Result = tuple[dict, "str | None", str]


# ------------------------------------------------------------------ domain handling
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$")
RESERVED_SUFFIXES = (".local", ".internal", ".localhost", ".localdomain", ".lan", ".home.arpa",
                     ".invalid", ".test", ".example", ".onion")


def normalise_domain(value: str) -> str:
    """Return an ASCII (punycode) hostname or raise ValueError with a user-facing message."""
    value = value.strip()
    if "://" in value:
        value = urlparse(value).hostname or ""
    else:
        value = re.split(r"[/?#]", value, maxsplit=1)[0]
        value = value.rsplit("@", 1)[-1]
        if value.count(":") == 1:
            value = value.split(":")[0]
    value = value.rstrip(".").lower()
    if not value:
        raise ValueError("Enter a valid domain name, such as example.com.")
    try:
        value = value.encode("idna").decode("ascii")      # bücher.de -> xn--bcher-kva.de
    except UnicodeError:
        raise ValueError("Enter a valid domain name, such as example.com.") from None
    if not DOMAIN_RE.fullmatch(value):
        raise ValueError("Enter a valid domain name, such as example.com (IP addresses are not supported).")
    if value == "localhost" or value.endswith(RESERVED_SUFFIXES):
        raise ValueError("Local, internal or reserved hostnames are not supported.")
    return value


# ------------------------------------------------------------------ HTTP helper
def http_get(url: str, params: dict | None = None, timeout: int = 15, retries: int = 2,
             ok_statuses: tuple[int, ...] = (200,)) -> tuple[int, bytes, str]:
    """GET with retry/backoff on transient errors and a response-size cap."""
    last: Exception | None = None
    for attempt in range(retries + 1):
        try:
            with requests.get(url, params=params, timeout=timeout, stream=True,
                              headers={"User-Agent": USER_AGENT, "Accept": "application/json"}) as r:
                if r.status_code in RETRY_STATUS and attempt < retries:
                    last = requests.HTTPError(f"HTTP {r.status_code}")
                    time.sleep(RETRY_DELAY * (attempt + 1))
                    continue
                if r.status_code not in ok_statuses:
                    raise requests.HTTPError(f"HTTP {r.status_code} from {urlparse(url).hostname}")
                body = bytearray()
                for chunk in r.iter_content(65536):
                    body += chunk
                    if len(body) > MAX_BYTES:
                        raise ValueError(f"Response larger than {MAX_BYTES // 1_000_000} MB; not stored")
                return r.status_code, bytes(body), r.url
        except (requests.ConnectionError, requests.Timeout) as exc:
            last = exc
            if attempt < retries:
                time.sleep(RETRY_DELAY * (attempt + 1))
    assert last is not None
    raise last


# ------------------------------------------------------------------ DNS
DNS_TYPES = ("A", "AAAA", "CNAME", "MX", "NS", "SOA", "TXT", "CAA")


def _rdata_text(rtype: str, rdata: Any) -> str:
    if rtype == "TXT":                        # join multi-string TXT properly (long SPF/DKIM)
        return b"".join(rdata.strings).decode("utf-8", "replace")
    return rdata.to_text()


def _lookup(resolver: dns.resolver.Resolver, name: str, rtype: str) -> tuple[str, list[str], str | None]:
    try:
        answers = resolver.resolve(name, rtype)
        return rtype, sorted(_rdata_text(rtype, r) for r in answers), None
    except dns.resolver.NoAnswer:
        return rtype, [], None
    except dns.resolver.NXDOMAIN:
        return rtype, [], "NXDOMAIN"
    except dns.resolver.NoNameservers:
        return rtype, [], "SERVFAIL"
    except dns.exception.Timeout:
        return rtype, [], "timeout"
    except Exception as exc:                  # noqa: BLE001 - recorded, not hidden
        return rtype, [], type(exc).__name__


def run_dns(domain: str) -> Result:
    resolver = dns.resolver.Resolver()
    resolver.lifetime, resolver.timeout = 6.0, 3.0
    jobs = [(domain, t) for t in DNS_TYPES] + [(f"_dmarc.{domain}", "TXT")]
    with ThreadPoolExecutor(max_workers=len(jobs)) as ex:
        out = list(ex.map(lambda j: (j[0], *_lookup(resolver, j[0], j[1])), jobs))
    payload: dict[str, Any] = {}
    errors: dict[str, str] = {}
    for name, rtype, values, err in out:
        key = "DMARC" if name.startswith("_dmarc.") else rtype
        payload[key] = values
        if err:
            errors[key] = err
    apex_errors = {t: errors[t] for t in DNS_TYPES if t in errors}
    answered = [t for t in DNS_TYPES if t not in errors]      # NoAnswer still counts as an answer
    if "NXDOMAIN" in apex_errors.values():
        payload["exists"] = False
    elif answered:
        payload["exists"] = any(payload[t] for t in DNS_TYPES)
    else:                                                      # every lookup timed out / failed
        raise RuntimeError(f"DNS resolution failed for {domain}: {sorted(set(apex_errors.values()))}")
    if errors:
        payload["errors"] = errors
    return payload, None, "completed"


# ------------------------------------------------------------------ RDAP
def _vcard_fn(entity: dict) -> str | None:
    for item in (entity.get("vcardArray") or [None, []])[1]:
        if isinstance(item, list) and item and item[0] == "fn":
            return item[3]
    return None


def run_rdap(domain: str) -> Result:
    status, body, final = http_get(f"https://rdap.org/domain/{domain}", timeout=12, ok_statuses=(200, 404))
    if status == 404:
        return ({"found": False, "note": "RDAP returned 404: the domain is unregistered, or its TLD has no RDAP "
                 "service. These cases cannot be told apart from this response."}, final, "no_data")
    data = json.loads(body)
    events = {e.get("eventAction"): e.get("eventDate") for e in data.get("events", []) if e.get("eventAction")}
    registrar = None
    for ent in data.get("entities", []):
        if "registrar" in (ent.get("roles") or []):
            ids = [p.get("identifier") for p in ent.get("publicIds", []) if p.get("type") == "IANA Registrar ID"]
            registrar = {"name": _vcard_fn(ent), "iana_id": ids[0] if ids else None}
            break
    # Registrant/admin/tech contacts and all other vCard data are deliberately NOT stored.
    return ({
        "found": True,
        "ldhName": data.get("ldhName"),
        "handle": data.get("handle"),
        "status": data.get("status", []),
        "registrar": registrar,
        "key_dates": {k: events.get(k) for k in ("registration", "expiration", "last changed") if events.get(k)},
        "events": data.get("events", []),
        "nameservers": sorted(x["ldhName"].lower() for x in data.get("nameservers", []) if x.get("ldhName")),
        "dnssec_signed": (data.get("secureDNS") or {}).get("delegationSigned"),
        "port43": data.get("port43"),
        "remarks": [r.get("description", []) for r in data.get("remarks", [])],
        "notice": "Contact and vCard fields intentionally omitted (registrar organisation name only).",
    }, final, "completed")


# ------------------------------------------------------------------ Certificate Transparency
def run_ct(domain: str) -> Result:
    status, body, final = http_get("https://crt.sh/", params={"q": f"%.{domain}", "output": "json"},
                                   timeout=30, retries=3)
    text = body.decode("utf-8", "replace").strip()
    rows = json.loads(text) if text else []
    if not isinstance(rows, list):
        raise ValueError("Unexpected crt.sh response shape")
    names: set[str] = set()
    wildcards: set[str] = set()
    certs: dict[str, dict] = {}
    for row in rows:
        certs[str(row.get("id"))] = {k: row.get(k) for k in
                                     ("id", "common_name", "name_value", "not_before", "not_after", "issuer_name")}
        for line in str(row.get("name_value") or "").splitlines():
            n = line.strip().lower().rstrip(".")
            wild = n.startswith("*.")
            base = n[2:] if wild else n
            if base == domain or base.endswith("." + domain):
                (wildcards if wild else names).add(n)
    names.discard(domain)
    items = sorted(certs.values(), key=lambda c: c.get("not_before") or "", reverse=True)
    issuers = Counter((c.get("issuer_name") or "unknown") for c in items)
    return ({
        "count_returned": len(rows),
        "unique_certificates": len(items),
        "certificates_saved": min(len(items), 500),
        "truncated": len(items) > 500,
        # Derived from ALL returned rows, even when the stored certificate list is capped.
        "subdomains": sorted(names),
        "wildcard_names": sorted(wildcards),
        "issuers": issuers.most_common(10),
        "first_not_before": min((c["not_before"] for c in items if c.get("not_before")), default=None),
        "latest_not_before": max((c["not_before"] for c in items if c.get("not_before")), default=None),
        "certificates": items[:500],
    }, final, "completed" if items else "no_data")


# ------------------------------------------------------------------ Internet Archive (Wayback CDX)
CDX_LIMIT = 5000


def run_archive(domain: str) -> Result:
    status, body, final = http_get("https://web.archive.org/cdx/search/cdx", timeout=45, retries=2, params={
        "url": domain, "matchType": "domain", "output": "json", "fl": "timestamp,original,statuscode",
        "collapse": "urlkey", "limit": str(CDX_LIMIT)})
    text = body.decode("utf-8", "replace").strip()
    rows = json.loads(text) if text else []
    if not isinstance(rows, list):
        raise ValueError("Unexpected Wayback CDX response shape")
    rows = rows[1:] if rows and rows[0] and rows[0][0] == "timestamp" else rows      # drop header row
    if not rows:
        return {"captures_returned": 0, "note": "No archived captures found."}, final, "no_data"
    hosts: set[str] = set()
    years: Counter = Counter()
    urls: list[str] = []
    stamps = []
    for r in rows:
        if len(r) < 2:
            continue
        ts, orig = str(r[0]), str(r[1])
        stamps.append(ts)
        years[ts[:4]] += 1
        h = (urlparse(orig).hostname or "").lower().rstrip(".")
        if h == domain or h.endswith("." + domain):
            hosts.add(h)
        urls.append(orig)

    def iso(t):
        return f"{t[0:4]}-{t[4:6]}-{t[6:8]}T{t[8:10] or '00'}:{t[10:12] or '00'}:{t[12:14] or '00'}+00:00" if len(t) >= 8 else None

    hosts.discard(domain)
    return ({
        "captures_returned": len(rows),
        "truncated": len(rows) >= CDX_LIMIT,
        "first_capture": iso(min(stamps)) if stamps else None,
        "last_capture": iso(max(stamps)) if stamps else None,
        "captures_by_year": dict(sorted(years.items())),
        "hosts": sorted(hosts)[:500],
        "sample_urls": sorted(set(urls), key=lambda u: (len(u), u))[:30],
        "note": "Archive captures show that a URL existed at some time, not that it exists now.",
    }, final, "completed")


# ------------------------------------------------------------------ Website (contacts the TARGET's own web server)
class _Page(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.title, self._in_title = "", False
        self.meta: dict[str, str] = {}
        self.refs: list[tuple[str, str]] = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "title":
            self._in_title = True
        elif tag == "meta" and a.get("name"):
            self.meta[a["name"].lower()] = (a.get("content") or "")[:300]
        for t, attr in (("a", "href"), ("script", "src"), ("link", "href"), ("img", "src"), ("iframe", "src")):
            if tag == t and a.get(attr):
                self.refs.append((t, a[attr]))

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False

    def handle_data(self, data):
        if self._in_title and len(self.title) < 300:
            self.title += data


def _robots(body: str) -> dict:
    disallow_root, agent_star, sitemaps = False, False, []
    for line in body.splitlines():
        line = line.split("#", 1)[0].strip()
        k, _, v = line.partition(":")
        k, v = k.strip().lower(), v.strip()
        if k == "user-agent":
            agent_star = v == "*"
        elif k == "disallow" and agent_star and v == "/":
            disallow_root = True
        elif k == "sitemap" and v:
            sitemaps.append(v[:300])
    return {"disallows_root": disallow_root, "sitemaps": sitemaps[:10]}


def _security_txt(body: str) -> dict:
    fields: dict[str, list[str]] = {}
    for line in body.splitlines():
        k, _, v = line.partition(":")
        k = k.strip().lower()
        if k in ("contact", "expires", "policy", "canonical", "preferred-languages", "encryption", "acknowledgments") and v.strip():
            fields.setdefault(k, []).append(v.strip()[:300])
    return {k: v[:5] for k, v in fields.items()}


SEC_HEADERS = ("strict-transport-security", "content-security-policy", "x-content-type-options", "x-frame-options",
               "referrer-policy", "permissions-policy")


def run_website(domain: str) -> Result:
    """Three plain GETs of public files/pages on the target's own host: /robots.txt, /.well-known/security.txt, /.
    Respects robots.txt for the homepage. No crawling, no JavaScript, no forms, no credentials."""
    from . import safefetch
    errors: dict[str, str] = {}
    out: dict[str, Any] = {"robots": {"fetched": False}, "security_txt": {"found": False}}

    def get(label: str, path: str):
        try:
            return safefetch.fetch(f"https://{domain}{path}", domain)
        except safefetch.FetchError as exc:
            errors[label] = str(exc)
            return None

    r = get("robots", "/robots.txt")
    if r and r["status"] == 200 and r["body"]:
        out["robots"] = {"fetched": True} | _robots(r["body"].decode("utf-8", "replace"))
    elif r:
        out["robots"] = {"fetched": True, "status": r["status"], "disallows_root": False, "sitemaps": []}
    s = get("security_txt", "/.well-known/security.txt")
    if s and s["status"] == 200:
        fields = _security_txt(s["body"].decode("utf-8", "replace"))
        if "contact" in fields:
            out["security_txt"] = {"found": True, "url": s["url"], "fields": fields}
    if out["robots"].get("disallows_root"):
        out["homepage"] = {"skipped": "robots.txt disallows / for all agents"}
    else:
        h = get("homepage", "/")
        if h:
            page = _Page()
            if h["body"] and "html" in h["content_type"]:
                page.feed(h["body"].decode("utf-8", "replace"))
            ext: dict[str, set[str]] = {}
            for tag, ref in page.refs:
                host = (urlparse(urljoin(h["url"], ref)).hostname or "").lower().rstrip(".")
                if host and not (host == domain or host.endswith("." + domain)):
                    ext.setdefault(host, set()).add(tag)
            out["homepage"] = {
                "final_url": h["url"], "status": h["status"], "redirects": h["redirects"],
                "redirect_not_followed": h["blocked_redirect"],
                "title": page.title.strip()[:200], "description": page.meta.get("description", ""),
                "generator": page.meta.get("generator", ""),
                "server": h["headers"].get("server", "")[:100], "x_powered_by": h["headers"].get("x-powered-by", "")[:100],
                "security_headers": {k: k in h["headers"] for k in SEC_HEADERS},
                "external_hosts": [{"host": k, "via": sorted(v)} for k, v in sorted(ext.items())][:50],
                "body_truncated": h["truncated"],
            }
    if errors:
        out["errors"] = errors
    if len(errors) == 3:
        raise RuntimeError("Website not reachable: " + "; ".join(sorted(set(errors.values()))))
    return out, f"https://{domain}/", "completed"


CONNECTORS = {"dns": run_dns, "rdap": run_rdap, "certificate_transparency": run_ct,
              "archive": run_archive, "website": run_website}
# One-click baseline = third-party public sources only. Connectors in CONTACTS_TARGET send requests to the
# target's own servers, so they only ever run as an individually approved task (never autopilot).
BASELINE = ("dns", "rdap", "certificate_transparency", "archive")
CONTACTS_TARGET = {"website"}
CONNECTOR_INFO = [
    {"id": "dns", "name": "DNS records (A, AAAA, CNAME, MX, NS, SOA, TXT, CAA, DMARC)", "type": "passive", "status": "available"},
    {"id": "rdap", "name": "Domain RDAP (registration dates, registrar, nameservers)", "type": "passive", "status": "available"},
    {"id": "certificate_transparency", "name": "Certificate Transparency (crt.sh)", "type": "passive", "status": "available"},
    {"id": "archive", "name": "Internet Archive captures (Wayback CDX)", "type": "passive", "status": "available"},
    {"id": "website", "name": "Website: robots.txt, security.txt, homepage headers/links (contacts the target's server)", "type": "target-contact", "status": "available"},
]
