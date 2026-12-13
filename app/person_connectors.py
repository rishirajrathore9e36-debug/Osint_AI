"""Public-data connectors for individual (person) and product investigations.

Each connector queries ONLY public, freely accessible, unauthenticated sources and returns
(payload, source_url, status). Nothing here touches private databases, credentialed APIs,
or anything behind a login wall.

Same contract as connectors.py:
  status = 'completed' | 'no_data'
  Failures raise an exception; the caller records it as a failed run.
"""
from __future__ import annotations

import json
import re
import time
from html.parser import HTMLParser
from urllib.parse import quote_plus, unquote, urlparse

import requests

USER_AGENT = "AI-OSINT-LocalWorkbench/0.2 (passive research; contact: local-user)"
RETRY_DELAY = 1.5
MAX_BYTES = 10_000_000
RETRY_STATUS = {429, 500, 502, 503, 504}

Result = tuple[dict, "str | None", str]


def _http_get(
    url: str,
    params: dict | None = None,
    timeout: int = 15,
    retries: int = 2,
    ok_statuses: tuple[int, ...] = (200,),
    headers: dict | None = None,
) -> tuple[int, bytes, str]:
    """GET with retry/backoff on transient errors and a response-size cap."""
    hdrs = {"User-Agent": USER_AGENT, "Accept": "application/json,text/html"}
    if headers:
        hdrs.update(headers)
    last: Exception | None = None
    for attempt in range(retries + 1):
        try:
            with requests.get(url, params=params, timeout=timeout, stream=True, headers=hdrs) as r:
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
                        raise ValueError(f"Response larger than {MAX_BYTES // 1_000_000} MB")
                return r.status_code, bytes(body), r.url
        except (requests.ConnectionError, requests.Timeout) as exc:
            last = exc
            if attempt < retries:
                time.sleep(RETRY_DELAY * (attempt + 1))
    assert last is not None
    raise last


def _safe_text(raw: str) -> str:
    return " ".join(re.sub(r"<[^>]+>", "", raw or "").split())


# ------------------------------------------------------------------ Wikipedia
def run_wikipedia(query: str) -> Result:
    """Search Wikipedia articles and fetch the top result summary."""
    url = "https://en.wikipedia.org/w/api.php"
    params = {
        "action": "query",
        "list": "search",
        "srsearch": query,
        "srlimit": "5",
        "format": "json",
        "utf8": "1",
    }
    _, body, final_url = _http_get(url, params=params, timeout=12)
    data = json.loads(body)
    results = data.get("query", {}).get("search", [])
    if not results:
        return {"found": False, "query": query}, final_url, "no_data"

    articles: list[dict] = []
    for r in results[:5]:
        title = r.get("title", "")
        articles.append({
            "title": title,
            "snippet": _safe_text(r.get("snippet", "")),
            "page_id": r.get("pageid"),
            "word_count": r.get("wordcount"),
            "url": f"https://en.wikipedia.org/wiki/{quote_plus(title.replace(' ', '_'))}",
        })

    summary: dict = {}
    if articles:
        try:
            slug = quote_plus(articles[0]["title"].replace(" ", "_"))
            status, sbody, _ = _http_get(
                f"https://en.wikipedia.org/api/rest_v1/page/summary/{slug}",
                timeout=10,
                retries=1,
                ok_statuses=(200, 404),
            )
            if status == 200 and sbody:
                sd = json.loads(sbody)
                summary = {
                    "title": sd.get("title", ""),
                    "description": sd.get("description", ""),
                    "extract": (sd.get("extract") or "")[:1500],
                    "url": sd.get("content_urls", {}).get("desktop", {}).get("page", ""),
                }
        except Exception:
            pass

    return {
        "found": True,
        "query": query,
        "result_count": len(results),
        "articles": articles,
        "top_summary": summary,
    }, final_url, "completed"


# ------------------------------------------------------------------ Wikidata
def run_wikidata(query: str) -> Result:
    """Search Wikidata structured knowledge graph entities."""
    url = "https://www.wikidata.org/w/api.php"
    params = {
        "action": "wbsearchentities",
        "search": query,
        "language": "en",
        "limit": "8",
        "format": "json",
    }
    _, body, final_url = _http_get(url, params=params, timeout=12)
    data = json.loads(body)
    items = data.get("search", [])
    if not items:
        return {"found": False, "query": query}, final_url, "no_data"

    entities = [
        {
            "id": it.get("id", ""),
            "label": it.get("label", ""),
            "description": (it.get("description") or "")[:300],
            "aliases": (it.get("aliases") or [])[:5],
            "url": f"https://www.wikidata.org/wiki/{it.get('id', '')}",
        }
        for it in items[:8]
    ]
    return {"found": True, "query": query, "entities": entities}, final_url, "completed"


# ------------------------------------------------------------------ DuckDuckGo Instant Answer
def run_duckduckgo(query: str) -> Result:
    """DuckDuckGo Instant Answer API — abstract, entity type, and related topics."""
    url = "https://api.duckduckgo.com/"
    params = {"q": query, "format": "json", "no_html": "1", "skip_disambig": "1"}
    status, body, final_url = _http_get(url, params=params, timeout=12, ok_statuses=(200, 202))
    if not body or not body.strip():
        return {"found": False, "query": query}, final_url, "no_data"
    try:
        data = json.loads(body)
    except json.JSONDecodeError:
        return {"found": False, "query": query}, final_url, "no_data"

    abstract = data.get("Abstract", "")
    heading = data.get("Heading", "")
    entity_type = data.get("Entity", "")
    related = data.get("RelatedTopics", [])

    topics: list[dict] = []
    for t in related[:10]:
        if isinstance(t, dict) and t.get("Text"):
            topics.append({"text": t["Text"][:300], "url": t.get("FirstURL", "")})
        elif isinstance(t, dict) and t.get("Topics"):
            for sub in t["Topics"][:3]:
                if isinstance(sub, dict) and sub.get("Text"):
                    topics.append({"text": sub["Text"][:300], "url": sub.get("FirstURL", "")})

    if not abstract and not heading and not topics:
        return {"found": False, "query": query}, final_url, "no_data"

    return {
        "found": True,
        "query": query,
        "heading": heading,
        "abstract": abstract[:2000],
        "source": data.get("AbstractSource", ""),
        "source_url": data.get("AbstractURL", ""),
        "entity_type": entity_type,
        "related_topics": topics,
    }, final_url, "completed"


# ------------------------------------------------------------------ Public web mentions (DuckDuckGo HTML)
class _DDGParser(HTMLParser):
    """Parses DuckDuckGo HTML search results cleanly."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.results: list[dict] = []
        self._in_title = False
        self._in_snippet = False
        self._current: dict = {}
        self._title_buf = ""
        self._snippet_buf = ""

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        cls = a.get("class") or ""
        if tag == "a" and "result__a" in cls:
            self._in_title = True
            self._title_buf = ""
            self._current = {"title": "", "url": a.get("href", "")}
        elif tag == "a" and "result__snippet" in cls:
            self._in_snippet = True
            self._snippet_buf = ""

    def handle_data(self, data):
        if self._in_title:
            self._title_buf += data
        elif self._in_snippet:
            self._snippet_buf += data

    def handle_endtag(self, tag):
        if tag == "a" and self._in_title:
            self._in_title = False
            self._current["title"] = " ".join(self._title_buf.split())[:200]
        elif tag == "a" and self._in_snippet:
            self._in_snippet = False
            if self._current.get("url"):
                self._current["snippet"] = " ".join(self._snippet_buf.split())[:300]
                self.results.append(self._current)
            self._current = {}


def run_web_mentions(query: str) -> Result:
    """Search DuckDuckGo HTML for public web mentions."""
    url = "https://html.duckduckgo.com/html/"
    status, body, final_url = _http_get(
        url, params={"q": query}, timeout=15, ok_statuses=(200, 202), headers={"Accept": "text/html"}
    )
    if status != 200 or not body:
        return {"found": False, "query": query, "note": f"Web search returned HTTP {status}."}, final_url, "no_data"

    parser = _DDGParser()
    parser.feed(body.decode("utf-8", "replace"))
    if not parser.results:
        return {"found": False, "query": query}, final_url, "no_data"

    cleaned: list[dict] = []
    domains: set[str] = set()
    for r in parser.results[:15]:
        u = r.get("url", "")
        if "uddg=" in u:
            m = re.search(r"uddg=([^&]+)", u)
            if m:
                u = unquote(m.group(1))
        host = (urlparse(u).hostname or "").lower().removeprefix("www.")
        if host:
            domains.add(host)
        cleaned.append({
            "title": r.get("title", ""),
            "url": u,
            "domain": host,
            "snippet": r.get("snippet", ""),
        })

    return {
        "found": True,
        "query": query,
        "result_count": len(cleaned),
        "domains": sorted(domains),
        "results": cleaned,
    }, final_url, "completed"


# ------------------------------------------------------------------ GitHub
def run_github(query: str) -> Result:
    """Search GitHub public users and repositories."""
    users: list[dict] = []
    repos: list[dict] = []
    rate_limited = False

    ustatus, ubody, _ = _http_get(
        "https://api.github.com/search/users",
        params={"q": query, "per_page": "5"},
        timeout=12,
        ok_statuses=(200, 403, 422),
    )
    if ustatus == 403:
        rate_limited = True
    elif ustatus == 200 and ubody:
        udata = json.loads(ubody)
        for u in (udata.get("items") or [])[:5]:
            users.append({
                "login": u.get("login", ""),
                "url": u.get("html_url", ""),
                "type": u.get("type", ""),
            })

    rstatus, rbody, _ = _http_get(
        "https://api.github.com/search/repositories",
        params={"q": query, "per_page": "5", "sort": "stars"},
        timeout=12,
        ok_statuses=(200, 403, 422),
    )
    if rstatus == 403:
        rate_limited = True
    elif rstatus == 200 and rbody:
        rdata = json.loads(rbody)
        for r in (rdata.get("items") or [])[:5]:
            repos.append({
                "name": r.get("full_name", ""),
                "description": (r.get("description") or "")[:200],
                "url": r.get("html_url", ""),
                "stars": r.get("stargazers_count", 0),
                "language": r.get("language") or "",
                "updated": r.get("updated_at") or "",
                "homepage": r.get("homepage") or "",
            })

    if not users and not repos:
        note = "GitHub public search rate limit reached." if rate_limited else None
        return {"found": False, "query": query, **({"note": note} if note else {})}, None, "no_data"

    return {
        "found": True,
        "query": query,
        "users": users,
        "repos": repos,
    }, "https://github.com/search?q=" + quote_plus(query), "completed"


# ------------------------------------------------------------------ Hacker News (Algolia API)
def run_hackernews(query: str) -> Result:
    """Search public Hacker News stories and discussions via Algolia."""
    url = "https://hn.algolia.com/api/v1/search"
    _, body, final_url = _http_get(url, params={"query": query, "tags": "story", "hitsPerPage": "10"}, timeout=12)
    data = json.loads(body)
    hits = data.get("hits", [])
    if not hits:
        return {"found": False, "query": query}, final_url, "no_data"

    stories = []
    for h in hits[:10]:
        stories.append({
            "title": (h.get("title") or "")[:200],
            "url": h.get("url") or f"https://news.ycombinator.com/item?id={h.get('objectID')}",
            "hn_url": f"https://news.ycombinator.com/item?id={h.get('objectID')}",
            "author": h.get("author") or "",
            "points": h.get("points") or 0,
            "num_comments": h.get("num_comments") or 0,
            "created_at": h.get("created_at") or "",
        })
    return {
        "found": True,
        "query": query,
        "total_hits": data.get("nbHits", len(stories)),
        "stories": stories,
    }, final_url, "completed"


# ------------------------------------------------------------------ GLEIF Legal Entity Identifier Registry
def run_gleif(query: str) -> Result:
    """Search the Global Legal Entity Identifier Foundation (GLEIF) public registry."""
    url = "https://api.gleif.org/api/v1/lei-records"
    _, body, final_url = _http_get(url, params={"filter[fulltext]": query, "page[size]": "10"}, timeout=15)
    data = json.loads(body)
    records = data.get("data", [])
    if not records:
        return {"found": False, "query": query}, final_url, "no_data"

    entities = []
    for rec in records[:10]:
        attr = rec.get("attributes") or {}
        ent = attr.get("entity") or {}
        reg = attr.get("registration") or {}
        addr = ent.get("headquartersAddress") or ent.get("legalAddress") or {}
        entities.append({
            "lei": attr.get("lei", ""),
            "legal_name": (ent.get("legalName") or {}).get("name", ""),
            "jurisdiction": ent.get("jurisdiction", ""),
            "status": ent.get("status", ""),
            "country": addr.get("country", ""),
            "city": addr.get("city", ""),
            "initial_registration": reg.get("initialRegistrationDate", ""),
            "url": f"https://search.gleif.org/#/record/{attr.get('lei', '')}",
        })

    return {
        "found": True,
        "query": query,
        "total_results": (data.get("meta") or {}).get("pagination", {}).get("total", len(entities)),
        "entities": entities,
    }, final_url, "completed"


# ------------------------------------------------------------------ Internet Archive Search
def run_archive_org(query: str) -> Result:
    """Search Internet Archive public catalog (texts, software, media, collections)."""
    url = "https://archive.org/advancedsearch.php"
    params = {
        "q": query,
        "fl[]": ["identifier", "title", "mediatype", "date", "creator"],
        "rows": "10",
        "output": "json",
    }
    _, body, final_url = _http_get(url, params=params, timeout=15)
    data = json.loads(body)
    resp = data.get("response") or {}
    docs = resp.get("docs") or []
    if not docs:
        return {"found": False, "query": query}, final_url, "no_data"

    items = []
    for d in docs[:10]:
        ident = d.get("identifier", "")
        creator = d.get("creator")
        if isinstance(creator, list):
            creator = ", ".join(str(x) for x in creator[:3])
        items.append({
            "identifier": ident,
            "title": str(d.get("title") or ident)[:200],
            "mediatype": d.get("mediatype", ""),
            "date": str(d.get("date") or "")[:20],
            "creator": str(creator or "")[:150],
            "url": f"https://archive.org/details/{ident}",
        })
    return {
        "found": True,
        "query": query,
        "total_found": resp.get("numFound", len(items)),
        "items": items,
    }, final_url, "completed"


# ------------------------------------------------------------------ Crossref (Academic / Technical Works)
def run_crossref(query: str) -> Result:
    """Search Crossref public scholarly works metadata."""
    url = "https://api.crossref.org/works"
    _, body, final_url = _http_get(url, params={"query": query, "rows": "5"}, timeout=15)
    data = json.loads(body)
    msg = data.get("message") or {}
    items = msg.get("items") or []
    if not items:
        return {"found": False, "query": query}, final_url, "no_data"

    works = []
    for it in items[:5]:
        titles = it.get("title") or []
        authors = [f"{a.get('given', '')} {a.get('family', '')}".strip() for a in (it.get("author") or [])[:5]]
        parts = ((it.get("published") or {}).get("date-parts") or [[]])[0]
        pub_date = "-".join(str(p).zfill(2) for p in parts) if parts else ""
        works.append({
            "doi": it.get("DOI", ""),
            "title": (titles[0] if titles else "")[:250],
            "authors": [a for a in authors if a],
            "publisher": it.get("publisher", ""),
            "type": it.get("type", ""),
            "published": pub_date,
            "url": it.get("URL", ""),
        })
    return {
        "found": True,
        "query": query,
        "total_results": msg.get("total-results", len(works)),
        "works": works,
    }, final_url, "completed"


# ------------------------------------------------------------------ PubMed (Academic / Biomedical)
def run_pubmed(query: str) -> Result:
    """Search PubMed for academic publications."""
    _, body, _ = _http_get(
        "https://eutils.ncbi.nlm.nih.gov/entrez/eutils/esearch.fcgi",
        params={"db": "pubmed", "term": query, "retmax": "5", "retmode": "json", "sort": "relevance"},
        timeout=12,
    )
    data = json.loads(body)
    esearch = data.get("esearchresult", {})
    ids = esearch.get("idlist", [])
    total = int(esearch.get("count", 0) or 0)
    if not ids:
        return {"found": False, "query": query}, None, "no_data"

    _, sbody, final_url = _http_get(
        "https://eutils.ncbi.nlm.nih.gov/entrez/eutils/esummary.fcgi",
        params={"db": "pubmed", "id": ",".join(ids), "retmode": "json"},
        timeout=12,
    )
    sdata = json.loads(sbody)
    result = sdata.get("result", {})

    articles: list[dict] = []
    for pid in ids:
        art = result.get(pid, {})
        if not art or isinstance(art, str):
            continue
        articles.append({
            "pmid": pid,
            "title": art.get("title", ""),
            "authors": [a.get("name", "") for a in art.get("authors", [])[:5]],
            "source": art.get("source", ""),
            "pubdate": art.get("pubdate", ""),
            "url": f"https://pubmed.ncbi.nlm.nih.gov/{pid}/",
        })

    return {"found": True, "query": query, "total_results": total, "articles": articles}, final_url, "completed"


# ------------------------------------------------------------------ PyPI
def run_pypi(query: str) -> Result:
    """Look up a Python package on PyPI (exact or slugified name)."""
    candidates = [query.strip()]
    slug = re.sub(r"[^a-z0-9]+", "-", query.strip().lower()).strip("-")
    if slug and slug not in candidates:
        candidates.append(slug)

    for cand in candidates:
        status, body, final_url = _http_get(
            f"https://pypi.org/pypi/{quote_plus(cand)}/json",
            timeout=12,
            ok_statuses=(200, 404),
        )
        if status == 200 and body:
            data = json.loads(body)
            info = data.get("info", {})
            if info.get("name"):
                return {
                    "found": True,
                    "query": query,
                    "name": info.get("name", ""),
                    "version": info.get("version", ""),
                    "summary": info.get("summary", ""),
                    "author": info.get("author", ""),
                    "license": info.get("license", ""),
                    "home_page": info.get("home_page", ""),
                    "project_url": info.get("project_url", ""),
                    "package_url": info.get("package_url", ""),
                    "requires_python": info.get("requires_python", ""),
                    "project_urls": info.get("project_urls") or {},
                }, final_url, "completed"

    return {"found": False, "query": query}, None, "no_data"


# ------------------------------------------------------------------ npm
def run_npm(query: str) -> Result:
    """Search the npm registry for JavaScript packages."""
    _, body, final_url = _http_get(
        "https://registry.npmjs.org/-/v1/search",
        params={"text": query, "size": "5"},
        timeout=12,
    )
    data = json.loads(body)
    objects = data.get("objects", [])
    if not objects:
        return {"found": False, "query": query}, final_url, "no_data"

    packages = []
    for obj in objects[:5]:
        pkg = obj.get("package", {})
        links = pkg.get("links") or {}
        packages.append({
            "name": pkg.get("name", ""),
            "version": pkg.get("version", ""),
            "description": (pkg.get("description") or "")[:200],
            "url": links.get("npm", ""),
            "homepage": links.get("homepage", ""),
            "repository": links.get("repository", ""),
            "publisher": (pkg.get("publisher") or {}).get("username", ""),
        })
    return {
        "found": True,
        "query": query,
        "total": data.get("total", 0),
        "packages": packages,
    }, final_url, "completed"


# ------------------------------------------------------------------ Social Media (Professional & Non-Professional)
SOCIAL_PLATFORMS = [
    ("LinkedIn", "professional", "https://www.linkedin.com/search/results/all/?keywords={q}"),
    ("GitHub", "professional", "https://github.com/search?q={q}"),
    ("Stack Overflow", "professional", "https://stackoverflow.com/search?q={q}"),
    ("Medium", "professional", "https://medium.com/search?q={q}"),
    ("Dev.to", "professional", "https://dev.to/search?q={q}"),
    ("Crunchbase", "professional", "https://www.crunchbase.com/textsearch?q={q}"),
    ("Wellfound", "professional", "https://wellfound.com/search?q={q}"),
    ("X (Twitter)", "social", "https://x.com/search?q={q}"),
    ("Bluesky", "social", "https://bsky.app/search?q={q}"),
    ("Mastodon", "social", "https://mastodon.social/search?q={q}"),
    ("Reddit", "social", "https://www.reddit.com/search/?q={q}"),
    ("YouTube", "social", "https://www.youtube.com/results?search_query={q}"),
    ("Instagram", "social", "https://www.instagram.com/explore/tags/{tag}/"),
    ("Facebook", "social", "https://www.facebook.com/search/top/?q={q}"),
    ("TikTok", "social", "https://www.tiktok.com/search?q={q}"),
    ("Threads", "social", "https://www.threads.net/search?q={q}"),
]


def run_social_media(query: str) -> Result:
    """Search across professional and social media platforms using public APIs and indexed search,
    plus generate direct redirecting search links for every major platform."""
    encoded = quote_plus(query)
    tag = re.sub(r"[^a-zA-Z0-9_]", "", query).lower() or encoded
    platforms = [
        {
            "platform": name,
            "category": cat,
            "search_url": tpl.format(q=encoded, tag=tag),
        }
        for name, cat, tpl in SOCIAL_PLATFORMS
    ]

    matches: list[dict] = []

    # 1. Bluesky public AppView API
    try:
        st, body, _ = _http_get(
            "https://public.api.bsky.app/xrpc/app.bsky.actor.searchActors",
            params={"q": query, "limit": "5"},
            timeout=10,
            retries=1,
            ok_statuses=(200, 400, 429),
        )
        if st == 200 and body:
            for actor in (json.loads(body).get("actors") or [])[:5]:
                handle = actor.get("handle", "")
                if handle:
                    matches.append({
                        "platform": "Bluesky",
                        "category": "social",
                        "title": f"{actor.get('displayName') or handle} (@{handle})",
                        "url": f"https://bsky.app/profile/{handle}",
                        "detail": (actor.get("description") or "")[:180],
                    })
    except Exception:
        pass

    # 2. Mastodon public accounts search
    try:
        st, body, _ = _http_get(
            "https://mastodon.social/api/v2/search",
            params={"q": query, "type": "accounts", "limit": "5"},
            timeout=10,
            retries=1,
            ok_statuses=(200, 401, 429),
        )
        if st == 200 and body:
            for acc in (json.loads(body).get("accounts") or [])[:5]:
                acct = acc.get("acct", "")
                if acct and acc.get("url"):
                    matches.append({
                        "platform": "Mastodon",
                        "category": "social",
                        "title": f"{acc.get('display_name') or acct} (@{acct})",
                        "url": acc["url"],
                        "detail": _safe_text(acc.get("note") or "")[:180],
                    })
    except Exception:
        pass

    # 3. Stack Overflow (Stack Exchange public API)
    try:
        st, body, _ = _http_get(
            "https://api.stackexchange.com/2.3/users",
            params={"inname": query, "site": "stackoverflow", "pagesize": "5"},
            timeout=10,
            retries=1,
            ok_statuses=(200, 400, 429),
        )
        if st == 200 and body:
            for u in (json.loads(body).get("items") or [])[:5]:
                if u.get("link"):
                    matches.append({
                        "platform": "Stack Overflow",
                        "category": "professional",
                        "title": f"{u.get('display_name', query)} (rep {u.get('reputation', 0)})",
                        "url": u["link"],
                        "detail": u.get("location") or "",
                    })
    except Exception:
        pass

    # 4. Indexed social-media mentions via DuckDuckGo HTML (best-effort, no login/bypass)
    try:
        site_q = f'"{query}" (site:linkedin.com OR site:x.com OR site:reddit.com OR site:youtube.com OR site:medium.com OR site:instagram.com)'
        st, body, _ = _http_get(
            "https://html.duckduckgo.com/html/",
            params={"q": site_q},
            timeout=12,
            retries=1,
            ok_statuses=(200, 202),
            headers={"Accept": "text/html"},
        )
        if st == 200 and body:
            parser = _DDGParser()
            parser.feed(body.decode("utf-8", "replace"))
            for r in parser.results[:10]:
                u = r.get("url", "")
                if "uddg=" in u:
                    m = re.search(r"uddg=([^&]+)", u)
                    if m:
                        u = unquote(m.group(1))
                host = (urlparse(u).hostname or "").lower().removeprefix("www.")
                plat = next((name for name, _, _ in SOCIAL_PLATFORMS if name.lower().split()[0] in host), host or "Web")
                cat = "professional" if any(k in host for k in ("linkedin", "github", "stackoverflow", "medium", "dev.to", "crunchbase", "wellfound")) else "social"
                if u.startswith(("http://", "https://")):
                    matches.append({
                        "platform": plat,
                        "category": cat,
                        "title": r.get("title", "")[:160],
                        "url": u,
                        "detail": r.get("snippet", "")[:180],
                    })
    except Exception:
        pass

    return {
        "found": True,
        "query": query,
        "match_count": len(matches),
        "matches": matches,
        "platforms": platforms,
    }, f"https://www.linkedin.com/search/results/all/?keywords={encoded}", "completed"


# ------------------------------------------------------------------ Registry
PERSON_CONNECTORS = {
    "wikipedia": run_wikipedia,
    "wikidata": run_wikidata,
    "duckduckgo": run_duckduckgo,
    "web_mentions": run_web_mentions,
    "social_media": run_social_media,
    "github": run_github,
    "hackernews": run_hackernews,
    "gleif": run_gleif,
    "archive_org": run_archive_org,
    "crossref": run_crossref,
    "pubmed": run_pubmed,
}

PRODUCT_CONNECTORS = {
    "wikipedia": run_wikipedia,
    "wikidata": run_wikidata,
    "duckduckgo": run_duckduckgo,
    "web_mentions": run_web_mentions,
    "social_media": run_social_media,
    "github": run_github,
    "hackernews": run_hackernews,
    "gleif": run_gleif,
    "archive_org": run_archive_org,
    "crossref": run_crossref,
    "pypi": run_pypi,
    "npm": run_npm,
}

PERSON_BASELINE = tuple(PERSON_CONNECTORS.keys())
PRODUCT_BASELINE = tuple(PRODUCT_CONNECTORS.keys())

PERSON_CONNECTOR_INFO = [
    {"id": "wikipedia", "name": "Wikipedia search & article summaries", "type": "passive", "status": "available"},
    {"id": "wikidata", "name": "Wikidata structured knowledge graph", "type": "passive", "status": "available"},
    {"id": "duckduckgo", "name": "DuckDuckGo Instant Answer", "type": "passive", "status": "available"},
    {"id": "web_mentions", "name": "Public web mentions (DuckDuckGo search)", "type": "passive", "status": "available"},
    {"id": "social_media", "name": "Social media platforms (professional & social search)", "type": "passive", "status": "available"},
    {"id": "github", "name": "GitHub public profiles and repositories", "type": "passive", "status": "available"},
    {"id": "hackernews", "name": "Hacker News stories and discussions", "type": "passive", "status": "available"},
    {"id": "gleif", "name": "GLEIF global legal entity registry", "type": "passive", "status": "available"},
    {"id": "archive_org", "name": "Internet Archive catalog", "type": "passive", "status": "available"},
    {"id": "crossref", "name": "Crossref scholarly & technical works", "type": "passive", "status": "available"},
    {"id": "pubmed", "name": "PubMed academic publications", "type": "passive", "status": "available"},
]

PRODUCT_CONNECTOR_INFO = [
    {"id": "wikipedia", "name": "Wikipedia search & article summaries", "type": "passive", "status": "available"},
    {"id": "wikidata", "name": "Wikidata structured knowledge graph", "type": "passive", "status": "available"},
    {"id": "duckduckgo", "name": "DuckDuckGo Instant Answer", "type": "passive", "status": "available"},
    {"id": "web_mentions", "name": "Public web mentions (DuckDuckGo search)", "type": "passive", "status": "available"},
    {"id": "social_media", "name": "Social media platforms (professional & social search)", "type": "passive", "status": "available"},
    {"id": "github", "name": "GitHub public profiles and repositories", "type": "passive", "status": "available"},
    {"id": "hackernews", "name": "Hacker News stories and discussions", "type": "passive", "status": "available"},
    {"id": "gleif", "name": "GLEIF global legal entity registry", "type": "passive", "status": "available"},
    {"id": "archive_org", "name": "Internet Archive catalog", "type": "passive", "status": "available"},
    {"id": "crossref", "name": "Crossref scholarly & technical works", "type": "passive", "status": "available"},
    {"id": "pypi", "name": "PyPI Python package registry", "type": "passive", "status": "available"},
    {"id": "npm", "name": "npm JavaScript package registry", "type": "passive", "status": "available"},
]
