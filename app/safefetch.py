"""Hardened HTTP fetcher for pages on the investigation's own scope.

Threat model: a hostname inside the scope can be made to resolve (or redirect) to an internal address such as
127.0.0.1, a LAN host or a cloud metadata endpoint (SSRF / DNS rebinding). Defences:

  * https only, default port only, host must be inside scope (target or its subdomains)
  * every redirect hop is re-validated against scope; cross-scope redirects are reported, never followed
  * the destination IP is checked AT CONNECT TIME, on the address actually used, so a DNS answer cannot change
    between a pre-check and the connection (no TOCTOU)
  * non-public addresses (loopback, private, link-local, CGNAT, multicast, reserved, metadata) are refused
  * environment proxies are ignored (a proxy would hide the real destination from the guard)
  * response size cap, timeouts, no cookies, no JavaScript execution, text content types only
"""
from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urljoin, urlparse

import requests
from requests.adapters import HTTPAdapter
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
from urllib3.poolmanager import PoolManager
from urllib3.util.connection import create_connection

USER_AGENT = "AI-OSINT-LocalWorkbench/0.3 (authorised passive review; single page fetch)"
MAX_BYTES = 500_000
MAX_REDIRECTS = 3
TEXT_TYPES = ("text/", "application/json", "application/xhtml", "application/xml")
ALLOW_PRIVATE = False          # tests only: lets the suite talk to a local fixture server


class FetchError(Exception):
    """Refused or failed fetch; message is safe to show."""


class BlockedAddress(OSError):
    pass


def is_public(ip: str) -> bool:
    addr = ipaddress.ip_address(ip.split("%")[0])
    if addr.version == 6 and addr.ipv4_mapped:
        addr = addr.ipv4_mapped                          # ::ffff:127.0.0.1 must not slip through
    return addr.is_global and not addr.is_multicast


def _guarded_connection(address, timeout, source_address=None, socket_options=None):
    host, port = address
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    usable = [sa[0] for *_, sa in infos if ALLOW_PRIVATE or is_public(sa[0])]
    if not usable:
        raise BlockedAddress(f"{host} resolves only to non-public addresses")
    return create_connection((usable[0], port), timeout, source_address=source_address, socket_options=socket_options)


def _new_conn(self):
    try:
        return _guarded_connection((self._dns_host, self.port), self.timeout, self.source_address, self.socket_options)
    except BlockedAddress:
        raise
    except socket.gaierror as exc:
        raise OSError(f"DNS lookup failed for {self.host}") from exc


class _Conn(HTTPConnection):
    _new_conn = _new_conn


class _SConn(HTTPSConnection):
    _new_conn = _new_conn


class _Pool(HTTPConnectionPool):
    ConnectionCls = _Conn


class _SPool(HTTPSConnectionPool):
    ConnectionCls = _SConn


class _Adapter(HTTPAdapter):
    def init_poolmanager(self, connections, maxsize, block=False, **kw):
        self.poolmanager = PoolManager(num_pools=connections, maxsize=maxsize, block=block, **kw)
        self.poolmanager.pool_classes_by_scheme = {"http": _Pool, "https": _SPool}


def _in_scope(host: str, target: str) -> bool:
    host = host.lower().rstrip(".")
    return host == target or host.endswith("." + target)


def _validate(url: str, target: str) -> str:
    p = urlparse(url)
    if p.scheme != "https":
        raise FetchError("Only https URLs are fetched.")
    if p.port not in (None, 443):
        raise FetchError("Non-standard ports are not fetched.")
    if p.username or p.password:
        raise FetchError("URLs with credentials are not fetched.")
    host = (p.hostname or "").lower()
    if not host or not _in_scope(host, target):
        raise FetchError(f"{host or 'host'} is outside the investigation scope.")
    return host


def fetch(url: str, target: str, max_bytes: int = MAX_BYTES, timeout: int = 10) -> dict:
    """GET one page. Returns {url, status, headers, body, truncated, content_type, redirects, blocked_redirect}."""
    session = requests.Session()
    session.trust_env = False                              # never route via env proxies (would defeat the guard)
    session.mount("https://", _Adapter())
    session.headers.update({"User-Agent": USER_AGENT, "Accept": "text/html,text/plain,application/json;q=0.9,*/*;q=0.1"})
    hops: list[dict] = []
    try:
        for _ in range(MAX_REDIRECTS + 1):
            _validate(url, target)
            try:
                resp = session.get(url, timeout=timeout, stream=True, allow_redirects=False)
            except requests.exceptions.SSLError:
                raise FetchError("TLS certificate or handshake error.") from None
            except requests.RequestException as exc:
                blocked = "non-public" in str(exc)
                raise FetchError("Destination resolves to a non-public address and was refused." if blocked
                                 else f"Connection failed ({type(exc).__name__}).") from None
            with resp:
                loc = resp.headers.get("location")
                if resp.status_code in (301, 302, 303, 307, 308) and loc:
                    nxt = urljoin(url, loc)
                    hops.append({"from": url, "status": resp.status_code, "to": nxt})
                    try:
                        _validate(nxt, target)
                    except FetchError as exc:
                        return {"url": url, "status": resp.status_code, "headers": {}, "body": b"", "truncated": False,
                                "content_type": "", "redirects": hops, "blocked_redirect": f"{nxt} ({exc})"}
                    url = nxt
                    continue
                ctype = resp.headers.get("content-type", "").split(";")[0].strip().lower()
                body, truncated = b"", False
                if ctype.startswith(TEXT_TYPES) or not ctype:
                    for chunk in resp.iter_content(16384):
                        body += chunk
                        if len(body) > max_bytes:
                            body, truncated = body[:max_bytes], True
                            break
                return {"url": url, "status": resp.status_code, "headers": {k.lower(): v for k, v in resp.headers.items()},
                        "body": body, "truncated": truncated, "content_type": ctype, "redirects": hops, "blocked_redirect": None}
        raise FetchError(f"More than {MAX_REDIRECTS} redirects.")
    finally:
        session.close()
