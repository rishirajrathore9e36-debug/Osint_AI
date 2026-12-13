"""Launches the real app with stubbed connectors and a fake AI model, for the browser tests (tests/test_ui.py).
Usage: python tests/ui_server.py <data_dir> <port>. Nothing here touches the network."""
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ["AI_OSINT_DATA_DIR"] = sys.argv[1]
os.environ.setdefault("ANTHROPIC_API_KEY", "sk-test-not-real")
for k in ("AI_OSINT_PROVIDER", "AI_OSINT_MODEL", "AI_OSINT_LOCAL_URL"):
    os.environ.pop(k, None)

from app import ai, connectors  # noqa: E402


def d(**k):
    return {"exists": True, "A": [], "AAAA": [], "CNAME": [], "MX": [], "NS": [], "TXT": [], "CAA": [], "DMARC": []} | k


TABLE = {
    "example.com": d(A=["93.184.216.34"], NS=["a.iana-servers.net."], MX=["10 aspmx.l.google.com."], TXT=['"v=spf1 include:_spf.google.com -all"'],
                     DMARC=["v=DMARC1; p=none; rua=mailto:reports@vendor.net"]),
    "www.example.com": d(A=["93.184.216.34"]),
    "shop.example.com": d(A=["23.1.1.1"], CNAME=["shops.partner-cdn.net."]),
    "old.example.com": {"exists": False},
    "shops.partner-cdn.net": d(A=["23.1.1.1"]),
}
connectors.CONNECTORS["dns"] = lambda s: (TABLE.get(s, {"exists": False}), None, "completed")
connectors.CONNECTORS["rdap"] = lambda s: ({"found": True, "registrar": {"name": "Example Registrar, Inc.", "iana_id": "376"},
    "key_dates": {"registration": "1995-08-14T04:00:00Z", "expiration": "2027-12-05T04:00:00Z"},
    "events": [{"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"}], "nameservers": ["b.iana-servers.net"],
    "dnssec_signed": True, "status": ["active"]}, "https://rdap.invalid/x", "completed")
connectors.CONNECTORS["certificate_transparency"] = lambda s: ({"count_returned": 3, "unique_certificates": 3,
    "subdomains": ["www.example.com", "shop.example.com", "old.example.com"], "wildcard_names": [], "issuers": [["C=US, O=Test CA, CN=T1", 3]],
    "first_not_before": "2020-01-01T00:00:00", "latest_not_before": "2026-10-01T00:00:00", "certificates": []}, "https://crt.invalid/x", "completed")
connectors.CONNECTORS["archive"] = lambda s: ({"captures_returned": 5, "truncated": False, "first_capture": "2004-03-01T00:00:00+00:00",
    "last_capture": "2026-09-01T00:00:00+00:00", "captures_by_year": {"2004": 3, "2026": 2}, "hosts": ["www.example.com"], "sample_urls": []},
    "https://archive.invalid/x", "completed")


def fake_model(system, user):
    if "NEXT passive research steps" in system:
        return json.dumps({"tasks": [{"connector": "dns", "subject": "shop.example.com", "reason": "seen in certificates"}]})
    ids = [e["id"] for e in json.loads(user.split("<evidence>\n")[1].split("\n</evidence>")[0])]
    return json.dumps({"summary": "Test analysis.", "claims": [
        {"text": "Apex resolves.", "evidence_ids": ids[:1], "confidence": "high"},
        {"text": "Invented claim.", "evidence_ids": [987654], "confidence": "high"}], "gaps": [], "next_steps": []})


ai.call_model = fake_model
import uvicorn  # noqa: E402

uvicorn.run("app.main:app", host="127.0.0.1", port=int(sys.argv[2]), log_level="warning")
