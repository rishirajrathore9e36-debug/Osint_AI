# AI-OSINT v0.2 — Local Investigation Workbench

A local-first workbench for authorised, passive research on domains you own or are permitted to assess.
Evidence is stored in a local SQLite file, hash-chained so that later edits are detectable.

See `ASSESSMENT.md` for what changed from v0.1 and why.

## What it does
- **Investigation workspace** with an authorisation attestation, a defined scope (the target domain and its subdomains) and an append-only **audit log**
- **Passive collection** from public sources only:
  - **DNS** — A, AAAA, CNAME, MX, NS, SOA, TXT, CAA and `_dmarc`
  - **RDAP** — registration dates, registrar organisation, nameservers, DNSSEC (contact/vCard data is never stored)
  - **Certificate Transparency** (crt.sh) — certificates plus a derived subdomain list
  - **Internet Archive** (Wayback CDX) — capture history and hosts seen in archived URLs (extra subdomain leads)
- **Website connector** (`website`): `robots.txt`, `/.well-known/security.txt` and the home page's headers, title and outbound links. **This one contacts the target's own web server**, so it is not part of the one-click baseline, is never bulk- or auto-approved, and needs its own confirmation. It respects `robots.txt` for the home page and makes exactly three requests; no crawling, no JavaScript, no forms
- **Planner and bounded recursive engine** (Plan tab): proposes follow-up tasks from what it found (e.g. resolve each subdomain seen in a certificate, follow CNAMEs), then executes only what a person approved
  - hard caps on depth, task count and run time; in-scope "autopilot" is opt-in; **out-of-scope tasks are never auto-approved** and need an explicit, logged scope-expansion approval
  - connectors can only be called on validated domain names; scope is re-checked at execution time
- **Relationship graph** (also draws entities you confirmed, with a thick ring) with the claim statuses *verified / corroborated / unverified / contradicted / hypothesis*, each edge citing its evidence ids. Shared IP addresses are only ever a hypothesis
- **Timeline** (registration events, certificate issue/expiry, collection) and **contradiction detection** (both versions shown, neither chosen)
- **Observations**: rule-based readings (SPF/DMARC/CAA posture, expiry, subdomain count)
- **Entities tab** (organisations and third-party domains only, **reviewed by a person**): reads the structured fields already collected (MX/NS/CNAME, SPF includes, DMARC report domains, registrar, certificate issuers, home-page links, security.txt URLs) and proposes candidates. Nothing counts, or appears in a report, until you confirm it; rejected candidates are never proposed again. There is no person kind: mailboxes and security.txt contacts are never read or stored
- **Evidence integrity**: per-record SHA-256 plus a per-investigation hash chain, with a Verify integrity button
- **Optional AI analyst**, cloud or **fully local** (off unless configured): see below
- **Built-in guide** for people new to OSINT: a welcome page on first run (reopen with **? Guide**), a plain-language note at the top of each tab (hideable), and a hint on the form
- JSON and Markdown reports, a **native PDF report** (optional, `pip install reportlab`), and a **printable HTML report** (browser *Print → Save as PDF*, no library needed) and a one-click **database backup** and **restore from backup** (see below)
- Domain targets only; no port scanning, exploitation, login attempts or private-person profiling

### AI analyst (optional): cloud or fully local
The AI features (evidence analysis, task suggestions) work with **either** the Anthropic API **or a model running on your own computer**. Choose one with `AI_OSINT_PROVIDER`:

| Provider | `AI_OSINT_PROVIDER` | Needed settings | Evidence leaves this computer? |
|---|---|---|---|
| Anthropic API (default) | `anthropic` | `ANTHROPIC_API_KEY` | **Yes**, so each use needs an explicit consent tick and is logged |
| Ollama | `ollama` | `AI_OSINT_MODEL` (e.g. a name from `ollama list`) | **No** (loopback only) |
| Any OpenAI-compatible local server (llama.cpp server, LM Studio, vLLM, …) | `openai-compatible` | `AI_OSINT_LOCAL_URL`, `AI_OSINT_MODEL` | **No** (loopback only) |

**Quick start with Ollama**
```bash
ollama pull <model>                       # choose an instruction-tuned model; larger is more reliable
export AI_OSINT_PROVIDER=ollama AI_OSINT_MODEL=<model>
uvicorn app.main:app --host 127.0.0.1 --port 8765
```
The AI tab shows whether the server is reachable and whether the model is installed.

**What "stays local" means here (enforced, tested)**
- A local provider must be chosen on purpose; it is never auto-detected, and an `ANTHROPIC_API_KEY` in your environment is ignored when a local provider is selected.
- The server URL must be loopback (`localhost`, `127.0.0.0/8`, `::1`). Anything else is refused and the AI stays disabled, unless you set `AI_OSINT_ALLOW_REMOTE_LOCAL=1`; in that case the app treats the model as off-machine and asks for consent again.
- Requests to a local server ignore proxy environment variables, so evidence cannot be rerouted.
- No consent box is shown for a local model, and the audit log records "ran locally, evidence not sent anywhere".
- Everything else (citation enforcement, grounding, untrusted-evidence handling, human approval of tasks) is identical for every provider.

**Cancelling.** While an analysis or task suggestion is running, a **Cancel AI request** button appears. For a local model the connection to the model server is closed immediately (Ollama stops generating when its client disconnects), the request returns at once, and nothing is saved. For the cloud API the call cannot be interrupted, so cancel only guarantees that the late answer is discarded. Only one AI request runs per investigation at a time.

**Local models are weaker.** Expect more malformed output and more mistaken readings than from a large cloud model. The app copes where it can: Ollama is asked for JSON mode, one automatic retry follows a malformed answer, claims with invalid citations are discarded, and the evidence sent is trimmed to fit `AI_OSINT_LOCAL_CTX` (default 16384 tokens; Ollama otherwise truncates over-long prompts silently, which would drop evidence). A raised context needs more memory. Treat local output as a starting point and check the cited records.

**Common behaviour (all providers)**
- The model only reads stored evidence; it has no tools and cannot trigger collection.
- Evidence is treated as untrusted (DNS TXT records and certificate names can contain attacker-written text): it is passed inside delimiters and the model is told never to follow instructions found there.
- Every claim must cite evidence ids; claims citing nothing, or ids that do not exist, are discarded and counted. That proves a claim is *attributed*, not that it is *correct*, so output is labelled unverified with the provider and model name, and marked **stale** when evidence changes afterwards.
- **Task suggestions** (Plan tab) are kept only if the connector exists, the domain validates, it is new, and the domain literally appears in the collected evidence. They arrive as *proposed*, tagged *AI-suggested*, and are never bulk- or auto-approved.
- Without any AI configured, the whole tool works the same.

## Backup and restore
**Backup database** downloads a consistent copy of everything. **Restore backup…** (top right) replaces *all* current data with a backup:

1. The file is checked first and nothing changes yet. You see what it contains next to what you have now, and you confirm.
2. A backup is treated as untrusted input. It is opened read-only; only this app's own tables are accepted (no triggers, views or other objects); SQLite's integrity and foreign-key checks must pass; stored JSON must parse; a backup from a newer app version is refused; and **every investigation's evidence hash chain must verify**, so an edited or damaged backup is refused rather than silently restored.
3. Your current database is saved as `pre_restore_<time>.sqlite3` in the data folder (kept until you delete it; restoring that file undoes the restore).
4. The backup is copied over the live database in a single transaction (all or nothing). Older v0.1 backups are migrated.
5. Tasks that were approved or running are set back to *proposed*, so a restored file never starts network activity by itself. Restores are blocked while a collection run is in progress.

The audit log is part of the database, so after a restore it is the backup's audit log, plus a `database_restored` entry. Upload limit: 512 MB (`AI_OSINT_MAX_RESTORE_MB`). The chain proves the backup is internally consistent, not that it is the file you originally made: someone who can edit the file can recompute every hash. Keep the final hash from a report if that matters.

## Landing page
`landing/` holds the original landing-page design source for newcomers (see `landing/README.md`). The same explanations are inside the app under **? Guide**.

## Run on a Mac (step by step)
This runs on your own Mac only. It is not a website to publish: there is no login, so it must stay on `127.0.0.1`.

1. **Python 3.10+.** In Terminal run `python3 --version`. If it is missing or older, install Python from python.org (or run `xcode-select --install`).
2. **Unzip** `ai_osint_v02.zip` (double-click it), e.g. into your Documents folder.
3. **Start it.** Easiest: open the `ai_osint_v02` folder and double-click `start_mac.command`. The first time macOS may refuse an unsigned script: right-click it, choose **Open**, then **Open** again (or run `chmod +x start_mac.command` in Terminal if it will not run). It creates a private Python environment, installs the requirements (internet needed once), starts the app and opens http://127.0.0.1:8765 in your browser.
4. **Use it.** Click **? Guide** first. Create an investigation for a domain you own or may assess. Your data is in the `data/` folder inside `ai_osint_v02` (back it up with the **Backup database** button).
5. **Stop it.** Press Ctrl+C in the Terminal window, or close the window.
6. **Next time**, double-click `start_mac.command` again (it starts straight away).

Manual alternative (same thing in Terminal):
```bash
cd ~/Documents/ai_osint_v02
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt -r requirements-pdf.txt -r requirements-vault.txt
uvicorn app.main:app --host 127.0.0.1 --port 8765
```
Optional: set `ANTHROPIC_API_KEY` for the cloud AI helper, or run Ollama (`ollama serve`) for the local one; see the AI section above. A different port: `AI_OSINT_PORT=9000 ./start_mac.command`. Do not use `--host 0.0.0.0`.

## Run (macOS / Linux)
```bash
cd ai_osint_v02
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
pip install -r requirements-pdf.txt     # optional: native PDF reports
pip install -r requirements-vault.txt   # optional: lock/encrypt with a passphrase
uvicorn app.main:app --host 127.0.0.1 --port 8765
```
Open http://127.0.0.1:8765 (stop with Ctrl+C).

## Run (Windows)
```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8765
```

## Tests
```bash
pip install -r requirements-dev.txt
python -m pytest
```
Network connectors are tested against mocked responses; live lookups need internet access.

The suite includes **browser tests** that drive the real UI in Chromium against stubbed data (guide, every tab, consent, restore, entities, PDF download, phone-width layout, escaping/CSP). They are skipped, not failed, when Playwright or Chromium is missing:
```bash
pip install -r requirements-dev.txt     # includes reportlab, pypdf and playwright
playwright install chromium
python -m pytest
```
The PDF tests skip if `reportlab`/`pypdf` are not installed. Run the browser tests in another browser with `AI_OSINT_BROWSER=firefox playwright install firefox && AI_OSINT_BROWSER=firefox pytest tests/test_ui.py` (also `webkit`); they have only been run in Chromium.

## Configuration
| Variable | Default | Purpose |
|---|---|---|
| `AI_OSINT_DATA_DIR` | `./data` | Where `ai_osint.sqlite3` lives |
| `AI_OSINT_MAX_RESTORE_MB` | `512` | Largest backup file the restore will accept |
| `AI_OSINT_ALLOWED_HOSTS` | `127.0.0.1,localhost` | Accepted `Host` headers (anti DNS-rebinding) |
| `AI_OSINT_PROVIDER` | `anthropic` | `anthropic`, `ollama` or `openai-compatible` |
| `ANTHROPIC_API_KEY` | unset | Enables the Anthropic provider |
| `AI_OSINT_MODEL` | `claude-sonnet-5-5` (cloud) / none (local) | Model name; required for local providers |
| `AI_OSINT_LOCAL_URL` | `http://127.0.0.1:11434` (Ollama) | Local server URL (required for `openai-compatible`) |
| `AI_OSINT_LOCAL_CTX` | `16384` | Context window sent to the local model; also sets how much evidence is included |
| `AI_OSINT_LOCAL_API_KEY` | unset | Optional bearer token for a local OpenAI-compatible server |
| `AI_OSINT_ALLOW_REMOTE_LOCAL` | unset | `1` allows a non-loopback "local" URL (evidence then counts as leaving this computer) |

A v0.1 database is migrated automatically on first start; old evidence keeps its payload hash and is
reported as "legacy, unchained".

**Encrypted backup…** downloads the same backup encrypted with a passphrase you choose at that moment (independent of the workbench lock; same format and limits as below). **Restore backup…** recognises such a file and asks for its passphrase; the file is decrypted, then goes through all the usual checks. No recovery if the passphrase is lost.

## Lock with a passphrase (encryption at rest)
**🔒 Lock…** (top right) encrypts the whole database with a passphrase of at least 10 characters and removes the readable copy. Needs `pip install -r requirements-vault.txt` (the `cryptography` package). Until you unlock it, the data folder holds only `ai_osint.sqlite3.vault`, and the app shows an unlock screen; every other API call returns 423.

- AES-256-GCM in 1 MiB chunks with the header and a last-chunk flag authenticated, so edits, reordering and truncation are detected. The key comes from scrypt (N=2^15, r=8, p=1) with a random salt.
- Locking first proves the encrypted copy opens and matches, and only then overwrites and deletes the plain database, its WAL/SHM files and any `pre_restore_*.sqlite3` safety copies (you must confirm that deletion). If anything fails, nothing is deleted.
- Locking is refused while a collection run, an AI request or any database work is in progress. Unlocking restores the database, checks it, and removes the vault file.
- **There is no recovery.** Forget the passphrase and the data cannot be read. Back up the vault file if you like; it is useless without the passphrase.
- **Limits:** while unlocked the database is an ordinary readable file. Reports and backups you download are not encrypted. The overwrite-then-delete is best effort: SSDs and journaling file systems can keep remnants. Passphrase strength is up to you. Full-disk encryption (FileVault, BitLocker, LUKS) is the stronger layer; this is an extra one for when the app is closed.

## Security notes
- **Fetch hardening** (`app/safefetch.py`): https only, default port only, scope-bound hosts, every redirect re-validated (cross-scope redirects are reported, never followed), the destination IP is checked at connect time so DNS rebinding cannot swap in an internal address, loopback/private/link-local/metadata addresses are refused, environment proxies are ignored, size and content-type caps. Because proxies are ignored, run the `website` connector from a machine with direct internet access.
- The API has no authentication. Keep it bound to `127.0.0.1`. If you must expose it, put an authenticating proxy in front and set `AI_OSINT_ALLOWED_HOSTS`.
- Requests with a foreign `Host` or cross-site `Origin` are refused; a strict Content-Security-Policy is applied.
- The integrity chain is tamper-**evident**, not tamper-**proof**: someone with write access to the database file could recompute every hash. Export reports and store the final hash elsewhere if you need stronger guarantees.

## Status against the platform spec
| Spec item | Status |
|---|---|
| Investigation management, consent, scope, audit log | Built (consent is a self-attestation; audit log is local and not tamper-evident) |
| DNS, RDAP, Certificate Transparency, Internet Archive, website (robots / security.txt / headers) connectors | Built |
| Evidence hashing, provenance, hash chain | Built |
| Planner + recursive investigation with limits and approval | Built; AI-suggested tasks go through the same validation, scope and approval path |
| Relationship graph, timeline, contradiction detection | Built for the three current sources |
| Claim statuses (verified … hypothesis) | Built on graph edges |
| AI analyst with cited claims | Built: Anthropic API (opt-in, consent) or local model (Ollama / OpenAI-compatible, loopback, no consent needed) |
| JSON and Markdown reports | Built |
| PDF report | Built: native PDF (optional `reportlab`; embeds DejaVu Sans when installed, or found via `AI_OSINT_PDF_FONT_DIR`, covering Latin/Greek/Cyrillic; otherwise Latin-1 only; characters the font lacks become `?`) and printable HTML |
| Backup / restore | Built: backup download, and restore with validation, dry-run preview and an automatic safety copy |
| AI-written executive summary | Partly (the AI analysis tab); not a formal summary section |
| Search APIs, news, company registries, document/image connectors | Not built |
| Entity extraction | Built for organisations and third-party domains from structured fields, with mandatory human review. **Not built:** extraction from free text (page bodies, documents), people, and entity resolution |
| Encryption at rest, OS credential storage, desktop packaging | Not built |

## Limitations
- Use only for domains and assets you own or are authorised to assess; the authorisation box is a self-attestation.
- A domain match is not proof that two records belong to the same person or organisation.
- Public information can be inaccurate or outdated. crt.sh is occasionally slow or unavailable; the app retries and reports the failure rather than hiding it.
- Not exhaustive: it covers five sources.
