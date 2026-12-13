# Assessment of v0.1 and what v0.2 changes

## Verdict on v0.1
A tidy, honest first slice: clear scope, sensible safety stance (domain-only, passive, contact data dropped from RDAP,
output escaped in the UI), small enough to read in ten minutes. It was a prototype in four ways: it leaked resources,
it reported success when connectors failed, its "evidence integrity" was thin, and it had no tests.

## Bugs found by running v0.1
| # | Problem | Effect | v0.2 |
|---|---|---|---|
| 1 | `with sqlite3.connect()` commits but never closes | One leaked connection per request (confirmed via `ResourceWarning`) | `db.conn()` always closes; writes are transactional |
| 2 | Failed connectors saved as evidence; run always "completed", `connectors_run: 3` | RDAP + crt.sh both down still showed a green, successful run with 3 "evidence records" | Failures live only in run history; status is `completed` / `partial` / `failed`; evidence counts exclude failures |
| 3 | `/evidence` returned 200 + `[]` for unknown ids | Misleading API | 404 on all investigation routes |
| 4 | Unicode domains and `example.com?x=1` rejected | Valid input refused | IDNA/punycode, query/fragment/userinfo stripped, IPs and reserved TLDs rejected explicitly |
| 5 | No guard against double-click / concurrent runs; crash left status `running` forever | Duplicate evidence, stuck state | Per-investigation lock (409), stale `running` reset to `interrupted` on startup |
| 6 | Multi-string TXT records returned as `"a" "b"` | Long SPF/DKIM unreadable | Strings joined correctly |
| 7 | Worst case 5 DNS lookups × 5 s, then RDAP, then crt.sh, all sequential | Run could take over a minute | All lookups concurrent |
| 8 | crt.sh fails often (502/timeouts); one attempt, 500-cert cap applied before analysis | Frequent spurious failures; large domains lose data | Retry with backoff, 25 MB cap, subdomains derived from *all* rows |

## Security hardening (the API is unauthenticated, so this matters)
- `Host` allow-list blocks DNS-rebinding attacks from a malicious web page reaching `127.0.0.1`.
- `Origin` check on POST/DELETE blocks cross-site writes (e.g. a hostile page triggering delete).
- Strict CSP, `nosniff`, `no-referrer`; inline JS/CSS moved to static files.
- Markdown export neutralises hostile strings from certificate data.
- Response-size cap on upstream fetches.

## Evidence integrity
v0.1 hashed only the payload, so editing a row's timestamp, source or status, or deleting a row, was undetectable.
v0.2 adds a per-investigation hash chain over payload hash + metadata + previous link, and a verify endpoint/button.
Honest limit: this is tamper-evident, not tamper-proof (anyone who can write the file can recompute the chain).
v0.1 data migrates cleanly and its payload hashes still verify.

## New capability (kept small and deterministic)
- DNS: CNAME, SOA, CAA, DMARC; RDAP: registrar organisation, key dates, DNSSEC; CT: subdomain list, wildcards, issuers.
- Observations tab: SPF/DMARC/CAA posture, expiry, DNS-vs-RDAP nameserver mismatch, subdomain count. Each cites its
  evidence id and is worded as an observation, never a conclusion about ownership.
- Markdown report; connector-failure messages surfaced in the UI.

## Verification
85 automated tests (all passing) cover validation, migration from a real v0.1 schema, chain tampering (edit, delete,
metadata), concurrency, partial/total failure, host/origin guards, connector parsing, retry/size-cap logic and findings.
The UI was driven end-to-end in Chromium (create → run → tabs → verify → both exports → delete) with no console or CSP errors.

**Not verified:** live calls to rdap.org and crt.sh. The build sandbox has no outbound access, so those connectors are
tested against mocked responses shaped like the real APIs. Please run one real domain on your machine; the likeliest
surprise is the exact crt.sh response for very large domains.

## Suggested next milestones (not done here)
1. **Optional AI layer.** Needed to justify the name. Feed it only stored evidence, require every claim to cite an evidence id, and keep it separate from collection. Today's rule-based observations are the right substrate.
2. **More passive sources** (Wayback CDX, passive-DNS providers with API keys, security.txt/robots.txt fetched from the target's own public pages), each as a connector with a recorded status.
3. **Scheduled re-runs and diffing**: new subdomains, expiring domains, changed nameservers.
4. **Relationship graph** across investigations, with the existing caveat that shared infrastructure is not shared ownership.
5. Authentication, if it is ever exposed beyond localhost.

---

# Phase 2: spec-driven additions (planner, graph, AI analyst)
Built against the "To build" list in the platform specification you supplied, keeping the domain-only scope.
The spec's own closing point is that the recursive investigation engine plus evidence verification is what matters
most, so those got the most care.

## Added
- **Planner and recursive engine** (`app/engine.py`): evidence -> new leads -> proposed tasks -> scope check -> approval -> execution -> repeat.
  Hard caps (depth 3, 100 tasks, 600 s) are enforced server-side whatever the client sends. The deterministic planner is
  the safe base; an AI model can later *suggest* tasks through the same validation path.
- **Scope and approval**: scope is the target and its subdomains. Out-of-scope leads (for example a CNAME pointing at a
  third party) are proposed but never auto-approved; approving one is an explicit, audited scope expansion. Scope and connector
  rules are re-checked when a task executes, so a hand-edited database row cannot bypass them (tested).
- **Graph, timeline, contradictions** (`app/intel.py`), derived on demand from evidence so they cannot drift from it, with the
  spec's statuses. Example of the logic: a name seen only in a certificate is *unverified*; it becomes *corroborated* if DNS
  resolves it and *contradicted* if DNS says it does not exist. Shared IPs are *hypotheses* with an explicit caveat.
- **Audit log** (`audit_log`): actions and approvals only, never evidence content; survives deletion of an investigation.
- **Optional AI analyst** (`app/ai.py`) with consent, citation enforcement and prompt-injection handling as described in the README.
- UI: Plan, Graph, Timeline, AI and Audit tabs; contradictions in Observations.

## Issues found and fixed while building it
- The graph's clickable area was tiny and `role="img"` hid the nodes from assistive technology (caught by driving the UI).
- Non-domain nodes (IPs, nameservers) were wrongly drawn as "outside scope".
- Observations must now be computed per target, because the engine adds DNS evidence for subdomains. The nameserver mismatch
  check moved from Observations to Contradictions, where it belongs.

## Verification
85 tests passed at the end of phase 2 (new then: AI layer including fabricated citations and a prompt-injection payload; claim-status logic; engine limits,
approval flow, scope expansion, tampered-task refusal, concurrency; audit survival). The UI was driven end to end in Chromium
(baseline -> plan -> approve -> autopilot -> out-of-scope approval with confirm dialog -> graph filters -> timeline -> AI -> audit
-> verify -> export) with no console or CSP errors.

**Not verified:** live rdap.org / crt.sh / Anthropic API calls (no outbound access here). The AI request shape is tested against
a stub of the documented Messages API; run one real analysis to confirm the key, model name and output quality.

## Known limits
- Statuses describe evidence, not truth: "verified" means a direct observation from a primary source.
- AI claim citation is checked structurally (ids exist), not semantically; a model can cite a real record and still misread it.
- The audit log and hash chain are tamper-evident only against casual edits, not against someone who can rewrite the database file.
- Subdomain resolution via public DNS is passive but is still a lookup that can reach the target's authoritative servers.

## Next
1. Wayback/Internet Archive connector and website/`security.txt` retrieval (needs a careful fetch sandbox: size caps, SSRF guard, robots handling).
2. Let the AI propose tasks, routed through the existing planner validation, scope and approval path.
3. PDF export; backup/restore; encryption at rest.
4. Entity extraction from retrieved pages with human review for any person-related match (the spec's "name match is never proof").

---

# Phase 3: more sources, AI-suggested tasks, printable report, backup
## Added
- **Hardened fetcher** (`app/safefetch.py`) and a **website connector** (robots.txt, security.txt, homepage headers/title/links). It is the first
  connector that contacts the target's own server, so it is kept out of the one-click baseline, excluded from bulk approval and autopilot, restricted
  to the target apex, and needs its own confirmation dialog.
- **Internet Archive (Wayback CDX) connector**: capture history plus hosts seen in archived URLs, which become subdomain leads for the planner.
- **Graph/timeline/contradictions/observations** extended for both sources: a host named in both certificates and the archive is *corroborated*;
  page links become `links_to` edges; archive captures that predate the current registration are flagged as a contradiction; missing security
  headers and missing security.txt appear as observations.
- **AI-suggested tasks** (grounded in the evidence, never auto-approved, audited).
- **Printable HTML report** and **database backup** download.

## Verification
133 tests passed at the end of phase 3. Beyond functional tests, the guard rails were checked by **mutation testing**: I deliberately broke each of nine protections
(public-IP check, connect-time guard, scope check, env-proxy handling, website bulk-approval exclusion, AI-task approval exclusion, AI grounding,
website-in-baseline, apex-only rule) and the suite failed every time, then restored the code.
The UI was driven in Chromium again, covering the new Plan controls, the contact-target confirmation, AI suggestions, graph/timeline, the printable
report and the backup download, with no console errors.

## Issues found and fixed while building
- A synchronous error in a UI action (missing AI consent tick) was thrown outside the promise wrapper and silently lost; users now see the message.
- Printable report columns wrapped mid-word.

## Not verified / known limits
- **Live behaviour of the website fetcher and Wayback API.** The sandbox has no outbound access, so fetch behaviour was tested with stubbed responses
  and direct tests of the connect-time guard, not against real sites. Try it on a domain you own first.
- The fetcher ignores `HTTP(S)_PROXY`, so it will not work from behind a mandatory corporate proxy.
- `security.txt` contact values are stored as published (they are intentionally public organisational contacts); review before sharing a report.
- The AI-suggestion grounding check is a substring match on the evidence, which stops invented domains but not a hostile page that *lists* a domain.
  The remaining safety is that suggestions are only proposals needing a person's approval, and out-of-scope ones need an explicit scope expansion.

## Next
1. Restore from backup in the UI, and optional encryption at rest.
4. Native PDF export.

---

# Phase 4: local model option
The AI features can now run on your own computer, so evidence never has to leave it.

## What was built
- Providers: `anthropic` (default), `ollama`, `openai-compatible` (llama.cpp server, LM Studio, vLLM). One configuration function decides whether a
  provider is enabled and whether it **leaves the machine**; the API and UI use only that, so consent is asked for exactly when it is needed.
- Hard guarantees for "local": explicit opt-in (no auto-detection), loopback-only URL (hostnames that merely resolve to loopback are not trusted,
  `localhost.evil.com` and `127.0.0.1.evil.com` are rejected), proxy environment variables ignored, a stray cloud API key ignored, and a typo in the
  provider name disables AI instead of silently falling back to the cloud.
- Engineering for weaker models: Ollama JSON mode, one retry after a malformed answer (not after connection errors), `num_ctx` sent explicitly, and the
  evidence budget derived from the context window. Without that, Ollama truncates long prompts silently and the model would answer from partial evidence.
- UI shows server reachability and whether the model is installed, with the exact fix (`ollama serve`, `ollama pull <model>`); no consent box for a local model.
- Analyses record `provider:model`; the audit log records whether evidence stayed local.

## Verification
171 tests pass (38 new). The guarantees were mutation-tested: I broke ten protections on purpose (loopback check accepting any IP or any hostname, env
proxies trusted, remote URL no longer needing consent, typo'd provider accepted, retry removed, context-ignorant budget, `num_ctx` not sent, consent
wrongly required for local, consent removed for cloud) and every one made the suite fail, then restored the code.
End to end, the real code path ran against a fake Ollama server on loopback with a cloud API key deliberately present in the environment: the server saw
only loopback traffic, the key was never used, no consent box appeared, an invented citation was discarded, and stopping the server produced the
"start `ollama serve`" banner.

## Not verified
- **A real Ollama or llama.cpp server.** The sandbox has none; the request/response shapes follow the documented `/api/chat`, `/api/tags` and
  `/v1/chat/completions` formats and are tested against stand-ins. Please try your actual model and check the output quality yourself.
- **How good any particular local model is** at this task. I have not benchmarked models and make no claim about which to use; try a few on a domain whose
  answer you already know and see whether claims stay grounded in the cited evidence.
- Local calls wait up to 10 minutes; slow CPU-only models may still need patience, and the UI cannot cancel a running request.

## Next
1. Encryption at rest.

---

# Phase 5: restore from backup
Backup was download-only; restoring meant stopping the app and swapping a file by hand. Now there is a Restore button and `POST /api/restore`.

## Design
- A backup file is untrusted input, so validation never executes anything from it (read-only, immutable, `trusted_schema` off) and accepts only this
  app's own tables and indexes. Triggers, views and extra tables are refused, because a trigger would fire on the app's later writes.
- Chain verification is mandatory: a backup whose evidence was edited, truncated or reordered is refused. I chose refusing over a "restore anyway"
  override to keep the rule simple; the cost is that a damaged file cannot be loaded even for inspection.
- Two steps, no server-side staging: a dry run reports the contents; the confirmed call re-uploads and re-validates.
- Safety copy of the current database before anything is replaced; the swap uses SQLite's backup API into the live database, which is one
  transaction, so a failure leaves the old data in place. Different page sizes and v0.1 files were tested.
- Approved/running tasks are reset to *proposed* after a restore. This is a deliberate behaviour change: approvals are a person's decision at a moment
  in time, and a crafted backup must not be able to queue network requests.

## Verification
Total 201 tests (30 new). Eleven protections were mutation-tested (chain check, unexpected objects, task reset, running-run guard, safety copy,
dry-run/confirm, size cap, schema version, magic bytes, foreign-key check, JSON check). Four mutations initially survived, which exposed weak tests
(the JSON test was really tripping the chain check; the size cap was only covered by the Content-Length pre-check); the tests were fixed and all eleven
are now caught. A real browser run covered: delete, restore, integrity passes afterwards, cancelling changes nothing, and a tampered file is refused with the data intact.

## Not verified / limits
- Restoring on Windows (file locking) was not tried; the swap does not rename files, so it should behave, but it is untested.
- A backup passing every check can still be a *different* valid backup than the one you meant; the chain cannot prove provenance.
- Safety copies accumulate until deleted. The audit log is replaced by the backup's.

---

# Phase 6: cancelling AI requests
A slow local model could leave the UI waiting up to 10 minutes with no way out, and the server still working. Now there is a Cancel button
and `POST /api/investigations/{id}/ai/cancel`.

## Design
- Local models: the local HTTP session records the socket of each connection; cancel shuts those sockets down, so the blocked read ends at once and
  the model server sees the client leave. A cancelled call is never retried and is not reported as a server error.
- Cloud API: cannot be interrupted, so the late answer is thrown away before anything is stored (checked in two places: inside the AI layer, and again in
  the endpoint just before the database write; the two windows have separate tests).
- One AI request per investigation at a time (a second gets 409), which also keeps a cancel unambiguous.
- Cancelling writes an `ai_cancelled` audit entry and no analysis or tasks.

## Verification
210 tests pass (9 new, using a real loopback server that never answers and records whether the client hung up). Seven protections were mutation-tested.
Two initially survived because each guard was backed up by the other; I added tests that hit each window separately and all seven are now caught.
Browser run against a deliberately slow fake Ollama: cancel returned in 0.1 s, the button disappeared, nothing was stored, and the fake server logged the
disconnect within about a second, for both analysis and task suggestions.

## Not verified
- That a **real** Ollama or llama.cpp actually stops computing on disconnect. The app closes the connection; whether the server then frees the CPU is the
  server's behaviour. Ollama documents this, but I have not seen it. Watch CPU after a cancel.
- Cancelling an Anthropic request frees the screen, not the request: the provider may still process and bill it.

---

# Phase 7: entity candidates with mandatory review
Scope chosen with you: **organisations and third-party domains only; no people.**

## What it does
A deterministic extractor reads structured fields that connectors already stored: MX / NS / CNAME hosts, SPF `include:`/`redirect=` domains, DMARC report-destination
domains, the RDAP registrar, certificate issuer organisations, Archive hosts, home-page external hosts, security.txt URL hosts and sitemap hosts. Results go into a review
queue (Entities tab). A person confirms or rejects each; only confirmed ones appear in reports (JSON, Markdown, printable HTML); rejected ones are never proposed again.

## Why it is built this way
- **No model, no free text.** The safest way to avoid "discovering" a person is to never read text where names live. It also means no hallucinated entities.
- **No person kind exists**, there is no endpoint that creates an entity from client input, mailbox local parts are discarded before storage (DMARC `rua=mailto:jane@vendor.com`
  keeps only `vendor.com`), and security.txt `Contact:` is never read.
- Names inside the target's own scope are left to the planner; look-alikes such as `mail.notexample.com` are correctly treated as third-party.
- SPF's `_spf.google.com` is reduced to `google.com` (a service label is not a hostname). This was a real bug found by my first test run: the strict hostname validator
  rejected the most common SPF form.
- Schema version 3 adds the `entities` table; backups from before it still restore; restore still refuses any other unexpected table.

## Verification
237 tests pass (27 new). Nine safeguards were mutation-tested; eight are caught. The ninth (keeping the mailbox in DMARC addresses) is an *equivalent mutant*: the existing
hostname validator also strips `user@`, so two independent layers remove the mailbox and the observable result is identical. The invariant itself ("no `@` or local part is ever
stored") has its own test. Browser run: candidates found, one confirmed, one rejected, and only the confirmed one appeared in the report.

## Not built / limits
- **Free-text extraction** (page bodies, documents, news) and **people**: deliberately excluded. Adding free-text extraction later would need its own review and consent design.
- **Entity resolution** (deciding two candidates are the same organisation): not attempted. A candidate being named in a record is not evidence of a relationship, and the UI says so.
- Confirmed entities are listed in reports but are not yet drawn in the graph.
- Hosting providers cannot be identified (no IP-to-organisation data source); organisations come only from the registrar and certificate issuers.
- Live data shapes are assumed from the stored records: RDAP registrar names and CT issuer strings from real services may differ from my stubs.

---

# Phase 8: guide, graph entities, browser tests, PDF
- **In-app guide.** First run shows a welcome page (what OSINT is, four steps, what each of the nine tabs is for, the five confidence labels, limits); **? Guide** reopens it;
  each tab has a hideable "What is this?" line; the form has a hint. A separate landing page was also made as a design artifact.
- **Confirmed entities in the graph.** Only person-confirmed entities are drawn. An entity the evidence already produced is just flagged (thick ring); a new one is attached to the
  target with an edge that cites the records that named it ("a name in a record does not prove a business relationship"). Undoing a confirmation removes it.
- **Browser tests** (15) now run with the suite: first-run guide, tips persistence, all nine tabs, consent, entities, restore (incl. tampered file), PDF download, escaping, CSP,
  phone-width overflow. Breaking the HTML escaping or removing a tab from the guide makes them fail. Writing them exposed a real bug: the graph was cached, so confirming an
  entity did not update it until a reload (fixed).
- **PDF report** (`/api/investigations/{id}/report.pdf`, optional `reportlab`). Same content and caps as the Markdown report; all outside text is escaped before it reaches
  the PDF markup. Missing library gives a clear 501 and the other reports keep working.

## Verification
272 tests pass. Mutation checks: 5 for the graph integration (4 caught; the 5th is an equivalent mutant because two layers both filter on "confirmed", and the inner one now
has its own unit test) and 5 for the PDF (escaping, Latin-1 replacement, length cap, confirmed-only entities, missing-library error), all caught. I rendered a sample PDF to an image and read it.

## Not verified / limits
- PDF text is Latin-1 only (built-in fonts); other scripts print as `?` in the PDF but are intact in JSON/Markdown/HTML. Embedding a Unicode font would fix it but means shipping a font file.
- PDFs were checked in one viewer (poppler). Evidence/relationship tables are capped (150 / 100 rows) as in the Markdown report.
- Browser tests run on Chromium only. The guide wording is mine and has not been tried on real first-time users.
- Stub DNS data in the test server quotes TXT records; real records are stored without quotes. The extractor tolerates both.


# Phase 9: encryption at rest (passphrase vault)

## What it does
Lock encrypts the database file with a passphrase; unlock decrypts it. While locked there is no plaintext database, and the API refuses everything except status, unlock and health (HTTP 423).

## Why it is built this way
- A file-level vault, not SQLCipher: no native extension, works with stock SQLite. The cost is that the data is plain while the app is unlocked.
- Verify before destroy: the vault is decrypted to a scratch file and hash-compared before anything is deleted.
- A connection gate in `db.conn()` (freeze, wait for open connections, refuse new ones) stops a request from re-creating an empty database or writing during the lock.
- The unlock screen cannot be dismissed; a wrong passphrase costs about a second.

## Verification
- 18 vault tests (round trip, plaintext gone, wrong passphrase, tampering, truncation, chunk reordering, hostile header, Unicode normalisation, busy refusal, failure paths) and 2 browser tests.
- Mutation checks: 12 deliberate breaks of the guards (AAD flag, verify compare, safety-copy rule, passphrase rules, connection gate, middleware gate, busy refusal, unfreeze), all caught after one added test.

## Not verified / limits
- No recovery of a forgotten passphrase, by design.
- Plaintext while unlocked; downloaded reports and backups are plain; secure deletion is best effort on SSDs and journaling file systems.
- Windows behaviour (file replace and delete while another process holds the file) is untested.
- Large databases are processed in 1 MiB chunks but the scrypt memory and time were only measured with small test settings plus the default once.
- A crash between deleting the plain database and finishing cleanup leaves a locked state, which is safe; a crash during encryption leaves the plain database untouched.


# Phase 10: PDF fonts, encrypted backups, accessibility

## What changed
- **PDF Unicode:** DejaVu Sans is embedded when found (system folders or `AI_OSINT_PDF_FONT_DIR`); glyphs the font lacks become `?`; a missing or broken font file falls back to Latin-1. Font state does not leak between reports. Not bundled, to keep the package small and licensing simple.
- **Encrypted backups:** `POST /api/backup/encrypted` (same vault format, own passphrase); restore detects the magic bytes, takes the passphrase from an `X-Backup-Passphrase` header (never a URL), decrypts to a temp file, then runs the unchanged validation (integrity checks, hash chain). Temp files are removed on every path.
- **Accessibility:** dialog keeps focus inside, Escape closes it (except the unlock screen), focus returns to the opener; tabs mark the current one with `aria-current` and keep keyboard focus after a switch; the hidden file input and the dialog button have names. A scan found no unnamed controls.
- **Browser switch:** `AI_OSINT_BROWSER=firefox|webkit` runs the browser tests in another engine.

## Verification
Tests for each (Unicode and fallback and broken font; encrypted backup round trip, wrong or missing passphrase, tampering, no leftover temp files, library missing, refused while locked; 4 accessibility browser tests plus 2 for the new dialogs). Mutations of the keyboard, focus and `aria-current` behaviour were all caught.

## Not verified / limits
- Firefox and WebKit were not run (not installable in the build environment); only Chromium.
- An automated axe-core audit (Chromium; home, every tab, the lock dialog, with a deliberately bad page to prove it detects problems) reported 0 violations, including colour contrast. Automated tools catch only part of what matters: no screen-reader testing was done, tabs do not follow the full ARIA tab pattern (arrow keys), the graph is only keyboard-reachable node by node.
- CJK and other scripts DejaVu lacks still show `?` in PDFs.
- An encrypted backup protects the file only; it is as strong as the passphrase.

