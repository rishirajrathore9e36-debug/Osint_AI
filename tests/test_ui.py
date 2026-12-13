"""Browser tests: drive the real UI in Chromium against the real app with stubbed data sources.

They skip (not fail) when Playwright or its Chromium is not installed:
    pip install playwright && playwright install chromium
"""
import os
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest

sync_api = pytest.importorskip("playwright.sync_api")

HERE = Path(__file__).resolve().parent


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture()
def app_url(tmp_path):
    port = free_port()
    proc = subprocess.Popen([sys.executable, str(HERE / "ui_server.py"), str(tmp_path), str(port)],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    url = f"http://127.0.0.1:{port}"
    for _ in range(100):
        try:
            urllib.request.urlopen(url + "/api/health", timeout=0.5)
            break
        except OSError:
            time.sleep(0.1)
    else:
        proc.kill()
        pytest.fail("test server did not start: " + proc.stdout.read().decode()[-500:])
    yield url
    proc.terminate()
    proc.wait(5)


@pytest.fixture()
def browser():
    """Chromium by default. Set AI_OSINT_BROWSER=firefox (or webkit) to run the same tests there, if installed."""
    kind = os.environ.get("AI_OSINT_BROWSER", "chromium")
    with sync_api.sync_playwright() as p:
        try:
            b = getattr(p, kind).launch()
        except Exception as exc:  # noqa: BLE001
            pytest.skip(f"Chromium is not available: {str(exc)[:80]}")
        yield b
        b.close()


@pytest.fixture()
def page(browser, app_url):
    ctx = browser.new_context(viewport={"width": 1280, "height": 900})
    pg = ctx.new_page()
    pg.problems = []
    pg.on("pageerror", lambda e: pg.problems.append(("pageerror", str(e))))
    pg.on("console", lambda m: m.type == "error" and "status of 4" not in m.text and pg.problems.append(("console", m.text)))
    pg.dialogs = []
    pg.on("dialog", lambda d: (pg.dialogs.append(d.message), d.accept()))
    pg.goto(app_url + "/")
    pg.url_base = app_url
    yield pg
    ctx.close()


def create(pg, title="UI test", target="example.com"):
    pg.fill("#title", title)
    pg.fill("#target", target)
    pg.fill("#purpose", "browser test objective")
    pg.check("#auth")
    pg.click("button[type=submit]")
    pg.wait_for_selector("#runBtn")


def run(pg):
    pg.click("#runBtn")
    pg.wait_for_selector(".finding", timeout=15000)


# ------------------------------------------------------------------ guide
def test_first_run_shows_the_guide_and_it_explains_every_tab_and_label(page):
    page.wait_for_selector(".guide")
    text = page.inner_text(".guide")
    for word in ("OSINT", "Passive", "Evidence"):
        assert word in text
    assert page.locator(".gtabs details").count() == 9
    assert page.locator(".gcards .gl").count() == 5
    for label in ("Verified", "Corroborated", "Unverified", "Contradicted", "Hypothesis"):
        assert label in text


def test_guide_button_focuses_the_form_and_guide_can_be_reopened(page):
    page.wait_for_selector(".guide")
    page.click("[data-action=focusForm]")
    assert page.evaluate("document.activeElement.id") == "title"
    create(page)
    assert page.locator(".guide").count() == 0
    page.click("[data-action=guide]")
    page.wait_for_selector(".guide")
    assert page.locator("#investigations .item").count() == 1       # reopening the guide keeps the investigation


def test_tab_tips_show_and_the_hide_choice_survives_a_reload(page):
    create(page)
    page.wait_for_selector(".tabintro p")
    assert "What is this?" in page.inner_text(".tabintro")
    page.click("[data-action=tips]")
    assert page.locator(".tabintro p").count() == 0
    page.reload()
    page.click("#investigations .item")
    page.wait_for_selector(".tabintro.off")
    assert page.locator(".tabintro p").count() == 0
    page.click("[data-action=tips]")
    page.wait_for_selector(".tabintro p")


# ------------------------------------------------------------------ core flow
def test_create_run_and_every_tab_renders_without_errors(page):
    create(page)
    run(page)
    for tab in ("findings", "plan", "graph", "timeline", "evidence", "runs", "ai", "entities", "audit"):
        page.click(f"[data-tab={tab}]")
        page.wait_for_selector(f".tab.active[data-tab={tab}]")
        assert page.inner_text("#detail").strip()
    assert page.problems == []


def test_verify_integrity_button(page):
    create(page)
    run(page)
    page.click("[data-action=verify]")
    page.wait_for_selector(".banner:has-text('Integrity check passed')")


def test_graph_node_is_clickable_and_shows_details(page):
    create(page)
    run(page)
    page.click("[data-tab=graph]")
    page.wait_for_selector("[data-node]")
    page.locator("[data-node]").first.click()
    page.wait_for_timeout(200)
    assert page.problems == []


def test_plan_propose_approve_and_run(page):
    create(page)
    run(page)
    page.click("[data-tab=plan]")
    page.click("[data-action=plan]")
    page.wait_for_selector("[data-action=approveScope]:not([disabled])")
    page.click("[data-action=approveScope]")
    page.wait_for_timeout(300)
    page.click("[data-action=execute]")
    page.wait_for_selector(".banner", timeout=20000)
    assert page.problems == []


# ------------------------------------------------------------------ AI consent
def test_cloud_ai_requires_the_consent_tick_and_discards_invented_claims(page):
    create(page)
    run(page)
    page.click("[data-tab=ai]")
    page.wait_for_selector("[data-action=analyse]")
    page.click("[data-action=analyse]")
    assert "consent" in page.inner_text("#message").lower()
    assert page.locator(".analysis").count() == 0
    page.check("#aiConsent")
    page.click("[data-action=analyse]")
    page.wait_for_selector(".analysis", timeout=15000)
    assert "discarded" in page.inner_text(".analysis").lower() or "discarded" in page.inner_text("#detail").lower()


# ------------------------------------------------------------------ entities
def test_entities_confirm_and_reject_and_report_lists_only_confirmed(page):
    create(page)
    run(page)
    page.click("[data-tab=entities]")
    page.click("[data-action=extract]")
    page.wait_for_selector("[data-eact=confirm]")
    n = page.locator("[data-eact=confirm]").count()
    assert n >= 2
    keep = page.locator(".evidence strong").first.inner_text().split(" ")[0]
    page.locator("[data-eact=confirm]").first.click()
    page.wait_for_selector("h3.sub:has-text('Confirmed (1)')")
    page.locator("[data-eact=reject]").first.click()
    page.wait_for_selector("h3.sub:has-text('Rejected (1)')")
    md = urllib.request.urlopen(page.url_base + "/api/investigations/1/report.md").read().decode()
    section = md.split("## Related organisations", 1)[1].split("\n## ", 1)[0]
    assert keep in section


# ------------------------------------------------------------------ backup / restore
def test_restore_roundtrip_and_tampered_file_is_refused(page, tmp_path):
    create(page)
    run(page)
    good = tmp_path / "good.sqlite3"
    good.write_bytes(urllib.request.urlopen(page.url_base + "/api/backup").read())
    page.click("[data-action=delete]")
    page.wait_for_selector("#investigations .empty")
    page.set_input_files("#restoreFile", str(good))
    page.wait_for_selector("#notice:not(:empty)", timeout=15000)
    assert "Replace ALL current data" in page.dialogs[-1]
    assert page.locator("#investigations .item").count() == 1
    import sqlite3
    bad = tmp_path / "bad.sqlite3"
    bad.write_bytes(good.read_bytes())
    c = sqlite3.connect(bad)
    c.execute("UPDATE evidence SET data_json='{\"exists\": false}' WHERE id=1")
    c.commit(); c.close()
    page.set_input_files("#restoreFile", str(bad))
    page.wait_for_selector("#message:not(:empty)")
    assert "integrity" in page.inner_text("#message")
    assert page.locator("#investigations .item").count() == 1


# ------------------------------------------------------------------ safety / layout
def test_user_supplied_text_is_escaped_not_executed(page):
    create(page, title="<img src=x onerror=window.__pwned=1>")
    run(page)
    page.wait_for_timeout(300)
    assert page.evaluate("window.__pwned") is None
    assert "<img src=x" in page.inner_text("#detail")
    assert page.locator("#detail img").count() == 0


def test_csp_blocks_inline_script(page):
    page.wait_for_selector(".guide")
    blocked = page.evaluate("""() => new Promise(res => {
        document.addEventListener('securitypolicyviolation', () => res(true));
        const s = document.createElement('script'); s.textContent = 'window.__inline = 1'; document.body.appendChild(s);
        setTimeout(() => res(false), 500); })""")
    assert blocked is True and page.evaluate("window.__inline") is None


def test_no_horizontal_scroll_on_a_phone(browser, app_url):
    ctx = browser.new_context(viewport={"width": 390, "height": 800})
    pg = ctx.new_page()
    pg.goto(app_url + "/")
    pg.wait_for_selector(".guide")
    assert pg.evaluate("document.documentElement.scrollWidth <= window.innerWidth + 1"), "guide overflows horizontally on a phone"
    create(pg)
    run(pg)
    for tab in ("findings", "plan", "graph", "evidence"):
        pg.click(f"[data-tab={tab}]")
        pg.wait_for_timeout(150)
        assert pg.evaluate("document.documentElement.scrollWidth <= window.innerWidth + 1"), f"{tab} overflows horizontally on a phone"
    ctx.close()


def test_confirmed_entity_is_marked_in_the_graph(page):
    create(page)
    run(page)
    page.click("[data-tab=graph]")
    page.wait_for_selector("[data-node]")
    assert page.locator(".node.conf").count() == 0
    page.click("[data-tab=entities]")
    page.click("[data-action=extract]")
    page.wait_for_selector("[data-eact=confirm]")
    page.locator("[data-eact=confirm]").first.click()
    page.wait_for_selector("h3.sub:has-text('Confirmed (1)')")
    page.click("[data-tab=graph]")
    page.wait_for_selector(".node.conf")
    assert "confirmed" in page.inner_text(".legend")
    assert page.problems == []


def test_pdf_button_downloads_a_real_pdf(page, tmp_path):
    create(page)
    run(page)
    with page.expect_download() as dl:
        page.click("[data-action=pdf]")
    f = tmp_path / "r.pdf"
    dl.value.save_as(str(f))
    assert dl.value.suggested_filename.endswith(".pdf") and f.read_bytes().startswith(b"%PDF-")
    assert page.problems == []


def test_lock_and_unlock_in_the_browser(page, tmp_path):
    pytest.importorskip("cryptography")
    create(page)
    page.click("[data-action=lock]")
    page.wait_for_selector("#vault:not([hidden])")
    page.fill("#vpass", "a long passphrase")
    page.fill("#vconfirm", "something else!!")
    page.click("#vgo")
    page.wait_for_selector("#vmsg:has-text('do not match')")
    page.fill("#vconfirm", "a long passphrase")
    page.click("#vgo")
    page.wait_for_selector("#vaultTitle:has-text('is locked')")
    assert not list(tmp_path.glob("ai_osint.sqlite3")) and list(tmp_path.glob("*.vault"))
    assert page.is_hidden("#vcancel")                                   # cannot dismiss the unlock screen
    page.fill("#vpass", "not the passphrase")
    page.click("#vgo")
    page.wait_for_selector("#vmsg:has-text('Wrong passphrase')")
    page.fill("#vpass", "a long passphrase")
    with page.expect_navigation():
        page.click("#vgo")
    page.wait_for_selector("text=UI test")
    assert page.is_hidden("#vault")
    assert page.problems == []


def test_locked_server_shows_unlock_on_load(page, tmp_path):
    pytest.importorskip("cryptography")
    r = page.request.post(page.url_base + "/api/vault/lock", data={"passphrase": "a long passphrase", "confirm": "a long passphrase"})
    assert r.ok
    page.reload()
    page.wait_for_selector("#vault:not([hidden])")
    assert page.is_hidden("#vcancel")


def test_encrypted_backup_download_and_restore_in_the_browser(page, tmp_path):
    pytest.importorskip("cryptography")
    create(page)
    page.click("[data-action=encbackup]")
    page.wait_for_selector("#vault:not([hidden])")
    page.fill("#vpass", "backup passphrase")
    page.fill("#vconfirm", "backup passphrase")
    with page.expect_download() as dl:
        page.click("#vgo")
    f = tmp_path / "b.vault"
    dl.value.save_as(str(f))
    assert dl.value.suggested_filename.endswith(".sqlite3.vault") and b"UI test" not in f.read_bytes()
    page.wait_for_selector("#vault[hidden]", state="attached")
    # restore it: the app asks for the passphrase because the file is encrypted
    page.set_input_files("#restoreFile", str(f))
    page.wait_for_selector("#vaultTitle:has-text('Encrypted backup file')")
    page.fill("#vpass", "backup passphrase")
    page.click("#vgo")
    page.wait_for_selector("#notice:has-text('Restored 1 investigation')")
    assert any("Replace ALL current data" in d for d in page.dialogs)
    assert page.problems == []


def test_cancelling_the_passphrase_prompt_restores_nothing(page, tmp_path):
    pytest.importorskip("cryptography")
    create(page)
    f = tmp_path / "x.vault"
    f.write_bytes(b"AIOSINTVAULT\x01" + bytes(80))
    page.set_input_files("#restoreFile", str(f))
    page.wait_for_selector("#vaultTitle:has-text('Encrypted backup file')")
    page.click("#vcancel")
    page.wait_for_selector("#vault[hidden]", state="attached")
    assert page.dialogs == [] and page.problems == []


def test_dialog_keyboard_and_focus(page):
    pytest.importorskip("cryptography")
    create(page)
    page.focus("[data-action=encbackup]")
    page.keyboard.press("Enter")
    page.wait_for_selector("#vault:not([hidden])")
    assert page.evaluate("document.activeElement.id") == "vpass"
    for _ in range(8):                                                   # Tab never leaves the dialog
        page.keyboard.press("Tab")
        assert page.evaluate("!!document.activeElement.closest('#vaultForm')")
    page.keyboard.press("Shift+Tab")
    assert page.evaluate("!!document.activeElement.closest('#vaultForm')")
    page.keyboard.press("Escape")
    page.wait_for_selector("#vault[hidden]", state="attached")
    assert page.evaluate("document.activeElement.dataset.action") == "encbackup"      # focus returns to the opener


def test_unlock_screen_cannot_be_escaped(page):
    pytest.importorskip("cryptography")
    assert page.request.post(page.url_base + "/api/vault/lock", data={"passphrase": "a long passphrase", "confirm": "a long passphrase"}).ok
    page.reload()
    page.wait_for_selector("#vault:not([hidden])")
    page.keyboard.press("Escape")
    assert page.is_visible("#vault")


def test_tabs_mark_the_current_one_and_keep_keyboard_focus(page):
    create(page)
    page.focus("[data-tab=graph]")
    page.keyboard.press("Enter")
    page.wait_for_selector("[data-tab=graph][aria-current=page]")
    assert page.evaluate("document.activeElement.dataset.tab") == "graph"
    assert page.locator("[aria-current=page]").count() == 1


def test_every_control_has_an_accessible_name(page):
    create(page)
    bad = page.evaluate("""() => [...document.querySelectorAll('button,a[href],input:not([type=hidden]),select,textarea')].filter(e => {
        const n = (e.getAttribute('aria-label') || e.innerText || e.title || '').trim();
        const lab = e.labels && e.labels.length;
        return !(n || lab); }).map(e => e.outerHTML.slice(0, 80))""")
    assert bad == []
