"""Optional real-browser smoke and screenshots. Requires Playwright + Chromium.

Uses empty temporary state, no fake live event claims, no user tokens. Starts a
local test server only for the check and shuts it down before exiting.
"""
import os
from pathlib import Path
import sys
import tempfile
import threading
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from werkzeug.serving import make_server
from playwright.sync_api import sync_playwright
from app.app import create_app

with tempfile.TemporaryDirectory() as root:
    os.environ['SCS_ANALYST_TOKEN'] = 'visual-smoke-only'
    os.environ['SCS_RATE_LIMIT_ENABLED'] = '0'
    os.environ['SCS_DATA_DIR'] = root
    server = make_server('127.0.0.1', 0, create_app())
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True, args=['--no-sandbox'])
            page = browser.new_page(viewport={'width': 1360, 'height': 1000})
            errors = []
            page.on('pageerror', lambda e: errors.append(str(e)))
            page.goto('http://127.0.0.1:'+str(server.server_port)+'/dashboard')
            page.get_by_label('Phase 2 access token').fill('visual-smoke-only')
            page.get_by_role('button', name='Connect', exact=True).click()
            page.get_by_text('Retained events: 0', exact=False).wait_for()
            page.get_by_text('Risk priority: unscored', exact=False).wait_for()
            page.locator('#conn-text').filter(has_text='Backend Connected').wait_for()
            page.locator('#phase2-console').scroll_into_view_if_needed()
            page.screenshot(path='dashboard-desktop.png')
            page.set_viewport_size({'width': 390, 'height': 844})
            page.locator('#phase2-console').evaluate('(node) => window.scrollTo(0,node.getBoundingClientRect().top + window.scrollY - 100)')
            page.screenshot(path='dashboard-mobile.png')
            assert page.evaluate('document.documentElement.scrollWidth <= innerWidth'), 'horizontal overflow'
            assert page.locator('[id^="module-"]').count() >= 7, 'original module UI missing'
            assert not errors, errors
            page.get_by_role('button', name='Inspect processing consistency', exact=True).click()
            page.get_by_text('Read-only consistency report.', exact=False).wait_for()
            assert 'insufficient_claim_evidence' in page.locator('.p2-detail').inner_text()
            assert not errors, errors
            page.get_by_role('button', name='Inspect local notification plans', exact=True).click()
            page.get_by_text('Local outbox only. No recipient', exact=False).wait_for()
            assert '"transport_implemented": false' in page.locator('.p2-detail').inner_text()
            assert not errors, errors
            page.get_by_role('button', name='Inspect retained trends and metrics', exact=True).click()
            page.get_by_text('Retained evidence metrics.', exact=False).wait_for()
            assert '"success_fraction": null' in page.locator('.p2-detail').inner_text()
            assert not errors, errors
            page.get_by_role('button', name='Disconnect', exact=True).click()
            assert page.get_by_text('Disconnected; token discarded.').count() == 1
            browser.close()
            print('PASS: live Flask/browser empty-state auth, seven modules retained, desktop/mobile, no JS errors/overflow, disconnect')
    finally:
        server.shutdown()
