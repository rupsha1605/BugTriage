"""Website scan engine: crawl, run checks in a sandboxed browser context, record findings.

Safety design: the browser context routes EVERY request through HostGuard (public addresses only unless the
operator explicitly allows private targets for local testing), blocks navigation away from the target origin,
and, while scanner-driven interactions or form tests run, aborts any non-GET request so nothing can be written.
"""
import json
import os
import re
import threading
import time
from datetime import datetime
from urllib.parse import urlparse

from flask import current_app

from .. import db
from ..automation.runner import evidence_dir
from ..automation.safety import redact
from . import checks as C
from . import findings as F
from .models import ScannedPage, WebsiteScan, jl
from .netsafety import HostGuard, UnsafeTarget, crawlable, normalize_url, origin_of, scrub_url, shape_key, validate_target

CHECKS = {
    "page_load": "Page loads (status, timeout, redirects)", "resources": "Page resources (images, scripts, styles, mixed content)",
    "runtime_errors": "Browser runtime errors", "security_headers": "Security headers and HTTPS",
    "cookies": "Cookie attributes", "sensitive_content": "Exposed credentials in public content",
    "forms": "Forms (static and safe validation checks)", "links_ui": "Links and UI elements",
    "accessibility": "Accessibility (axe-core)", "interactions": "Safe button interactions",
}
PROFILES = {  # which optional checks run
    "quick": {"accessibility": False, "interactions": False, "form_tests": False},
    "comprehensive": {"accessibility": True, "interactions": True, "form_tests": True},
}
IMPORTANT = re.compile(r"(?i)/(login|signin|sign-in|signup|sign-up|register|checkout|cart|payment|account|admin)(/|$|\?)")
RISKY_TEXT = re.compile(r"(?i)(delete|remove|buy|pay|purchase|order|checkout|submit|send|subscribe|log ?out|sign ?out|confirm|cancel|reset|"
                        r"clear|post|publish|transfer|withdraw|donate|accept|agree|place|save|update)")
LOGINISH = re.compile(r"(?i)/(login|signin|sign-in|log-in|auth|sso)(/|$|\?)")
VENDOR = os.path.join(os.path.dirname(__file__), "vendor", "axe.min.js")

EXTRACT_JS = """() => {
  const abs = h => { try { return new URL(h, document.baseURI).href } catch (e) { return null } };
  const links = [...document.querySelectorAll('a[href]')].map(a => ({href: abs(a.getAttribute('href')), href_raw: a.getAttribute('href'),
     text: (a.innerText || a.getAttribute('aria-label') || '').trim().slice(0, 80), in_nav: !!a.closest('nav, header, [role=navigation]'),
     has_role_button: a.getAttribute('role') === 'button'}));
  const broken_images = [...document.images].filter(i => i.complete && i.naturalWidth === 0 && i.currentSrc).map(i => i.currentSrc);
  const forms = [...document.forms].map((f, idx) => ({index: idx, id: f.id, name: f.getAttribute('name') || '', action: abs(f.getAttribute('action') || '') || '',
     novalidate: f.noValidate, method: (f.method || 'get').toLowerCase(),
     has_submit: !!f.querySelector('button:not([type=button]):not([type=reset]), input[type=submit], input[type=image]'),
     fields: [...f.elements].filter(e => (e.name || e.id) && !['hidden','submit','button','image','reset'].includes(e.type)).map(e => {
        const pat = e.getAttribute('pattern'); let bad = false;
        if (pat) { try { new RegExp('^(?:' + pat + ')$', 'v') } catch (a) { try { new RegExp('^(?:' + pat + ')$', 'u') } catch (b) { bad = true } } }
        return {name: e.name, id: e.id, type: (e.type || '').toLowerCase(), required: e.required, min: e.getAttribute('min'), max: e.getAttribute('max'),
                minlength: e.getAttribute('minlength'), maxlength: e.getAttribute('maxlength'), pattern: pat, pattern_invalid: bad,
                placeholder: e.getAttribute('placeholder') || ''}; })}));
  const captcha = !!document.querySelector('iframe[src*="recaptcha"], iframe[src*="hcaptcha"], .g-recaptcha, .h-captcha, [data-sitekey]');
  return {title: document.title, links, broken_images, forms, captcha, html: document.documentElement.outerHTML.slice(0, 400000)};
}"""
FORM_TEST_JS = """(i) => { const f = document.forms[i]; const bad = [...f.elements].filter(e => e.willValidate && !e.checkValidity());
  let submitted = false; f.addEventListener('submit', () => { submitted = true }, {once: true});
  if (!bad.length) return {invalid: 0};
  try { f.requestSubmit() } catch (e) {}
  return {invalid: bad.length, message: bad[0].validationMessage || '', submitted}; }"""


def start_scan(scan):
    app = current_app._get_current_object()
    if app.config.get("SCANNER_SYNC"):
        run_scan(app, scan.id)
    else:
        threading.Thread(target=run_scan, args=(app, scan.id), daemon=True).start()


def run_scan(app, scan_id):
    with app.app_context():
        scan = db.session.get(WebsiteScan, scan_id)
        try:
            ScanRunner(app, scan).run()
        except Exception as e:  # a scan must never stay "running"
            db.session.rollback()
            scan = db.session.get(WebsiteScan, scan_id)
            scan.status, scan.finished_at = "failed", datetime.utcnow()
            scan.error_detail = redact(f"{type(e).__name__}: {e}", 800)
            db.session.commit()


class ScanRunner:
    def __init__(self, app, scan):
        self.app, self.scan, self.cfg = app, scan, app.config
        self.profile = PROFILES[scan.profile]
        self.guard = HostGuard(bool(self.cfg.get("SCANNER_ALLOW_PRIVATE_TARGETS")))
        self.state = F.ScanState(scan)
        self.limits, self.summary = [], {k: {"passed": 0, "failed": 0, "skipped": 0} for k in CHECKS}
        self.route_state = {"read_only": False, "aborted_writes": [], "external_nav": [], "origin": scan.origin}
        self.delay = float(self.cfg.get("SCANNER_DELAY_S", 0.25))
        self.shots, self.link_info, self.pages_by_url, self.visual_hits = 0, {}, {}, {}
        self.axe = open(VENDOR, encoding="utf-8").read() if os.path.exists(VENDOR) else None

    # ------------------------------------------------------------------ run
    def run(self):
        scan = self.scan
        scan.status, scan.started_at = "running", datetime.utcnow()
        db.session.commit()
        try:
            validate_target(scan.target_url, self.guard.allow_private, self.cfg.get("SCANNER_ALLOWED_HOSTS"))
        except UnsafeTarget as e:
            return self._fail(str(e))
        from playwright.sync_api import Error as PWError
        from playwright.sync_api import TimeoutError as PWTimeout
        from playwright.sync_api import sync_playwright
        self.PWError, self.PWTimeout = PWError, PWTimeout
        pw = browser = None
        try:
            pw = sync_playwright().start()
            browser = pw.chromium.launch(headless=True, args=["--disable-dev-shm-usage"])
        except Exception as e:
            if pw:
                pw.stop()
            return self._fail("The scanner's browser could not start (is Playwright with Chromium installed?): " + redact(str(e).splitlines()[0], 200))
        try:
            self.context = browser.new_context(user_agent="TriageScanner/1.0 (authorized scan)", ignore_https_errors=False)
            self.context.route("**/*", self._route)
            if scan.auth_config and not self._login(jl(scan.auth_config, {})):
                pass
            self._crawl()
        finally:
            browser.close()
            pw.stop()
        self._finish()

    def _fail(self, msg):
        s = self.scan
        s.status, s.error_detail, s.finished_at = "failed", msg, datetime.utcnow()
        db.session.commit()

    def _finish(self):
        scan, st = self.scan, self.state
        rows = [p for p in scan.pages if p.status in ("scanned", "failed")]
        five = [p for p in rows if (p.http_status or 0) >= 500]
        system_wide = len(rows) >= 3 and len(five) / len(rows) >= 0.5
        if system_wide:
            F.record(st, C.Raw("site_wide_failure", "navigation", "Most pages return server errors",
                               f"{len(five)} of {len(rows)} scanned pages returned HTTP 5xx, which suggests a site-wide failure.",
                               scan.target_url, "sitewide", expected="Pages return HTTP 200", observed=f"{len(five)}/{len(rows)} pages returned 5xx",
                               deterministic=True, reproduced=True, evidence={"failed_pages": [scrub_url(p.url) for p in five[:10]]},
                               remediation="Check the application server, database and recent deployments."), None, 3)
        F.finalize(st, len(rows), system_wide)
        if self.route_state["external_nav"]:
            self.limits.append(f"{len(self.route_state['external_nav'])} navigation(s) to other websites were blocked (only the target site is scanned).")
        if self.guard.blocked:
            self.limits.append("Requests to non-public network addresses were blocked: " + ", ".join(sorted(self.guard.blocked)[:5]))
        if not self.profile["form_tests"]:
            self.limits.append("Forms were inspected statically; safe validation tests only run in the Comprehensive profile.")
        self.limits.append("Forms were never submitted: any non-GET request made during scanner interactions was blocked. "
                           "Business logic behind forms and buttons was not tested.")
        if not self.profile["accessibility"]:
            self.limits.append("Accessibility checks (axe-core) only run in the Comprehensive profile.")
        elif not self.axe:
            self.limits.append("Accessibility checks were not performed: the bundled axe-core file is missing.")
        scan.limitations, scan.check_summary = json.dumps(self.limits), json.dumps(self.summary)
        scan.status = "cancelled" if scan.cancel_requested else "completed"
        scan.finished_at = datetime.utcnow()
        db.session.commit()

    # ---------------------------------------------------------------- safety
    def _route(self, route, request):
        url, rs = request.url, self.route_state
        host = urlparse(url).hostname
        if not self.guard.ok(host):
            return route.abort("blockedbyclient")
        try:
            main_nav = request.is_navigation_request() and request.frame.parent_frame is None
        except Exception:
            main_nav = False
        if main_nav and origin_of(url) != rs["origin"]:
            rs["external_nav"].append(scrub_url(url))
            return route.abort("blockedbyclient")
        if rs["read_only"] and request.method not in ("GET", "HEAD", "OPTIONS"):
            rs["aborted_writes"].append(f"{request.method} {scrub_url(url)}")
            return route.abort("blockedbyclient")
        route.continue_()

    def _login(self, cfg):
        scan = self.scan
        pw = os.environ.get(cfg.get("password_env", ""))
        if pw is None:
            self.limits.append(f"Authenticated scan not performed: environment variable '{cfg.get('password_env')}' is not set.")
            return False
        try:
            login_url = validate_target(cfg["login_url"], self.guard.allow_private)[0]
            if origin_of(login_url) != scan.origin:
                raise UnsafeTarget("The login page must be on the same website.")
            page = self.context.new_page()
            page.set_default_timeout(scan.page_timeout_ms)
            page.goto(login_url, wait_until="load")
            page.fill(cfg["username_selector"], cfg["username"])
            page.fill(cfg["password_selector"], pw)
            page.click(cfg["submit_selector"])
            try:
                page.wait_for_load_state("networkidle", timeout=3000)
            except self.PWTimeout:
                pass
            ok = page.locator(cfg["password_selector"]).count() == 0 or urlparse(page.url).path != urlparse(login_url).path
            page.close()
        except (UnsafeTarget, self.PWError, KeyError) as e:
            self.limits.append("Authenticated scan not performed: login failed (" + redact(str(e).splitlines()[0], 120) + ").")
            return False
        scan.authenticated = ok
        db.session.commit()
        if not ok:
            self.limits.append("Authenticated scan not performed: the login form did not accept the supplied credentials.")
        return ok

    # ----------------------------------------------------------------- crawl
    def _crawl(self):
        scan = self.scan
        start = normalize_url(scan.target_url)
        queue, seen, shapes = [(start, 0, None, True)], {start}, {shape_key(start): 1}
        deadline = time.monotonic() + int(self.cfg.get("SCANNER_MAX_SCAN_SECONDS", 900))
        external = collapsed = depth_limited = 0
        scanned = 0
        while queue:
            db.session.refresh(scan)
            if scan.cancel_requested:
                self.limits.append("Scan was cancelled before all discovered pages were scanned.")
                break
            if time.monotonic() > deadline:
                self.limits.append("Scan stopped at the maximum scan time; remaining pages were not scanned.")
                break
            url, depth, parent, in_nav = queue.pop(0)
            if scanned >= scan.max_pages:
                self._row(url, depth, parent, "skipped", note="Page limit reached before this page was scanned.")
                continue
            row = self._row(url, depth, parent, "queued", in_nav=in_nav)
            scanned += 1
            result = self._scan_page(row, depth, parent, in_nav)
            scan.pages_scanned = sum(1 for p in scan.pages if p.status == "scanned")
            db.session.commit()
            for ln in result.get("links", []):
                href = ln.get("href")
                if not href:
                    continue
                n = normalize_url(href)
                ok, why = crawlable(n, scan.origin)
                if n in seen:
                    continue
                if not ok:
                    if "external" in why:
                        external += 1
                    elif why.startswith("excluded"):
                        seen.add(n)
                        self._row(n, depth + 1, url, "skipped", note=why)
                    continue
                if depth + 1 > scan.max_depth:
                    depth_limited += 1
                    continue
                sk = shape_key(n)
                if shapes.get(sk, 0) >= 2:
                    collapsed += 1
                    continue
                shapes[sk] = shapes.get(sk, 0) + 1
                seen.add(n)
                self.link_info[n] = {"parent": url, "text": ln.get("text", ""), "in_nav": ln.get("in_nav", False)}
                queue.append((n, depth + 1, url, ln.get("in_nav", False)))
                scan.pages_discovered = len(seen)
            db.session.commit()
            time.sleep(self.delay)
        scan.pages_discovered = max(len(seen), 1)
        if external:
            self.limits.append(f"{external} link(s) to other websites were not followed or checked.")
        if collapsed:
            self.limits.append(f"{collapsed} query-string variant(s) of already queued pages were collapsed to avoid duplicates and loops.")
        if depth_limited:
            self.limits.append(f"Crawl depth limit ({scan.max_depth}) reached: {depth_limited} deeper link(s) were not followed.")
        unscanned = [p for p in scan.pages if p.status == "skipped" and "limit" in (p.note or "")]
        if unscanned:
            self.limits.append(f"Page limit ({scan.max_pages}) reached: {len(unscanned)} discovered page(s) were not scanned.")
        scan.pages_failed = sum(1 for p in scan.pages if p.status == "failed")
        scan.pages_skipped = sum(1 for p in scan.pages if p.status in ("skipped", "blocked"))
        db.session.commit()

    def _row(self, url, depth, parent, status, note=None, in_nav=False):
        imp = 3 if depth == 0 or IMPORTANT.search(urlparse(url).path + "/") else 2 if in_nav else 1 if depth <= 1 else 0
        row = ScannedPage(scan_id=self.scan.id, url=url[:1000], parent_url=(parent or "")[:1000] or None, depth=depth, status=status,
                          note=note, importance=imp, in_nav=in_nav)
        db.session.add(row)
        db.session.flush()
        self.pages_by_url[url] = row
        return row

    # ------------------------------------------------------------------ page
    def _count(self, name, outcome):
        self.summary[name][outcome] += 1
        s = self.scan
        setattr(s, f"checks_{outcome}", getattr(s, f"checks_{outcome}") + 1)

    def _checked(self, name, raws, row):
        for r in raws:
            F.record(self.state, r, row, row.importance)
            if r.category in ("navigation", "resource", "runtime", "form", "ui"):
                self.visual_hits[row.id] = self.visual_hits.get(row.id, 0) + 1
        self._count(name, "failed" if raws else "passed")
        return raws

    def _skip(self, *names):
        for n in names:
            self._count(n, "skipped")

    def _scan_page(self, row, depth, parent, in_nav):
        scan, url = self.scan, row.url
        page = self.context.new_page()
        page.set_default_timeout(scan.page_timeout_ms)
        col = {"responses": [], "page_errors": [], "console": [], "failed": []}
        first_party = lambda h: self._first_party(h)  # noqa: E731
        page.on("pageerror", lambda e: col["page_errors"].append(self._err(e)))
        page.on("console", lambda m: m.type == "error" and not m.text.startswith("Failed to load resource") and col["console"].append(redact(m.text, 300)))
        page.on("response", lambda r: col["responses"].append(r))
        page.on("requestfailed", lambda r: col["failed"].append((r.url, r.resource_type, r.failure)))
        out = {"links": []}
        try:
            t0 = time.monotonic()
            resp, problem = self._goto(page, url)
            if problem == "timeout":
                resp, problem = self._goto(page, url)          # one re-check so intermittent slowness is not over-reported
                repro = problem == "timeout"
                row.status, row.note = "failed", "Page did not finish loading within the timeout."
                self._checked("page_load", [self._nav_raw("page_timeout", row, f"Page did not load within {scan.page_timeout_ms // 1000}s: {urlparse(url).path or '/'}",
                              f"The page did not finish loading within the {scan.page_timeout_ms} ms limit.", "Page loads within the timeout",
                              f"Timed out after {scan.page_timeout_ms} ms", repro)], row) if repro else self._checked("page_load", [], row)
                self._skip(*[k for k in CHECKS if k != "page_load"])
                return out
            if problem == "redirect_loop":
                row.status, row.note = "failed", "Redirect loop."
                self._checked("page_load", [self._nav_raw("redirect_loop", row, f"Redirect loop: {urlparse(url).path or '/'}", "The URL redirects in a loop.",
                              "The page loads", "ERR_TOO_MANY_REDIRECTS", True)], row)
                self._skip(*[k for k in CHECKS if k != "page_load"])
                return out
            if problem in ("blocked", "error") or resp is None:
                row.status, row.note = ("blocked" if problem == "blocked" else "failed"), \
                    "Blocked by the scanner's network safety rules." if problem == "blocked" else "The page could not be reached."
                self._skip(*CHECKS)
                return out
            row.load_ms, row.http_status = int((time.monotonic() - t0) * 1000), resp.status
            if urlparse(page.url).netloc != urlparse(url).netloc:
                row.status, row.note = "skipped", "Redirected to another website (not scanned)."
                self._skip(*CHECKS)
                return out
            if resp.status in (401, 403) or (LOGINISH.search(urlparse(page.url).path) and not LOGINISH.search(urlparse(url).path)):
                row.status, row.note = "skipped", "Requires authentication; not scanned."
                self._skip(*CHECKS)
                self._limit_once("Some pages require authentication and were not scanned (supply login details in the scan options if you are authorized).")
                return out
            if resp.status == 429:
                row.status, row.note = "skipped", "Rate limited (HTTP 429); not scanned."
                self.delay = max(self.delay * 2, 2.0)
                self._limit_once("The site rate-limited the scanner (HTTP 429); remaining pages were scanned more slowly.")
                self._skip(*CHECKS)
                return out
            if resp.status >= 400:
                resp2, _ = self._goto(page, url)
                repro = resp2 is not None and resp2.status == resp.status
                cid = "page_5xx" if resp.status >= 500 else "page_4xx"
                info = self.link_info.get(url, {})
                what = "Server error" if resp.status >= 500 else "Broken internal link"
                raw = self._nav_raw(cid, row, f"{what} (HTTP {resp.status}): {urlparse(url).path or '/'}",
                                    f"The page returned HTTP {resp.status}." + (f" It is linked from {scrub_url(parent)}." if parent else ""),
                                    "HTTP 200", f"HTTP {resp.status}", repro, extra={"status": resp.status, "linked_from": scrub_url(parent or ""),
                                                                                 "link_text": info.get("text", ""), "in_navigation": info.get("in_nav", False)})
                raw.strength = "direct"
                row.status, row.note = "failed", f"HTTP {resp.status}"
                self._checked("page_load", [raw], row)
                self._skip(*[k for k in CHECKS if k != "page_load"])
                self._shot(page, row)
                return out
            row.status = "scanned"
            self._checked("page_load", [], row)
            data = page.evaluate(EXTRACT_JS)
            row.title = (data.get("title") or "")[:300]
            out["links"] = data["links"]
            if data.get("captcha"):
                self._limit_once("A CAPTCHA was detected on at least one page; content behind it could not be scanned.")
            self._page_checks(page, row, resp, col, data)
        except self.PWError as e:
            row.status, row.note = "failed", redact("Scan error: " + str(e).splitlines()[0], 200)
        finally:
            try:
                page.close()
            except Exception:
                pass
            db.session.commit()
        return out

    def _page_checks(self, page, row, resp, col, data):
        url = row.url
        final = page.url
        origin = self.scan.origin
        # resources, mixed content, content-type, redirect chains
        raws = []
        scripts = []
        for r in col["responses"]:
            req = r.request
            if req.url == final and req.is_navigation_request():
                continue
            chain, cur = 0, req
            while cur.redirected_from:
                chain, cur = chain + 1, cur.redirected_from
            info = {"url": req.url, "status": r.status, "type": req.resource_type, "content_type": r.headers.get("content-type", ""),
                    "method": req.method, "redirects": chain}
            fp = self._first_party(urlparse(req.url).hostname)
            raws += C.check_response(final, info, fp)
            if fp and req.resource_type == "script" and r.status == 200 and len(scripts) < 20:
                scripts.append(r)
        for src in data.get("broken_images", []):
            if self._first_party(urlparse(src).hostname) and not any(f"/{urlparse(src).path.lstrip('/')}" in x.key for x in raws):
                raws += C.check_response(final, {"url": src, "status": 404, "type": "image", "method": "GET"}, True)
        self._checked("resources", raws, row)
        self._checked("runtime_errors", C.check_runtime(final, origin, col["page_errors"], col["console"]), row)
        sec = []
        sec += C.check_security_headers(resp.headers, final)
        self._checked("security_headers", sec, row)
        self._checked("cookies", C.check_cookies(self.context.cookies(), final), row)
        # exposed credentials: rendered HTML plus first-party scripts
        sec2 = C.scan_secrets(data.get("html", ""), final, final)
        for s in scripts:
            try:
                sec2 += C.scan_secrets(s.text()[:300000], s.url, final)
            except self.PWError:
                pass
        self._checked("sensitive_content", sec2, row)
        # forms and links
        https = urlparse(final).scheme == "https"
        form_raws = C.check_forms(final, data["forms"], https)
        if self.profile["form_tests"]:
            form_raws += self._form_tests(page, row, data["forms"])
        self._checked("forms", form_raws, row)
        self._checked("links_ui", C.placeholder_links(final, data["links"]), row)
        # accessibility
        if self.profile["accessibility"] and self.axe:
            try:
                self._inject_axe(page)
                res = page.evaluate("() => axe.run(document, {resultTypes: ['violations']})")
                self._checked("accessibility", C.axe_findings(final, res.get("violations", [])), row)
            except self.PWError as e:
                self._count("accessibility", "skipped")
                self._limit_once("Accessibility analysis could not run on some pages (" + redact(str(e).splitlines()[0], 80) + ").")
        else:
            self._skip("accessibility")
        if self.profile["interactions"]:
            self._checked("interactions", self._interactions(page, row, col), row)
        else:
            self._skip("interactions")
        if self.visual_hits.get(row.id):
            self._shot(page, row)

    # ---------------------------------------------------------------- helpers
    def _goto(self, page, url):
        try:
            resp = page.goto(url, wait_until="load", timeout=self.scan.page_timeout_ms)
        except self.PWTimeout:
            return None, "timeout"
        except self.PWError as e:
            m = str(e)
            return None, "redirect_loop" if "ERR_TOO_MANY_REDIRECTS" in m else "blocked" if "blockedbyclient" in m.lower() else "error"
        try:
            page.wait_for_load_state("networkidle", timeout=1500)
        except self.PWTimeout:
            pass
        return resp, None

    def _nav_raw(self, cid, row, title, desc, expected, observed, reproduced, extra=None):
        info = self.link_info.get(row.url, {})
        return C.Raw(cid, "navigation", title, desc, row.url, urlparse(row.url)._replace(query="").geturl(), expected=expected, observed=observed,
                     deterministic=cid != "page_timeout", reproduced=reproduced,
                     steps=([f"Open {scrub_url(row.parent_url)}", f"Click the link '{info.get('text', '')}'"] if row.parent_url else [f"Open {scrub_url(row.url)}"]),
                     evidence=extra or {"observed": observed}, remediation="Fix or remove the link, or restore the page.")

    def _first_party(self, host):
        root = urlparse(self.scan.origin).hostname or ""
        host = (host or "").lower()
        return host == root or host.endswith("." + root) or root.endswith("." + host)

    def _err(self, e):
        stack = getattr(e, "stack", "") or ""
        m = re.search(r"(https?://[^\s)\]:]+(?::\d+)?[^\s):]*)", stack)
        return {"message": redact(getattr(e, "message", str(e)), 300), "source": m.group(1) if m else ""}

    def _limit_once(self, msg):
        if msg not in self.limits:
            self.limits.append(msg)

    def _inject_axe(self, page):
        if not page.evaluate("() => typeof axe !== 'undefined'"):
            try:
                page.add_script_tag(content=self.axe)
            except self.PWError:
                page.evaluate("() => { " + self.axe + " }")

    def _shot(self, page, row):
        if self.shots >= int(self.cfg.get("SCANNER_MAX_SCREENSHOTS", 30)) or row.screenshot_path:
            return
        rel = f"scans/{self.scan.id}/{row.id}.png"
        path = os.path.join(evidence_dir(), rel)
        try:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            page.screenshot(path=path, full_page=True)
            row.screenshot_path = rel
            self.shots += 1
        except self.PWError:
            pass

    def _form_tests(self, page, row, forms):
        out = []
        rs = self.route_state
        for f in [x for x in forms if any(fl["required"] for fl in x["fields"])][:3]:
            label = f.get("id") or f.get("name") or f"form #{f['index'] + 1}"
            if f["novalidate"]:
                self._limit_once("Forms with the novalidate attribute were not tested for empty-field behaviour (their validation is script-driven).")
                continue
            rs["read_only"], before = True, len(rs["aborted_writes"])
            try:
                res = page.evaluate(FORM_TEST_JS, f["index"])
                page.wait_for_timeout(300)
            finally:
                rs["read_only"] = False
            attempted = len(rs["aborted_writes"]) > before or res.get("submitted")
            if res.get("invalid") and attempted:
                out.append(C.Raw("form_empty_required_submitted", "form", f"Form tries to submit with empty required fields: {label}",
                                 "Submitting the form with required fields left empty still triggered a submission. The scanner blocked the request, so nothing was sent.",
                                 row.url, label, expected="Browser or script validation blocks the submission and shows a message",
                                 observed="A submission was attempted with empty required fields", strength="heuristic", needs_review=True,
                                 evidence={"form": label, "empty_required_fields": res.get("invalid"), "blocked_request": (rs["aborted_writes"] or [""])[-1]},
                                 steps=[f"Open {scrub_url(row.url)}", f"Leave the required fields of {label} empty", "Click the submit button"],
                                 remediation="Validate required fields before submitting and show an error message."))
            if res.get("invalid"):
                self._goto(page, row.url)      # reset any state the attempt left behind
        return out

    def _interactions(self, page, row, col):
        out, rs = [], self.route_state
        loc = page.locator("button, [role=button], input[type=button]")
        tested = 0
        for i in range(min(loc.count(), 12)):
            if tested >= 5:
                break
            b = loc.nth(i)
            try:
                if not b.is_visible():
                    continue
                text = (b.inner_text() or b.get_attribute("value") or b.get_attribute("aria-label") or "").strip()[:60]
                if b.get_attribute("type") == "submit" or not text or RISKY_TEXT.search(text):
                    continue
                tested += 1
                n0, rs["read_only"] = len(col["page_errors"]), True
                b.click(timeout=2000, no_wait_after=True)
                page.wait_for_timeout(400)
                errs = col["page_errors"][n0:]
                if errs:
                    self._goto(page, row.url)
                    n1 = len(col["page_errors"])
                    try:
                        page.locator("button, [role=button], input[type=button]").nth(i).click(timeout=2000, no_wait_after=True)
                        page.wait_for_timeout(400)
                    except self.PWError:
                        pass
                    again = len(col["page_errors"]) > n1
                    msg = errs[0]["message"]
                    out.append(C.Raw("button_error", "runtime", f"Clicking '{text}' causes a JavaScript error",
                                     "A visible button raised an uncaught exception when clicked.", row.url,
                                     f"{text.lower()}|{re.sub(r'[0-9]+', 'N', msg)[:100]}", expected="The click is handled without errors",
                                     observed=msg[:300], reproduced=again, deterministic=False,
                                     evidence={"button": text, "message": msg[:300], "reproduced_on_second_click": again},
                                     steps=[f"Open {scrub_url(row.url)}", f"Click the button '{text}'", "Open the browser console"],
                                     remediation="Fix the exception raised by the button's click handler."))
                if page.url != row.url:
                    self._goto(page, row.url)
            except self.PWError:
                continue
            finally:
                rs["read_only"] = False
        return out
