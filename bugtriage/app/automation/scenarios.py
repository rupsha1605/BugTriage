"""Predefined test scenarios. Every scenario makes real assertions about behaviour,
not just "page opened". HTTP scenarios need no browser; browser scenarios need Playwright."""
import http.cookiejar
import json
import os
import socket
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Callable
from urllib.parse import urlencode

from .rules import get_rules
from .safety import redact, same_origin_url


class ScenarioError(Exception):
    category = "test_error"

    def __init__(self, message, expected=None, actual=None):
        super().__init__(message)
        self.expected, self.actual = expected, actual


class AssertionFailure(ScenarioError):
    category = "functional"


class JsError(ScenarioError):
    category = "javascript_error"


class NetworkError(ScenarioError):
    category = "network_error"


class ConfigError(ScenarioError):
    category = "configuration"


class EnvironmentFailure(ScenarioError):
    category = "environment"


MISSING = object()


def need(params, *keys):
    miss = [k for k in keys if params.get(k) in (None, "", [])]
    if miss:
        raise ConfigError("Missing test parameter(s): " + ", ".join(miss))
    return [params[k] for k in keys]


def secret_from_env(params, key="password_env"):
    name = params.get(key)
    if not name:
        raise ConfigError(f"Missing test parameter: {key} (name of an environment variable holding the password)")
    val = os.environ.get(name)
    if val is None:
        raise ConfigError(f"Environment variable {name} is not set")
    return val


def dig(data, dotted):
    cur = data
    for part in str(dotted).split("."):
        if isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
            cur = cur[int(part)]
        elif isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return MISSING
    return cur


def subst(obj, vars_):
    if isinstance(obj, str):
        for k, v in vars_.items():
            obj = obj.replace("{" + k + "}", str(v))
        return obj
    if isinstance(obj, dict):
        return {k: subst(v, vars_) for k, v in obj.items()}
    if isinstance(obj, list):
        return [subst(v, vars_) for v in obj]
    return obj


# ---------------------------------------------------------------- HTTP ----
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw):
        return None


class HttpClient:
    def __init__(self, base_url, timeout_s):
        self.base, self.timeout = base_url, timeout_s
        jar = http.cookiejar.CookieJar()
        self._follow = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
        self._stay = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar), _NoRedirect)
        self.last_url, self.last_status, self.last_body = base_url, None, ""

    def request(self, method, path, json_body=None, form=None, headers=None, follow=True):
        url = same_origin_url(self.base, path)
        hdrs = {"User-Agent": "TriageBot/1.0", **(headers or {})}
        data = None
        if json_body is not None:
            data, hdrs["Content-Type"] = json.dumps(json_body).encode(), "application/json"
        elif form is not None:
            data, hdrs["Content-Type"] = urlencode(form).encode(), "application/x-www-form-urlencoded"
        req = urllib.request.Request(url, data=data, method=method.upper(), headers=hdrs)
        try:
            resp = (self._follow if follow else self._stay).open(req, timeout=self.timeout)
            status = resp.status
        except urllib.error.HTTPError as e:
            resp, status = e, e.code
        except (urllib.error.URLError, socket.timeout, ConnectionError, TimeoutError) as e:
            raise EnvironmentFailure(f"Cannot reach {self.base}: {redact(str(getattr(e, 'reason', e)))}")
        body = resp.read(2_000_000).decode("utf-8", "replace")
        self.last_url, self.last_status, self.last_body = url, status, body
        return status, dict(resp.headers), body

    def evidence(self):
        return {"url": self.last_url, "console": [], "network": [], "screenshot": None}

    def close(self):
        pass


def http_flow(c, params, steps):
    reqs = params.get("requests") or [params]
    vars_ = {}
    for i, r in enumerate(reqs, 1):
        method = str(r.get("method", "GET")).upper()
        (path,) = need({"path": r.get("path")}, "path")
        path = subst(path, vars_)
        steps.append(f"{i}. {method} {path}")
        redirect_to = r.get("expect_redirect_to")
        status, headers, body = c.request(method, path, json_body=subst(r.get("json"), vars_), form=subst(r.get("form"), vars_),
                                          headers=r.get("headers"), follow=not redirect_to)
        want = r.get("expect_status", [301, 302, 303, 307, 308] if redirect_to else 200)
        want = want if isinstance(want, list) else [want]
        snippet = redact(body.strip()[:200])
        if status not in want:
            raise AssertionFailure(f"{method} {path} returned HTTP {status}", f"HTTP {want[0]}", f"HTTP {status}: {snippet}")
        if redirect_to and redirect_to not in headers.get("Location", ""):
            raise AssertionFailure(f"{method} {path} did not redirect to {redirect_to}", f"Redirect to {redirect_to}",
                                   f"HTTP {status}, Location: {headers.get('Location', 'none')}")
        if r.get("expect_text") and subst(r["expect_text"], vars_) not in body:
            raise AssertionFailure(f"Response from {path} does not contain the expected text",
                                   f"Text: {r['expect_text']}", f"Text not found. Response starts: {snippet}")
        if r.get("expect_not_text") and r["expect_not_text"] in body:
            raise AssertionFailure(f"Response from {path} contains unexpected text", f"No '{r['expect_not_text']}'", "Text present")
        if r.get("expect_json") or r.get("save"):
            try:
                data = json.loads(body)
            except ValueError:
                raise AssertionFailure(f"Response from {path} is not valid JSON", "JSON body", snippet)
            for dotted, want_val in (r.get("expect_json") or {}).items():
                got = dig(data, dotted)
                ok = got is not MISSING if want_val == "$exists" else got == subst(want_val, vars_)
                if not ok:
                    raise AssertionFailure(f"JSON field '{dotted}' is wrong in response from {path}", f"{dotted} = {want_val}",
                                           "missing" if got is MISSING else f"{dotted} = {got!r}")
            for var, dotted in (r.get("save") or {}).items():
                got = dig(data, dotted)
                if got is MISSING:
                    raise AssertionFailure(f"Could not read '{dotted}' from response of {path}", dotted, "missing")
                vars_[var] = got


# ------------------------------------------------------------- Browser ----
class BrowserCtx:
    def __init__(self, browser, base_url, timeout_ms):
        from playwright.sync_api import TimeoutError as PWTimeout

        self._timeout_cls = PWTimeout
        self.base, self.timeout = base_url, timeout_ms
        self.context = browser.new_context()
        self.page = self.context.new_page()
        self.page.set_default_timeout(timeout_ms)
        self.console, self.page_errors, self.failed = [], [], []
        rules = get_rules()
        self._ignore_url, self._ignore_console = rules["ignore_url_patterns"], rules["ignore_console_patterns"]
        self._min_status = rules["server_error_min_status"]
        self.page.on("console", self._on_console)
        self.page.on("pageerror", lambda e: self.page_errors.append(redact(str(e), 400)))
        self.page.on("response", self._on_response)
        self.page.on("requestfailed", lambda r: self.failed.append(
            {"method": r.method, "url": redact(r.url, 200), "status": None, "failure": redact(r.failure, 100)}))

    def _on_console(self, msg):
        if msg.type == "error" and not any(p in msg.text for p in self._ignore_console):
            self.console.append(redact(msg.text, 300))

    def _on_response(self, resp):
        if resp.status >= 400 and not any(p in resp.url for p in self._ignore_url):
            self.failed.append({"method": resp.request.method, "url": redact(resp.url, 200), "status": resp.status})

    def goto(self, path):
        try:
            resp = self.page.goto(same_origin_url(self.base, path), wait_until="load")
        except self._timeout_cls as e:
            raise EnvironmentFailure(f"Timed out loading {path}: {redact(str(e), 200)}")
        except Exception as e:
            raise EnvironmentFailure(f"Could not load {path}: {redact(str(e), 200)}")
        if resp is not None and resp.status >= 400:
            raise AssertionFailure(f"{path} returned HTTP {resp.status}", "HTTP 200", f"HTTP {resp.status}")

    def locator(self, selector, what):
        loc = self.page.locator(selector).first
        try:
            loc.wait_for(state="visible")
        except self._timeout_cls:
            raise AssertionFailure(f"Expected {what} ({selector}) to be visible", f"{what} visible", "not found or hidden")
        return loc

    def fill(self, selector, value, what):
        self.locator(selector, what).fill(value)

    def click(self, selector, what):
        self.locator(selector, what).click()

    def expect_text(self, text, what="page"):
        try:
            self.page.get_by_text(text, exact=False).first.wait_for(state="visible")
        except self._timeout_cls:
            raise AssertionFailure(f"Expected text not shown on {what}", f"Text: {text}", "text not visible")

    def expect_url(self, fragment, why):
        try:
            self.page.wait_for_url(lambda u: fragment in u)
        except self._timeout_cls:
            raise AssertionFailure(why, f"URL contains {fragment}", f"URL is {self.page.url}")

    def check_runtime(self, params):
        if self.page_errors and params.get("fail_on_js_error", True):
            raise JsError("Uncaught JavaScript error: " + self.page_errors[0], "No JavaScript errors", self.page_errors[0])
        if params.get("fail_on_server_error", True):
            bad = [f for f in self.failed if f["status"] and f["status"] >= self._min_status]
            if bad:
                raise NetworkError(f"{bad[0]['method']} {bad[0]['url']} returned HTTP {bad[0]['status']}",
                                   "Requests succeed", f"HTTP {bad[0]['status']}")

    def evidence(self):
        return {"url": self.page.url, "console": self.console[:20], "network": self.failed[:20], "screenshot": None}

    def screenshot(self):
        try:
            return self.page.screenshot(type="png", full_page=True)
        except Exception:
            return None

    def close(self):
        try:
            self.context.close()
        except Exception:
            pass


def b_page_loads(c, p, steps):
    (path,) = need(p, "path")
    steps.append(f"Open {path}")
    c.goto(path)
    if p.get("expect_title_contains") and p["expect_title_contains"] not in c.page.title():
        raise AssertionFailure("Page title is wrong", f"Title contains {p['expect_title_contains']}", f"Title: {c.page.title()}")
    if p.get("expect_text"):
        steps.append(f"Check text '{p['expect_text']}' is visible")
        c.expect_text(p["expect_text"])


def b_element_visible(c, p, steps):
    path, sels = need(p, "path", "selectors")
    steps.append(f"Open {path}")
    c.goto(path)
    for s in sels:
        steps.append(f"Check {s} is visible")
        c.locator(s, "element")


def b_navigation(c, p, steps):
    path, click, frag = need(p, "path", "click_selector", "expect_url_contains")
    steps += [f"Open {path}", f"Click {click}"]
    c.goto(path)
    c.click(click, "navigation link")
    c.expect_url(frag, "Navigation did not reach the expected page")
    if p.get("expect_text"):
        c.expect_text(p["expect_text"])


def b_protected(c, p, steps):
    path, frag = need(p, "path", "expect_url_contains")
    steps.append(f"Open {path} without logging in")
    try:
        c.goto(path)
    except AssertionFailure:
        return  # 401/403 is an acceptable way to deny access
    if frag not in c.page.url:
        raise AssertionFailure(f"Protected page {path} is reachable without authentication",
                               f"Redirect to a URL containing {frag}", f"Stayed on {c.page.url}")


def _login(c, p, steps, password):
    lp, us, ps, sb, user = need(p, "login_path", "username_selector", "password_selector", "submit_selector", "username")
    steps += [f"Open {lp}", f"Enter username {user}", "Enter password", f"Click {sb}"]
    c.goto(lp)
    c.fill(us, user, "username field")
    c.fill(ps, password, "password field")
    c.click(sb, "submit button")


def b_login_logout(c, p, steps):
    _login(c, p, steps, secret_from_env(p))
    ok, out, after = need(p, "success_selector", "logout_selector", "after_logout_selector")
    steps.append("Check the signed-in page is shown")
    c.locator(ok, "signed-in indicator")
    steps.append(f"Click {out}")
    c.click(out, "logout control")
    steps.append("Check the signed-out page is shown")
    c.locator(after, "signed-out indicator")


def b_invalid_login(c, p, steps):
    _login(c, p, steps, p.get("bad_password", "wrong-password-123"))
    if p.get("expect_error_selector"):
        c.locator(p["expect_error_selector"], "login error message")
    else:
        (txt,) = need(p, "expect_text")
        c.expect_text(txt, "login page after a failed login")


def b_form_validation(c, p, steps):
    path, fields, submit = need(p, "path", "fields", "submit_selector")
    steps.append(f"Open {path}")
    c.goto(path)
    for sel, val in fields.items():
        steps.append(f"Enter '{val}' in {sel}")
        c.fill(sel, str(val), "form field")
    steps.append(f"Submit with {submit}")
    c.click(submit, "submit button")
    if p.get("expect_selector"):
        c.locator(p["expect_selector"], "validation message")
    else:
        (txt,) = need(p, "expect_text")
        c.expect_text(txt, "form after invalid input")


def b_search(c, p, steps):
    path, inp, q, txt = need(p, "path", "input_selector", "query", "expect_text")
    steps += [f"Open {path}", f"Search for '{q}'"]
    c.goto(path)
    c.fill(inp, q, "search box")
    if p.get("submit_selector"):
        c.click(p["submit_selector"], "search button")
    else:
        c.page.keyboard.press("Enter")
    c.expect_text(txt, "search results")
    if p.get("expect_absent_text") and c.page.get_by_text(p["expect_absent_text"]).count():
        raise AssertionFailure("Search results include an item that should be filtered out",
                               f"'{p['expect_absent_text']}' absent", "present")


@dataclass
class Scenario:
    kind: str
    fn: Callable
    label: str
    example: dict


SCENARIOS = {
    "http_flow": Scenario("http", http_flow, "API / HTTP request flow (CRUD, search, auth, status checks)", {
        "requests": [{"method": "GET", "path": "/api/items", "expect_status": 200, "expect_json": {"items.0.name": "$exists"}}]}),
    "page_loads": Scenario("browser", b_page_loads, "Page loads and shows expected content",
                           {"path": "/", "expect_text": "Welcome", "expect_title_contains": "Shop"}),
    "element_visible": Scenario("browser", b_element_visible, "UI elements are visible",
                                {"path": "/", "selectors": ["nav", "h1"]}),
    "navigation_link": Scenario("browser", b_navigation, "Navigation link reaches the right page",
                                {"path": "/", "click_selector": "a[href='/search']", "expect_url_contains": "/search"}),
    "protected_redirect": Scenario("browser", b_protected, "Protected page denies anonymous users",
                                   {"path": "/account", "expect_url_contains": "/login"}),
    "login_logout": Scenario("browser", b_login_logout, "Login then logout", {
        "login_path": "/login", "username": "demo", "password_env": "DEMO_PASSWORD", "username_selector": "#username",
        "password_selector": "#password", "submit_selector": "#submit", "success_selector": "#welcome",
        "logout_selector": "#logout", "after_logout_selector": "#username"}),
    "invalid_login": Scenario("browser", b_invalid_login, "Invalid login shows an error", {
        "login_path": "/login", "username": "demo", "username_selector": "#username", "password_selector": "#password",
        "submit_selector": "#submit", "expect_text": "Invalid username or password"}),
    "form_validation": Scenario("browser", b_form_validation, "Form rejects invalid input with a message", {
        "path": "/signup", "fields": {"#email": "not-an-email"}, "submit_selector": "#submit", "expect_text": "valid email"}),
    "search_filter": Scenario("browser", b_search, "Search / filter returns the right results", {
        "path": "/search", "input_selector": "#q", "query": "lamp", "expect_text": "Desk lamp"}),
}
