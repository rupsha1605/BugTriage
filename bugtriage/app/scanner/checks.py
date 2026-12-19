"""Pure detection functions: they take observed data and return RawFinding objects. No browser needed to test them."""
import re
from dataclasses import dataclass, field
from urllib.parse import urlparse

from ..automation.safety import redact
from .netsafety import scrub_url


@dataclass
class Raw:
    check_id: str
    category: str                 # navigation|resource|runtime|form|accessibility|security|ui
    title: str
    description: str
    url: str                      # page the problem was observed on
    key: str                      # stable identity used for de-duplication (same key = same problem)
    expected: str = ""
    observed: str = ""
    steps: list = field(default_factory=list)
    evidence: dict = field(default_factory=dict)
    strength: str = "direct"      # direct|tool|heuristic
    deterministic: bool = False
    reproduced: bool = False
    security: bool = False
    third_party: bool = False
    needs_review: bool = False
    remediation: str = ""


SECURITY_HEADERS = [
    ("content-security-policy", "header_csp", "Content-Security-Policy",
     "Add a Content-Security-Policy header that restricts where scripts and other resources may load from."),
    ("x-frame-options", "header_xfo", "X-Frame-Options (or CSP frame-ancestors)",
     "Send X-Frame-Options: DENY (or SAMEORIGIN), or a CSP frame-ancestors directive, to reduce clickjacking risk."),
    ("x-content-type-options", "header_nosniff", "X-Content-Type-Options",
     "Send X-Content-Type-Options: nosniff so browsers do not guess content types."),
    ("referrer-policy", "header_referrer", "Referrer-Policy",
     "Send a Referrer-Policy header such as strict-origin-when-cross-origin."),
]


def check_security_headers(headers, url):
    h = {k.lower(): v for k, v in headers.items()}
    https = urlparse(url).scheme == "https"
    out = []
    for name, cid, label, fix in SECURITY_HEADERS:
        present = name in h or (cid == "header_xfo" and "frame-ancestors" in h.get("content-security-policy", ""))
        if not present:
            out.append(Raw(cid, "security", f"Missing security header: {label}",
                           f"The page response does not include {label}. This is a configuration recommendation, not a confirmed vulnerability.",
                           url, label, expected=f"{label} present", observed="Header absent", deterministic=True, security=True,
                           evidence={"header": label, "response_headers_checked": sorted(h)[:25]}, remediation=fix,
                           steps=[f"Request {scrub_url(url)}", "Inspect the response headers"]))
    if https and "strict-transport-security" not in h:
        out.append(Raw("header_hsts", "security", "Missing security header: Strict-Transport-Security",
                       "HTTPS page without an HSTS header. This is a configuration recommendation.", url, "Strict-Transport-Security",
                       expected="Strict-Transport-Security present", observed="Header absent", deterministic=True, security=True,
                       remediation="Send Strict-Transport-Security: max-age=31536000; includeSubDomains once all subdomains support HTTPS.",
                       steps=[f"Request {scrub_url(url)}", "Inspect the response headers"]))
    if not https:
        out.append(Raw("http_only_site", "security", "Site is served over unencrypted HTTP",
                       "This page was delivered over http://, so traffic can be read or altered in transit.", url, "http-only",
                       expected="Pages served over HTTPS", observed=f"Scheme is {urlparse(url).scheme}", deterministic=True, security=True,
                       remediation="Serve the site over HTTPS and redirect HTTP to HTTPS.", steps=[f"Open {scrub_url(url)}"]))
    return out


def check_cookies(cookies, url):
    https = urlparse(url).scheme == "https"
    out = []
    for c in cookies:
        problems = []
        if https and not c.get("secure"):
            problems.append("Secure")
        if not c.get("httpOnly") and re.search(r"(?i)(sess|auth|token|sid|jwt)", c["name"]):
            problems.append("HttpOnly")
        if problems:
            out.append(Raw("cookie_flags", "security", f"Cookie '{c['name']}' lacks {' and '.join(problems)}",
                           "A cookie that looks session-related is missing recommended attributes. Observed from the scanner's own browser session.",
                           url, f"{c['name']}:{'+'.join(problems)}", expected=f"Cookie sets {', '.join(problems)}",
                           observed=f"Attributes: secure={c.get('secure')}, httpOnly={c.get('httpOnly')}, sameSite={c.get('sameSite')}",
                           deterministic=True, security=True, needs_review=True,
                           evidence={"cookie_name": c["name"], "domain": c.get("domain"), "value": "[not recorded]"},
                           remediation=f"Set the {' and '.join(problems)} attribute(s) on this cookie.",
                           steps=[f"Open {scrub_url(url)}", "Inspect cookies in the browser developer tools"]))
    return out


SECRET_PATTERNS = [
    ("AWS access key ID", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"), "exposed_secret"),
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"), "exposed_secret"),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), "exposed_secret"),
    ("Stripe live secret key", re.compile(r"\bsk_live_[0-9a-zA-Z]{20,}\b"), "exposed_secret"),
    ("Slack token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"), "exposed_secret"),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), "secret_review"),
]


def mask(value):
    return value[:4] + "*" * 8 + f" ({len(value)} chars)"


def scan_secrets(text, source_url, page_url):
    out = []
    for label, rx, cid in SECRET_PATTERNS:
        m = rx.search(text or "")
        if not m:
            continue
        review = cid == "secret_review"
        out.append(Raw(cid, "security", f"{'Possible' if review else 'Exposed'} credential in public content: {label}",
                       f"A value matching the format of a {label} is publicly served. The value is masked here and was not stored."
                       + (" Google API keys are often browser keys restricted by referrer, so this needs review." if review else ""),
                       page_url, f"{label}@{urlparse(source_url).path}", expected="No credentials in public pages or scripts",
                       observed=f"{label} pattern found: {mask(m.group(0))}", deterministic=True, security=True, needs_review=True,
                       evidence={"found_in": scrub_url(source_url), "pattern": label, "masked_value": mask(m.group(0))},
                       remediation="Remove the credential from public content, revoke and rotate it, and load secrets only server-side.",
                       steps=[f"Open {scrub_url(source_url)}", f"Search the content for a {label}"]))
    return out


def check_response(page_url, resp, first_party):
    """resp: dict(url,status,type,content_type,method,redirects). Returns findings for one observed sub-resource."""
    url, status, rtype, ct = resp["url"], resp["status"], resp["type"], (resp.get("content_type") or "").lower()
    out, shown = [], scrub_url(url)
    path_key = urlparse(url)._replace(query="", fragment="").geturl()
    if status >= 400:
        kind = "resource_image" if rtype == "image" else "resource_script_css" if rtype in ("script", "stylesheet") else \
            "failed_request" if rtype in ("xhr", "fetch") and status >= 500 else "resource_other"
        if kind == "failed_request" or rtype in ("image", "script", "stylesheet", "font", "media", "xhr", "fetch"):
            label = {"image": "image", "script": "script", "stylesheet": "stylesheet"}.get(rtype, "request" if rtype in ("xhr", "fetch") else "resource")
            out.append(Raw(kind if first_party else "third_party_issue", "resource",
                           f"{'Broken' if first_party else 'Third-party'} {label}: {urlparse(url).path or url}",
                           f"A {label} requested by the page returned HTTP {status}.", page_url, path_key,
                           expected="HTTP 200", observed=f"HTTP {status}", deterministic=True, third_party=not first_party,
                           evidence={"request": f"{resp.get('method', 'GET')} {shown}", "status": status, "resource_type": rtype},
                           remediation="Fix the resource path, restore the file, or remove the reference.",
                           steps=[f"Open {scrub_url(page_url)}", f"Observe the request to {shown}"]))
    elif first_party and rtype in ("script", "stylesheet") and ct.startswith("text/html"):
        out.append(Raw("resource_wrong_type", "resource", f"Wrong content type for {rtype}: {urlparse(url).path}",
                       f"A {rtype} was served as text/html, which usually means an error or fallback page was returned instead of the file.",
                       page_url, path_key, expected="Matching content type", observed=f"Content-Type: {ct}", deterministic=True,
                       evidence={"request": shown, "content_type": ct}, remediation="Serve the file with the correct Content-Type or fix the URL.",
                       steps=[f"Open {scrub_url(page_url)}", f"Inspect the response to {shown}"]))
    if urlparse(page_url).scheme == "https" and urlparse(url).scheme == "http":
        active = rtype in ("script", "stylesheet", "xhr", "fetch", "document", "websocket")
        out.append(Raw("mixed_content_active" if active else "mixed_content_passive", "security",
                       f"Mixed content: HTTPS page loads {rtype} over HTTP", f"An HTTPS page requested {shown} over plain HTTP.",
                       page_url, path_key, expected="All resources loaded over HTTPS", observed="http:// request from https:// page",
                       deterministic=True, security=True, evidence={"request": shown, "resource_type": rtype},
                       remediation="Load the resource over HTTPS.", steps=[f"Open {scrub_url(page_url)}", f"Observe the request to {shown}"]))
    if resp.get("redirects", 0) > 3:
        out.append(Raw("redirect_chain", "navigation", f"Long redirect chain ({resp['redirects']} hops): {urlparse(url).path}",
                       "A request was redirected many times before resolving, slowing the page.", page_url, path_key,
                       expected="At most 3 redirects", observed=f"{resp['redirects']} redirects", deterministic=True,
                       evidence={"request": shown, "redirects": resp["redirects"]}, remediation="Link directly to the final URL."))
    return out


def check_runtime(page_url, origin, page_errors, console_errors):
    out = []
    for msg in page_errors:
        first = _is_first_party_error(msg, origin)
        norm = re.sub(r"\d+", "N", msg.get("message", ""))[:160]
        out.append(Raw("js_error", "runtime", f"Uncaught JavaScript error: {msg.get('message', '')[:120]}",
                       "The page raised an uncaught exception in the browser.", page_url, f"{norm}|{msg.get('source', '')}",
                       expected="No uncaught JavaScript errors", observed=msg.get("message", "")[:300], deterministic=False,
                       third_party=not first, evidence={"message": msg.get("message", "")[:300], "stack_top": msg.get("source", "")},
                       remediation="Fix the exception shown in the stack trace.",
                       steps=[f"Open {scrub_url(page_url)}", "Open the browser console"]))
    for text in console_errors:
        norm = re.sub(r"\d+", "N", text)[:160]
        out.append(Raw("console_error", "runtime", f"Console error: {text[:120]}", "The browser console logged an error message.",
                       page_url, norm, expected="No console errors", observed=text[:300], deterministic=False, strength="heuristic",
                       evidence={"console": text[:300]}, needs_review=True,
                       steps=[f"Open {scrub_url(page_url)}", "Open the browser console"]))
    return out


def _is_first_party_error(msg, origin):
    src = msg.get("source", "")
    return not src or src.startswith(origin) or not src.startswith("http")


def check_forms(page_url, forms, https):
    out = []
    for i, f in enumerate(forms):
        label = f.get("id") or f.get("name") or f"form #{i + 1}"
        if https and f.get("action", "").startswith("http://"):
            out.append(Raw("insecure_form_action", "security", f"Form submits over HTTP: {label}",
                           "An HTTPS page contains a form whose action is an http:// address.", page_url, f"{label}:{f['action']}",
                           expected="Form action uses HTTPS", observed=scrub_url(f["action"]), deterministic=True, security=True,
                           remediation="Change the form action to HTTPS.", evidence={"form": label, "action": scrub_url(f["action"])}))
        if not f.get("has_submit"):
            out.append(Raw("form_no_submit", "form", f"Form without a submit control: {label}",
                           "No submit button was found; the form may rely on scripts or may be unusable by keyboard.", page_url, label,
                           expected="A submit button", observed="None found", strength="heuristic", needs_review=True,
                           evidence={"form": label}, remediation="Add a submit button or confirm the form is submitted by script."))
        for fld in f.get("fields", []):
            name = fld.get("name") or fld.get("id") or "field"
            if fld.get("min") not in (None, "") and fld.get("max") not in (None, "") and _num(fld["min"]) is not None and \
                    _num(fld["max"]) is not None and _num(fld["min"]) > _num(fld["max"]):
                out.append(_constraint(page_url, label, name, f"min ({fld['min']}) is greater than max ({fld['max']})", fld))
            if fld.get("minlength") not in (None, "") and fld.get("maxlength") not in (None, "") and \
                    _num(fld["minlength"]) is not None and _num(fld["maxlength"]) is not None and _num(fld["minlength"]) > _num(fld["maxlength"]):
                out.append(_constraint(page_url, label, name, f"minlength ({fld['minlength']}) is greater than maxlength ({fld['maxlength']})", fld))
            if fld.get("pattern_invalid"):
                out.append(Raw("form_invalid_pattern", "form", f"Invalid pattern attribute on field '{name}' in {label}",
                               "The pattern is not a valid regular expression, so browsers silently ignore it and the field is not validated.",
                               page_url, f"{label}:{name}:pattern", expected="A valid regular expression", observed=f"pattern=\"{fld.get('pattern', '')[:80]}\"",
                               deterministic=True, evidence={"form": label, "field": name, "pattern": fld.get("pattern", "")[:80]},
                               remediation="Correct the regular expression in the pattern attribute.",
                               steps=[f"Open {scrub_url(page_url)}", f"Inspect the '{name}' field in {label}"]))
            hint = f"{fld.get('name', '')} {fld.get('id', '')} {fld.get('placeholder', '')}".lower()
            if fld.get("type") == "text" and "email" in hint:
                out.append(Raw("form_email_field_type", "form", f"Email field uses type=text: '{name}' in {label}",
                               "A field that appears to collect an email address is a plain text input, so browsers cannot validate the format.",
                               page_url, f"{label}:{name}:email", expected='type="email"', observed='type="text"', strength="heuristic",
                               needs_review=True, evidence={"form": label, "field": name},
                               remediation='Use <input type="email"> so the browser validates the address.'))
    return out


def _num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def _constraint(url, label, name, what, fld):
    return Raw("form_constraint_inconsistent", "form", f"Contradictory constraints on field '{name}' in {label}",
               f"Declared constraints contradict each other: {what}, so no value can satisfy them.", url, f"{label}:{name}:{what[:30]}",
               expected="Consistent validation constraints", observed=what, deterministic=True,
               evidence={"form": label, "field": name, "constraint": what}, remediation="Correct the min/max or minlength/maxlength values.",
               steps=[f"Open {scrub_url(url)}", f"Inspect the '{name}' field in {label}"])


def axe_findings(page_url, violations):
    out = []
    for v in violations:
        impact = v.get("impact") or "minor"
        nodes = v.get("nodes", [])
        out.append(Raw("a11y_serious" if impact in ("serious", "critical") else "a11y_minor", "accessibility",
                       f"Accessibility: {v.get('help', v['id'])} ({v['id']})", v.get("description", ""), page_url, v["id"],
                       expected="Content meets WCAG guidance", observed=f"{len(nodes)} element(s) affected (axe impact: {impact})",
                       strength="tool", evidence={"rule": v["id"], "impact": impact, "help_url": v.get("helpUrl", ""),
                                                  "elements": [{"target": " ".join(map(str, n.get("target", [])))[:150],
                                                                "html": redact(n.get("html", ""), 200)} for n in nodes[:3]]},
                       remediation=v.get("help", ""), steps=[f"Open {scrub_url(page_url)}", f"Run an axe-core accessibility check ({v['id']})"]))
    return out


def placeholder_links(page_url, links):
    bad = [l for l in links if (l.get("href_raw") or "").strip().lower() in ("#", "", "javascript:void(0)", "javascript:;", "javascript:void(0);")
           and (l.get("text") or "").strip() and not l.get("has_role_button")]
    if not bad:
        return []
    texts = sorted({(l["text"].strip()[:40]) for l in bad})[:5]
    return [Raw("placeholder_link", "ui", f"Link with no real destination: '{texts[0]}'",
                "Visible links use '#' or javascript:void(0) as their destination. This may be intentional (script-driven) so it needs review.",
                page_url, texts[0].lower(), expected="Links point to a real URL", observed=f"{len(bad)} placeholder link(s): {', '.join(texts)}",
                strength="heuristic", needs_review=True, evidence={"link_texts": texts, "count": len(bad)},
                remediation="Use a real href, or a <button> for script-driven actions.")]
