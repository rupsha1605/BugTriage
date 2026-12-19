# Website scanner (Mode B: enter a URL, get a report)

Open **Scan website**, enter a URL you are authorized to test, tick the permission box, choose Quick or Comprehensive, and press **Scan Website**.

## What it does
1. **Validates the target** (http/https only, no embedded credentials) and resolves it. Every resolved address must be public.
2. **Crawls** same-origin pages in a headless Chromium (so JavaScript-rendered pages work), with page limit, depth limit, timeouts, a delay between pages, query-variant collapsing and URL normalisation.
3. **Runs checks** on each page (see table), records evidence, and **groups** identical problems across pages and scans.
4. **Rates** each finding with a documented rule-based **severity** and a separate **confidence**, and explains why.
5. **Reports** what was scanned, which checks passed/failed/were skipped, and what could not be tested.
6. A person **reviews** findings: confirm (creates a normal Mode A bug, `source=automated`, priority from the shared Mode A engine), reject as false positive, link to an existing bug, or override severity (audited).

| Check | Quick | Comprehensive |
|---|---|---|
| Page load: 4xx/5xx internal pages (re-checked once), timeouts, redirect loops | yes | yes |
| Resources: broken images/scripts/styles, wrong content type, mixed content, redirect chains | yes | yes |
| Browser runtime: uncaught JS errors, console errors (third party kept separate) | yes | yes |
| Security configuration: headers, HTTP-only site, cookie flags, credentials in public content | yes | yes |
| Forms: static inspection (contradictory constraints, invalid `pattern`, insecure action, no submit) | yes | yes |
| Forms: safe empty-required-field test (all non-GET requests blocked) | no | yes |
| Accessibility (bundled axe-core) | no | yes |
| Safe button clicks (risky words skipped, writes blocked) | no | yes |

## Safety model
* **SSRF**: `app/scanner/netsafety.py` checks the *resolved addresses* of the target and of every request the browser makes (including redirects and sub-resources). Loopback, private, link-local (incl. cloud metadata), CGNAT, multicast, reserved, IPv4-mapped/6to4/NAT64/Teredo IPv6 are refused. Decimal, hex and octal IP forms resolve to loopback and are therefore refused.
* **Off-site navigation is blocked**; external links are counted, never followed.
* **Read-only**: crawling is GET only; while buttons/forms are exercised, every non-GET request is aborted by the browser route. URLs that look state-changing (log out, delete, pay, ...) are never requested.
* **Secrets**: passwords are never entered or stored; authentication names an *environment variable*. Evidence is redacted; detected credentials are masked and never stored in full. Cookies stay in the scan's own browser context and only reach the origin that set them.
* Limits: pages (hard max 100), depth (max 5), per-page timeout, total scan time, concurrent scans (2), one scan per user at a time, screenshot cap.
* **Local testing**: private targets are blocked by default. To scan the bundled demo site set `SCANNER_ALLOW_PRIVATE_TARGETS=1` (environment variable). Never enable this on a server exposed to untrusted users.

### Residual risks (read these)
* Chromium performs its own DNS resolution. Every request is re-validated, but a DNS-rebinding attacker could still race the check. For a hosted deployment run the scanner in a container/VM whose network egress blocks private ranges, and set `SCANNER_ALLOWED_HOSTS`.
* Anyone who can start scans can make the server fetch public URLs. Keep scanning to trusted roles.

## Severity and confidence (no machine learning)
Rules are in `app/scanner/severity.py`. Base severity per check type, raised one level when it spreads across many pages (functional defects only) or hits an important page (home, login, sign-up, checkout, account), lowered for a lone low-importance 5xx. **Critical needs strong evidence**: a recognised provider-format credential served publicly, or a reproduced failure of most scanned pages. A generic JS error can never exceed High. Confidence is High for directly observed deterministic/reproduced facts, Medium for tool-reported or single observations, Low for inferred behaviour. Severity is the impact of the defect; **priority** is decided later by Mode A's engine.

## Not implemented / cannot do
Visual-regression comparison (no baselines), PDF export (CSV only), submitting forms or testing business logic, CAPTCHA or multi-factor login, robots.txt handling, probing hidden paths, vulnerability exploitation, penetration testing. A clean report does **not** mean the site has no bugs.
