# Triage: Intelligent Bug Tracking, Prioritization and Automated Website Scanning

![Python](https://img.shields.io/badge/python-3.10%2B-blue) ![Flask](https://img.shields.io/badge/flask-3.x-lightgrey) ![Database](https://img.shields.io/badge/database-MySQL%20%7C%20SQLite-orange) ![Playwright](https://img.shields.io/badge/browser%20automation-Playwright-green)

A web-based bug tracker that does more than store bugs. It **recommends which bugs to fix first**, explains why, warns about **duplicate reports**, and can **scan a website you own** to find potential defects automatically. Every automated finding is reviewed by a person before it becomes a bug.

> **Important:** this project uses **rule-based scoring** and classic text similarity (TF-IDF). It does **not** use a trained machine-learning or AI model.

---

## Table of contents
- [Features](#features)
- [Screenshots](#screenshots)
- [How it works](#how-it-works)
- [Tech stack](#tech-stack)
- [Project structure](#project-structure)
- [Getting started](#getting-started)
- [Using the three modes](#using-the-three-modes)
- [Configuration](#configuration)
- [Scoring methodology](#scoring-methodology)
- [Security and safe-use notes](#security-and-safe-use-notes)
- [Testing and evaluation](#testing-and-evaluation)
- [Limitations](#limitations)
- [Roadmap](#roadmap)
- [License](#license)

---

## Features

### Mode A: manual bug tracking and triage
- Report, edit, search and filter bugs with title, description, steps to reproduce, expected and actual results, severity, impact, urgency, reproducibility and environment.
- **Explainable priority score** (Critical, High, Medium, Low) with the contributing factors shown on every bug.
- Escalation rules for security issues, data loss, outages and missed deadlines (SLA).
- Manager or admin **priority overrides** with a required reason, recorded for audit.
- **Duplicate warnings** while typing a report (TF-IDF with cosine similarity).
- Assignment to developers, status workflow (Open, Triaged, In Progress, Resolved, Closed, Reopened), comments, and a full change history.
- Ranked priority queue, developer workload view, and a dashboard with charts built from real database records.
- Role-based access: **admin, manager, developer, tester**.

### Mode B1: automated test failures to bug candidates
- Define a test target (an app you are authorized to test), suites and test cases (API flows, plus browser scenarios such as login/logout, search, navigation and protected pages).
- Runs with timeouts and retries. Failures are classified as functional, JavaScript error, network error, environment, configuration, test error or flaky. **Only the first three can create bug candidates.**
- Collects evidence: error message, stack trace, steps run, console errors, failed requests and a screenshot (browser tests).
- Repeated failures are linked to the same candidate instead of creating new bugs.
- A REST endpoint (`POST /api/test-failures`) lets an external test runner (for example CI or a Playwright reporter) submit failures.
- Review workflow: confirm as a bug, reject as a false positive with a reason, link to an existing bug, or re-run the test.

### Mode B2: URL-based website scanner
Enter a URL you own, press **Scan Website**, and get a report. No test cases to write.
- Crawls same-site pages in headless Chromium (works with JavaScript-heavy sites) within your page and depth limits.
- Checks navigation and page loading, broken resources, mixed content, JavaScript errors, safe form checks, accessibility ([axe-core](https://github.com/dequelabs/axe-core)), security headers, cookie flags and credentials accidentally exposed in public files (always masked).
- Every finding has a **severity** and a separate **confidence**, a plain-language reason, evidence, reproduction steps and a suggested fix.
- Identical problems across pages and scans are grouped into one finding, and every occurrence is kept.
- Compares each scan with the previous one for the same site: new, recurring, or no longer observed.
- Reports what **was not** tested (login-protected pages, forms never submitted, page limits and so on). CSV export included.
- Confirming a finding creates a normal bug with source `automated`. Its priority is calculated by the same engine as Mode A.

---

## Screenshots

<!-- Rename the file names below to match the images in your Screenshots folder, or delete rows you do not use. -->

| Dashboard | Priority queue |
|---|---|
| ![Dashboard](Screenshots/dashboard.png) | ![Priority queue](Screenshots/priority-queue.png) |

| Website scan report | Finding detail |
|---|---|
| ![Scan report](Screenshots/scan-report.png) | ![Finding detail](Screenshots/finding.png) |

---

## How it works

```mermaid
flowchart LR
  U[User in browser] --> F[Flask routes]
  CI[External test runner] --> API[/api/test-failures/]
  API --> F
  F --> S[Services: prioritization, duplicates, analytics]
  F --> R[Automation runner and website scanner]
  R --> PW[Playwright and Chromium]
  R --> S
  S --> DB[(MySQL or SQLite)]
  F --> DB
```

**Detected failure or finding, then candidate, then confirmed bug.** Automation never confirms a bug by itself; a person always does.

```mermaid
erDiagram
  users ||--o{ bugs : reports
  users ||--o{ bugs : "assigned to"
  projects ||--o{ bugs : contains
  bugs ||--o{ bug_comments : has
  bugs ||--o{ bug_history : "audited by"
  bugs ||--o{ priority_overrides : "overridden by"
  test_targets ||--o{ test_suites : has
  test_suites ||--o{ test_cases : has
  test_suites ||--o{ test_runs : "executed as"
  test_runs ||--o{ test_results : produces
  test_results }o--o| bug_candidates : "evidence for"
  bug_candidates }o--o| bugs : "becomes or links to"
  website_scans ||--o{ scanned_pages : visits
  website_scans ||--o{ finding_occurrences : records
  scan_findings ||--o{ finding_occurrences : "seen as"
  scan_findings }o--o| bugs : "becomes or links to"
```

---

## Tech stack

| Area | Technology |
|---|---|
| Language | Python 3.10+ |
| Web framework | Flask (blueprints), Jinja2 templates |
| Database | MySQL (for example via XAMPP) or SQLite for quick local use |
| ORM | SQLAlchemy through Flask-SQLAlchemy |
| Authentication and security | Flask-Login, Flask-WTF (CSRF), Werkzeug password hashing |
| Frontend | HTML5, Bootstrap 5, JavaScript, Chart.js |
| Text similarity | scikit-learn (TF-IDF vectorizer and cosine similarity) |
| Browser automation | Playwright with Chromium |
| Accessibility analysis | axe-core (bundled, MPL-2.0) |
| Testing | pytest |

---

## Project structure

Paths in the rest of this README (for example `app/...`, `docs/...`, `evaluation/...`) are relative to the `bugtriage/` folder.

```
<repo root>/
├── README.md
├── LICENSE
├── .gitignore
├── Screenshots/            # images used in this README
└── bugtriage/              # the application (run every command from here)
    ├── run.py                     # start the app
    ├── config.py                  # settings (database URL, secrets, API key)
    ├── schema.sql                 # MySQL schema (the app can also create tables itself)
    ├── seed.py                    # demo users, projects and bugs
    ├── seed_automation.py         # demo test target and suite
    ├── migrate_mode_b.py          # safe upgrade for an existing Mode A database
    ├── requirements.txt
    ├── requirements-automation.txt  # Playwright (needed for Mode B browser features)
    ├── app/
    │   ├── __init__.py            # app factory
    │   ├── models.py              # users, projects, bugs, comments, history, ...
    │   ├── migrations.py          # additive schema upgrades
    │   ├── routes/                # auth, bugs, dashboard, api, automation, scanner
    │   ├── services/
    │   │   ├── prioritization.py  # shared priority engine
    │   │   ├── duplicates.py      # TF-IDF duplicate detection
    │   │   └── analytics.py
    │   ├── automation/            # Mode B1: runner, scenarios, candidates, rules
    │   ├── scanner/               # Mode B2: engine, checks, severity, safety, findings
    │   │   └── vendor/axe.min.js
    │   └── templates/
    ├── demo_target/app.py         # small demo app for Mode B1 (port 5001)
    ├── demo_site/app.py           # demo website with planted defects (port 5002)
    ├── tests/
    ├── evaluation/                # duplicate and scanner evaluation scripts
    └── docs/                      # MODE_B.md, SCANNER.md
```

---

## Getting started

### 1. Prerequisites
- Python 3.10 or newer
- Git
- Optional: XAMPP (MySQL) if you want MySQL instead of SQLite

### 2. Install

```bash
git clone https://github.com/<your-username>/<your-repo>.git
cd <your-repo>/bugtriage        # the folder that contains run.py; run every command from here

python -m venv .venv
# Windows PowerShell:  .venv\Scripts\Activate.ps1
# macOS / Linux:       source .venv/bin/activate

pip install -r requirements.txt
```

For the browser-based features (browser tests and the website scanner):

```bash
pip install -r requirements-automation.txt
playwright install chromium
```

### 3. Choose a database

**SQLite (default, no setup).** A file is created automatically at `instance/bugtriage.db`.

**MySQL (for example XAMPP).**
1. Start MySQL in the XAMPP Control Panel.
2. In phpMyAdmin (`http://localhost/phpmyadmin`) create an empty database named `bugtriage` (`utf8mb4_general_ci`).
3. Point the app at it:

```powershell
# PowerShell
$env:DATABASE_URL="mysql+pymysql://root:@localhost/bugtriage"
```
```bash
# macOS / Linux
export DATABASE_URL="mysql+pymysql://root:@localhost/bugtriage"
```
(`root` with an empty password is the XAMPP default. Put your password between `:` and `@` if you set one.) The environment variable only applies to the terminal where you set it, or set the same value as the default in `config.py`.

Tables are created automatically on first run. `schema.sql` is provided if you prefer to create them by hand.

### 4. Add demo data and run

```bash
python seed.py       # demo users, projects and bugs
python run.py        # http://127.0.0.1:5000
```

Demo accounts (development only; change or remove before any real use):

| Email | Role | Password |
|---|---|---|
| admin@example.com | admin | `Password123!` |
| manager@example.com | manager | `Password123!` |
| asha@example.com | developer | `Password123!` |
| tara@example.com | tester | `Password123!` |

### Upgrading an existing Mode A database to Mode B

```bash
python migrate_mode_b.py
```
It backs up SQLite files, creates only new tables, adds one column (`bugs.source`, default `manual`), and verifies your row counts are unchanged. It never drops or rewrites existing data. For MySQL, take a `mysqldump` first.

---

## Using the three modes

### Mode A
Log in, click **Report a bug**, fill the form, and watch the duplicate warning and the ranked **Priority queue**. Managers can assign bugs and override priorities.

### Mode B1: automated tests
1. Start the demo target in a second terminal: `python demo_target/app.py` (port 5001).
2. Run `python seed_automation.py`.
3. Open **Automation**, run the demo suite, and review the resulting candidates.

Submit failures from your own test runner:

```bash
curl -X POST http://127.0.0.1:5000/api/test-failures \
  -H "X-API-Key: dev-api-key" -H "Content-Type: application/json" \
  -d '{"test_name":"test_checkout","suite":"e2e","error_message":"500 error on payment","environment":"staging","build_id":"abc123"}'
```
Set a strong `API_KEY` environment variable outside development.

### Mode B2: website scanner
**Try it on the bundled demo site** (it contains known, deliberately planted defects):

```powershell
# terminal 1
python demo_site/app.py                       # http://127.0.0.1:5002

# terminal 2
$env:SCANNER_ALLOW_PRIVATE_TARGETS="1"        # local testing only
python run.py
```
Open **Scan website** and enter `http://127.0.0.1:5002/`, choose **Comprehensive**, tick the permission box, and press **Scan Website**.

**Scan your own site:** enter its public URL. Start with **Quick Scan** and a small page limit. Local and private-network addresses are blocked unless you enable the testing switch above.

**Sites behind a login:** open the Authentication section and give the login URL, username, CSS selectors for the form fields, and the **name of an environment variable** that holds the password. The password itself is never typed into the app or stored.

See [`bugtriage/docs/SCANNER.md`](bugtriage/docs/SCANNER.md) and [`bugtriage/docs/MODE_B.md`](bugtriage/docs/MODE_B.md) for details.

---

## Configuration

| Setting | Purpose | Default |
|---|---|---|
| `DATABASE_URL` | Database connection | `sqlite:///bugtriage.db` |
| `SECRET_KEY` | Session signing key (**change in production**) | development value |
| `API_KEY` | Key for `/api/test-failures` (**change in production**) | `dev-api-key` |
| `DUPLICATE_THRESHOLD` | Similarity needed to suggest a duplicate | `0.30` |
| `SCANNER_ALLOW_PRIVATE_TARGETS` | Allow scanning localhost / private IPs (testing only) | off |
| `SCANNER_ALLOWED_HOSTS` | Comma-separated allowlist of scannable hosts | none (any public host) |
| `SCANNER_MAX_CONCURRENT` | Scans running at once | `2` |
| `SCANNER_DELAY_S` | Pause between pages | `0.25` |
| `SCANNER_MAX_SCAN_SECONDS` | Hard time limit per scan | `900` |

Priority weights, thresholds and SLA hours live in `app/services/prioritization.py`. Scanner severity rules live in `app/scanner/severity.py`. Which test failures may become candidates is set in `app/automation/rules.py`.

---

## Scoring methodology

**Priority (Mode A, also used for confirmed automated bugs)**

```
P = 0.30 × Severity + 0.25 × Impact + 0.20 × Urgency + 0.15 × Reproducibility + 0.10 × Age
```
Each input is 1 to 5. Score ≥ 4.0 is Critical, ≥ 3.2 High, ≥ 2.4 Medium, otherwise Low. Explicit rules then apply: security, data loss or outage in production is always Critical, severity 5 is at least High, and an SLA breach raises the level by one. A manager can override the result with a recorded reason.

**Scanner severity and confidence** are stored separately. Severity (Critical to Informational) describes impact; confidence (High, Medium, Low) describes how sure the scanner is. Critical requires strong evidence, and a generic browser error can never exceed High. Severity is not the same as priority: priority is decided later by the shared engine.

The weights and thresholds are **starting assumptions**, meant to be tuned against real triage decisions.

**Duplicate detection** uses TF-IDF vectors and cosine similarity (scikit-learn). It only suggests matches; a person decides.

---

## Security and safe-use notes

- **Only scan websites you own or have explicit permission to test.** The scanner asks you to confirm this every time and records it. Public accessibility is not permission.
- The scanner is **read-only**: it never submits forms, never follows links to other websites, never requests log-out or delete-style URLs, and blocks any non-GET request made while it exercises buttons or forms.
- Scan targets must resolve to **public** addresses (private, loopback, link-local and cloud-metadata ranges are refused), and every browser request is re-checked, including redirects.
- Passwords are never stored; credentials found in public content are masked in all reports.
- The app uses CSRF protection, hashed passwords and role-based access control.
- Residual risk: Chromium does its own DNS lookups, so for a hosted deployment run the scanner in a container whose network blocks private ranges and set `SCANNER_ALLOWED_HOSTS`.
- Before any real deployment: set `SECRET_KEY` and `API_KEY`, remove the demo accounts, serve over HTTPS, and keep `SCANNER_ALLOW_PRIVATE_TARGETS` off.

---

## Testing and evaluation

```bash
pytest                                  # 75 tests
python evaluation/scanner_eval.py       # scanner vs. the demo site's known defects
python evaluation/duplicate_eval.py     # duplicate-detection metrics on a toy dataset
```
Browser tests are skipped automatically if Playwright and Chromium are not installed.

What the evaluation does and does not show:
- On the bundled demo site the scanner detected all 16 planted defects and raised no unplanted false findings. That benchmark is small and written by the same author as the scanner, so it **does not** measure accuracy on real websites.
- `duplicate_eval.py` uses a handful of illustrative text pairs. Replace them with a real labelled dataset (100 or more pairs) before quoting precision, recall or F1.

---

## Limitations

- No trained ML or AI models; scoring is rule-based and the rules are assumptions to tune.
- The scanner cannot find every bug. It does not test business logic, submit forms, solve CAPTCHAs, handle multi-factor login, compare visual baselines, or probe hidden paths.
- No PDF export (CSV only), no scheduled scans, and no email or chat notifications.
- Scans run in a background thread, not a job queue, so very large or concurrent workloads need a proper worker setup.
- File attachments for bugs are not implemented.

## Roadmap
- Tune weights using real, human-labelled triage history, then evaluate a model against the rule-based baseline.
- Scheduled scans and notifications.
- GitHub / GitLab issue and CI integration.
- Visual-regression comparison with stored baselines.
- Alembic migrations and a background worker queue.

---

## License

Released under the license in the [LICENSE](LICENSE) file. The bundled accessibility engine `bugtriage/app/scanner/vendor/axe.min.js` is [axe-core](https://github.com/dequelabs/axe-core) by Deque Systems, licensed under MPL-2.0; its license text (`AXE_LICENSE.txt`) is included next to it.

## Acknowledgements
Built with Flask, SQLAlchemy, scikit-learn, Playwright and axe-core.
