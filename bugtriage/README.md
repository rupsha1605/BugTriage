# Intelligent Bug Triage and Defect Analytics System

Flask + SQLAlchemy (SQLite for development, MySQL for production) + scikit-learn.

## Run it
```bash
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python seed.py            # demo users + bugs (admin@example.com / Password123!)
python run.py             # http://127.0.0.1:5000
pytest                    # 19 tests
python evaluation/duplicate_eval.py
```
MySQL: `mysql -u root -p < schema.sql`, then
`export DATABASE_URL="mysql+pymysql://user:password@localhost/bugtriage"` (also set `SECRET_KEY`, `API_KEY`).
The first registered user becomes admin; admins change roles under **Users**.

## Test-failure API
```bash
curl -X POST http://127.0.0.1:5000/api/test-failures -H "X-API-Key: dev-api-key" -H "Content-Type: application/json" \
 -d '{"test_name":"test_checkout","suite":"e2e","error_message":"500 error on payment","environment":"production","build_id":"abc123"}'
```
Failures stay *pending* on the **Test failures** page until a tester verifies them into a bug.
Playwright: call this endpoint from a custom reporter's `onTestEnd` when `result.status === 'failed'`.

## Architecture
```mermaid
flowchart LR
  Browser --> Routes[Flask blueprints] --> Services[prioritization / duplicates / analytics] --> DB[(MySQL)]
  CI[Test runner] --> API[/api/test-failures/] --> Services
```
## ER diagram
```mermaid
erDiagram
  users ||--o{ bugs : reports
  users ||--o{ bugs : "assigned to"
  projects ||--o{ bugs : contains
  bugs ||--o{ bug_comments : has
  bugs ||--o{ bug_history : audited_by
  bugs ||--o{ priority_overrides : overridden_by
  bugs ||--o{ test_failures : "verified from"
  bugs ||--o{ bugs : "duplicate of"
```
## Scoring
`P = 0.30S + 0.25I + 0.20U + 0.15R + 0.10A`; Critical >= 4.0, High >= 3.2, Medium >= 2.4. Explicit rules: security, data loss
or outage in production is always Critical; severity 5 is at least High; an SLA breach raises one level; managers can override
with a recorded reason. All weights and thresholds live in `app/services/prioritization.py`.

## Implemented vs not yet
Implemented: auth and roles, CSRF, bug CRUD, history, comments, assignment, overrides, ranked queue, SLA flags,
TF-IDF duplicate warnings, test-failure API, dashboard, workload, 19 tests, evaluation script.
Not implemented: file attachments, Alembic migrations, Power BI, ML priority prediction, deployment config.
Do not report numbers from `evaluation/duplicate_eval.py` until you replace its toy pairs with real labelled data.
