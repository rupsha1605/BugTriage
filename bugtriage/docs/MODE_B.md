# Mode B: Automated Bug Detection

## Pipeline
```mermaid
flowchart LR
  T[Authorized target + suite] --> R[Runner: retries, timeouts]
  R --> C{Classify}
  C -->|passed| P[Result stored]
  C -->|flaky / environment / configuration / test error| N[Result stored, NO candidate]
  C -->|functional / JS error / network 5xx| F[Fingerprint]
  F -->|seen before| L[Link result, count occurrence]
  F -->|new| K[Bug CANDIDATE + duplicate search + suggested priority]
  K --> H{Human review}
  H -->|confirm| B[Bug, source=automated, same lifecycle as Mode A]
  H -->|reject + reason| X[False positive, repeats only counted]
  H -->|link| E[Existing bug]
```
Three explicit states: **detected failure** (test_results) -> **candidate** (bug_candidates) -> **confirmed bug** (bugs).

## What changed in the database (additive only)
New tables: test_targets, test_suites, test_cases, test_runs, test_results, bug_candidates.
One new column: bugs.source ('manual' default). Run `python migrate_mode_b.py` (backs up SQLite first and checks row counts).
The app also applies this automatically at startup, so old databases keep working.

## Shared logic with Mode A
* Priority: `app/services/prioritization.assess` (same formula, thresholds, escalation, SLA, overrides).
* Duplicates: `app/services/duplicates.find_similar` (TF-IDF + cosine) plus an identical-title check.
* Confirming a candidate reuses Mode A's `parse()` validation and creates an ordinary Bug, so assignment, status, comments, history and overrides all work unchanged. Existing statuses (Open, Triaged, In Progress, Resolved, Closed, Reopened) are untouched.

## Failure types
| Type | Meaning | Makes a candidate? |
|---|---|---|
| functional | Assertion failed | Yes |
| javascript_error | Uncaught page error | Yes |
| network_error | Same-origin response >= 500 | Yes |
| environment | Target unreachable, load timeout | No |
| configuration | Bad/missing test parameters, no browser | No |
| test_error | Unexpected exception inside the test | No |
| flaky | Failed, then passed on retry | No |
Edit `app/automation/rules.py` (or set `AUTOMATION_RULES` in config) to change this.

## Safety
Targets need an explicit authorization tick and are managed by admin/manager only. Tests cannot leave the target's origin. Passwords are never stored: tests name an environment variable (`password_env`). Error text, stack traces and console lines are redacted for passwords, tokens and cookies. Screenshots are served only to logged-in users by result ID.

## Not implemented
Visual-regression screenshot comparison, database-assertion tests, email/chat notifications (the app has none; a nav badge counts pending candidates), scheduled runs, background job queue (runs use a thread), ML-based failure classification.
