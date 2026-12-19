# Data Loss Prevention (DLP) Platform

A full offline platform to stop sensitive data leaking out of your own
organisation: **data assets and classification** (public / internal /
confidential / restricted), **DLP policies** (email, card-like, IBAN-like,
keyword, phone and API-key patterns), **channel controls** (email, USB,
cloud upload, print, web upload, messaging), a **scanner** for pasted
sample text with **redacted matches**, an **incident workflow**,
**allowlist exceptions**, **remediation tasks**, coverage scoring and
reports.

> Defensive audit tool only. It records and checks your DLP setup — it
> never intercepts real traffic and never blocks a real transfer. Scan
> **synthetic/demo text only**: a full sensitive value is never stored or
> shown, only a redacted form (e.g. `**** **** **** 1111`) plus a hash.
> Everything is stored locally in SQLite; no network calls.

By **KADIM Mohamed**.

## Why

Most data leaks are not hacks — they are a payroll file on a USB stick, a
customer list emailed to a personal address, an API key pasted into chat,
a printer nobody monitors. This platform makes those gaps visible:

- **Classification** per asset, with owner, encryption at rest, access
  review age and retention.
- **10 coverage checks** per asset (owner, encryption, fresh access
  review, policy coverage, channel monitoring, open high incidents,
  overdue tasks, retention, expired exceptions, recent scan) rolled into
  a score and a classification-weighted overall score.
- **Policies** with pattern, minimum classification, severity, action
  (allow / monitor / warn / quarantine / block), match threshold and the
  channels they apply to.
- **Scanner**: paste sample text, get a verdict and a 0–100 risk score
  (severity × channel risk × classification). Card-like numbers must
  pass the Luhn check and IBANs the mod-97 check, so random digits do
  not create noise.
- **Exceptions/allowlist** with expiry dates — an expired-but-enabled
  exception is flagged, because stale approvals are a classic leak path.
- **Incidents** with a real workflow (new → triaged → investigating →
  contained → resolved → closed, or false_positive), severity-based due
  dates and overdue highlighting, plus remediation tasks.

## Features

- **Assets** — type, classification, owner, department, record count,
  encryption, access review, retention, status; search + filters;
  per-asset detail with checks, incidents, tasks and scans.
- **Policies** — pattern rules (email, card, IBAN, keyword, phone,
  API key), threshold, channels, enable/disable.
- **Channels** — monitoring / block-restricted / warn-confidential per
  channel, with unmonitored channels called out.
- **Scan** — paste demo text, choose channel + classification + asset,
  optionally open an incident; full scan history with redacted findings.
- **Incidents** — workflow transitions enforced, assignee, resolution,
  redacted sample, due dates.
- **Exceptions** — allowlisted values stored as hash + redacted form,
  with reason, approver and expiry.
- **Tasks** — remediation tasks linked to incidents/assets, priorities,
  overdue list.
- **Dashboard** — overall coverage, CSS bar charts, classification mix,
  channel coverage, findings, recent incidents/scans/activity.
- **Reports** — Markdown report plus CSV exports (assets, policies,
  incidents, scans, exceptions, tasks, channels, coverage).
- **History/audit log** of every change.
- **DEMO data** — a small company in Agadir with realistic gaps
  (unmonitored print/messaging, unencrypted payroll, overdue review,
  expired exception, overdue incident/task), generated relative to
  today, using only synthetic values (test card, example IBAN,
  example.com addresses).

## Quick start

```bash
pip install -r requirements.txt
python app.py            # web UI on http://127.0.0.1:3131
```

Then click **Load DEMO data**, or add your own assets and policies.

## CLI

```bash
python cli.py init-demo                 # replace data with DEMO data
python cli.py summary                   # dashboard numbers
python cli.py check                     # coverage checks per asset
python cli.py check --strict            # exit 1 if any check fails (CI)
python cli.py list-assets
python cli.py list-policies
python cli.py list-incidents
python cli.py overdue                   # overdue incidents + tasks
python cli.py scan --text "demo 4111 1111 1111 1111" --channel usb \
    --classification restricted --open-incident
python cli.py report                    # Markdown report
python cli.py report --format incidents-csv
python cli.py --db /path/to.db summary  # custom database
python cli.py --today 2026-12-19 check  # deterministic date for checks
```

Report formats: `markdown`, `assets-csv`, `policies-csv`,
`incidents-csv`, `scans-csv`, `exceptions-csv`, `tasks-csv`,
`channels-csv`, `coverage-csv`. The database path can also be set with
the `DLP_DB` environment variable.

## How the checks work

Each active asset gets 10 checks; the score is the percentage passed
(healthy ≥ 90, fair ≥ 70, at-risk ≥ 50, critical < 50). The overall
score weights assets by classification (restricted ×4 … public ×1).

1. A named owner is assigned.
2. Confidential/restricted data is encrypted at rest.
3. Access review is fresh (90 days sensitive, 180 days otherwise).
4. An enabled policy covers the asset's classification.
5. At least 4 of 6 channels are monitored.
6. No open high/critical incident for the asset.
7. No overdue remediation task for the asset.
8. Retention is set and sane (1 day – 10 years).
9. No expired-but-enabled allowlist exception.
10. Confidential/restricted assets were scanned in the last 30 days.

Disabled policies are kept for history and excluded from scans/checks.
If no enabled policy applies to a scan, the built-in detectors still run
(email/card/IBAN/phone/API key) so a scan is never silently empty.

## Project layout

```
app.py           Flask web UI (port 3131)
cli.py           command-line interface
db.py            SQLite schema, constants, audit log
assets.py        data assets + classification
policies.py      DLP policies + channel controls
scanner.py       pattern scanner, redaction, risk scoring
incidents.py     incident workflow, tasks, exceptions
coverage.py      10 coverage checks, dashboard summary
reports.py       Markdown report + CSV exports
demo_data.py     DEMO data (synthetic values only)
templates/       web UI templates
static/          style.css, signature.svg
tests/           pytest suite (100+ tests)
```

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest tests/ -q
```

## License

MIT — Copyright (c) 2026 KADIM Mohamed. See `LICENSE`.
