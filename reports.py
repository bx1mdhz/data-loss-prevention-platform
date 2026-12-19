"""Markdown report and CSV exports. Redacted values only, never full ones."""
import csv
import io

from assets import list_assets
from coverage import dashboard
from db import today_iso
from incidents import list_exceptions, list_incidents, list_tasks
from policies import list_channel_controls, list_policies
from scanner import list_sessions

FORMATS = ["markdown", "assets-csv", "policies-csv", "incidents-csv",
           "scans-csv", "exceptions-csv", "tasks-csv", "channels-csv",
           "coverage-csv"]


def _csv(rows, fields):
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore")
    writer.writeheader()
    for row in rows:
        writer.writerow({f: row.get(f, "") for f in fields})
    return buf.getvalue()


def assets_csv(conn):
    return _csv(list_assets(conn),
                ["id", "name", "asset_type", "classification", "owner",
                 "department", "location", "record_count",
                 "encryption_at_rest", "last_access_review",
                 "retention_days", "status"])


def policies_csv(conn):
    rows = []
    for p in list_policies(conn):
        rows.append({**p, "channels": ";".join(p["channels"])})
    return _csv(rows, ["id", "name", "pattern_type", "keyword",
                       "classification_min", "severity", "action",
                       "threshold", "enabled", "channels", "description"])


def incidents_csv(conn):
    return _csv(list_incidents(conn),
                ["id", "title", "policy_name", "asset_name", "channel",
                 "severity", "status", "actor", "destination", "match_count",
                 "redacted_sample", "detected_at", "due_date", "assignee"])


def scans_csv(conn):
    return _csv(list_sessions(conn, limit=1000),
                ["id", "source_label", "channel", "asset_name",
                 "classification", "text_length", "total_matches",
                 "suppressed_matches", "risk_score", "verdict", "scanned_at"])


def exceptions_csv(conn):
    return _csv(list_exceptions(conn),
                ["id", "label", "pattern_type", "redacted_value", "reason",
                 "approved_by", "expires_at", "enabled", "expired", "active"])


def tasks_csv(conn):
    return _csv(list_tasks(conn),
                ["id", "title", "incident_id", "asset_id", "assignee",
                 "priority", "status", "due_date", "notes"])


def channels_csv(conn):
    return _csv(list_channel_controls(conn),
                ["channel", "monitoring_enabled", "block_restricted",
                 "warn_confidential", "owner", "notes"])


def coverage_csv(conn, today=None):
    data = dashboard(conn, today)
    rows = [{"asset": s["asset"]["name"],
             "classification": s["asset"]["classification"],
             "score": s["score"], "level": s["level"],
             "passed": s["passed"], "total": s["total"],
             "failures": "; ".join(c["key"] for c in s["failures"])}
            for s in data["asset_scores"]]
    return _csv(rows, ["asset", "classification", "score", "level",
                       "passed", "total", "failures"])


def markdown_report(conn, today=None):
    today = today or today_iso()
    d = dashboard(conn, today)
    lines = [
        "# Data Loss Prevention Report", "",
        f"Generated: {today} · By KADIM Mohamed", "",
        "> Defensive audit of your own organisation. Matches are redacted; "
        "no full sensitive value is stored or shown.", "",
        f"## Overall coverage: {d['overall_score']}/100 ({d['overall_level']})",
        "",
        f"- Open incidents: {len(d['open_incidents'])} "
        f"({len(d['open_critical'])} critical, "
        f"{len(d['overdue_incidents'])} overdue)",
        f"- Overdue remediation tasks: {len(d['overdue_tasks'])}",
        f"- Channel monitoring: {d['channels']['monitored']}/"
        f"{d['channels']['total']} ({d['channels']['percent']}%)"
        + (f" — unmonitored: {', '.join(d['channels']['unmonitored'])}"
           if d["channels"]["unmonitored"] else ""),
        f"- Enabled policies: {d['policies']['enabled_policies']} "
        f"(disabled: {d['policies']['disabled_policies']})",
        f"- Scans: {d['total_scans']} ({d['blocked_scans']} blocked)",
        f"- Expired allowlist exceptions still enabled: "
        f"{len(d['expired_exceptions'])}", "",
        "## Assets by classification", "",
        "| Classification | Assets | Records |", "|---|---|---|",
    ]
    for name, info in d["classification"].items():
        lines.append(f"| {name} | {info['assets']} | {info['records']} |")
    lines += ["", "## Asset coverage scores", "",
              "| Asset | Classification | Score | Failed checks |",
              "|---|---|---|---|"]
    for s in d["asset_scores"]:
        failures = ", ".join(c["key"] for c in s["failures"]) or "—"
        lines.append(f"| {s['asset']['name']} | "
                     f"{s['asset']['classification']} | {s['score']} "
                     f"({s['level']}) | {failures} |")
    lines += ["", "## Open incidents", ""]
    if d["open_incidents"]:
        lines += ["| Severity | Channel | Title | Due | Assignee |",
                  "|---|---|---|---|---|"]
        for i in d["open_incidents"]:
            lines.append(f"| {i['severity']} | {i['channel']} | {i['title']} "
                         f"| {i['due_date']} | {i['assignee'] or '—'} |")
    else:
        lines.append("No open incidents. 🎉")
    lines += ["", "## Channel controls", "",
              "| Channel | Monitored | Block restricted | Warn confidential |",
              "|---|---|---|---|"]
    for c in d["channels"]["controls"]:
        yn = lambda v: "yes" if v else "no"  # noqa: E731
        lines.append(f"| {c['channel']} | {yn(c['monitoring_enabled'])} | "
                     f"{yn(c['block_restricted'])} | "
                     f"{yn(c['warn_confidential'])} |")
    lines += ["", "## Findings to fix", ""]
    lines += [f"- {f}" for f in d["findings"]] or ["- None. 🎉"]
    lines.append("")
    return "\n".join(lines)


def render(conn, fmt="markdown", today=None):
    if fmt not in FORMATS:
        raise ValueError(f"format must be one of {FORMATS}")
    if fmt == "markdown":
        return markdown_report(conn, today)
    if fmt == "coverage-csv":
        return coverage_csv(conn, today)
    return {"assets-csv": assets_csv, "policies-csv": policies_csv,
            "incidents-csv": incidents_csv, "scans-csv": scans_csv,
            "exceptions-csv": exceptions_csv, "tasks-csv": tasks_csv,
            "channels-csv": channels_csv}[fmt](conn)


def content_type(fmt):
    return "text/markdown" if fmt == "markdown" else "text/csv"
