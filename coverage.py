"""Coverage checks, risk scoring and dashboard summary."""
from datetime import date

from assets import classification_summary, list_assets
from db import CHANNELS, CLASS_WEIGHT, today_iso
from incidents import list_exceptions, list_incidents, overdue_incidents, \
    overdue_tasks
from policies import list_channel_controls, list_policies, policies_for, \
    unmonitored_channels
from scanner import list_sessions


def _days_since(iso, today):
    if not iso:
        return None
    try:
        return (date.fromisoformat(today) - date.fromisoformat(iso)).days
    except ValueError:
        return None


def asset_checks(conn, asset, today=None):
    """10 coverage checks for one asset. Returns list of dicts."""
    today = today or today_iso()
    sensitive = asset["classification"] in ("confidential", "restricted")
    review_age = _days_since(asset["last_access_review"], today)
    review_limit = 90 if sensitive else 180
    covering = policies_for(conn, classification=asset["classification"])
    controls = {c["channel"]: c for c in list_channel_controls(conn)}
    monitored = [c for c in CHANNELS if controls.get(c, {}).get("monitoring_enabled")]
    open_critical = [i for i in list_incidents(conn, open_only=True)
                     if i["asset_id"] == asset["id"]
                     and i["severity"] in ("high", "critical")]
    overdue = [t for t in overdue_tasks(conn, today)
               if t["asset_id"] == asset["id"]]
    expired_exceptions = [e for e in list_exceptions(conn, today)
                          if e["enabled"] and e["expired"]]
    scans = [s for s in list_sessions(conn, limit=500)
             if s["asset_id"] == asset["id"]]
    last_scan_age = min((_days_since(s["scanned_at"], today) for s in scans),
                        default=None)
    checks = [
        ("owner_assigned", bool(asset["owner"].strip()),
         "Asset has a named owner"),
        ("encryption_at_rest", bool(asset["encryption_at_rest"]) or not sensitive,
         "Confidential/restricted data is encrypted at rest"),
        ("access_review_fresh",
         review_age is not None and review_age <= review_limit,
         f"Access review within {review_limit} days"),
        ("policy_coverage", bool(covering) or not sensitive,
         "An enabled DLP policy covers this classification"),
        ("channel_monitoring", len(monitored) >= 4,
         "At least 4 of 6 exfiltration channels are monitored"),
        ("no_open_high_incidents", not open_critical,
         "No open high/critical incident for this asset"),
        ("no_overdue_tasks", not overdue,
         "No overdue remediation task for this asset"),
        ("retention_set", 0 < asset["retention_days"] <= 3650,
         "Retention period is set and sane (1 day – 10 years)"),
        ("exceptions_current", not expired_exceptions,
         "No expired-but-enabled allowlist exception"),
        ("recent_scan", (last_scan_age is not None and last_scan_age <= 30)
         or not sensitive,
         "Confidential/restricted asset scanned in the last 30 days"),
    ]
    return [{"key": k, "passed": bool(p), "label": label}
            for k, p, label in checks]


def asset_score(conn, asset, today=None):
    checks = asset_checks(conn, asset, today)
    passed = sum(1 for c in checks if c["passed"])
    score = round(100 * passed / len(checks)) if checks else 0
    return {"asset": asset, "checks": checks, "passed": passed,
            "total": len(checks), "score": score, "level": score_level(score),
            "failures": [c for c in checks if not c["passed"]]}


def score_level(score):
    if score >= 90:
        return "healthy"
    if score >= 70:
        return "fair"
    if score >= 50:
        return "at-risk"
    return "critical"


def overall(conn, today=None):
    today = today or today_iso()
    assets = list_assets(conn, status="active")
    scored = [asset_score(conn, a, today) for a in assets]
    if scored:
        weight = sum(CLASS_WEIGHT[s["asset"]["classification"]] for s in scored)
        score = round(sum(s["score"] * CLASS_WEIGHT[s["asset"]["classification"]]
                          for s in scored) / weight)
    else:
        score = 0
    return {"score": score, "level": score_level(score), "assets": scored,
            "today": today}


def channel_coverage(conn):
    controls = list_channel_controls(conn)
    monitored = sum(1 for c in controls if c["monitoring_enabled"])
    return {"controls": controls, "monitored": monitored,
            "total": len(controls),
            "percent": round(100 * monitored / len(controls)) if controls else 0,
            "unmonitored": unmonitored_channels(conn)}


def policy_coverage(conn):
    """Which classifications / channels have at least one enabled policy."""
    policies = list_policies(conn, enabled_only=True)
    by_class = {}
    for classification in CLASS_WEIGHT:
        by_class[classification] = len(
            policies_for(conn, classification=classification))
    by_channel = {c: sum(1 for p in policies
                         if not p["channels"] or c in p["channels"])
                  for c in CHANNELS}
    return {"enabled_policies": len(policies),
            "disabled_policies": len(list_policies(conn)) - len(policies),
            "by_classification": by_class, "by_channel": by_channel,
            "uncovered_channels": [c for c, n in by_channel.items() if n == 0]}


def dashboard(conn, today=None):
    today = today or today_iso()
    ov = overall(conn, today)
    incidents = list_incidents(conn)
    open_incidents = list_incidents(conn, open_only=True)
    sessions = list_sessions(conn, limit=500)
    return {
        "today": today, "overall_score": ov["score"],
        "overall_level": ov["level"], "asset_scores": ov["assets"],
        "classification": classification_summary(conn),
        "channels": channel_coverage(conn), "policies": policy_coverage(conn),
        "open_incidents": open_incidents,
        "open_critical": [i for i in open_incidents
                          if i["severity"] == "critical"],
        "overdue_incidents": overdue_incidents(conn, today),
        "overdue_tasks": overdue_tasks(conn, today),
        "expired_exceptions": [e for e in list_exceptions(conn, today)
                               if e["enabled"] and e["expired"]],
        "total_incidents": len(incidents),
        "total_scans": len(sessions),
        "blocked_scans": sum(1 for s in sessions if s["verdict"] == "block"),
        "recent_scans": sessions[:5],
        "recent_incidents": incidents[:5],
        "findings": [f"{s['asset']['name']}: {c['label']}"
                     for s in ov["assets"] for c in s["failures"]],
    }
