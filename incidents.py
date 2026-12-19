"""Incidents/alerts workflow, remediation tasks and allowlist exceptions."""
from datetime import date, timedelta

from db import (CHANNELS, INCIDENT_STATUSES, OPEN_INCIDENT_STATUSES,
                PATTERN_TYPES, SEVERITIES, TASK_STATUSES, audit, now_iso,
                today_iso)
from scanner import redact, value_hash

# Allowed workflow moves. Closed/false_positive are terminal.
TRANSITIONS = {
    "new": ["triaged", "investigating", "false_positive"],
    "triaged": ["investigating", "contained", "false_positive"],
    "investigating": ["contained", "resolved", "false_positive"],
    "contained": ["resolved", "investigating"],
    "resolved": ["closed", "investigating"],
    "closed": [],
    "false_positive": [],
}
DUE_DAYS = {"critical": 1, "high": 3, "medium": 7, "low": 14}


def default_due_date(severity, detected_at):
    return (date.fromisoformat(detected_at)
            + timedelta(days=DUE_DAYS.get(severity, 7))).isoformat()


def create_incident(conn, title, channel="email", severity="medium",
                    status="new", policy_id=None, asset_id=None, actor="",
                    destination="", match_count=0, redacted_sample="",
                    detected_at=None, due_date="", assignee="",
                    resolution=""):
    if not str(title).strip():
        raise ValueError("incident title is required")
    if channel not in CHANNELS:
        raise ValueError(f"unknown channel: {channel}")
    if severity not in SEVERITIES:
        raise ValueError("severity is invalid")
    if status not in INCIDENT_STATUSES:
        raise ValueError("status is invalid")
    detected_at = detected_at or today_iso()
    date.fromisoformat(detected_at)
    if not due_date:
        due_date = default_due_date(severity, detected_at)
    ts = now_iso()
    cur = conn.execute(
        "INSERT INTO incidents (title, policy_id, asset_id, channel, "
        "severity, status, actor, destination, match_count, redacted_sample, "
        "detected_at, due_date, assignee, resolution, created_at, updated_at) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (title.strip(), policy_id, asset_id, channel, severity, status,
         actor, destination, int(match_count), redacted_sample[:200],
         detected_at, due_date, assignee, resolution, ts, ts))
    audit(conn, "create", "incident", cur.lastrowid, title)
    conn.commit()
    return get_incident(conn, cur.lastrowid)


def get_incident(conn, incident_id):
    row = conn.execute(
        "SELECT i.*, p.name AS policy_name, a.name AS asset_name "
        "FROM incidents i LEFT JOIN policies p ON p.id=i.policy_id "
        "LEFT JOIN assets a ON a.id=i.asset_id WHERE i.id=?",
        (incident_id,)).fetchone()
    if not row:
        return None
    incident = dict(row)
    incident["tasks"] = list_tasks(conn, incident_id=incident_id)
    incident["next_statuses"] = TRANSITIONS.get(incident["status"], [])
    return incident


def list_incidents(conn, status="", severity="", channel="", open_only=False):
    sql = ("SELECT i.*, p.name AS policy_name, a.name AS asset_name "
           "FROM incidents i LEFT JOIN policies p ON p.id=i.policy_id "
           "LEFT JOIN assets a ON a.id=i.asset_id WHERE 1=1")
    params = []
    if open_only:
        sql += " AND i.status IN (%s)" % ",".join("?" * len(OPEN_INCIDENT_STATUSES))
        params += OPEN_INCIDENT_STATUSES
    if status:
        sql += " AND i.status=?"
        params.append(status)
    if severity:
        sql += " AND i.severity=?"
        params.append(severity)
    if channel:
        sql += " AND i.channel=?"
        params.append(channel)
    sql += " ORDER BY i.detected_at DESC, i.id DESC"
    return [dict(r) for r in conn.execute(sql, params)]


def transition_incident(conn, incident_id, new_status, resolution=None,
                        assignee=None):
    incident = get_incident(conn, incident_id)
    if not incident:
        raise ValueError("incident not found")
    if new_status not in INCIDENT_STATUSES:
        raise ValueError("status is invalid")
    if new_status != incident["status"] and \
            new_status not in TRANSITIONS[incident["status"]]:
        raise ValueError(
            f"cannot move {incident['status']} -> {new_status}; "
            f"allowed: {TRANSITIONS[incident['status']] or 'none (terminal)'}")
    fields = {"status": new_status}
    if resolution is not None:
        fields["resolution"] = resolution
    if assignee is not None:
        fields["assignee"] = assignee
    sets = ", ".join(f"{k}=?" for k in fields)
    conn.execute(f"UPDATE incidents SET {sets}, updated_at=? WHERE id=?",
                 (*fields.values(), now_iso(), incident_id))
    audit(conn, "transition", "incident", incident_id,
          f"{incident['status']} -> {new_status}")
    conn.commit()
    return get_incident(conn, incident_id)


def delete_incident(conn, incident_id):
    if not get_incident(conn, incident_id):
        raise ValueError("incident not found")
    conn.execute("DELETE FROM incidents WHERE id=?", (incident_id,))
    audit(conn, "delete", "incident", incident_id, "")
    conn.commit()
    return True


def incident_from_scan(conn, result, actor="", destination="", assignee=""):
    """Open an incident from a scan result (redacted sample only)."""
    if not result["findings"]:
        return None
    severity = max((f["severity"] for f in result["findings"]),
                   key=SEVERITIES.index)
    sample = ", ".join(f["redacted_value"] for f in result["findings"][:3])
    return create_incident(
        conn, title=f"DLP {result['verdict']} on {result['channel']}: "
                    f"{result['total_matches']} match(es)",
        channel=result["channel"], severity=severity,
        policy_id=result["findings"][0]["policy_id"],
        asset_id=result.get("asset_id"), actor=actor,
        destination=destination, match_count=result["total_matches"],
        redacted_sample=sample, detected_at=result["scanned_at"],
        assignee=assignee)


def overdue_incidents(conn, today=None):
    today = today or today_iso()
    return [i for i in list_incidents(conn, open_only=True)
            if i["due_date"] and i["due_date"] < today]


# ---- remediation tasks ------------------------------------------------------

def create_task(conn, title, incident_id=None, asset_id=None, assignee="",
                priority="medium", status="open", due_date="", notes=""):
    if not str(title).strip():
        raise ValueError("task title is required")
    if priority not in SEVERITIES:
        raise ValueError("priority is invalid")
    if status not in TASK_STATUSES:
        raise ValueError("status is invalid")
    if due_date:
        date.fromisoformat(due_date)
    ts = now_iso()
    cur = conn.execute(
        "INSERT INTO tasks (title, incident_id, asset_id, assignee, "
        "priority, status, due_date, notes, created_at, updated_at) "
        "VALUES (?,?,?,?,?,?,?,?,?,?)",
        (title.strip(), incident_id, asset_id, assignee, priority, status,
         due_date, notes, ts, ts))
    audit(conn, "create", "task", cur.lastrowid, title)
    conn.commit()
    return get_task(conn, cur.lastrowid)


def get_task(conn, task_id):
    row = conn.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
    return dict(row) if row else None


def list_tasks(conn, status="", incident_id=None, asset_id=None):
    sql, params = "SELECT * FROM tasks WHERE 1=1", []
    if status:
        sql += " AND status=?"
        params.append(status)
    if incident_id is not None:
        sql += " AND incident_id=?"
        params.append(incident_id)
    if asset_id is not None:
        sql += " AND asset_id=?"
        params.append(asset_id)
    sql += " ORDER BY due_date='' , due_date, id"
    return [dict(r) for r in conn.execute(sql, params)]


def update_task(conn, task_id, **fields):
    task = get_task(conn, task_id)
    if not task:
        raise ValueError("task not found")
    fields = {k: v for k, v in fields.items()
              if k in ("title", "assignee", "priority", "status",
                       "due_date", "notes")}
    if "status" in fields and fields["status"] not in TASK_STATUSES:
        raise ValueError("status is invalid")
    if "priority" in fields and fields["priority"] not in SEVERITIES:
        raise ValueError("priority is invalid")
    if fields:
        sets = ", ".join(f"{k}=?" for k in fields)
        conn.execute(f"UPDATE tasks SET {sets}, updated_at=? WHERE id=?",
                     (*fields.values(), now_iso(), task_id))
        audit(conn, "update", "task", task_id, ", ".join(fields))
        conn.commit()
    return get_task(conn, task_id)


def overdue_tasks(conn, today=None):
    today = today or today_iso()
    return [t for t in list_tasks(conn)
            if t["status"] in ("open", "in_progress")
            and t["due_date"] and t["due_date"] < today]


# ---- exceptions / allowlist -------------------------------------------------

def create_exception(conn, label, pattern_type, value, reason="",
                     approved_by="", expires_at="", enabled=True):
    """Allowlist one value. Only its hash + redacted form are stored."""
    if not str(label).strip():
        raise ValueError("exception label is required")
    if pattern_type not in PATTERN_TYPES:
        raise ValueError("pattern_type is invalid")
    if not str(value).strip():
        raise ValueError("exception value is required")
    if expires_at:
        date.fromisoformat(expires_at)
    ts = now_iso()
    try:
        cur = conn.execute(
            "INSERT INTO exceptions (label, pattern_type, value_hash, "
            "redacted_value, reason, approved_by, expires_at, enabled, "
            "created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (label.strip(), pattern_type, value_hash(pattern_type, value),
             redact(pattern_type, value), reason, approved_by, expires_at,
             1 if enabled else 0, ts, ts))
    except Exception as exc:
        raise ValueError(f"cannot create exception: {exc}") from exc
    audit(conn, "create", "exception", cur.lastrowid, label)
    conn.commit()
    return get_exception(conn, cur.lastrowid)


def get_exception(conn, exception_id):
    row = conn.execute("SELECT * FROM exceptions WHERE id=?",
                       (exception_id,)).fetchone()
    return dict(row) if row else None


def list_exceptions(conn, today=None):
    today = today or today_iso()
    exceptions = [dict(r) for r in conn.execute(
        "SELECT * FROM exceptions ORDER BY label")]
    for exc in exceptions:
        exc["expired"] = bool(exc["expires_at"] and exc["expires_at"] < today)
        exc["active"] = bool(exc["enabled"]) and not exc["expired"]
    return exceptions


def update_exception(conn, exception_id, enabled=None, expires_at=None,
                     reason=None, approved_by=None):
    if not get_exception(conn, exception_id):
        raise ValueError("exception not found")
    fields = {}
    if enabled is not None:
        fields["enabled"] = 1 if enabled else 0
    if expires_at is not None:
        if expires_at:
            date.fromisoformat(expires_at)
        fields["expires_at"] = expires_at
    if reason is not None:
        fields["reason"] = reason
    if approved_by is not None:
        fields["approved_by"] = approved_by
    if fields:
        sets = ", ".join(f"{k}=?" for k in fields)
        conn.execute(f"UPDATE exceptions SET {sets}, updated_at=? WHERE id=?",
                     (*fields.values(), now_iso(), exception_id))
        audit(conn, "update", "exception", exception_id, ", ".join(fields))
        conn.commit()
    return get_exception(conn, exception_id)


def delete_exception(conn, exception_id):
    if not get_exception(conn, exception_id):
        raise ValueError("exception not found")
    conn.execute("DELETE FROM exceptions WHERE id=?", (exception_id,))
    audit(conn, "delete", "exception", exception_id, "")
    conn.commit()
    return True
