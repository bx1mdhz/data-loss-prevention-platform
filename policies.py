"""DLP policies, rules and channel controls."""
from db import (ACTIONS, CHANNELS, CLASSIFICATIONS, PATTERN_TYPES,
                SEVERITIES, audit, now_iso)


def _validate_policy(data):
    if not str(data.get("name", "")).strip():
        raise ValueError("policy name is required")
    if data.get("pattern_type") not in PATTERN_TYPES:
        raise ValueError(f"pattern_type must be one of {PATTERN_TYPES}")
    if data["pattern_type"] == "keyword" and not str(
            data.get("keyword", "")).strip():
        raise ValueError("keyword policies need a keyword")
    if data.get("classification_min") not in CLASSIFICATIONS:
        raise ValueError("classification_min is invalid")
    if data.get("severity") not in SEVERITIES:
        raise ValueError("severity is invalid")
    if data.get("action") not in ACTIONS:
        raise ValueError(f"action must be one of {ACTIONS}")
    if int(data.get("threshold", 1)) < 1:
        raise ValueError("threshold must be at least 1")
    for channel in data.get("channels", []):
        if channel not in CHANNELS:
            raise ValueError(f"unknown channel: {channel}")


def create_policy(conn, name, pattern_type="keyword", keyword="",
                  classification_min="confidential", severity="medium",
                  action="monitor", threshold=1, enabled=True,
                  channels=None, description=""):
    channels = list(channels or [])
    data = {"name": name, "pattern_type": pattern_type, "keyword": keyword,
            "classification_min": classification_min, "severity": severity,
            "action": action, "threshold": threshold, "channels": channels}
    _validate_policy(data)
    ts = now_iso()
    try:
        cur = conn.execute(
            "INSERT INTO policies (name, pattern_type, keyword, "
            "classification_min, severity, action, threshold, enabled, "
            "description, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (name.strip(), pattern_type, keyword.strip(), classification_min,
             severity, action, int(threshold), 1 if enabled else 0,
             description, ts, ts))
    except Exception as exc:
        raise ValueError(f"cannot create policy: {exc}") from exc
    policy_id = cur.lastrowid
    for channel in channels:
        conn.execute("INSERT OR IGNORE INTO policy_channels "
                     "(policy_id, channel, created_at) VALUES (?,?,?)",
                     (policy_id, channel, ts))
    audit(conn, "create", "policy", policy_id, name)
    conn.commit()
    return get_policy(conn, policy_id)


def _with_channels(conn, row):
    policy = dict(row)
    policy["channels"] = [r[0] for r in conn.execute(
        "SELECT channel FROM policy_channels WHERE policy_id=? ORDER BY channel",
        (policy["id"],))]
    return policy


def get_policy(conn, policy_id):
    row = conn.execute("SELECT * FROM policies WHERE id=?",
                       (policy_id,)).fetchone()
    return _with_channels(conn, row) if row else None


def list_policies(conn, enabled_only=False, pattern_type="", channel=""):
    sql, params = "SELECT * FROM policies WHERE 1=1", []
    if enabled_only:
        sql += " AND enabled=1"
    if pattern_type:
        sql += " AND pattern_type=?"
        params.append(pattern_type)
    sql += " ORDER BY name"
    policies = [_with_channels(conn, r) for r in conn.execute(sql, params)]
    if channel:
        policies = [p for p in policies if channel in p["channels"]]
    return policies


EDITABLE = ["name", "pattern_type", "keyword", "classification_min",
            "severity", "action", "threshold", "enabled", "description"]


def update_policy(conn, policy_id, channels=None, **fields):
    policy = get_policy(conn, policy_id)
    if not policy:
        raise ValueError("policy not found")
    fields = {k: v for k, v in fields.items() if k in EDITABLE}
    merged = {**policy, **fields,
              "channels": channels if channels is not None else policy["channels"]}
    _validate_policy(merged)
    if "enabled" in fields:
        fields["enabled"] = 1 if fields["enabled"] else 0
    if fields:
        sets = ", ".join(f"{k}=?" for k in fields)
        try:
            conn.execute(f"UPDATE policies SET {sets}, updated_at=? WHERE id=?",
                         (*fields.values(), now_iso(), policy_id))
        except Exception as exc:
            raise ValueError(f"cannot update policy: {exc}") from exc
    if channels is not None:
        conn.execute("DELETE FROM policy_channels WHERE policy_id=?",
                     (policy_id,))
        for channel in channels:
            conn.execute("INSERT OR IGNORE INTO policy_channels "
                         "(policy_id, channel, created_at) VALUES (?,?,?)",
                         (policy_id, channel, now_iso()))
    audit(conn, "update", "policy", policy_id, ", ".join(fields) or "channels")
    conn.commit()
    return get_policy(conn, policy_id)


def delete_policy(conn, policy_id):
    policy = get_policy(conn, policy_id)
    if not policy:
        raise ValueError("policy not found")
    conn.execute("DELETE FROM policies WHERE id=?", (policy_id,))
    audit(conn, "delete", "policy", policy_id, policy["name"])
    conn.commit()
    return True


def policies_for(conn, channel="", classification=""):
    """Enabled policies applying to a channel / classification level."""
    from db import CLASS_WEIGHT
    result = []
    for policy in list_policies(conn, enabled_only=True):
        if channel and policy["channels"] and channel not in policy["channels"]:
            continue
        if classification and CLASS_WEIGHT[classification] < \
                CLASS_WEIGHT[policy["classification_min"]]:
            continue
        result.append(policy)
    return result


# ---- channel controls -------------------------------------------------------

def list_channel_controls(conn):
    rows = [dict(r) for r in conn.execute(
        "SELECT * FROM channel_controls ORDER BY channel")]
    order = {c: i for i, c in enumerate(CHANNELS)}
    return sorted(rows, key=lambda r: order.get(r["channel"], 99))


def get_channel_control(conn, channel):
    if channel not in CHANNELS:
        raise ValueError(f"unknown channel: {channel}")
    row = conn.execute("SELECT * FROM channel_controls WHERE channel=?",
                       (channel,)).fetchone()
    return dict(row) if row else None


def update_channel_control(conn, channel, monitoring_enabled=None,
                           block_restricted=None, warn_confidential=None,
                           owner=None, notes=None):
    control = get_channel_control(conn, channel)
    if not control:
        raise ValueError("channel control not found")
    fields = {}
    for key, value in [("monitoring_enabled", monitoring_enabled),
                       ("block_restricted", block_restricted),
                       ("warn_confidential", warn_confidential)]:
        if value is not None:
            fields[key] = 1 if value else 0
    if owner is not None:
        fields["owner"] = owner
    if notes is not None:
        fields["notes"] = notes
    if fields:
        sets = ", ".join(f"{k}=?" for k in fields)
        conn.execute(f"UPDATE channel_controls SET {sets}, updated_at=? "
                     "WHERE channel=?", (*fields.values(), now_iso(), channel))
        audit(conn, "update", "channel_control", control["id"], channel)
        conn.commit()
    return get_channel_control(conn, channel)


def unmonitored_channels(conn):
    return [c["channel"] for c in list_channel_controls(conn)
            if not c["monitoring_enabled"]]
