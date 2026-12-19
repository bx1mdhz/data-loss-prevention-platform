"""Data assets and classification."""
from datetime import date

from db import (ASSET_TYPES, CLASSIFICATIONS, audit, now_iso)


def _validate(data, partial=False):
    if not partial or "name" in data:
        if not str(data.get("name", "")).strip():
            raise ValueError("asset name is required")
    if data.get("asset_type", "database") not in ASSET_TYPES:
        raise ValueError(f"asset_type must be one of {ASSET_TYPES}")
    if data.get("classification", "internal") not in CLASSIFICATIONS:
        raise ValueError(f"classification must be one of {CLASSIFICATIONS}")
    if data.get("status", "active") not in ("active", "archived"):
        raise ValueError("status must be active or archived")
    for field in ("record_count", "retention_days"):
        if field in data and data[field] is not None:
            if int(data[field]) < 0:
                raise ValueError(f"{field} cannot be negative")
    review = data.get("last_access_review", "")
    if review:
        date.fromisoformat(str(review))  # raises ValueError if malformed


def create_asset(conn, name, asset_type="database", classification="internal",
                 owner="", department="", location="", record_count=0,
                 encryption_at_rest=False, last_access_review="",
                 retention_days=365, status="active", notes=""):
    data = locals().copy()
    data.pop("conn")
    _validate(data)
    ts = now_iso()
    try:
        cur = conn.execute(
            "INSERT INTO assets (name, asset_type, classification, owner, "
            "department, location, record_count, encryption_at_rest, "
            "last_access_review, retention_days, status, notes, created_at, "
            "updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (name.strip(), asset_type, classification, owner, department,
             location, int(record_count), 1 if encryption_at_rest else 0,
             last_access_review or "", int(retention_days), status, notes,
             ts, ts))
    except Exception as exc:
        raise ValueError(f"cannot create asset: {exc}") from exc
    audit(conn, "create", "asset", cur.lastrowid, name)
    conn.commit()
    return get_asset(conn, cur.lastrowid)


def get_asset(conn, asset_id):
    row = conn.execute("SELECT * FROM assets WHERE id=?", (asset_id,)).fetchone()
    return dict(row) if row else None


def get_asset_by_name(conn, name):
    row = conn.execute("SELECT * FROM assets WHERE name=?", (name,)).fetchone()
    return dict(row) if row else None


def list_assets(conn, search="", classification="", status=""):
    sql, params = "SELECT * FROM assets WHERE 1=1", []
    if search:
        sql += " AND (name LIKE ? OR owner LIKE ? OR department LIKE ?)"
        params += [f"%{search}%"] * 3
    if classification:
        sql += " AND classification=?"
        params.append(classification)
    if status:
        sql += " AND status=?"
        params.append(status)
    sql += " ORDER BY CASE classification WHEN 'restricted' THEN 0 " \
           "WHEN 'confidential' THEN 1 WHEN 'internal' THEN 2 ELSE 3 END, name"
    return [dict(r) for r in conn.execute(sql, params)]


EDITABLE = ["name", "asset_type", "classification", "owner", "department",
            "location", "record_count", "encryption_at_rest",
            "last_access_review", "retention_days", "status", "notes"]


def update_asset(conn, asset_id, **fields):
    asset = get_asset(conn, asset_id)
    if not asset:
        raise ValueError("asset not found")
    fields = {k: v for k, v in fields.items() if k in EDITABLE}
    if not fields:
        return asset
    _validate({**asset, **fields})
    if "encryption_at_rest" in fields:
        fields["encryption_at_rest"] = 1 if fields["encryption_at_rest"] else 0
    sets = ", ".join(f"{k}=?" for k in fields)
    try:
        conn.execute(f"UPDATE assets SET {sets}, updated_at=? WHERE id=?",
                     (*fields.values(), now_iso(), asset_id))
    except Exception as exc:
        raise ValueError(f"cannot update asset: {exc}") from exc
    audit(conn, "update", "asset", asset_id, ", ".join(fields))
    conn.commit()
    return get_asset(conn, asset_id)


def delete_asset(conn, asset_id):
    asset = get_asset(conn, asset_id)
    if not asset:
        raise ValueError("asset not found")
    conn.execute("DELETE FROM assets WHERE id=?", (asset_id,))
    audit(conn, "delete", "asset", asset_id, asset["name"])
    conn.commit()
    return True


def classification_summary(conn):
    rows = conn.execute(
        "SELECT classification, COUNT(*) AS n, "
        "COALESCE(SUM(record_count),0) AS records FROM assets "
        "WHERE status='active' GROUP BY classification").fetchall()
    summary = {c: {"assets": 0, "records": 0} for c in CLASSIFICATIONS}
    for row in rows:
        summary[row["classification"]] = {"assets": row["n"],
                                          "records": row["records"]}
    return summary


def sensitive_assets(conn):
    return [a for a in list_assets(conn, status="active")
            if a["classification"] in ("confidential", "restricted")]
