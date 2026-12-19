"""Sensitive-pattern scanner for pasted / sample text.

Defensive only: it checks text you paste in (use synthetic/demo text) and
reports redacted matches. A full sensitive value is never returned in a
finding and never stored — only a redacted form and a SHA-256 hash (the hash
is what allowlist exceptions match on).
"""
import hashlib
import re
from collections import Counter

from db import (ACTION_RANK, CHANNELS, CLASS_WEIGHT, SEVERITY_WEIGHT, audit,
                now_iso, today_iso)
from policies import policies_for

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
CARD_RE = re.compile(r"\b(?:\d[ -]?){12,18}\d\b")
IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,3})?\b")
PHONE_RE = re.compile(r"\+\d{1,3}(?:[ .-]?\d{2,4}){2,4}\b")
API_KEY_RE = re.compile(
    r"\b(?:sk|pk|api|key|token)[-_][A-Za-z0-9]{16,}\b|\bAKIA[A-Z0-9]{16}\b",
    re.IGNORECASE)

BUILTIN_SEVERITY = {"email": "low", "card": "critical", "iban": "high",
                    "keyword": "medium", "phone": "medium",
                    "api_key": "critical"}
BUILTIN_ACTION = {"email": "monitor", "card": "block", "iban": "block",
                  "keyword": "warn", "phone": "monitor", "api_key": "block"}
CHANNEL_RISK = {"email": 1.0, "usb": 1.3, "cloud_upload": 1.25, "print": 1.1,
                "web_upload": 1.2, "messaging": 1.15}


def value_hash(pattern_type, value):
    normalised = re.sub(r"[\s-]", "", str(value)).lower()
    return hashlib.sha256(f"{pattern_type}:{normalised}".encode()).hexdigest()


def redact(pattern_type, value):
    value = str(value).strip()
    if pattern_type == "email" and "@" in value:
        local, domain = value.split("@", 1)
        return f"{local[:1]}***@{domain}"
    digits = re.sub(r"\D", "", value)
    if pattern_type == "card":
        return f"**** **** **** {digits[-4:]}" if len(digits) >= 4 else "****"
    if pattern_type == "iban":
        compact = re.sub(r"\s", "", value)
        return f"{compact[:4]} **** **** {compact[-4:]}"
    if pattern_type == "phone":
        return f"{value[:4]} *** **{digits[-2:]}" if len(digits) >= 2 else "***"
    if pattern_type == "api_key":
        return f"{value[:3]}***{value[-2:]}"
    if pattern_type == "keyword":
        return f"{value[:1]}***"
    return "***"


def luhn_valid(digits):
    total, double = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if double:
            d = d * 2 - 9 if d * 2 > 9 else d * 2
        total += d
        double = not double
    return total % 10 == 0


def iban_valid(value):
    compact = re.sub(r"\s", "", value).upper()
    if not (15 <= len(compact) <= 34) or not compact[:2].isalpha():
        return False
    rearranged = compact[4:] + compact[:4]
    numeric = "".join(str(int(c, 36)) if c.isalpha() else c
                      for c in rearranged)
    return int(numeric) % 97 == 1


def find_raw(text, pattern_type, keyword=""):
    """Raw matches in memory only — callers must redact before storing."""
    text = text or ""
    if pattern_type == "email":
        return EMAIL_RE.findall(text)
    if pattern_type == "card":
        out = []
        for match in CARD_RE.findall(text):
            digits = re.sub(r"\D", "", match)
            if 13 <= len(digits) <= 19 and luhn_valid(digits):
                out.append(match.strip())
        return out
    if pattern_type == "iban":
        return [m.strip() for m in IBAN_RE.findall(text.upper())
                if iban_valid(m)]
    if pattern_type == "phone":
        return [m.strip() for m in PHONE_RE.findall(text)
                if 8 <= len(re.sub(r"\D", "", m)) <= 15]
    if pattern_type == "api_key":
        return API_KEY_RE.findall(text)
    if pattern_type == "keyword":
        if not keyword.strip():
            return []
        return re.findall(r"(?i)\b" + re.escape(keyword.strip()) + r"\b", text)
    raise ValueError(f"unknown pattern_type: {pattern_type}")


def active_exceptions(conn, today=None):
    today = today or today_iso()
    rows = conn.execute(
        "SELECT * FROM exceptions WHERE enabled=1 AND "
        "(expires_at='' OR expires_at>=?)", (today,)).fetchall()
    return {(r["pattern_type"], r["value_hash"]) for r in rows}


def scan_text(conn, text, channel="email", classification="internal",
              asset_id=None, source_label="", extra_keywords=None,
              today=None, store=True):
    """Scan text against enabled policies (built-ins if none apply).

    Returns a result dict with redacted findings only. When store=True the
    session + redacted findings are saved for history/reports.
    """
    if channel not in CHANNELS:
        raise ValueError(f"unknown channel: {channel}")
    if classification not in CLASS_WEIGHT:
        raise ValueError("classification is invalid")
    text = text or ""
    policies = policies_for(conn, channel=channel,
                            classification=classification) if conn else []
    exceptions = active_exceptions(conn, today) if conn else set()

    rules = []
    for policy in policies:
        rules.append({"policy_id": policy["id"], "policy_name": policy["name"],
                      "pattern_type": policy["pattern_type"],
                      "keyword": policy["keyword"],
                      "severity": policy["severity"],
                      "action": policy["action"],
                      "threshold": policy["threshold"]})
    for keyword in (extra_keywords or []):
        rules.append({"policy_id": None, "policy_name": f"keyword:{keyword}",
                      "pattern_type": "keyword", "keyword": keyword,
                      "severity": "medium", "action": "warn", "threshold": 1})
    if not rules:  # no policy applies: still run the built-in detectors
        for pattern in ("email", "card", "iban", "phone", "api_key"):
            rules.append({"policy_id": None, "policy_name": f"builtin:{pattern}",
                          "pattern_type": pattern, "keyword": "",
                          "severity": BUILTIN_SEVERITY[pattern],
                          "action": BUILTIN_ACTION[pattern], "threshold": 1})

    findings, suppressed, total = [], 0, 0
    for rule in rules:
        raw = find_raw(text, rule["pattern_type"], rule["keyword"])
        kept = []
        for value in raw:
            if (rule["pattern_type"],
                    value_hash(rule["pattern_type"], value)) in exceptions:
                suppressed += 1
            else:
                kept.append(value)
        if len(kept) < rule["threshold"]:
            continue
        total += len(kept)
        for value, count in Counter(kept).items():
            findings.append({
                "policy_id": rule["policy_id"],
                "policy_name": rule["policy_name"],
                "pattern_type": rule["pattern_type"],
                "redacted_value": redact(rule["pattern_type"], value),
                "value_hash": value_hash(rule["pattern_type"], value),
                "match_count": count, "severity": rule["severity"],
                "action": rule["action"]})

    verdict = "allow"
    for finding in findings:
        if ACTION_RANK[finding["action"]] > ACTION_RANK[verdict]:
            verdict = finding["action"]
    risk = risk_score(findings, channel, classification)
    result = {"channel": channel, "classification": classification,
              "asset_id": asset_id, "source_label": source_label,
              "text_length": len(text), "total_matches": total,
              "suppressed_matches": suppressed, "risk_score": risk,
              "verdict": verdict, "findings": findings,
              "scanned_at": today or today_iso(), "session_id": None}
    if store and conn is not None:
        result["session_id"] = _store(conn, result)
    return result


def risk_score(findings, channel="email", classification="internal"):
    if not findings:
        return 0
    base = sum(SEVERITY_WEIGHT[f["severity"]] * min(f["match_count"], 5)
               for f in findings)
    score = base * CHANNEL_RISK.get(channel, 1.0) \
        * (0.7 + 0.15 * CLASS_WEIGHT.get(classification, 2))
    return max(0, min(100, round(score)))


def risk_level(score):
    if score >= 75:
        return "critical"
    if score >= 50:
        return "high"
    if score >= 25:
        return "medium"
    if score > 0:
        return "low"
    return "none"


def _store(conn, result):
    cur = conn.execute(
        "INSERT INTO scan_sessions (source_label, channel, asset_id, "
        "classification, text_length, total_matches, suppressed_matches, "
        "risk_score, verdict, scanned_at, created_at) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        (result["source_label"], result["channel"], result["asset_id"],
         result["classification"], result["text_length"],
         result["total_matches"], result["suppressed_matches"],
         result["risk_score"], result["verdict"], result["scanned_at"],
         now_iso()))
    session_id = cur.lastrowid
    for f in result["findings"]:
        conn.execute(
            "INSERT INTO scan_findings (session_id, policy_id, pattern_type, "
            "redacted_value, value_hash, match_count, severity, action, "
            "created_at) VALUES (?,?,?,?,?,?,?,?,?)",
            (session_id, f["policy_id"], f["pattern_type"],
             f["redacted_value"], f["value_hash"], f["match_count"],
             f["severity"], f["action"], now_iso()))
    audit(conn, "scan", "scan_session", session_id,
          f"{result['channel']} matches={result['total_matches']} "
          f"verdict={result['verdict']}")
    conn.commit()
    return session_id


def list_sessions(conn, limit=100):
    sessions = [dict(r) for r in conn.execute(
        "SELECT s.*, a.name AS asset_name FROM scan_sessions s "
        "LEFT JOIN assets a ON a.id=s.asset_id ORDER BY s.id DESC LIMIT ?",
        (limit,))]
    for session in sessions:
        session["risk_level"] = risk_level(session["risk_score"])
    return sessions


def get_session(conn, session_id):
    row = conn.execute(
        "SELECT s.*, a.name AS asset_name FROM scan_sessions s "
        "LEFT JOIN assets a ON a.id=s.asset_id WHERE s.id=?",
        (session_id,)).fetchone()
    if not row:
        return None
    session = dict(row)
    session["risk_level"] = risk_level(session["risk_score"])
    session["findings"] = [dict(r) for r in conn.execute(
        "SELECT f.*, p.name AS policy_name FROM scan_findings f "
        "LEFT JOIN policies p ON p.id=f.policy_id WHERE f.session_id=? "
        "ORDER BY f.id", (session_id,))]
    return session
