import pytest

from assets import create_asset
from coverage import (asset_checks, asset_score, channel_coverage, dashboard,
                      overall, policy_coverage, score_level)
from demo_data import load_demo
from incidents import (create_exception, create_incident, create_task,
                       default_due_date, delete_exception, delete_incident,
                       get_incident, incident_from_scan, list_exceptions,
                       list_incidents, list_tasks, overdue_incidents,
                       overdue_tasks, transition_incident, update_exception,
                       update_task)
from policies import create_policy, update_channel_control
from scanner import scan_text

TODAY = "2026-12-19"


# ---- incidents ------------------------------------------------------------

def test_create_incident_defaults_due_date(conn):
    incident = create_incident(conn, "Leak", severity="critical",
                               detected_at=TODAY)
    assert incident["status"] == "new"
    assert incident["due_date"] == "2026-12-20"  # critical = 1 day
    assert incident["next_statuses"] == ["triaged", "investigating",
                                         "false_positive"]


@pytest.mark.parametrize("severity,days", [("critical", 1), ("high", 3),
                                           ("medium", 7), ("low", 14)])
def test_due_days(severity, days):
    from datetime import date, timedelta
    expected = (date(2026, 12, 19) + timedelta(days=days)).isoformat()
    assert default_due_date(severity, TODAY) == expected


@pytest.mark.parametrize("kw", [{"title": ""}, {"channel": "pigeon"},
                                {"severity": "urgent"}, {"status": "open"},
                                {"detected_at": "yesterday"}])
def test_incident_validation(conn, kw):
    kw.setdefault("title", "X")
    with pytest.raises(ValueError):
        create_incident(conn, **kw)


def test_incident_workflow_happy_path(conn):
    incident = create_incident(conn, "Leak", detected_at=TODAY)
    for status in ["triaged", "investigating", "contained", "resolved",
                   "closed"]:
        incident = transition_incident(conn, incident["id"], status)
        assert incident["status"] == status
    assert incident["next_statuses"] == []


def test_incident_workflow_illegal_moves(conn):
    incident = create_incident(conn, "Leak", detected_at=TODAY)
    with pytest.raises(ValueError):
        transition_incident(conn, incident["id"], "closed")
    transition_incident(conn, incident["id"], "false_positive")
    with pytest.raises(ValueError):
        transition_incident(conn, incident["id"], "investigating")
    with pytest.raises(ValueError):
        transition_incident(conn, 9999, "triaged")


def test_incident_transition_resolution_and_assignee(conn):
    incident = create_incident(conn, "Leak", detected_at=TODAY)
    updated = transition_incident(conn, incident["id"], "triaged",
                                  assignee="Sara", resolution="looking")
    assert updated["assignee"] == "Sara" and updated["resolution"] == "looking"


def test_list_and_overdue_incidents(conn):
    create_incident(conn, "Old critical", severity="critical",
                    detected_at="2026-12-01")
    create_incident(conn, "Fresh", severity="low", detected_at=TODAY)
    done = create_incident(conn, "Done", severity="critical",
                           detected_at="2026-12-01")
    transition_incident(conn, done["id"], "false_positive")
    assert len(list_incidents(conn)) == 3
    assert len(list_incidents(conn, open_only=True)) == 2
    assert [i["title"] for i in overdue_incidents(conn, TODAY)] == \
        ["Old critical"]
    assert [i["title"] for i in list_incidents(conn, severity="low")] == ["Fresh"]


def test_incident_from_scan(conn):
    result = scan_text(conn, "card 4111 1111 1111 1111", channel="usb",
                       classification="restricted", today=TODAY)
    incident = incident_from_scan(conn, result, actor="demo.user")
    assert incident["severity"] == "critical"
    assert incident["channel"] == "usb"
    assert "4111 1111" not in incident["redacted_sample"]
    clean = scan_text(conn, "hello", today=TODAY)
    assert incident_from_scan(conn, clean) is None


def test_delete_incident(conn):
    incident = create_incident(conn, "Leak", detected_at=TODAY)
    assert delete_incident(conn, incident["id"]) is True
    assert get_incident(conn, incident["id"]) is None
    with pytest.raises(ValueError):
        delete_incident(conn, incident["id"])


# ---- tasks ----------------------------------------------------------------

def test_task_lifecycle_and_overdue(conn):
    task = create_task(conn, "Encrypt folder", priority="high",
                       due_date="2026-12-18")
    create_task(conn, "Later", due_date="2026-12-25")
    assert [t["title"] for t in overdue_tasks(conn, TODAY)] == ["Encrypt folder"]
    updated = update_task(conn, task["id"], status="done")
    assert updated["status"] == "done"
    assert overdue_tasks(conn, TODAY) == []
    assert len(list_tasks(conn, status="open")) == 1


@pytest.mark.parametrize("kw", [{"title": ""}, {"priority": "urgent"},
                                {"status": "doing"}, {"due_date": "soon"}])
def test_task_validation(conn, kw):
    kw.setdefault("title", "X")
    with pytest.raises(ValueError):
        create_task(conn, **kw)


def test_update_task_validation(conn):
    task = create_task(conn, "X")
    with pytest.raises(ValueError):
        update_task(conn, task["id"], status="doing")
    with pytest.raises(ValueError):
        update_task(conn, 9999, status="done")


# ---- exceptions -----------------------------------------------------------

def test_exception_stores_hash_only(conn):
    exc = create_exception(conn, "Support", "email", "support@example.com",
                           expires_at="2027-06-01")
    assert exc["redacted_value"] == "s***@example.com"
    assert "support@example.com" not in str(exc)
    listed = list_exceptions(conn, TODAY)
    assert listed[0]["active"] is True and listed[0]["expired"] is False


def test_exception_expired_and_disabled(conn):
    create_exception(conn, "Old", "email", "old@example.com",
                     expires_at="2026-01-01")
    create_exception(conn, "Off", "email", "off@example.com", enabled=False)
    by_label = {e["label"]: e for e in list_exceptions(conn, TODAY)}
    assert by_label["Old"]["expired"] is True
    assert by_label["Old"]["active"] is False
    assert by_label["Off"]["active"] is False


def test_exception_validation_and_duplicate(conn):
    with pytest.raises(ValueError):
        create_exception(conn, "", "email", "a@example.com")
    with pytest.raises(ValueError):
        create_exception(conn, "X", "fingerprint", "a")
    with pytest.raises(ValueError):
        create_exception(conn, "X", "email", "")
    create_exception(conn, "A", "email", "a@example.com")
    with pytest.raises(ValueError):
        create_exception(conn, "B", "email", "a@example.com")


def test_exception_update_delete(conn):
    exc = create_exception(conn, "A", "email", "a@example.com")
    updated = update_exception(conn, exc["id"], enabled=False,
                               expires_at="2027-01-01")
    assert updated["enabled"] == 0
    assert delete_exception(conn, exc["id"]) is True
    with pytest.raises(ValueError):
        delete_exception(conn, exc["id"])


# ---- coverage -------------------------------------------------------------

def healthy_asset(conn):
    asset = create_asset(conn, "CRM", classification="restricted",
                         owner="Sara", encryption_at_rest=True,
                         last_access_review="2026-12-10", retention_days=365)
    create_policy(conn, "Cards", "card", classification_min="internal",
                  action="block")
    for channel in ["email", "usb", "cloud_upload", "web_upload"]:
        update_channel_control(conn, channel, monitoring_enabled=True)
    scan_text(conn, "clean demo text", classification="restricted",
              asset_id=asset["id"], today="2026-12-18")
    return asset


def test_healthy_asset_scores_100(conn):
    asset = healthy_asset(conn)
    score = asset_score(conn, asset, TODAY)
    assert score["score"] == 100 and score["level"] == "healthy"
    assert score["failures"] == [] and score["total"] == 10


def test_unhealthy_asset_fails_checks(conn):
    asset = create_asset(conn, "Payroll", classification="restricted",
                         owner="", encryption_at_rest=False,
                         last_access_review="2026-01-01", retention_days=0)
    score = asset_score(conn, asset, TODAY)
    failed = {c["key"] for c in score["failures"]}
    assert {"owner_assigned", "encryption_at_rest", "access_review_fresh",
            "policy_coverage", "channel_monitoring", "retention_set",
            "recent_scan"} <= failed
    assert score["score"] < 50 and score["level"] == "critical"


def test_public_asset_relaxed_checks(conn):
    asset = create_asset(conn, "Catalogue", classification="public",
                         owner="Marketing", encryption_at_rest=False,
                         last_access_review="2026-12-01")
    checks = {c["key"]: c["passed"] for c in asset_checks(conn, asset, TODAY)}
    assert checks["encryption_at_rest"] is True
    assert checks["policy_coverage"] is True
    assert checks["recent_scan"] is True


@pytest.mark.parametrize("score,level", [(100, "healthy"), (90, "healthy"),
                                         (89, "fair"), (70, "fair"),
                                         (69, "at-risk"), (50, "at-risk"),
                                         (49, "critical"), (0, "critical")])
def test_score_level(score, level):
    assert score_level(score) == level


def test_overall_empty_and_weighted(conn):
    assert overall(conn, TODAY)["score"] == 0
    healthy_asset(conn)
    create_asset(conn, "Catalogue", classification="public", owner="M",
                 last_access_review="2026-12-01")
    ov = overall(conn, TODAY)
    assert 0 < ov["score"] <= 100 and len(ov["assets"]) == 2


def test_channel_and_policy_coverage(conn):
    update_channel_control(conn, "email", monitoring_enabled=True)
    cov = channel_coverage(conn)
    assert cov["monitored"] == 1 and cov["total"] == 6
    assert "usb" in cov["unmonitored"]
    create_policy(conn, "Cards", "card", classification_min="internal",
                  channels=["email"])
    pcov = policy_coverage(conn)
    assert pcov["enabled_policies"] == 1
    assert pcov["by_classification"]["restricted"] == 1
    assert pcov["by_classification"]["public"] == 0
    assert "usb" in pcov["uncovered_channels"]


def test_dashboard_demo(demo_conn):
    d = dashboard(demo_conn, TODAY)
    assert len(d["asset_scores"]) == 6
    assert d["channels"]["unmonitored"] == ["messaging", "print"] or \
        set(d["channels"]["unmonitored"]) == {"print", "messaging"}
    assert len(d["open_incidents"]) == 2
    assert len(d["open_critical"]) == 1
    assert len(d["overdue_incidents"]) >= 1
    assert len(d["overdue_tasks"]) == 1
    assert len(d["expired_exceptions"]) == 1
    assert d["total_scans"] == 4 and d["blocked_scans"] >= 2
    assert d["findings"]  # demo has gaps on purpose
    assert 0 < d["overall_score"] < 100


def test_demo_is_idempotent(conn):
    load_demo(conn, today=TODAY)
    load_demo(conn, today=TODAY)
    d = dashboard(conn, TODAY)
    assert len(d["asset_scores"]) == 6 and d["total_scans"] == 4
