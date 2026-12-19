import pytest

import cli
import reports
from demo_data import DEMO_API_KEY, DEMO_CARD, DEMO_EMAIL, DEMO_IBAN

TODAY = "2026-12-19"


# ---- reports --------------------------------------------------------------

def test_markdown_report_demo(demo_conn):
    text = reports.markdown_report(demo_conn, TODAY)
    assert "# Data Loss Prevention Report" in text
    assert "Overall coverage:" in text
    assert "Customer CRM database" in text
    assert "unmonitored: messaging, print" in text or \
        "unmonitored: print, messaging" in text
    assert "KADIM Mohamed" in text


def test_reports_never_leak_demo_secrets(demo_conn):
    for fmt in reports.FORMATS:
        body = reports.render(demo_conn, fmt, today=TODAY)
        for secret in (DEMO_CARD, "4111 1111", DEMO_IBAN, "6016 1331",
                       DEMO_EMAIL, DEMO_API_KEY):
            assert secret not in body, (fmt, secret)


@pytest.mark.parametrize("fmt,needle", [
    ("assets-csv", "Customer CRM database"),
    ("policies-csv", "Block card numbers leaving"),
    ("incidents-csv", "Card number in outgoing email"),
    ("scans-csv", "DEMO pasted email"),
    ("exceptions-csv", "Support demo mailbox"),
    ("tasks-csv", "Encrypt payroll folder"),
    ("channels-csv", "cloud_upload"),
    ("coverage-csv", "Payroll spreadsheet"),
])
def test_csv_exports(demo_conn, fmt, needle):
    body = reports.render(demo_conn, fmt, today=TODAY)
    assert needle in body
    assert "," in body.splitlines()[0]  # header row


def test_report_bad_format(demo_conn):
    with pytest.raises(ValueError):
        reports.render(demo_conn, "pdf")
    assert reports.content_type("markdown") == "text/markdown"
    assert reports.content_type("assets-csv") == "text/csv"


def test_empty_report(conn):
    text = reports.markdown_report(conn, TODAY)
    assert "No open incidents" in text


# ---- web ------------------------------------------------------------------

def test_dashboard_empty_and_demo(client, demo_client):
    assert b"DLP dashboard" in client.get("/").data
    page = demo_client.get("/")
    assert page.status_code == 200
    assert b"Customer CRM database" in page.data
    assert b"Overall coverage" in page.data
    assert b"KADIM Mohamed" in page.data


@pytest.mark.parametrize("path", ["/assets", "/policies", "/channels",
                                  "/scan", "/incidents", "/exceptions",
                                  "/tasks", "/reports", "/history"])
def test_pages_load_demo(demo_client, path):
    assert demo_client.get(path).status_code == 200


def test_asset_create_detail_delete_web(client):
    resp = client.post("/assets", data={
        "name": "CRM", "asset_type": "database",
        "classification": "restricted", "owner": "Sara",
        "record_count": "10", "retention_days": "365",
        "encryption_at_rest": "on"})
    assert resp.status_code == 302
    detail = client.get(resp.headers["Location"])
    assert b"CRM" in detail.data and b"Coverage score" in detail.data
    asset_id = resp.headers["Location"].rstrip("/").split("/")[-1]
    assert client.post(f"/assets/{asset_id}/delete").status_code == 302
    assert client.get(f"/assets/{asset_id}").status_code == 404


def test_asset_create_invalid_web(client):
    resp = client.post("/assets", data={"name": "",
                                        "classification": "restricted"})
    assert resp.status_code == 400


def test_policy_create_toggle_delete_web(client):
    resp = client.post("/policies", data={
        "name": "Salary rule", "pattern_type": "keyword", "keyword": "salary",
        "classification_min": "confidential", "severity": "high",
        "action": "warn", "threshold": "1", "enabled": "on",
        "channels": ["email", "usb"]})
    assert resp.status_code == 302
    detail = client.get(resp.headers["Location"])
    assert b"Salary rule" in detail.data and b"salary" in detail.data
    policy_id = resp.headers["Location"].rstrip("/").split("/")[-1]
    client.post(f"/policies/{policy_id}/toggle")
    assert b"disabled" in client.get(f"/policies/{policy_id}").data
    assert client.post(f"/policies/{policy_id}/delete").status_code == 302


def test_policy_create_invalid_web(client):
    resp = client.post("/policies", data={
        "name": "Bad", "pattern_type": "keyword", "keyword": ""})
    assert resp.status_code == 400


def test_channel_update_web(demo_client):
    resp = demo_client.post("/channels/print", data={
        "monitoring_enabled": "on", "owner": "Sara"})
    assert resp.status_code == 302
    assert b"print" in demo_client.get("/channels").data


def test_scan_web_redacted(demo_client):
    resp = demo_client.post("/scan", data={
        "text": f"demo {DEMO_EMAIL} card {DEMO_CARD}", "channel": "email",
        "classification": "restricted", "source_label": "web demo"})
    assert resp.status_code == 200
    assert b"**** **** **** 1111" in resp.data
    assert DEMO_CARD.encode() not in resp.data
    assert DEMO_EMAIL.encode() not in resp.data
    assert b"block" in resp.data


def test_scan_web_clean_and_incident(demo_client):
    resp = demo_client.post("/scan", data={
        "text": "public prices", "channel": "email",
        "classification": "public"})
    assert b"No sensitive pattern" in resp.data
    resp = demo_client.post("/scan", data={
        "text": f"card {DEMO_CARD}", "channel": "usb",
        "classification": "restricted", "open_incident": "on"})
    assert resp.status_code == 200
    assert b"DLP block on usb" in demo_client.get("/incidents").data


def test_incident_detail_and_transition_web(demo_client):
    page = demo_client.get("/incidents/1")
    assert page.status_code == 200
    resp = demo_client.post("/incidents/1/transition",
                            data={"status": "contained",
                                  "assignee": "Sara"})
    assert resp.status_code == 302
    assert b"contained" in demo_client.get("/incidents/1").data
    bad = demo_client.post("/incidents/1/transition",
                           data={"status": "closed"})
    assert bad.status_code == 400


def test_exception_and_task_web(demo_client):
    resp = demo_client.post("/exceptions", data={
        "label": "Demo", "pattern_type": "email",
        "value": "demo2@example.com", "expires_at": "2027-01-01"})
    assert resp.status_code == 302
    page = demo_client.get("/exceptions")
    assert b"d***@example.com" in page.data
    assert b"demo2@example.com" not in page.data
    resp = demo_client.post("/tasks", data={"title": "New task",
                                            "priority": "high"})
    assert resp.status_code == 302
    assert b"New task" in demo_client.get("/tasks").data


def test_reports_download_web(demo_client):
    md = demo_client.get("/reports/markdown")
    assert md.status_code == 200 and b"Data Loss Prevention" in md.data
    csv_resp = demo_client.get("/reports/assets-csv")
    assert csv_resp.status_code == 200
    assert b"Customer CRM" in csv_resp.data
    assert demo_client.get("/reports/pdf").status_code == 404


def test_not_found_web(client):
    assert client.get("/assets/9999").status_code == 404
    assert client.get("/nope").status_code == 404


def test_signature_and_style_served(client):
    assert client.get("/static/signature.svg").status_code == 200
    assert client.get("/static/style.css").status_code == 200


# ---- CLI ------------------------------------------------------------------

def run_cli(db_path, *args):
    return cli.main(["--db", db_path, "--today", TODAY, *args])


def test_cli_demo_summary_check(db_path, capsys):
    assert run_cli(db_path, "init-demo") == 0
    assert "DEMO data loaded" in capsys.readouterr().out
    assert run_cli(db_path, "summary") == 0
    out = capsys.readouterr().out
    assert "Overall coverage:" in out and "Unmonitored channels:" in out
    assert run_cli(db_path, "check") == 0
    assert "Payroll spreadsheet" in capsys.readouterr().out


def test_cli_check_strict_fails_on_demo_gaps(db_path, capsys):
    run_cli(db_path, "init-demo")
    capsys.readouterr()
    assert run_cli(db_path, "check", "--strict") == 1


def test_cli_lists_and_overdue(db_path, capsys):
    run_cli(db_path, "init-demo")
    capsys.readouterr()
    for command, needle in [("list-assets", "Customer CRM"),
                            ("list-policies", "Block card"),
                            ("list-incidents", "Card number"),
                            ("overdue", "TASK")]:
        assert run_cli(db_path, command) == 0
        assert needle in capsys.readouterr().out


def test_cli_scan_redacted_and_incident(db_path, capsys):
    run_cli(db_path, "init-demo")
    capsys.readouterr()
    code = run_cli(db_path, "scan", "--text", f"demo card {DEMO_CARD}",
                   "--channel", "usb", "--classification", "restricted",
                   "--open-incident")
    out = capsys.readouterr().out
    assert code == 0 and "Verdict: block" in out
    assert "**** **** **** 1111" in out and DEMO_CARD not in out
    assert "Opened incident" in out


def test_cli_scan_clean(db_path, capsys):
    assert run_cli(db_path, "scan", "--text", "public catalogue") == 0
    assert "Verdict: allow" in capsys.readouterr().out


def test_cli_report_formats(db_path, capsys):
    run_cli(db_path, "init-demo")
    capsys.readouterr()
    assert run_cli(db_path, "report") == 0
    assert "# Data Loss Prevention Report" in capsys.readouterr().out
    assert run_cli(db_path, "report", "--format", "incidents-csv") == 0
    assert "Card number" in capsys.readouterr().out


def test_cli_scan_bad_channel(db_path, capsys):
    assert run_cli(db_path, "scan", "--text", "x",
                   "--channel", "pigeon") == 2
    assert "error:" in capsys.readouterr().err
