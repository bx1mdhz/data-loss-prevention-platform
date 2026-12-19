"""DEMO data: a small company in Agadir with realistic DLP gaps.

All values are synthetic/demo only (test card number, example IBAN,
example.com addresses). Dates are relative to today so the demo always
shows a mix of healthy items and gaps: unmonitored print/messaging
channels, an overdue access review, an expired exception, an overdue
incident and task.
"""
from datetime import date, timedelta

from assets import create_asset
from db import clear_all, today_iso
from incidents import create_exception, create_incident, create_task
from policies import create_policy, update_channel_control
from scanner import scan_text

# Synthetic demo values only — never real data.
DEMO_CARD = "4111 1111 1111 1111"          # well-known test card number
DEMO_IBAN = "GB29 NWBK 6016 1331 9268 19"  # published example IBAN
DEMO_EMAIL = "demo.customer@example.com"
DEMO_API_KEY = "sk-demo1234567890abcdef"


def _d(today, offset):
    return (date.fromisoformat(today) + timedelta(days=offset)).isoformat()


def load_demo(conn, today=None):
    today = today or today_iso()
    clear_all(conn)
    conn.commit()

    crm = create_asset(
        conn, "Customer CRM database", "database", "restricted",
        owner="Sara (IT)", department="Sales", location="Agadir office server",
        record_count=12400, encryption_at_rest=True,
        last_access_review=_d(today, -20), retention_days=1825,
        notes="Names, phone numbers, order history.")
    payroll = create_asset(
        conn, "Payroll spreadsheet", "file_share", "restricted",
        owner="", department="HR", location="HR shared folder",
        record_count=86, encryption_at_rest=False,
        last_access_review=_d(today, -210), retention_days=2555,
        notes="DEMO gap: no owner, not encrypted, review overdue.")
    mailbox = create_asset(
        conn, "Support mailbox archive", "email_archive", "confidential",
        owner="Yassine (Support)", department="Support",
        location="Cloud mail", record_count=53200, encryption_at_rest=True,
        last_access_review=_d(today, -45), retention_days=1095)
    drive = create_asset(
        conn, "Cloud drive — contracts", "cloud_storage", "confidential",
        owner="Sara (IT)", department="Operations", location="Cloud drive",
        record_count=640, encryption_at_rest=True,
        last_access_review=_d(today, -100), retention_days=1825,
        notes="DEMO gap: access review older than 90 days.")
    wiki = create_asset(
        conn, "Internal wiki", "saas_app", "internal", owner="Sara (IT)",
        department="IT", location="SaaS", record_count=320,
        encryption_at_rest=True, last_access_review=_d(today, -30),
        retention_days=730)
    catalogue = create_asset(
        conn, "Product catalogue", "file_share", "public",
        owner="Marketing", department="Marketing", location="Website",
        record_count=210, encryption_at_rest=False,
        last_access_review=_d(today, -15), retention_days=365)

    card_policy = create_policy(
        conn, "Block card numbers leaving", "card",
        classification_min="internal", severity="critical", action="block",
        channels=["email", "usb", "cloud_upload", "web_upload", "messaging"],
        description="Payment-card-like numbers must never leave.")
    iban_policy = create_policy(
        conn, "Block IBANs leaving", "iban", classification_min="internal",
        severity="high", action="block",
        channels=["email", "cloud_upload", "usb"],
        description="Bank account IBANs only via finance system.")
    create_policy(
        conn, "Warn on salary keyword", "keyword", keyword="salary",
        classification_min="confidential", severity="high", action="warn",
        channels=["email", "cloud_upload", "print", "messaging"],
        description="Payroll content needs HR approval.")
    create_policy(
        conn, "Monitor customer emails in bulk", "email",
        classification_min="confidential", severity="medium",
        action="monitor", threshold=3, channels=["email", "cloud_upload"],
        description="3+ email addresses at once looks like a customer list.")
    create_policy(
        conn, "Block API keys", "api_key", classification_min="internal",
        severity="critical", action="block",
        channels=["email", "cloud_upload", "web_upload", "messaging", "usb"],
        description="Secrets must go through the vault, never chat/mail.")
    create_policy(
        conn, "Old fax keyword rule (disabled)", "keyword", keyword="fax",
        classification_min="internal", severity="low", action="monitor",
        enabled=False, channels=["print"],
        description="Disabled example policy.")

    for channel, monitored, block, warn, owner in [
            ("email", True, True, True, "Sara (IT)"),
            ("usb", True, True, True, "Sara (IT)"),
            ("cloud_upload", True, True, True, "Sara (IT)"),
            ("web_upload", True, False, True, "Sara (IT)"),
            ("print", False, False, False, ""),
            ("messaging", False, False, False, "")]:
        update_channel_control(conn, channel, monitoring_enabled=monitored,
                               block_restricted=block,
                               warn_confidential=warn, owner=owner,
                               notes="" if monitored else
                               "DEMO gap: not monitored yet.")

    create_exception(
        conn, "Support demo mailbox", "email", "support.demo@example.com",
        reason="Public support address, safe to share.",
        approved_by="Sara (IT)", expires_at=_d(today, 180))
    create_exception(
        conn, "Old contractor address (expired)", "email",
        "old.contractor@example.com", reason="Was approved for a project.",
        approved_by="Sara (IT)", expires_at=_d(today, -10))

    incident1 = create_incident(
        conn, "Card number in outgoing email (demo)", channel="email",
        severity="critical", status="investigating", policy_id=card_policy["id"],
        asset_id=crm["id"], actor="demo.user", destination="external mailbox",
        match_count=1, redacted_sample="**** **** **** 1111",
        detected_at=_d(today, -2), assignee="Sara (IT)")
    incident2 = create_incident(
        conn, "Payroll file copied to USB (demo)", channel="usb",
        severity="high", status="new", asset_id=payroll["id"],
        actor="demo.user", destination="USB stick", match_count=12,
        redacted_sample="s*** (salary keyword)", detected_at=_d(today, -9),
        assignee="")
    create_incident(
        conn, "IBAN sent to supplier (approved, demo)", channel="email",
        severity="high", status="resolved", policy_id=iban_policy["id"],
        asset_id=drive["id"], actor="finance.demo",
        destination="supplier", match_count=1,
        redacted_sample="GB29 **** **** 6819", detected_at=_d(today, -6),
        assignee="Sara (IT)", resolution="Verified legitimate supplier payment.")
    create_incident(
        conn, "Catalogue shared publicly (demo)", channel="cloud_upload",
        severity="low", status="false_positive", asset_id=catalogue["id"],
        actor="marketing.demo", destination="public link", match_count=0,
        detected_at=_d(today, -3), assignee="Sara (IT)",
        resolution="Public catalogue, sharing is intended.")

    create_task(conn, "Encrypt payroll folder and assign an owner",
                incident_id=incident2["id"], asset_id=payroll["id"],
                assignee="Sara (IT)", priority="high", status="in_progress",
                due_date=_d(today, -1), notes="DEMO: overdue on purpose.")
    create_task(conn, "Interview demo.user about the email",
                incident_id=incident1["id"], asset_id=crm["id"],
                assignee="Sara (IT)", priority="critical", status="open",
                due_date=_d(today, 1))
    create_task(conn, "Turn on print + messaging monitoring",
                assignee="Sara (IT)", priority="medium", status="open",
                due_date=_d(today, 14))
    create_task(conn, "Renew or delete the expired exception",
                assignee="Sara (IT)", priority="medium", status="open",
                due_date=_d(today, 3))
    create_task(conn, "Review cloud drive access list", asset_id=drive["id"],
                assignee="Yassine (Support)", priority="medium",
                status="done", due_date=_d(today, -5))

    # Seed scan history with synthetic text only; findings store redacted.
    scan_text(conn, f"Demo note: customer {DEMO_EMAIL} paid with {DEMO_CARD}.",
              channel="email", classification="restricted", asset_id=crm["id"],
              source_label="DEMO pasted email", today=_d(today, -1))
    scan_text(conn, f"Supplier bank details: {DEMO_IBAN}. Salary sheet attached.",
              channel="cloud_upload", classification="confidential",
              asset_id=drive["id"], source_label="DEMO cloud upload",
              today=_d(today, -4))
    scan_text(conn, "Public catalogue: new prices for everyone, no secrets here.",
              channel="web_upload", classification="public",
              asset_id=catalogue["id"], source_label="DEMO catalogue text",
              today=_d(today, -2))
    scan_text(conn, f"Config example key {DEMO_API_KEY} do not share.",
              channel="messaging", classification="internal",
              asset_id=wiki["id"], source_label="DEMO chat paste",
              today=_d(today, -1))
    conn.commit()
    return {"assets": 6, "policies": 6, "incidents": 4, "tasks": 5,
            "exceptions": 2, "scans": 4}
