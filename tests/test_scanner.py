import pytest

from incidents import create_exception
from policies import create_policy
from scanner import (find_raw, get_session, iban_valid, list_sessions,
                     luhn_valid, redact, risk_level, risk_score, scan_text,
                     value_hash)

CARD = "4111 1111 1111 1111"            # synthetic test card
IBAN = "GB29 NWBK 6016 1331 9268 19"    # published example IBAN
EMAIL = "demo.customer@example.com"
API_KEY = "sk-demo1234567890abcdef"


# ---- detectors ------------------------------------------------------------

def test_find_email():
    assert find_raw(f"mail {EMAIL} now", "email") == [EMAIL]
    assert find_raw("no mail here", "email") == []


def test_find_card_luhn():
    assert find_raw(f"card {CARD}", "card") == [CARD]
    assert find_raw("card 4111 1111 1111 1112", "card") == []  # bad Luhn
    assert find_raw("order 1234 5678", "card") == []


def test_luhn():
    assert luhn_valid("4111111111111111")
    assert not luhn_valid("4111111111111112")


def test_find_iban_checksum():
    assert len(find_raw(f"iban {IBAN}", "iban")) == 1
    assert find_raw("iban GB29 NWBK 6016 1331 9268 18", "iban") == []
    assert iban_valid(IBAN)
    assert not iban_valid("GB00 XXXX 1234")


def test_find_phone_and_api_key():
    assert find_raw("call +212 612 345 678", "phone")
    assert find_raw(f"key {API_KEY}", "api_key") == [API_KEY]
    assert find_raw("nothing", "phone") == []


def test_find_keyword_case_insensitive():
    assert len(find_raw("Salary and SALARY", "keyword", "salary")) == 2
    assert find_raw("salaries", "keyword", "salary") == []
    assert find_raw("salary", "keyword", "") == []


def test_find_raw_unknown_pattern():
    with pytest.raises(ValueError):
        find_raw("x", "fingerprint")


# ---- redaction ------------------------------------------------------------

@pytest.mark.parametrize("pattern,value,expected", [
    ("email", EMAIL, "d***@example.com"),
    ("card", CARD, "**** **** **** 1111"),
    ("iban", IBAN, "GB29 **** **** 6819"),
    ("keyword", "salary", "s***"),
    ("api_key", API_KEY, "sk-***ef"),
])
def test_redact(pattern, value, expected):
    assert redact(pattern, value) == expected


def test_redact_phone_hides_middle():
    redacted = redact("phone", "+212 612 345 678")
    assert "612" not in redacted and redacted.endswith("78")


def test_value_hash_stable_and_normalised():
    assert value_hash("card", CARD) == value_hash("card", "4111-1111-1111-1111")
    assert value_hash("card", CARD) != value_hash("iban", CARD)
    assert CARD not in value_hash("card", CARD)


# ---- scanning -------------------------------------------------------------

def test_scan_builtin_when_no_policies(conn):
    result = scan_text(conn, f"{EMAIL} paid {CARD}", channel="email",
                       classification="restricted")
    patterns = {f["pattern_type"] for f in result["findings"]}
    assert patterns == {"email", "card"}
    assert result["verdict"] == "block"
    assert result["total_matches"] == 2
    assert result["risk_score"] > 0


def test_scan_clean_text_allows(conn):
    result = scan_text(conn, "public catalogue, new prices",
                       classification="public")
    assert result["findings"] == [] and result["verdict"] == "allow"
    assert result["risk_score"] == 0 and result["total_matches"] == 0


def test_scan_never_returns_full_values(conn):
    result = scan_text(conn, f"{EMAIL} {CARD} {IBAN} {API_KEY}",
                       classification="restricted")
    blob = str(result["findings"])
    for secret in (EMAIL, "4111 1111", "6016", API_KEY):
        assert secret not in blob


def test_scan_stores_redacted_only(conn):
    result = scan_text(conn, f"card {CARD}", classification="restricted",
                       source_label="demo")
    session = get_session(conn, result["session_id"])
    assert session["findings"][0]["redacted_value"] == "**** **** **** 1111"
    rows = conn.execute("SELECT * FROM scan_findings").fetchall()
    assert "4111 1111" not in str([dict(r) for r in rows])
    assert list_sessions(conn)[0]["id"] == result["session_id"]


def test_scan_no_store(conn):
    result = scan_text(conn, f"card {CARD}", classification="restricted",
                       store=False)
    assert result["session_id"] is None
    assert list_sessions(conn) == []


def test_scan_uses_policies_and_threshold(conn):
    create_policy(conn, "Bulk emails", "email", action="warn",
                  classification_min="confidential", threshold=3,
                  channels=["email"])
    two = scan_text(conn, "a@example.com b@example.com", channel="email",
                    classification="confidential")
    assert two["findings"] == [] and two["verdict"] == "allow"
    three = scan_text(conn, "a@example.com b@example.com c@example.com",
                      channel="email", classification="confidential")
    assert three["total_matches"] == 3 and three["verdict"] == "warn"


def test_scan_policy_channel_and_classification_gates(conn):
    create_policy(conn, "Salary", "keyword", keyword="salary",
                  action="block", classification_min="confidential",
                  channels=["usb"])
    assert scan_text(conn, "salary", channel="email",
                     classification="restricted")["findings"] == []
    assert scan_text(conn, "salary", channel="usb",
                     classification="internal")["findings"] == []
    hit = scan_text(conn, "salary", channel="usb",
                    classification="restricted")
    assert hit["verdict"] == "block" and hit["total_matches"] == 1


def test_scan_disabled_policy_ignored_but_builtin_runs(conn):
    create_policy(conn, "Off", "card", action="allow",
                  classification_min="public", enabled=False)
    result = scan_text(conn, f"card {CARD}", classification="restricted")
    assert result["verdict"] == "block"  # built-in card detector


def test_scan_extra_keywords(conn):
    result = scan_text(conn, "the merger is secret", extra_keywords=["merger"])
    assert result["total_matches"] == 1 and result["verdict"] == "warn"


def test_scan_counts_duplicates(conn):
    result = scan_text(conn, f"{CARD} and again {CARD}",
                       classification="restricted")
    assert result["total_matches"] == 2
    assert result["findings"][0]["match_count"] == 2


def test_scan_exception_suppresses(conn):
    create_exception(conn, "Support", "email", "support@example.com",
                     expires_at="2027-01-01")
    result = scan_text(conn, "write to support@example.com",
                       classification="restricted", today="2026-12-19")
    assert result["findings"] == []
    assert result["suppressed_matches"] == 1


def test_scan_expired_exception_does_not_suppress(conn):
    create_exception(conn, "Old", "email", "old@example.com",
                     expires_at="2026-01-01")
    result = scan_text(conn, "old@example.com", classification="restricted",
                       today="2026-12-19")
    assert result["total_matches"] == 1
    assert result["suppressed_matches"] == 0


def test_scan_validation(conn):
    with pytest.raises(ValueError):
        scan_text(conn, "x", channel="telepathy")
    with pytest.raises(ValueError):
        scan_text(conn, "x", classification="top-secret")


# ---- risk -----------------------------------------------------------------

def test_risk_score_channel_and_classification():
    findings = [{"severity": "high", "match_count": 1}]
    assert risk_score([], "usb", "restricted") == 0
    assert risk_score(findings, "usb", "restricted") > \
        risk_score(findings, "email", "public")


def test_risk_score_capped():
    findings = [{"severity": "critical", "match_count": 99}] * 10
    assert risk_score(findings, "usb", "restricted") == 100


@pytest.mark.parametrize("score,level", [
    (0, "none"), (1, "low"), (24, "low"), (25, "medium"), (49, "medium"),
    (50, "high"), (74, "high"), (75, "critical"), (100, "critical"),
])
def test_risk_level(score, level):
    assert risk_level(score) == level
