import pytest

from assets import (classification_summary, create_asset, delete_asset,
                    get_asset, get_asset_by_name, list_assets,
                    sensitive_assets, update_asset)
from db import CHANNELS, counts, list_audit
from policies import (create_policy, delete_policy, get_channel_control,
                      get_policy, list_channel_controls, list_policies,
                      policies_for, unmonitored_channels,
                      update_channel_control, update_policy)


def make_asset(conn, **kw):
    defaults = dict(name="CRM", classification="restricted", owner="Sara",
                    encryption_at_rest=True, last_access_review="2026-12-01")
    defaults.update(kw)
    return create_asset(conn, **defaults)


# ---- assets ---------------------------------------------------------------

def test_create_and_get_asset(conn):
    asset = make_asset(conn)
    assert asset["id"] and asset["classification"] == "restricted"
    assert get_asset(conn, asset["id"])["name"] == "CRM"
    assert get_asset_by_name(conn, "CRM")["id"] == asset["id"]


def test_asset_defaults(conn):
    asset = create_asset(conn, "Wiki")
    assert asset["asset_type"] == "database"
    assert asset["classification"] == "internal"
    assert asset["retention_days"] == 365 and asset["status"] == "active"


@pytest.mark.parametrize("kw", [
    {"name": ""}, {"name": "  "},
    {"asset_type": "spaceship"}, {"classification": "top-secret"},
    {"status": "deleted"}, {"record_count": -1}, {"retention_days": -5},
    {"last_access_review": "19/12/2026"},
])
def test_asset_validation(conn, kw):
    kw.setdefault("name", "X")
    with pytest.raises(ValueError):
        create_asset(conn, **kw)


def test_asset_name_unique(conn):
    make_asset(conn)
    with pytest.raises(ValueError):
        make_asset(conn)


def test_list_assets_filters(conn):
    make_asset(conn)
    create_asset(conn, "Catalogue", classification="public", owner="Marketing")
    create_asset(conn, "Old archive", classification="internal",
                 status="archived")
    assert len(list_assets(conn)) == 3
    assert [a["name"] for a in list_assets(conn, classification="public")] == \
        ["Catalogue"]
    assert [a["name"] for a in list_assets(conn, status="archived")] == \
        ["Old archive"]
    assert [a["name"] for a in list_assets(conn, search="Sara")] == ["CRM"]
    # restricted sorts before public
    names = [a["name"] for a in list_assets(conn)]
    assert names.index("CRM") < names.index("Catalogue")


def test_update_asset(conn):
    asset = make_asset(conn)
    updated = update_asset(conn, asset["id"], owner="Yassine",
                           classification="confidential")
    assert updated["owner"] == "Yassine"
    assert updated["classification"] == "confidential"


def test_update_asset_invalid(conn):
    asset = make_asset(conn)
    with pytest.raises(ValueError):
        update_asset(conn, asset["id"], classification="nope")
    with pytest.raises(ValueError):
        update_asset(conn, 9999, owner="x")


def test_delete_asset(conn):
    asset = make_asset(conn)
    assert delete_asset(conn, asset["id"]) is True
    assert get_asset(conn, asset["id"]) is None
    with pytest.raises(ValueError):
        delete_asset(conn, asset["id"])


def test_classification_summary(conn):
    make_asset(conn, record_count=100)
    create_asset(conn, "Drive", classification="confidential",
                 record_count=50)
    create_asset(conn, "Old", classification="restricted",
                 status="archived", record_count=999)
    summary = classification_summary(conn)
    assert summary["restricted"] == {"assets": 1, "records": 100}
    assert summary["confidential"]["records"] == 50
    assert summary["public"] == {"assets": 0, "records": 0}


def test_sensitive_assets(conn):
    make_asset(conn)
    create_asset(conn, "Wiki", classification="internal")
    assert [a["name"] for a in sensitive_assets(conn)] == ["CRM"]


# ---- policies -------------------------------------------------------------

def test_create_policy_with_channels(conn):
    policy = create_policy(conn, "Block cards", "card", action="block",
                           severity="critical", channels=["email", "usb"])
    assert policy["channels"] == ["email", "usb"]
    assert get_policy(conn, policy["id"])["action"] == "block"


@pytest.mark.parametrize("kw", [
    {"name": ""}, {"pattern_type": "fingerprint"},
    {"pattern_type": "keyword", "keyword": ""},
    {"classification_min": "secret"}, {"severity": "urgent"},
    {"action": "explode"}, {"threshold": 0}, {"channels": ["telepathy"]},
])
def test_policy_validation(conn, kw):
    kw.setdefault("name", "P")
    kw.setdefault("pattern_type", "card")
    with pytest.raises(ValueError):
        create_policy(conn, **kw)


def test_policy_name_unique(conn):
    create_policy(conn, "P", "card")
    with pytest.raises(ValueError):
        create_policy(conn, "P", "iban")


def test_list_policies_filters(conn):
    create_policy(conn, "Cards", "card", channels=["email"])
    create_policy(conn, "Salary", "keyword", keyword="salary",
                  channels=["usb"], enabled=False)
    assert len(list_policies(conn)) == 2
    assert [p["name"] for p in list_policies(conn, enabled_only=True)] == ["Cards"]
    assert [p["name"] for p in list_policies(conn, pattern_type="keyword")] == \
        ["Salary"]
    assert [p["name"] for p in list_policies(conn, channel="usb")] == ["Salary"]


def test_update_policy_and_channels(conn):
    policy = create_policy(conn, "Cards", "card", channels=["email"])
    updated = update_policy(conn, policy["id"], action="quarantine",
                            channels=["usb", "print"])
    assert updated["action"] == "quarantine"
    assert updated["channels"] == ["print", "usb"]


def test_update_policy_keyword_required(conn):
    policy = create_policy(conn, "Cards", "card")
    with pytest.raises(ValueError):
        update_policy(conn, policy["id"], pattern_type="keyword", keyword="")


def test_delete_policy(conn):
    policy = create_policy(conn, "Cards", "card")
    assert delete_policy(conn, policy["id"]) is True
    assert get_policy(conn, policy["id"]) is None
    with pytest.raises(ValueError):
        delete_policy(conn, 9999)


def test_policies_for_channel_and_classification(conn):
    create_policy(conn, "Cards", "card", classification_min="internal",
                  channels=["email"])
    create_policy(conn, "Salary", "keyword", keyword="salary",
                  classification_min="confidential", channels=["email", "usb"])
    create_policy(conn, "Off", "iban", classification_min="public",
                  enabled=False)
    names = lambda **kw: sorted(p["name"] for p in policies_for(conn, **kw))  # noqa: E731
    assert names(channel="email", classification="restricted") == \
        ["Cards", "Salary"]
    assert names(channel="usb", classification="restricted") == ["Salary"]
    assert names(channel="email", classification="internal") == ["Cards"]
    assert names(channel="email", classification="public") == []


def test_policy_no_channels_applies_everywhere(conn):
    create_policy(conn, "Everywhere", "card", classification_min="public")
    for channel in CHANNELS:
        assert len(policies_for(conn, channel=channel,
                                classification="public")) == 1


# ---- channel controls -----------------------------------------------------

def test_channel_controls_seeded(conn):
    controls = list_channel_controls(conn)
    assert [c["channel"] for c in controls] == CHANNELS
    assert all(c["monitoring_enabled"] == 0 for c in controls)
    assert unmonitored_channels(conn) == CHANNELS


def test_update_channel_control(conn):
    updated = update_channel_control(conn, "usb", monitoring_enabled=True,
                                     block_restricted=True, owner="Sara")
    assert updated["monitoring_enabled"] == 1
    assert updated["block_restricted"] == 1 and updated["owner"] == "Sara"
    assert "usb" not in unmonitored_channels(conn)
    assert get_channel_control(conn, "usb")["owner"] == "Sara"


def test_channel_control_unknown(conn):
    with pytest.raises(ValueError):
        get_channel_control(conn, "carrier-pigeon")
    with pytest.raises(ValueError):
        update_channel_control(conn, "carrier-pigeon", monitoring_enabled=True)


def test_audit_and_counts(conn):
    make_asset(conn)
    create_policy(conn, "Cards", "card")
    actions = [(a["action"], a["entity"]) for a in list_audit(conn)]
    assert ("create", "asset") in actions
    assert ("create", "policy") in actions
    c = counts(conn)
    assert c["assets"] == 1 and c["policies"] == 1
    assert c["channel_controls"] == len(CHANNELS)
