from zdp import inventory
from zdp.outcomes import NO_MATCH, NOT_READ


def test_a_row_with_no_version_cannot_be_matched_and_says_so():
    rows = [{"product": "open-remote-mfa", "asset": "vpn-01", "asset_class": "edge_device"}]
    code, usable, line = inventory.read(rows)
    assert code == NOT_READ and "version" in line
    assert "cannot be matched" in line          # it names why, instead of quietly dropping the row
    assert usable in (None, [])                # nothing usable, so nothing is claimed


def test_a_usable_row_and_a_skipped_row_are_kept_apart():
    rows = [{"product": "Fortinet FortiOS", "version": "7.4.1", "asset": "fw-01", "asset_class": "edge_device"},
            {"product": "open-remote-mfa", "asset": "vpn-01"}]
    code, usable, line = inventory.read(rows)
    assert code == 0 and len(usable) == 1
    assert "skipped" in line and "open-remote-mfa" in line
    assert usable[0]["asset"] == "fw-01"


def test_a_missing_class_is_not_a_default_class():
    rows = [{"product": "x", "version": "1", "asset": "a"}]
    code, usable, line = inventory.read(rows)
    assert code == 0 and usable[0].get("asset_class") is None


def test_control_a_complete_row_is_read_as_data():
    rows = [{"product": "x", "version": "1", "asset": "a", "asset_class": "edge_device"}]
    code, usable, line = inventory.read(rows)
    assert code == 0 and len(usable) == 1 and "skipped" not in line
