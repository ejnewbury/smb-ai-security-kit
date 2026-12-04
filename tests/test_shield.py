from zdp import shield
from zdp.outcomes import NO_MATCH, NOT_READ

LIST = [{"control": "geo-limit", "action": "restrict to the office range", "applies_to": "edge_device", "pre_approved": True},
        {"control": "restart", "action": "restart the process", "applies_to": "server", "pre_approved": False}]
HIT = {"cve": "CVE-1", "asset": "fw-01", "asset_class": "edge_device"}


def test_nothing_is_invented_when_the_list_has_no_control_for_the_class():
    code, line, picked = shield.pick(HIT, [r for r in LIST if r["applies_to"] != "edge_device"])
    assert code == NO_MATCH and "nothing is invented" in line and "exposure stays open" in line


def test_a_control_that_is_not_pre_approved_is_named_as_unusable():
    code, rows, line = shield.read_allowlist(LIST)
    assert code == 0 and "restart" in line and "not pre-approved" in line


def test_a_control_cannot_be_picked_for_a_name_that_was_not_matched():
    code, line, picked = shield.pick(None, LIST)
    assert code == NOT_READ and "not matched" in line


def test_control_a_matching_class_returns_the_pre_approved_control():
    code, line, picked = shield.pick(HIT, LIST)
    assert code == 0 and len(picked) == 1 and picked[0]["control"] == "geo-limit"
