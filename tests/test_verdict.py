from zdp import verdict
from zdp.outcomes import NO_MATCH, NOT_READ

GOOD = {"cve": "CVE-1", "asset": "fw-01", "source_detection": "rule-1", "verdict": "confirm",
        "severity": "high", "evidence": ["the inventory row matches the affected range"],
        "allowed_actions": ["geo-limit"]}
APPROVED = ["geo-limit", "force MFA re-authentication"]


def test_a_missing_field_is_not_filled_with_a_default():
    bad = dict(GOOD)
    del bad["severity"]
    code, answer, line = verdict.check(bad, APPROVED)
    assert code == NOT_READ and "missing severity" in line and "nothing is assumed" in line


def test_a_field_outside_the_declared_shape_is_named_not_accepted():
    extra = dict(GOOD, note="the model added this")
    code, _, line = verdict.check(extra, APPROVED, list(verdict.SHAPE))
    assert code == NOT_READ and "outside the shape: note" in line


def test_an_action_the_operator_did_not_approve_is_refused():
    code, answer, line = verdict.check(dict(GOOD, allowed_actions=["geo-limit", "block the port"]), APPROVED)
    assert code == NO_MATCH and "not on the approved list" in line and "block the port" in line
    assert "actions: geo-limit" in line            # the approved half is still reported


def test_a_verdict_that_does_not_name_the_detection_it_answers_cannot_be_compared():
    code, _, line = verdict.check(dict(GOOD, source_detection=""), APPROVED)
    assert code == NOT_READ and "missing source_detection" in line


def test_control_a_full_verdict_is_read_as_a_fact():
    code, answer, line = verdict.check(GOOD, APPROVED)
    assert code == 0 and answer == GOOD and "evidence:" in line and "refused" not in line
