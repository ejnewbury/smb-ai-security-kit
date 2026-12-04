from zdp import judge
from zdp.outcomes import NO_MATCH, NOT_READ

HIT = {"cve": "CVE-1", "asset": "fw-01", "product": "x", "version": "7.4.1", "kev": True}
ALLOW = [{"control": "geo-limit"}]
PAYLOAD = {"cve": "CVE-1", "asset": "fw-01", "allowed_controls": ["geo-limit"]}
FULL = {"affects": "yes", "severity": "critical", "control_fit": "geo-limit",
        "detection_draft": "flag admin logins from outside the office range",
        "retro_hunt_query": "admin login from unknown subnet, last 30 days",
        "finding_text": "the affected device is covered until the patch lands"}


def test_no_model_client_means_no_judgement_is_claimed():
    code, line, _ = judge.judge(None, PAYLOAD, HIT, ALLOW)
    assert code == NOT_READ and "no judgement is claimed" in line
    assert "FLOOR" in line                                   # the deterministic part still answered


def test_the_model_can_raise_the_floor_but_never_lower_it():
    code, line, _ = judge.judge(lambda p: dict(FULL, severity="low"), PAYLOAD, HIT, ALLOW)
    assert code == NO_MATCH and "DISAGREEMENT" in line and "the floor stands" in line


def test_a_control_the_model_names_must_be_on_the_allow_list():
    code, line, _ = judge.judge(lambda p: dict(FULL, control_fit="block the port"), PAYLOAD, HIT, ALLOW)
    assert code == NO_MATCH and "not on the allow-list" in line


def test_a_field_left_out_is_not_filled_with_a_default():
    code, line, _ = judge.judge(lambda p: {"affects": "yes"}, PAYLOAD, HIT, ALLOW)
    assert code == NOT_READ and "nothing is assumed in its place" in line


def test_a_model_saying_it_does_not_affect_them_does_not_remove_the_match():
    code, line, _ = judge.judge(lambda p: dict(FULL, affects="no"), PAYLOAD, HIT, ALLOW)
    assert code == 0 and "does not remove the deterministic match" in line


def test_control_a_full_answer_is_recorded_as_the_model_s_contribution():
    code, line, answer = judge.judge(lambda p: FULL, PAYLOAD, HIT, ALLOW)
    assert code == 0 and answer == FULL
    assert "model-authored" in line and "FLOOR" in line
