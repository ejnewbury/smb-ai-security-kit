from zdp import scoring
from zdp.outcomes import NO_MATCH, NOT_READ

DETECTION = {"rule_id": "rule-1", "kind": "sigma", "rule_hit": True}
HIT = {"asset": "fw-01", "matched_by": "<= 7.4.2"}


def test_the_scorer_can_raise_a_verdict_but_never_lower_it():
    code, line, kept = scoring.score(DETECTION, {"verdict": "confirm", "severity": "low"}, HIT)
    assert code == NO_MATCH and "DISAGREEMENT" in line and "cannot make a verdict lower" in line
    assert kept == "medium"


def test_a_verdict_above_the_floor_is_kept_as_a_judgement_not_merged():
    code, line, kept = scoring.score(DETECTION, {"verdict": "confirm", "severity": "high"}, HIT)
    assert code == 0 and kept == "high" and "not merged into one number" in line


def test_saying_no_action_on_a_rule_hit_is_a_suppression_and_is_refused():
    code, line, _ = scoring.score(DETECTION, {"verdict": "no action needed", "severity": "medium"}, HIT)
    assert code == NO_MATCH and "suppression" in line and "still goes to a human" in line


def test_a_rule_that_did_not_fire_has_no_floor_to_enforce():
    code, line, _ = scoring.score({"rule_id": "rule-2", "kind": "sigma", "rule_hit": False},
                                  {"verdict": "confirm", "severity": "low"}, HIT)
    assert code == NO_MATCH and "nothing for a verdict to be stricter about" in line


def test_a_detection_of_an_unknown_kind_cannot_be_scored():
    code, line, _ = scoring.score({"rule_id": "rule-3", "kind": "guess", "rule_hit": True},
                                  {"verdict": "confirm", "severity": "low"}, HIT)
    assert code == NOT_READ and "no floor" in line


def test_control_a_matching_verdict_on_a_fired_rule_is_clean():
    code, line, kept = scoring.score(DETECTION, {"verdict": "confirm", "severity": "medium"}, HIT)
    assert code == 0 and kept == "medium" and "FLOOR" in line


def test_a_suppression_is_a_suppression_whatever_the_wording():
    for phrasing in ("no action needed", "nothing needed here", "case closed", "suppress the alert",
                     "informational only", "false positive, ignore it"):
        code, line, _ = scoring.score(DETECTION, {"verdict": phrasing, "severity": "medium"}, HIT)
        assert code == NO_MATCH and "suppression" in line, phrasing
