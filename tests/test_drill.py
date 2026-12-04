from zdp import drill
from zdp.outcomes import NO_MATCH, NOT_READ

INV = [{"product": "Fortinet FortiOS", "version": "7.4.1", "asset": "fw-01", "asset_class": "edge_device"}]
ALLOW = [{"control": "geo-limit", "action": "restrict", "applies_to": "edge_device", "pre_approved": True}]
ADVISORY = {"cve": "CVE-1", "product": "Fortinet FortiOS", "affected": ["<= 7.4.3"],
            "published": "2026-12-03T22:10:00Z", "kev": True}
RULE = {"cve": "CVE-1", "rule_id": "r", "signature": "nothing here"}
LOGS = [{"time": "2026-12-04T08:00:00Z", "text": "nothing here"}]
NOW = "2026-12-04T14:00:00Z"
ANSWER = lambda p: {"affects": "yes", "severity": "critical", "control_fit": "geo-limit",
                    "detection_draft": "x", "retro_hunt_query": "y", "finding_text": "z"}


def test_an_injected_advisory_that_matches_nothing_produces_no_score():
    code, line, score = drill.run([{"product": "something else", "version": "1", "asset": "a", "asset_class": "edge_device"}],
                                  ADVISORY, ALLOW, None, RULE, LOGS, NOW)
    assert code == NO_MATCH and score is None and "does not run" in line


def test_a_score_needs_both_ends_recorded():
    approved = {"for": "CVE-1:fw-01:geo-limit", "approved_by": "the operator", "at": None}
    code, line, score = drill.run(INV, ADVISORY, ALLOW, approved, RULE, LOGS, NOW, ANSWER)
    assert code == NOT_READ and score is None
    assert "approval time is not recorded" in line or "no score is produced" in line


def test_control_a_full_case_with_recorded_times_scores_from_those_times_only():
    approved = {"for": "CVE-1:fw-01:geo-limit", "approved_by": "the operator", "at": "2026-12-04T08:20:00Z"}
    code, line, score = drill.run(INV, ADVISORY, ALLOW, approved, RULE, LOGS, NOW, ANSWER)
    assert code == NOT_READ, "the retro-hunt has an unjudgeable line in this fixture, so the case is not clean"
    assert score == 10.17 and "both ends were read" in line
    assert "step gate" in line                     # the drill shows the steps it actually ran


def test_the_drill_does_not_score_a_run_that_stopped_before_the_gate():
    code, line, score = drill.run(INV, ADVISORY, [{"control": "x", "action": "y", "applies_to": "other",
                                                   "pre_approved": True}], None, RULE, LOGS, NOW, ANSWER)
    # the refusal is a decision, and the score is an absence; both belong in the report, and the weakest one is the answer
    assert code == NOT_READ and score is None
    assert "nothing is invented" in line and "no score is produced" in line
