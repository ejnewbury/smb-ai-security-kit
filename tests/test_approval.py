from zdp import approval
from zdp.outcomes import CONFIRMED, NO_MATCH, NOT_READ

HIT = {"cve": "CVE-1", "asset": "fw-01"}
CONTROL = {"control": "geo-limit", "action": "restrict to the office range"}


def test_a_record_with_no_named_approver_is_a_refusal_not_an_absence():
    code, line, applied = approval.gate(HIT, CONTROL, {"for": "CVE-1:fw-01:geo-limit", "approved_by": None})
    assert code == NO_MATCH and "waiting for a named approver" in line and applied is None


def test_an_approval_only_authorises_the_thing_it_names():
    code, line, _ = approval.gate(HIT, CONTROL, {"for": "CVE-2:fw-02:geo-limit", "approved_by": "the operator", "at": "t"})
    assert code == NO_MATCH and "not for CVE-1:fw-01:geo-limit" in line


def test_the_same_key_is_not_applied_twice():
    code, line, _ = approval.gate(HIT, CONTROL, {"for": "CVE-1:fw-01:geo-limit", "approved_by": "the operator", "at": "t"},
                                  already_applied=["CVE-1:fw-01:geo-limit"])
    assert code == NO_MATCH and "already applied" in line


def test_a_named_approver_with_no_time_is_not_an_applied_control_at_an_assumed_time():
    code, line, _ = approval.gate(HIT, CONTROL, {"for": "CVE-1:fw-01:geo-limit", "approved_by": "the operator", "at": None})
    assert code == NOT_READ and "no time is recorded" in line


def test_control_an_approval_that_names_the_thing_and_a_time_is_applied():
    code, line, applied = approval.gate(HIT, CONTROL, {"for": "CVE-1:fw-01:geo-limit", "approved_by": "the operator",
                                                       "at": "2026-12-01T10:00:00Z"})
    assert code == CONFIRMED and line.startswith("APPLIED CVE-1:fw-01:geo-limit") and applied is None
