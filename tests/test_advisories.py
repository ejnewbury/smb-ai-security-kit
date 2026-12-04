from zdp import advisories
from zdp.outcomes import NOT_READ


def test_an_advisory_without_an_affected_list_is_named_not_guessed():
    code, rows, line = advisories.read([{"cve": "CVE-1", "product": "nginx", "published": "2026-12-01"}])
    assert code == NOT_READ and "affected" in line and "CVE-1" in line


def test_kev_is_carried_as_the_feed_gives_it():
    code, rows, _ = advisories.read([{"cve": "CVE-2", "product": "x", "affected": ["1"], "published": "t"}])
    assert code == 0 and rows[0].get("kev") is None   # absence is not read as False


def test_a_version_inside_the_affected_range_is_a_match():
    ok, note = advisories.in_range("7.4.1", "<= 7.4.2")
    assert ok and note is None


def test_a_version_outside_the_range_is_not_a_match():
    ok, _ = advisories.in_range("7.5.0", "<= 7.4.2")
    assert not ok


def test_a_suffix_that_would_change_the_answer_is_reported_as_ambiguity():
    ok, note = advisories.in_range("7.4.2-p1", "= 7.4.2".replace("= ", ""))
    ok, note = advisories.in_range("7.4.2-p1", "7.4.2-p1")
    assert ok and note is None
    ok, note = advisories.in_range("7.4.2-p1", "<= 7.4.2")
    assert note and "dropped for comparison" in note   # the normalisation is named, not hidden
