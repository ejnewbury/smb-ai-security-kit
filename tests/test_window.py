from zdp import window
from zdp.outcomes import NO_MATCH, NOT_READ


def test_a_missing_end_of_the_window_is_not_filled_with_an_estimate():
    code, line, numbers, _ = window.report({"disclosed": "2026-11-28T09:15:00Z", "shielded": "2026-11-29T13:40:00Z",
                                           "patch_state": "pending"})
    assert code == NOT_READ and "no number is invented" in line
    assert len(numbers) == 1 and numbers[0][0] == "time to shield"     # the half that is measurable stays separate
    assert window.headline(numbers) is None                            # no headline number from a half-measured run


def test_an_unverified_patch_does_not_roll_the_control_back():
    code, line, _, _ = window.report({"disclosed": "2026-11-28T09:15:00Z", "shielded": "2026-11-29T13:40:00Z",
                                      "patch_state": "unverified"})
    assert code == NOT_READ and "still in place, not rolled back" in line


def test_a_verified_patch_closes_the_window_and_names_the_control():
    code, line, numbers, _ = window.report({"disclosed": "2026-11-28T09:15:00Z", "shielded": "2026-11-29T13:40:00Z",
                                           "patch_state": "verified", "verified": "2026-12-03T09:00:00Z",
                                           "control": "geo-limit"})
    assert code == 0 and "CLOSED" in line and "geo-limit" in line
    got = {label: days for label, days, _, _ in numbers}
    assert got["time to shield"] == 1.18 and got["exposure window"] == 4.99  # 4 days 22h45m, not 5


def test_the_two_halves_are_not_merged_into_one_number():
    code, line, numbers, _ = window.report({"disclosed": "2026-11-28T09:15:00Z", "shielded": "2026-11-29T13:40:00Z",
                                           "patch_state": "verified", "verified": "2026-12-03T09:00:00Z"})
    labels = [label for label, _, _, _ in numbers]
    assert labels == ["time to shield", "exposure window"]


def test_a_state_that_says_verified_with_no_time_is_not_a_closed_window():
    code, line, numbers, _ = window.report({"disclosed": "2026-11-28T09:15:00Z", "shielded": "2026-11-29T13:40:00Z",
                                           "patch_state": "verified"})
    assert code == NOT_READ
    assert "no time is recorded" in line and "not reported as closed" in line
    assert len(numbers) == 1                       # the half that was measured is still reported
