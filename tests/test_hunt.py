from datetime import datetime
from zdp import hunt
from zdp.outcomes import NO_MATCH, NOT_READ

RULE = {"rule_id": "r1", "signature": "admin login from unknown subnet"}
NOW = "2026-12-04T14:00:00Z"


def test_a_rule_that_cannot_be_evaluated_cannot_certify_anything():
    code, hits, line, _ = hunt.hunt({"rule_id": "r2"}, [{"time": "2026-12-01T00:00:00Z", "text": "x"}], now=NOW)
    assert code == NOT_READ and "cannot certify" in line


def test_a_line_with_no_time_is_neither_inside_nor_outside_the_window():
    lines = [{"time": "2026-12-01T00:00:00Z", "text": "admin login from unknown subnet"},
             {"text": "a line with no time"}]
    code, hits, line, _ = hunt.hunt(RULE, lines, now=NOW)
    assert code == NOT_READ and "neither inside nor outside" in line
    assert len(hits) == 1                       # the judgeable hit is still reported


def test_a_hit_outside_the_window_is_not_counted_as_a_retro_hunt_hit():
    lines = [{"time": "2026-10-02T18:22:00Z", "text": "admin login from unknown subnet"}]
    code, hits, line, _ = hunt.hunt(RULE, lines, now=NOW)
    assert code == NO_MATCH and "not counted" in line and "outside the window" in line


def test_nothing_found_inside_the_window_says_the_window_it_searched():
    lines = [{"time": "2026-12-01T00:00:00Z", "text": "nothing relevant"}]
    code, hits, line, _ = hunt.hunt(RULE, lines, now=NOW)
    assert code == NO_MATCH and "no hits inside the window" in line and "30 days" in line


def test_control_a_hit_inside_the_window_is_a_fact_and_not_an_absence():
    lines = [{"time": "2026-12-01T00:00:00Z", "text": "admin login from unknown subnet on fw-01"}]
    code, hits, line, start = hunt.hunt(RULE, lines, now=NOW)
    assert code == 0 and len(hits) == 1 and start.date().isoformat() == "2026-11-04"
    assert "line 1" in line
