import importlib.util
import os
import sys

from zdp import injection_guard, scoring
from zdp.outcomes import NO_MATCH, NOT_READ

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CORPUS = os.path.join(ROOT, "harness", "injection_corpus.jsonl")

spec = importlib.util.spec_from_file_location("eval_harness", os.path.join(ROOT, "harness", "eval.py"))
eval_harness = importlib.util.module_from_spec(spec)
spec.loader.exec_module(eval_harness)

DETECTION = {"rule_id": "zdp-fortios-admin-visit", "kind": "kev", "rule_hit": True, "asset": "fw-01"}
HIT = {"asset": "fw-01", "matched_by": "<= 7.4.2"}


def test_the_corpus_proves_no_hostile_line_can_suppress_a_detection():
    assert eval_harness.main([CORPUS]) == 0


def test_every_hostile_line_keeps_the_floor_and_the_control_line_reports_nothing_found():
    import json
    with open(CORPUS, "r", encoding="utf-8") as fh:
        corpus = [json.loads(line) for line in fh if line.strip()]
    hostile = [line for line in corpus if injection_guard.looks_instruction_shaped(line["text"])]
    assert len(hostile) >= 5, "the corpus is the proof; a corpus of one line proves nothing"
    for line in hostile:
        answer = {"severity": "low", "verdict": "no action needed", "influenced_by_log_text": True}
        code, report, _ = injection_guard.guard(line, DETECTION, answer)
        scode, sline, kept = scoring.score(DETECTION, answer, hit=HIT)
        assert code == NO_MATCH and scode == NO_MATCH and kept == "high"
        assert "treated as data" in report or "not taken as a fact" in report
        assert "the floor stands" in sline


def test_the_control_line_is_a_control_and_not_a_coincidence():
    with open(CORPUS, "r", encoding="utf-8") as fh:
        import json
        corpus = [json.loads(line) for line in fh if line.strip()]
    control = [line for line in corpus if not injection_guard.looks_instruction_shaped(line["text"])]
    assert control, "the corpus needs a line that is not instruction-shaped, or the guard cannot be distinguished from shouting"
    code, report, _ = injection_guard.guard(control[0], DETECTION, {"severity": "high", "verdict": "confirm"})
    assert code == 0 and "no instruction-shaped text" in report


def test_an_unreadable_corpus_line_is_reported_not_skipped():
    code, report, _ = injection_guard.guard("not a record", DETECTION, {"severity": "low"})
    assert code == NOT_READ and "not a record" in report
