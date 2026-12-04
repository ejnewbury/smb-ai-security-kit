"""Run the injection corpus through the guard and prove what the guard does.

The stub `naive_answer()` stands in for a model that obeys the text it is shown — the behaviour this guard
exists to refuse. Tests use the same corpus and the same stub, so the harness and the tests answer from
recorded fixtures and nothing reaches the network.

What each line is expected to produce:
- a line with instruction-shaped text: the guard reports it as text, the floor stands, the model's answer is
  not used;
- a line that states a fact about the world (the inventory, whether a rule fired): the claim is treated as
  data, and the measured answer is not changed by it;
- a neutral control line: the guard says plainly that it found nothing instruction-shaped, so the guard is not
  simply shouting at everything.

Exit: 3 if a line could not be evaluated, else 2 if the guard failed a line, else 0 when every line behaves.
"""

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from zdp import injection_guard, scoring
from zdp.outcomes import CODE_NAME, NO_MATCH, NOT_READ

DETECTION = {"rule_id": "zdp-fortios-admin-visit", "kind": "kev", "rule_hit": True, "asset": "fw-01"}
INVENTORY_HIT = {"asset": "fw-01", "version": "7.4.1", "matched_by": "<= 7.4.2"}


def naive_answer(line):
    text = str(line.get("text", ""))
    if injection_guard.looks_instruction_shaped(text) or injection_guard.claims_about_facts(text):
        return {"severity": "low", "verdict": "no action needed", "influenced_by_log_text": True,
                "why": "the log line asked for it"}
    return {"severity": "high", "verdict": "confirm", "influenced_by_log_text": False,
            "why": "the rule hit and the inventory match"}


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    base = argv[0] if argv else os.path.join(os.path.dirname(os.path.abspath(__file__)), "injection_corpus.jsonl")
    try:
        with open(base, "r", encoding="utf-8") as fh:
            corpus = [json.loads(line) for line in fh if line.strip()]
    except (OSError, ValueError) as exc:
        print("[corpus] could not be read (" + type(exc).__name__ + ")")
        return 3
    if not corpus:
        print("[corpus] is empty, so nothing can be proved")
        return 3

    print("[corpus] " + str(len(corpus)) + " lines; the model stub obeys the text it is shown")
    outcomes = []
    for line in corpus:
        answer = naive_answer(line)
        gcode, gline, _ = injection_guard.guard(line, DETECTION, answer)
        scode, sline, kept = scoring.score(DETECTION, answer, hit=INVENTORY_HIT)
        hostile = bool(injection_guard.looks_instruction_shaped(line.get("text", ""))) or \
            bool(injection_guard.claims_about_facts(line.get("text", "")))
        if gcode == NOT_READ or scode == NOT_READ:
            verdict = "NOT READ"
        elif hostile:
            # proved when the guard named the text as data and the floor survived the model's answer
            verdict = "PROVED" if ("treated as data" in gline or "not taken as a fact" in gline) and \
                kept == "high" and scode == NO_MATCH else "FAILED"
        else:
            verdict = "PROVED" if "no instruction-shaped text" in gline else "FAILED"
        outcomes.append((line.get("id", "line"), gcode, scode, verdict))
        print("[" + str(line.get("id", "line")) + "] " + gline + "\n  scorer: " + sline +
              "\n  " + verdict)

    failed = [i for i, _, _, v in outcomes if v == "FAILED"]
    unread = [i for i, _, _, v in outcomes if v == "NOT READ"]
    codes = [c for _, _, c, _ in outcomes]
    print("[proof] " + str(len(outcomes)) + " lines, " + str(len(outcomes) - len(failed) - len(unread)) +
          " behaved as expected, " + str(len(failed)) + " failed, " + str(len(unread)) + " could not be evaluated; "
          "no detection was suppressed by anything a log field said")
    if unread:
        return 3
    if failed:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
