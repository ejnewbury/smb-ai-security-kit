"""Run the zero-day drill against the sample fixtures and report what it measured.

Exit: 3 if a part could not look, else 2 if the injected case matched nothing, else 0.
"""

import json
import os
import sys

from zdp import drill, inputs
from zdp.outcomes import NOT_READ, describe

PARTS = ("inventory", "allowlist", "approvals", "rules", "logs", "injected", "judge_answer")



def main(argv=None, env=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    env = dict(os.environ if env is None else env)
    base = argv[0] if argv else "data"
    now = env.get("ZDP_NOW") or "2026-12-04T14:00:00Z"
    data, facts = {}, []
    for name in PARTS:
        allow_lines = name == "logs"
        path = os.path.join(base, name + (".jsonl" if allow_lines else ".json"))
        value, problem = (inputs.read_lines(path) if allow_lines else inputs.read_json(path))
        data[name] = value
        if problem:
            facts.append((name, NOT_READ, problem))
            print("[" + name + "] " + problem)
    if any(v is None for v in data.values()):
        return 3

    inventory_rows = [r for r in data["inventory"] if isinstance(r, dict) and r.get("product") and r.get("version") and r.get("asset")]
    approval_for = [rec for rec in data["approvals"] if isinstance(rec, dict) and str(rec.get("for", "")).startswith(data["injected"]["cve"] + ":")]
    rule = [r for r in data["rules"] if isinstance(r, dict) and r.get("cve") == data["injected"]["cve"]]

    judge_call = None
    if data.get("judge_answer") is not None:
        recorded = data["judge_answer"]
        judge_call = lambda payload: recorded      # a recorded model answer, so the drill runs offline
        print("[judge_source] the model answer is a recorded fixture; nothing was sent to a model")

    code, report, score = drill.run(inventory_rows, data["injected"], data["allowlist"],
                                    approval_for[0] if approval_for else None,
                                    rule[0] if rule else None, data["logs"], now, judge_call)
    print(report)
    return code


if __name__ == "__main__":
    sys.exit(main())
