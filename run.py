"""Read the kit's files, run one case per match, print every fact, exit with the weakest fact it printed.

Files (all synthetic, in data/): inventory.json, advisories.json, allowlist.json, approvals.json, rules.json,
logs.jsonl. Configuration is environment only: ZDP_NOW (the end of the retro-hunt window), ZDP_WINDOW_DAYS.
Nothing here reaches the network, and nothing here invents a value.

Exit: 3 if anything could not be read, else 2 if a rule refused or found nothing, else 0.
"""

import json
import os
import sys

from zdp import approval, hunt, inventory, match, pipeline, shield
from zdp import advisories as feed
from zdp.outcomes import CONFIRMED, NOT_READ, describe
from zdp import inputs

PARTS = ("inventory", "advisories", "allowlist", "approvals", "rules", "logs")
JUDGE_FIXTURE = "judge_answer.json"



def call(fn, n, *args):
    """Every part answers with the same shape. A part that cannot answer reports the absence."""
    try:
        out = fn(*args)
    except Exception as exc:
        out = None
    if not isinstance(out, tuple) or len(out) != n:
        line = describe(NOT_READ, str(getattr(fn, "__name__", "a part")),
                        "it could not answer" if out is None else "it answered with " + str(len(out)) + " fields instead of " + str(n))
        return tuple([NOT_READ] + [None] * (n - 2) + [line])
    return out


def find_approval(approvals, hit):
    for rec in approvals:
        if isinstance(rec, dict) and str(rec.get("for", "")).split(":")[:2] == [hit["cve"], hit["asset"]]:
            return rec
    return None


def find_rule(rules, hit):
    for rule in rules:
        if isinstance(rule, dict) and rule.get("cve") == hit["cve"]:
            return rule
    return None


def main(argv=None, env=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    env = dict(os.environ if env is None else env)
    base = argv[0] if argv else "data"
    now = env.get("ZDP_NOW")
    try:
        days = int(env.get("ZDP_WINDOW_DAYS", hunt.WINDOW_DAYS))
    except ValueError:
        days = hunt.WINDOW_DAYS

    data, facts = {}, []
    for name in PARTS:
        allow_lines = name == "logs"
        path = os.path.join(base, name + (".jsonl" if allow_lines else ".json"))
        value, problem = (inputs.read_lines(path) if allow_lines else inputs.read_json(path))
        data[name] = value
        if problem:
            facts.append((name, NOT_READ, problem))

    if data["inventory"] is None or data["advisories"] is None:
        facts.append(("pipeline", NOT_READ, describe(NOT_READ, "the inventory and the advisory feed",
                     "one could not be read, so no case was run and nothing is claimed about exposure")))
        print("\n".join("[" + str(n) + "] " + str(l) for n, _, l in facts))
        return 3

    inv_code, rows, inv_line = call(inventory.read, 3, data["inventory"])
    facts.append(("inventory", inv_code, inv_line))
    adv_code, advisories, adv_line = call(feed.read, 3, data["advisories"])
    facts.append(("advisories", adv_code, adv_line))
    al_code, allowlist, al_line = call(shield.read_allowlist, 3, data["allowlist"])
    facts.append(("allowlist", al_code, al_line))

    if rows is None or advisories is None or allowlist is None:
        facts.append(("pipeline", NOT_READ, describe(NOT_READ, "usable rows in all three inputs",
                     "at least one could not be read as data, so no case was run")))
        print("\n".join("[" + str(n) + "] " + str(l) for n, _, l in facts))
        return 3

    match_code, hits, match_line = call(match.match, 3, rows, advisories)
    facts.append(("match", match_code, match_line))

    approvals = data["approvals"] if isinstance(data["approvals"], list) else []
    rules = data["rules"] if isinstance(data["rules"], list) else []
    logs = data["logs"] if isinstance(data["logs"], list) else []

    applied = []
    judge_call = None
    fixture_path = os.path.join(base, JUDGE_FIXTURE)
    if os.path.exists(fixture_path):
        recorded = json.load(open(fixture_path, "r", encoding="utf-8"))
        judge_call = lambda payload: recorded   # a recorded model answer, used so this runs offline
        facts.append(("judge_source", 0, "the model answer is a recorded fixture (" + JUDGE_FIXTURE + "); nothing was sent to a model"))

    for hit in hits:
        rec = find_approval(approvals, hit)
        rule = find_rule(rules, hit)
        code, case_facts = call(pipeline.run_case, 2, hit, allowlist, rec, rule, logs, now, judge_call, applied, days)
        if isinstance(case_facts, str):
            facts.append(("case", code, case_facts))
            continue
        facts.extend(case_facts)
        for name, c, line in case_facts:
            if name == "gate" and c == CONFIRMED and line.startswith("APPLIED "):
                applied.append(line.split("APPLIED ")[1].split(" by ")[0])

    if not hits:
        facts.append(("case", 0, "NO CASES: nothing in the inventory is exposed to the feed as it was read"))

    print("\n".join("[" + str(n) + "] " + str(l) for n, _, l in facts))
    codes = [c for _, c, _ in facts]
    return 3 if NOT_READ in codes else 2 if 2 in codes else 0


if __name__ == "__main__":
    sys.exit(main())
