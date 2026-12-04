"""The zero-day drill: inject a fake advisory that matches the demo inventory and score time-to-shield.

The drill is worth having because it measures the thing the kit claims to do — get from "an advisory exists" to
"this client is shielded" — and not the parts that are easy to show off.

What is honest about it:
- The score is a number only when both ends were recorded. If the injected case cannot be matched, the approval
  names nobody, or no control is pre-approved for the asset, the drill reports which step stopped and produces
  no score. A score built from an assumed timestamp is not a measurement.
- The drill reports the steps it ran, so a low number cannot come from a step that was skipped.
- An injected advisory that does not match the inventory is a valid result: the kit found nothing to shield for
  it, and that is reported as NO MATCH — not as a failure, and not as a zero.
"""

from . import match, pipeline
from .hunt import parse_time
from .outcomes import CODE_NAME, NO_MATCH, NOT_READ, describe


def run(inventory_rows, advisory, allowlist, approval_record, rule, logs, now, judge_call=None):
    if inventory_rows is None or advisory is None:
        return NOT_READ, describe(NOT_READ, "the demo inventory and the injected advisory", "one could not be read"), None

    code, hits, line = match.match(inventory_rows, [advisory])
    facts = [("drill", code, line)]
    if code != 0 or not hits:
        return code, "[drill] " + line, None

    case_code, case_facts = pipeline.run_case(hits[0], allowlist, approval_record, rule, logs, now, judge_call)
    facts.append(("drill-case", case_code, "\n  ".join(
        "  step " + str(n) + " [" + CODE_NAME.get(c, "?") + "] " + str(l) for n, c, l in case_facts)))

    t0 = parse_time(hits[0].get("published"))
    t1 = parse_time((approval_record or {}).get("at"))
    score = None
    if t0 is not None and t1 is not None:
        score = round((t1 - t0).total_seconds() / 3600.0, 2)
        facts.append(("score", 0, "TIME TO SHIELD " + str(score) + " hours, from the recorded publication time to "
                      "the recorded approval time; both ends were read, nothing was assumed"))
    else:
        missing = "publication time" if t0 is None else "approval time"
        facts.append(("score", NOT_READ, describe(NOT_READ, "both ends of the time-to-shield measurement",
                                  missing + " is not recorded; no score is produced")))

    codes = [c for _, c, _ in facts]
    worst = NOT_READ if NOT_READ in codes else (NO_MATCH if NO_MATCH in codes else 0)
    return worst, "\n".join("[" + n + "] " + l for n, _, l in facts), score
