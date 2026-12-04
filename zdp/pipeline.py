"""One case, end to end: match -> pre-approved controls -> the model's fit -> approval gate -> detection and
retro-hunt -> exposure window.

Every part answers in the same shape, and every answer goes into the list the report prints. A fact the
pipeline prints is a fact it must count; a part that cannot look reports the absence instead of raising.

The rules this file exists to hold:
- Deterministic code decides what is allowed to run. The model may choose *among* pre-approved controls, never
  outside the allow-list.
- A control is not applied because the model picked it. It is applied because a named human approved that
  control for that asset.
- Where nothing fits, nothing is applied. Where more than one fits and there is no model answer, the choice is
  a human one and this run does not make it.
- No time is claimed that was not recorded.
"""

from . import approval, hunt, injection_guard, judge, scoring, shield, window
import re

from .outcomes import CONFIRMED, NO_MATCH, NOT_READ, describe


def weakest(codes):
    if NOT_READ in codes:
        return NOT_READ
    if NO_MATCH in codes:
        return NO_MATCH
    return CONFIRMED


def detection_for(hit, rule):
    """The detection the case answers. `kind` comes from what the feed stated, not from a guess."""
    if rule is None:
        return None
    return {"rule_id": rule.get("rule_id"), "kind": "kev" if hit.get("kev") else "sigma",
            "rule_hit": True, "asset": hit.get("asset")}


def lines_the_model_was_shown(rule, lines):
    if rule is None or not rule.get("signature"):
        return []
    sig = str(rule["signature"])
    return [l for l in lines if isinstance(l, dict) and re.search(sig, str(l.get("text", "")), re.IGNORECASE)]


def run_case(hit, allowlist, approval_record, rule, lines, now, judge_call=None, already_applied=None,
            days=hunt.WINDOW_DAYS, shown=None):
    if hit is None:
        return NOT_READ, [describe(NOT_READ, "a confirmed match", "there is nothing to run a case on")]

    facts = []
    code, line, picked = shield.pick(hit, allowlist)
    facts.append(("pick", code, line))
    if code != CONFIRMED:
        return code, facts

    payload = {"cve": hit["cve"], "asset": hit["asset"], "product": hit["product"],
               "version": hit["version"], "asset_class": hit.get("asset_class"),
               "allowed_controls": [str(r.get("control")) for r in picked]}
    code2, line2, answer = judge.judge(judge_call, payload, hit, allowlist)
    facts.append(("judge", code2, line2))

    # The guard runs on the text the model was actually shown, in the product path, not only in tests.
    shown_lines = lines_the_model_was_shown(rule, lines) if shown is None else list(shown)
    detection = detection_for(hit, rule)
    influenced = False
    if not shown_lines:
        guard_code = NOT_READ
        facts.append(("guard", guard_code, describe(NOT_READ, "the log text the model was shown for this case",
                                                   "none was shown, so no influence can be reported")))
    else:
        reports, gcodes = [], []
        for line in shown_lines:
            gcode, gline, _ = injection_guard.guard(line, detection, answer)
            reports.append("[" + str(line.get("id", "line")) + "] " + gline)
            gcodes.append(gcode)
            influenced = influenced or "INFLUENCED" in gline
        guard_code = NOT_READ if NOT_READ in gcodes else (NO_MATCH if influenced else 0)
        facts.append(("guard", guard_code, "\n".join(reports)))

    if answer:
        scode, sline, stands = scoring.score(detection, answer, hit)
    else:
        scode, sline, stands = NOT_READ, describe(NOT_READ, "the model verdict for this case",
                                                  "there is none, so only the floor stands"), None
    facts.append(("score", scode, sline))
    if influenced:
        facts.append(("use", NO_MATCH, "NOT USED: the answer was shaped by text inside a log field; the floor ("
                     + str(stands) + ") stands and the model's severity is not carried into the case"))

    usable_answer = answer if not influenced else None
    chosen = None
    if len(picked) == 1:
        chosen = picked[0]
        facts.append(("choose", 0, "the allow-list has exactly one pre-approved control for this class, so the choice is deterministic and no judgment was needed"))
    else:
        named = str((usable_answer or {}).get("control_fit", ""))
        matches = [r for r in picked if str(r.get("control")) == named]
        if not matches:
            code3 = NO_MATCH
            facts.append(("choose", code3, "NO CONTROL CHOSEN: " + str(len(picked)) + " pre-approved controls fit and "
                          + ("the answer was not usable because it came from log text, so the choice is a human one"
                             if influenced else "the model answer does not name one of them, so the choice is a human one")
                          + "; this run applies none, because which one is applied is the decision the gate exists for"))
            return code3, facts
        chosen = matches[0]
        origin = "the model's fit, checked against the list" if usable_answer else "the only one that fits, so no judgement was needed"
        facts.append(("choose", 0, "chosen from the allow-list: " + repr(chosen["control"]) + " (" + origin + ")"))

    code4, line4, applied = approval.gate(hit, chosen, approval_record, already_applied)
    facts.append(("gate", code4, line4))
    if code4 != CONFIRMED:
        return code4, facts

    code5, _hits5, line5, _window_start = hunt.hunt(rule, lines, now=now, days=days)
    code6, line6 = hunt.deploy(rule, hit["asset"])
    facts.append(("hunt", code5, line5))
    facts.append(("deploy", code6, line6))

    events = {"disclosed": hit.get("published"), "shielded": approval_record.get("at"),
              "patch_state": (hit.get("patch_state") or ""), "verified": hit.get("patch_verified_at"),
              "control": chosen.get("control")}
    code7, line7, numbers, _ = window.report(events)
    facts.append(("window", code7, line7))
    return weakest([code2, guard_code, scode, code5, code6, code7]), facts
