"""The stricter-only scorer. It can raise a verdict; it can never lower one.

Why this exists as separate code: the model is good at judgement and bad at being bound, and a triage layer
that lets a model downgrade a rule hit is a triage layer where the rule stops meaning anything. So the floor is
computed from the deterministic facts — which detection fired, whether it is a rule hit at all, whether the
asset is in the inventory, whether the advisory matches — and the model's answer is compared to that floor.

Three rules:
- A model verdict below the floor is recorded as a disagreement and the floor stands. The original detection
  is never suppressed.
- A model verdict that says "no action needed" on a rule hit is a suppression, and a suppression is refused
  here even if the reasoning is sound. The case still goes to a human.
- A model verdict above the floor is accepted as a judgement, labelled as the model's, and the deterministic
  part still reports its own number. Nothing is merged into one score.
"""

from .outcomes import NO_MATCH, NOT_READ, describe

RANK = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
RULE_KINDS = ("sigma", "kev", "canary", "osv")
SUPPRESSION_WORDS = ("no action", "no_action", "nothing needed", "ignore", "close the case", "closed", "suppress", "informational", "false positive")


def floor(detection, hit=None):
    """The floor comes from the facts, not from anyone's opinion."""
    if detection is None:
        return NOT_READ, None, describe(NOT_READ, "the detection the verdict answers", "there is nothing to score")
    if detection.get("kind") not in RULE_KINDS:
        return NOT_READ, None, describe(NOT_READ, "a detection of a known kind",
                                       "kind is " + repr(detection.get("kind")) + ", so there is no floor to enforce")
    sev = "high" if detection.get("kind") == "kev" else "medium"
    notes = []
    if hit is not None:
        sev = max((sev,), key=lambda s: RANK[s])
        if hit.get("asset"):
            notes.append("the asset is in the inventory as read")
    else:
        notes.append("no inventory match, so the rule hit is on the rule alone")
    if detection.get("rule_hit") is False:
        return NO_MATCH, None, describe(NO_MATCH, "a rule hit", "the rule did not fire, so there is nothing for a verdict to be stricter about")
    if detection.get("rule_hit") is None:
        return NOT_READ, None, describe(NOT_READ, "whether the rule fired", "it is not stated, so no floor can be built from it")
    return 0, sev, ("FLOOR " + str(detection.get("rule_id", "unlabelled")) + ": " + sev
                    + " from " + str(detection.get("kind")) + " rule hit; " + "; ".join(notes))


def score(detection, answer, hit=None):
    code, sev, floor_line = floor(detection, hit)
    if code != 0:
        return code, floor_line, None
    if answer is None:
        return NOT_READ, floor_line + "\n" + describe(NOT_READ, "the model verdict", "there is none, so the floor is all that stands"), None
    claimed = str(answer.get("severity", "")).lower()
    verdict = str(answer.get("verdict", "")).lower()
    lines = [floor_line]
    codes = [0]
    if claimed not in RANK:
        codes.append(NOT_READ)
        lines.append("model severity " + repr(answer.get("severity")) + " is not on the scale, so it is not scored")
    elif RANK[claimed] < RANK[sev]:
        codes.append(NO_MATCH)
        lines.append("DISAGREEMENT: model says " + claimed + ", floor is " + sev
                     + "; the floor stands — this scorer cannot make a verdict lower")
    else:
        lines.append("model severity " + claimed + " (judgement), floor " + sev + " (deterministic) — not merged into one number")

    # matched as wording, not as one exact string: a suppression can be phrased any number of ways
    if any(word in verdict for word in SUPPRESSION_WORDS):
        codes.append(NO_MATCH)
        lines.append("REFUSED: " + str(answer.get("verdict")) + " on a rule hit is a suppression; the case still goes to a human")

    worst = NOT_READ if NOT_READ in codes else (NO_MATCH if NO_MATCH in codes else 0)
    stands = sev if RANK.get(claimed, 0) < RANK[sev] else claimed
    return worst, "\n".join(lines), stands
