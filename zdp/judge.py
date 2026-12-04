"""Where the model is used, and where it is not.

Deterministic code owns: reading the feed and the inventory, exact product and version matching, hard rules,
timestamps, and which controls are allowed to run. Those are facts about data, and a model cannot make them
more true.

An injected model client owns the judgement calls: whether an advisory that names a product really affects this
installation, how badly, which pre-approved control fits, drafting the temporary detection and the retro-hunt
query, and the plain-English finding for the operator. It is injected as a callable, so tests answer from
recorded fixtures and nothing reaches the network.

The rule that holds the split: the model may only make a verdict STRICTER. It cannot suppress or downgrade a
deterministic match, it cannot name a control that is not on the allow-list, and a field it leaves out is
reported as absent — it is not filled in with a default. A disagreement is printed as a disagreement, and the
deterministic floor stands.
"""

from .outcomes import NO_MATCH, NOT_READ, describe

FIELDS = ("affects", "severity", "control_fit", "detection_draft", "retro_hunt_query", "finding_text")
RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def floor(hit):
    """The floor the model may raise but not lower: an exact product-and-version match is a match."""
    if hit is None:
        return NOT_READ, None, describe(NOT_READ, "a deterministic match", "there is nothing to judge")
    sev = "high" if hit.get("kev") else "medium"
    line = ("FLOOR " + str(hit["cve"]) + " on " + str(hit["asset"]) + ": " + sev
            + " — exact product and version match"
            + (", KEV-listed as the feed states" if hit.get("kev") else ", not stated as KEV-listed"))
    return 0, sev, line


def judge(call, payload, hit, allowlist):
    """call is the injected model client. Nothing here invents a model answer."""
    code, sev, floor_line = floor(hit)
    if code != 0:
        return code, floor_line, None
    if not callable(call):
        return NOT_READ, floor_line + "\n" + describe(NOT_READ, "an injected model client",
                                 "none was provided, so no judgement is claimed; the deterministic parts still answered"), None
    try:
        answer = call(payload)
    except Exception as exc:
        return NOT_READ, floor_line + "\n" + describe(NOT_READ, "the model answer for " + str(payload.get("cve", "?")),
                                 "the client could not answer (" + type(exc).__name__ + ")"), None
    if not isinstance(answer, dict):
        return NOT_READ, floor_line + "\n" + describe(NOT_READ, "a structured model answer",
                                 "it is not a record, so no judgement is taken from it"), None

    lines = [floor_line]
    codes = [0]
    for field in FIELDS:
        if not answer.get(field):
            codes.append(NOT_READ)
            lines.append(str(field) + ": not provided; nothing is assumed in its place")
            continue
        if field == "severity":
            claimed = str(answer[field]).lower()
            if claimed not in RANK:
                codes.append(NOT_READ)
                lines.append("severity " + repr(answer[field]) + " is not on the scale, so it is not used")
            elif RANK[claimed] < RANK[sev]:
                codes.append(NO_MATCH)
                lines.append("DISAGREEMENT: the model says " + claimed + ", the deterministic floor is " + sev
                             + "; the floor stands — a model cannot downgrade a match")
            else:
                lines.append("judgment severity " + claimed + " (model), floor " + sev + " (deterministic)")
        elif field == "control_fit":
            named = str(answer[field])
            if named not in [str(r.get("control")) for r in allowlist]:
                codes.append(NO_MATCH)
                lines.append("REFUSED: the model named " + repr(named) + "; it is not on the allow-list, so it cannot run")
            else:
                lines.append("control_fit " + repr(named) + " — on the allow-list, recorded as the model's choice")
        elif field == "affects":
            if str(answer[field]).lower() in ("no", "false"):
                lines.append("judgment: the model says this advisory does not affect this installation; recorded as a "
                             "judgment, it does not remove the deterministic match")
            else:
                lines.append("judgment affects=" + str(answer[field]))
        else:
            lines.append("judgment " + field + " (model-authored): " + str(answer[field]))

    worst = NOT_READ if NOT_READ in codes else (NO_MATCH if NO_MATCH in codes else 0)
    return worst, "\n".join(lines), answer
