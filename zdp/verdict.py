"""The structured verdict. A verdict is a record with named fields, or it is not a verdict.

What is not obvious:
- A field that is missing is reported as missing. It is not defaulted: a missing severity is not "low", a
  missing evidence list is not "no evidence needed", and an unexplained verdict is not accepted as a verdict.
- A verdict is checked against the shape the caller declared, not against what the model happened to produce.
  If the shape cannot be read, the run says so instead of guessing a field into existence.
- `source_detection` is required because the guard exists to protect it. A verdict that does not say which
  detection it is answering cannot be compared to that detection, and a verdict that cannot be compared can
  neither confirm nor contradict anything.
- Allowed actions come from a list the operator pre-approved. A verdict may name an action; it may not
  invent one.
"""

from .outcomes import NO_MATCH, NOT_READ, describe

SHAPE = ("cve", "asset", "source_detection", "verdict", "severity", "evidence", "allowed_actions")
SCHEMA_VERSION = "1"


def check(answer, approved_actions=None, expected_shape=None):
    if answer is None:
        return NOT_READ, None, describe(NOT_READ, "the structured verdict", "it could not be read")
    if not isinstance(answer, dict):
        return NOT_READ, None, describe(NOT_READ, "a structured verdict", "it is not a record, so nothing is taken from it")
    if expected_shape and sorted(answer.keys()) != sorted(expected_shape):
        missing = [f for f in expected_shape if not answer.get(f)]
        extra = [f for f in answer if f not in expected_shape]
        return NOT_READ, None, describe(NOT_READ, "the declared shape " + ",".join(expected_shape),
                                       "missing: " + (",".join(missing) or "none") +
                                       "; outside the shape: " + (",".join(extra) or "none"))

    missing = [f for f in SHAPE if not answer.get(f)]
    if missing:
        return NOT_READ, None, describe(NOT_READ, "the fields " + ",".join(SHAPE),
                                       "missing " + ",".join(missing) + "; nothing is assumed in their place")

    actions = [str(a) for a in answer["allowed_actions"]]
    refused, ok = [], []
    for action in actions:
        if approved_actions is None:
            return NOT_READ, None, describe(NOT_READ, "the approved action list",
                                           "it could not be read, so no action can be checked against it")
        if action in approved_actions:
            ok.append(action)
        else:
            refused.append(action)
    code = NO_MATCH if refused else 0
    line = ("VERDICT " + str(answer["cve"]) + " on " + str(answer["asset"])
            + " answering detection " + repr(answer["source_detection"]) + ": " + str(answer["verdict"])
            + ", severity " + str(answer["severity"]))
    line += "\nactions: " + (", ".join(ok) if ok else "none")
    if refused:
        line += "; refused, not on the approved list: " + ", ".join(refused)
    line += "\nevidence: " + "; ".join(str(e) for e in answer["evidence"])
    return code, answer, line


def is_stricter_only(scoring):
    """A reminder in code form: the scorer that reads this verdict may only make it stricter."""
    return bool(scoring) and "stricter_only" in str(scoring)
