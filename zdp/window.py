"""The exposure-window report: disclosed -> shielded -> patched. This is the headline metric of the kit.

The parts that are not obvious:

- The gap between "AI exploits in 11 days" and "most companies patch in 43" is the whole argument, so the
  window has to be computed from recorded times, not from a typical value. A missing timestamp is reported as
  an absence; the number is not filled in with an estimate.
- A control is rolled back only when the patch is verified. If the patch is not verified, the honest answer is
  that the control is still in place — not that it was rolled back, and not that the window is closed.
- The report keeps the segments separate: time-to-shield is what the kit controls, time-to-patch is what the
  client's operations control. Combining them into one number hides which half actually moved.
"""

from datetime import datetime, timezone

from .hunt import parse_time
from .outcomes import NO_MATCH, NOT_READ, describe

SEGMENTS = (("disclosed", "shielded", "time to shield"),
            ("disclosed", "patched", "exposure window"))

# The end of the exposure window is the moment the patch was verified; a fixture may record it as either name,
# and both are read as the same event. Nothing is assumed if neither is present.
def end_of(events, key):
    if key == "patched":
        return events.get("patched") or events.get("verified")
    return events.get(key)


def report(events, control_rolled_back=None):
    """events: {disclosed, shielded, patched, verified}. Missing values are reported, never assumed."""
    if events is None:
        return NOT_READ, describe(NOT_READ, "the event timeline", "it could not be read")
    missing = [k for k in ("disclosed", "shielded") if not events.get(k)]
    facts, numbers = [], []

    for a, b, label in SEGMENTS:
        ta, tb = parse_time(events.get(a)), parse_time(end_of(events, b))
        if ta is None or tb is None:
            facts.append((NOT_READ, describe(NOT_READ, label, "one end of it has no recorded time ("
                                            + (a if ta is None else b) + "); no number is invented")))
            continue
        days = (tb - ta).total_seconds() / 86400.0
        days = round(days, 2)   # the number the report prints and the number the reader can check are the same number
        numbers.append((label, days, str(events.get(a)), str(end_of(events, b))))
        facts.append((0, label + ": " + str(round(days, 2)) + " days, " + str(events.get(a)) + " -> "
                      + str(end_of(events, b))))

    patch_state = str(events.get("patch_state", "")).lower()
    verified = parse_time(events.get("verified"))
    if patch_state == "verified" and verified is None:
        facts.append((NOT_READ, describe(NOT_READ, "the moment the patch was verified",
                      "the state says verified but no time is recorded; the window is not reported as closed, "
                      "and the control stays in place")))
    elif patch_state == "verified":
        facts.append((0, "CLOSED: patch verified at " + str(events.get("verified"))
                      + "; temporary control " + str(events.get("control", "not named")) + " can be rolled back"))
    elif patch_state in ("", "unknown", "pending", "unverified"):
        facts.append((NOT_READ, describe(NOT_READ, "the patch state", "it is not recorded; the control is treated as still in place, not rolled back")))
    else:
        facts.append((NO_MATCH, "NOT CLOSED: patch state is " + repr(patch_state) + "; the temporary control stays in place until the patch is verified"))

    codes = [c for c, _ in facts]
    code = NOT_READ if NOT_READ in codes else (NO_MATCH if NO_MATCH in codes else 0)
    return code, "\n".join(l for _, l in facts), numbers, missing


def headline(numbers):
    """The number the report leads with, only if every end of it was recorded. A half-measured run has no headline."""
    got = {label: days for label, days, _, _ in numbers}
    if "time to shield" not in got or "exposure window" not in got:
        return None
    return {"time_to_shield_days": got["time to shield"], "exposure_window_days": got["exposure window"]}
