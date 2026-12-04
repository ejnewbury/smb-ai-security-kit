"""The approval gate. Nothing that acts on a client's network acts here without a named human.

The parts that are not obvious:

- An approval record that exists but names no approver is a refusal, not an absence. The run says NO ACTION
  and names the key it is waiting on.
- An approval must match the thing it approves. An approval for one control does not authorise another one on
  a different asset; that is the whole point of a gate, and a run that treats approval as a global flag has
  no gate.
- A second request for the same (cve, asset, control) is not applied twice. It reports the key it recognised
  and does nothing. A control applied twice is a change the operator did not approve twice.
- A missing approval record is NOT READ: the run could not look, so it claims nothing.
"""

from .outcomes import CONFIRMED, NO_MATCH, NOT_READ, describe


def key(hit, control):
    name = control.get("control") if isinstance(control, dict) else control
    return str(hit.get("cve", "?")) + ":" + str(hit.get("asset", "?")) + ":" + str(name)


def gate(hit, control, approval, already_applied=None):
    if hit is None or control is None:
        return NOT_READ, describe(NOT_READ, "a picked control and the match it belongs to", "one is missing, so there is nothing to approve")
    if approval is None:
        return NOT_READ, describe(NOT_READ, "the approval record for " + key(hit, control), "it could not be read")
    k = key(hit, control)
    if not approval.get("approved_by"):
        return NO_MATCH, "NO ACTION: " + k + " is waiting for a named approver; the record exists but names nobody", None
    if approval.get("for") != k:
        return NO_MATCH, ("NO ACTION: the approval on record is for " + repr(approval.get("for"))
                          + ", not for " + k + "; an approval only authorises the thing it names"), None
    if already_applied and k in already_applied:
        return NO_MATCH, ("NO ACTION (duplicate): " + k + " was already applied; the key was recognised and nothing was applied twice"), None
    if not approval.get("at"):
        return NOT_READ, describe(NOT_READ, "the time the approval was recorded for " + k,
                                  "the approver is named (" + str(approval["approved_by"]) + ") but no time is recorded; the control is not treated as applied at an assumed time"), None
    name = control.get("control") if isinstance(control, dict) else control
    return CONFIRMED, ("APPLIED " + k + " by " + str(approval["approved_by"]) + " at " + str(approval["at"])
                       + ": " + str(name) + " -> " + str(control_action(control))), None


def control_action(control):
    if isinstance(control, dict):
        return str(control.get("action"))
    return str(control)
