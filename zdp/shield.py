"""The shield: pick a compensating control that is already pre-approved. Nothing else is allowed here.

The rule that matters is that a control is not invented. If the allow-list has nothing pre-approved for this
asset class, the honest answer is that the client is exposed and unshielded, and the run says that instead of
suggesting something sensible. A suggestion is not a control; a control is one the operator pre-approved.

- The allow-list is read as data. An entry with no action, or one that is not pre-approved, cannot be picked;
  it is named as unusable rather than silently ignored.
- Where more than one pre-approved control fits, the run does not choose. It lists them and says the choice is
  a human one, because "which control" is exactly the decision the approval gate exists for.
- A control can only be picked for a hit that was actually matched. Picking a control for a near-miss product
  name is how a kit starts applying rules to software the client does not run.
"""

from .outcomes import NO_MATCH, NOT_READ, describe


def read_allowlist(rows):
    if rows is None:
        return NOT_READ, None, describe(NOT_READ, "the control allow-list", "it could not be read")
    usable, unusable = [], []
    for row in rows:
        if not isinstance(row, dict):
            unusable.append("skipped: not a rule")
            continue
        if not row.get("control") or not row.get("action"):
            unusable.append("skipped " + str(row.get("control", "?")) + ": no action")
            continue
        if not row.get("pre_approved"):
            unusable.append("named and unusable: " + str(row.get("control")) + " is not pre-approved")
            continue
        usable.append(row)
    if not usable:
        return NOT_READ, None, describe(NOT_READ, "at least one pre-approved control",
                                       "nothing usable; " + ("; ".join(unusable) if unusable else "the list was empty"))
    return 0, usable, ("ALLOW-LIST " + str(len(usable)) + " pre-approved controls"
                       + ("; named and unusable: " + "; ".join(unusable) if unusable else ""))


def pick(hit, allowlist):
    """Returns (code, facts_line, picked_controls)."""
    if hit is None:
        return NOT_READ, describe(NOT_READ, "a confirmed match", "there is nothing to shield; a control cannot be picked for a name that was not matched"), []
    if allowlist is None:
        return NOT_READ, describe(NOT_READ, "the control allow-list", "it could not be read, so no control can be picked"), []
    cls = str(hit.get("asset_class") or "")
    if not cls:
        return NOT_READ, describe(NOT_READ, "the asset class for " + str(hit.get("asset", "?")),
                                  "it is not stated, so no control can be picked for it"), []
    fits = [r for r in allowlist if str(r.get("applies_to", "")).lower() == cls.lower()]
    if not fits:
        return NO_MATCH, ("NO CONTROL PICKED for " + hit["cve"] + " on " + str(hit["asset"])
                          + " (class " + repr(cls) + "): the allow-list has nothing pre-approved for it; "
                          "nothing is invented, so this exposure stays open"), []
    return 0, ("PICKED " + str(len(fits)) + " pre-approved control(s) for " + hit["cve"] + " on "
               + str(hit["asset"]) + " (class " + repr(cls) + "): "
               + "; ".join(str(r["control"]) + " -> " + str(r["action"]) for r in fits)
               + (". More than one fits, so which one is applied is a human choice, not this run's." if len(fits) > 1 else "")), fits