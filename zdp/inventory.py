"""The client inventory, read as it is. No guessing about what a small business runs.

The parts that are not obvious:
- A missing version is NOT READ, not "latest" and not "unpatched". An entry with no version cannot be
  matched to an advisory, and a match you cannot make is not a clean result.
- An entry with no product name cannot be matched either; the run names the row instead of skipping it,
  because a skipped row is how an inventory quietly stops being an inventory.
- The inventory is the only thing this layer is allowed to claim about the client. Anything not in it is
  not claimed.
"""

from .outcomes import NO_MATCH, NOT_READ, describe

REQUIRED = ("product", "version", "asset")


def read(rows):
    if rows is None:
        return NOT_READ, None, describe(NOT_READ, "the inventory", "it could not be read")
    usable, unnamed = [], []
    for row in rows:
        if not isinstance(row, dict):
            unnamed.append("skipped: not a record")
            continue
        missing = [f for f in REQUIRED if not row.get(f)]
        if missing:
            who = str(row.get("product", "?")) + " on " + str(row.get("asset", "?"))
            unnamed.append("skipped " + who + ": missing " + ",".join(missing)
                           + " (cannot be matched, so nothing is claimed)")
            continue
        usable.append(row)
    if not usable:
        return NOT_READ, None, describe(NOT_READ, "at least one inventory row with product, version and asset",
                                       "nothing usable; " + ("; ".join(unnamed) if unnamed else "the file was empty"))
    return 0, usable, ("INVENTORY " + str(len(usable)) + " usable rows"
                       + ("; named and skipped: " + "; ".join(unnamed) if unnamed else ""))
