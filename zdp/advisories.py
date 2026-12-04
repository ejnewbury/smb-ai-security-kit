"""Read an advisory feed shaped like KEV / OSV, without pretending fields exist that do not.

The parts that are not obvious:
- An advisory with no affected-version list cannot be matched. It is a fact about a product, not a fact about
  this client, and the run says so instead of treating "the product name matches" as a hit.
- KEV-listed is a property the feed either states or does not. The report carries it as the feed gave it;
  absence is not assumed to mean "not in KEV", because a feed that does not carry the field cannot prove it.
- Version parsing is a normalisation, and it is named. `2.4.56-p1` is read as `2.4.56` for comparison; if the
  suffix is what would decide the answer, the run reports the ambiguity instead of choosing a side.
"""

import re

from .outcomes import NOT_READ, describe

REQUIRED = ("cve", "product", "affected", "published")
RANGE = re.compile(r"^(<=|<|>=|>)\s*([0-9][0-9.\-]*)$")


def read(rows):
    if rows is None:
        return NOT_READ, None, describe(NOT_READ, "the advisory feed", "it could not be read")
    usable, skipped = [], []
    for row in rows:
        if not isinstance(row, dict):
            skipped.append("skipped: not a record")
            continue
        missing = [f for f in REQUIRED if not row.get(f)]
        if missing:
            skipped.append("skipped " + str(row.get("cve", "?")) + ": " + ",".join(missing))
            continue
        usable.append(row)
    if not usable:
        return NOT_READ, None, describe(NOT_READ, "at least one advisory with cve, product, affected and published",
                                       "nothing usable; " + ("; ".join(skipped) if skipped else "the feed was empty"))
    return 0, usable, ("FEED " + str(len(usable)) + " usable advisories"
                       + ("; named and skipped: " + "; ".join(skipped) if skipped else ""))


CORE = re.compile(r"^(\d+(?:\.\d+)*)(.*)$")


def numbers(value):
    """The numeric core only; the suffix is kept separately so an ambiguity can be named."""
    m = CORE.match(str(value).strip())
    if not m:
        return [], ""
    core = [int(x) for x in re.findall(r"\d+", m.group(1))]
    return core, m.group(2).strip()


def in_range(version, affected_entry):
    """Returns (matched, note). A name that is similar is not a match; that is match.py's job, not here."""
    entry = str(affected_entry).strip()
    m = RANGE.match(entry)
    if not m:
        return entry == str(version).strip(), None
    op, target = m.group(1), m.group(2)
    a, suffix_a = numbers(version)
    b, suffix_b = numbers(target)
    if not a or not b:
        return False, "cannot compare " + repr(version) + " against " + repr(entry)
    width = max(len(a), len(b))
    a += [0] * (width - len(a))
    b += [0] * (width - len(b))
    cmp = (a > b) - (a < b)
    ok = cmp > 0 if op == ">" else cmp < 0 if op == "<" else cmp >= 0 if op == ">=" else cmp <= 0
    note = None
    if suffix_a and cmp == 0:
        # the numeric cores are equal; only the dropped suffix could decide this, so it is reported, not resolved
        note = ("the cores are equal and the answer would depend on a suffix dropped for comparison ("
                + repr(version) + ")")
    return ok, note
