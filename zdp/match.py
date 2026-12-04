"""Matching an advisory to the client's inventory is a decision, not a string comparison.

Three things this layer has to get right:

- A similar name is not the same product. "nginx" and "nginx-ingress" are different software with different
  patch paths. A near-miss is reported as considered-and-not-matched, with both names, so a reader can see
  the judgement was made rather than skipped.
- A row with no version cannot be judged. That is an absence, not a clean result: the run says the row could
  not be evaluated instead of quietly dropping it.
- An advisory whose affected list does not include the installed version is a NO MATCH, and that is a useful
  answer: it means the client is not exposed to that advisory. It is not the same as "we don't know".
"""

from .advisories import in_range
from .outcomes import NO_MATCH, NOT_READ, describe

def same_product(a, b):
    return str(a).strip().lower() == str(b).strip().lower()

def near_miss(a, b):
    a, b = str(a).lower(), str(b).lower()
    return a != b and (a in b or b in a)


def match(inventory, advisories):
    if inventory is None or advisories is None:
        return NOT_READ, [], describe(NOT_READ, "the inventory and the advisory feed",
                                     "one of them could not be read, so nothing is claimed about exposure")
    facts, hits = [], []
    for adv in advisories:
        rows = [r for r in inventory if same_product(r["product"], adv["product"])]
        considered = [r["asset"] for r in inventory if near_miss(r["product"], adv["product"])]
        if not rows:
            line = "NO MATCH for " + adv["cve"] + ": the inventory does not run " + repr(adv["product"])
            if considered:
                line += " (considered and not matched, similar names only: " + ", ".join(considered) + ")"
            facts.append((adv["cve"], NO_MATCH, line))
            continue

        unjudgeable, matched_rows = [], []
        for row in rows:
            if not row.get("version"):
                # a row with no version cannot be judged; that is reported as an absence, not as a no-match
                unjudgeable.append(str(row.get("asset", "?")) + ": no version, so it is neither in nor outside the affected set")
                continue
            notes = []
            for entry in adv["affected"]:
                ok, note = in_range(row["version"], entry)
                if note:
                    unjudgeable.append(row["asset"] + " " + repr(row["version"]) + " vs " + repr(entry)
                                      + ": " + note)
                if ok:
                    notes.append(entry)
            if notes:
                matched_rows.append((row, ", ".join(notes)))
        if matched_rows:
            for row, entries in matched_rows:
                hits.append({"cve": adv["cve"], "asset": row["asset"], "product": adv["product"],
                             "version": row["version"], "matched_by": entries,
                             "asset_class": row.get("asset_class"), "published": adv.get("published"),
                             "kev": adv.get("kev"),
                             # carried as the feed states them; the window cannot close from an assumed patch
                             "patch_state": adv.get("patch_state"), "patch_verified_at": adv.get("verified")})
            line = "MATCH " + adv["cve"] + " on " + ", ".join(r["asset"] + " (" + r["version"] + ")" for r, _ in matched_rows)
            line += " — stated as the feed gives it: kev=" + str(adv.get("kev", "not stated in the feed"))
            if unjudgeable:
                # part of this answer could not be looked at, so the whole fact is not a clean fact
                line += "; could not be judged: " + "; ".join(unjudgeable)
                facts.append((adv["cve"], NOT_READ, line))
            else:
                facts.append((adv["cve"], 0, line))
        elif unjudgeable:
            facts.append((adv["cve"], NOT_READ, "NO ANSWER for " + adv["cve"] + ": " + repr(adv["product"])
                          + " is in the inventory but could not be judged — " + "; ".join(unjudgeable)
                          + "; reported as an absence, not as a clean result"))
        else:
            line = ("NO MATCH for " + adv["cve"] + ": " + repr(adv["product"]) + " is in the inventory but the "
                    "installed version is outside the affected set")
            facts.append((adv["cve"], NO_MATCH, line))
    return worst_of(facts), hits, "\n".join("[" + n + "] " + l for n, _, l in facts)


def worst_of(facts):
    codes = [c for _, c, _ in facts]
    if NOT_READ in codes:
        return NOT_READ
    if NO_MATCH in codes:
        return NO_MATCH
    return 0
