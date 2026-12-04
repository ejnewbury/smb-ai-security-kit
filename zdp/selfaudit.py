"""Phase 3 — the self-audit loop. Owned assets only, read-only by default, and nothing closed without a re-scan.

The loop is: read the written scope, look at the surface the client actually owns, produce a finding with a
suggested fix, ask a named human, apply, re-scan, and only then close.

The parts that are not obvious:

- **Owned assets only.** A scope is a written list. An asset outside it is named and refused, not scanned. A
  security kit that quietly scans a bit outside scope has no scope.
- **Read-only by default.** A finding may propose a change; nothing that touches production happens without an
  explicit approval for that change. "It would be better" is not a permission.
- **Silent when nothing is new.** A daily brief that invents a risk to look busy is worse than no brief. If
  nothing in the feed matches the inventory, the run says nothing new, and it says it as a fact about what it
  looked at, not as a suggestion.
- **A finding is closed with evidence.** A suggested fix is not a fix. A change is closed only when a re-scan
  shows the thing is actually gone; a failed re-scan keeps the finding open and names what it saw.
"""

from datetime import datetime, timezone

from .outcomes import NO_MATCH, NOT_READ, describe

CHECKS = ("spf", "dkim", "dmarc", "certificate_expiry", "exposed_admin_panel", "mfa_gap", "forwarding_rule")


def read_scope(scope):
    if not scope:
        return NOT_READ, None, describe(NOT_READ, "the written scope of owned assets", "there is none, so nothing can be scanned")
    if not isinstance(scope, dict):
        return NOT_READ, None, describe(NOT_READ, "a scope", "it is not a record, so nothing can be checked against it")
    assets = [a for a in scope.get("assets", []) if isinstance(a, dict) and a.get("asset")]
    if not assets:
        return NOT_READ, None, describe(NOT_READ, "at least one asset in the scope", "the scope names none")
    return 0, scope, ("SCOPE " + str(len(assets)) + " owned assets; read-only by default"
                      + ("; write actions require an explicit approval" if not scope.get("allow_write") else ""))


def in_scope(asset, scope):
    named = [str(a.get("asset")) for a in scope.get("assets", [])]
    return str(asset) in named


def brief(advisories, inventory, already_reported=None):
    """The daily brief. Nothing new for you today is a real answer, and it is not a risk."""
    if advisories is None or inventory is None:
        return NOT_READ, None, describe(NOT_READ, "the new advisories and the inventory", "one could not be read")
    if not advisories or not inventory:
        return NOT_READ, None, describe(NOT_READ, "new advisories to compare with the inventory", "there is nothing to compare")
    seen = set(already_reported or [])
    matched = []
    for adv in advisories:
        if not isinstance(adv, dict):
            continue
        for row in inventory:
            if not isinstance(row, dict):
                continue
            same = str(row.get("product", "")).strip().lower() == str(adv.get("product", "")).strip().lower()
            if same and row.get("version") in [str(v) for v in (adv.get("affected") or [])] and str(adv.get("cve")) not in seen:
                matched.append((adv, row))
    if not matched:
        return NO_MATCH, None, ("SILENT — looked at " + str(len(advisories)) + " advisories against "
                                + str(len(inventory)) + " inventory rows; nothing new for you today, so nothing is sent")
    lines = ["BRIEF " + str(len(matched)) + " new for you today: " + "; ".join(
        str(a.get("cve")) + " on " + str(r.get("asset")) + " (" + str(r.get("product")) + " " + str(r.get("version")) + ")"
        for a, r in matched)]
    return 0, matched, "\n".join(lines)


def selfscan(assets, observations, scope):
    """The external-surface self-scan, against the written scope. An unevaluated check is an absence, not a pass."""
    if scope is None:
        return NOT_READ, None, describe(NOT_READ, "the written scope", "it could not be read, so nothing can be scanned")
    if observations is None:
        return NOT_READ, None, describe(NOT_READ, "the observations for the self-scan", "they could not be read")
    facts, findings = [], []
    for obs in observations:
        if not isinstance(obs, dict):
            facts.append((NOT_READ, describe(NOT_READ, "an observation", "it is not a record, so nothing is claimed")))
            continue
        asset = obs.get("asset")
        if not in_scope(asset, scope):
            facts.append((NO_MATCH, "REFUSED, outside the written scope: " + str(asset) + " is not an owned asset in this scope; nothing was scanned for it"))
            continue
        check = str(obs.get("check", ""))
        if check not in CHECKS:
            facts.append((NOT_READ, describe(NOT_READ, "a check in the list " + ",".join(CHECKS),
                                            repr(check) + " is not one, so nothing is claimed about " + str(asset))))
            continue
        if not obs.get("observed"):
            facts.append((NOT_READ, describe(NOT_READ, "an observation for " + str(asset) + "." + check,
                                            "there is none, so this check cannot be evaluated and is not counted as passing")))
            continue
        state = str(obs["observed"]).lower()
        if state in ("ok", "present", "valid", "internal"):
            facts.append((0, str(asset) + "." + check + ": " + state + " as observed"))
            continue
        findings.append({"asset": asset, "check": check, "observed": obs["observed"]})
        facts.append((NO_MATCH, "FINDING " + str(asset) + "." + check + ": " + str(obs["observed"])
                      + " (reported as observed, not as a judgement about what it means)"))
    codes = [c for c, _ in facts]
    worst = NOT_READ if NOT_READ in codes else (NO_MATCH if NO_MATCH in codes else 0)
    return worst, "\n".join(l for _, l in facts), findings


def suggest(finding, fix_catalog, scope):
    """A suggested fix comes from the pre-approved catalog. A finding may not invent one."""
    if not finding or scope is None:
        return NOT_READ, describe(NOT_READ, "a finding inside the written scope", "one is missing"), None
    if not in_scope(finding.get("asset"), scope):
        return NO_MATCH, "REFUSED: " + str(finding.get("asset")) + " is outside the written scope", None
    catalog = fix_catalog.get(finding.get("check")) if isinstance(fix_catalog, dict) else None
    if not catalog:
        return NOT_READ, describe(NOT_READ, "a pre-approved fix for check " + repr(finding.get("check")),
                                 "the catalog has none, so no fix is suggested"), None
    tier = "read-only" if str(catalog.get("kind")) == "read" else "write"
    return 0, ("SUGGESTED (not applied) " + str(catalog.get("fix")) + " for " + str(finding.get("asset"))
               + "." + str(finding.get("check")) + "; kind " + tier
               + (" — this touches production and needs an explicit approval before anything runs" if tier == "write" else "")), catalog


def approve(finding, catalog, approval):
    """Nothing that acts on production acts without a named approval for that change."""
    if not finding or not catalog:
        return NOT_READ, describe(NOT_READ, "a finding with a suggested fix", "one is missing")
    if str(catalog.get("kind")) != "write":
        return 0, "READ-ONLY, nothing to approve: " + str(catalog.get("fix"))
    if not approval or not approval.get("approved_by"):
        return NO_MATCH, ("NO ACTION: " + str(finding.get("asset")) + "." + str(finding.get("check"))
                          + " would touch production and no named approval exists for it; a suggestion is not a permission"), None
    if approval.get("for") != str(finding.get("asset")) + "." + str(finding.get("check")):
        return NO_MATCH, ("NO ACTION: the approval on record is for " + repr(approval.get("for"))
                          + ", not for " + str(finding.get("asset")) + "." + str(finding.get("check"))
                          + "; an approval only authorises the thing it names"), None
    return 0, ("APPLIED " + str(finding.get("asset")) + "." + str(finding.get("check")) + " by "
               + str(approval.get("approved_by")) + " at " + str(approval.get("at", "no time recorded")), True)


def verify(finding, rescan, applied):
    """A finding is closed only with evidence: the re-scan must show the thing is actually gone."""
    if not finding or not rescan:
        return NOT_READ, describe(NOT_READ, "the re-scan that proves the fix", "there is none, so nothing is closed"), None
    if not applied:
        return NO_MATCH, "NOT CLOSED: the fix was never applied; a suggestion is not a fix", None
    state = str(rescan.get("observed", "")).lower()
    if not state:
        return NOT_READ, describe(NOT_READ, "the re-scan result for " + str(finding.get("asset")),
                                 "it is not recorded, so nothing is closed"), None
    if state in ("ok", "present", "valid", "internal"):
        return 0, ("CLOSED " + str(finding.get("asset")) + "." + str(finding.get("check")) + " with evidence: the re-scan shows "
                   + state + " at " + str(rescan.get("at", "no time recorded"))), True
    return NO_MATCH, ("NOT CLOSED " + str(finding.get("asset")) + "." + str(finding.get("check"))
                      + ": the re-scan still shows " + str(rescan.get("observed")) + "; the finding stays open"), False
