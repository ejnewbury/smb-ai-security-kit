"""Phase 4 — the rule pack and what the wiring actually claims.

Sigma is used as the rule format; the engine that turns a Sigma rule into a query is not rebuilt here. This
module only checks the two things that can be checked without an engine:

1. **The manifest matches the files present.** A rule the manifest names but the pack does not contain is an
   absence, not a pass. A file in the pack that the manifest does not list is named, not skipped.
2. **A rule carries the fields the converter needs** — an id, a title, a logsource, a detection block. This is
   a field-presence check on text. It is not a claim that the rule is valid Sigma or that it will translate;
   that belongs to pySigma, which is the piece the deployment reuses.

Nothing here is presented as a semantic check, and a rule that cannot be checked is reported as such.
"""

import os
import re

from .outcomes import NO_MATCH, NOT_READ, describe

REQUIRED_FIELDS = ("id", "title", "logsource", "detection")


def read_manifest(path):
    import json
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError) as exc:
        return NOT_READ, None, describe(NOT_READ, "the rule-pack manifest", "it could not be read (" + type(exc).__name__ + ")")
    if not isinstance(data, dict) or not data.get("rules"):
        return NOT_READ, None, describe(NOT_READ, "a manifest that lists rules", "it lists none, so nothing can be checked")
    return 0, [str(r) for r in data["rules"]], ("MANIFEST " + str(len(data["rules"])) + " rules listed")


def check(path, manifest_ids):
    """Field presence by text, and whether the file is the one the manifest says is there."""
    try:
        with open(path, "r", encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        return NOT_READ, describe(NOT_READ, "rule file " + str(path), "it could not be read (" + type(exc).__name__ + ")"), None
    found = {}
    for field in REQUIRED_FIELDS:
        m = re.search(r"^" + field + r"\s*:\s*(.+)$", text, re.MULTILINE)
        if m:
            found[field] = m.group(1).strip()
    missing = [f for f in REQUIRED_FIELDS if f not in found]
    if missing:
        return NOT_READ, describe(NOT_READ, "the fields " + ",".join(REQUIRED_FIELDS), "missing " + ",".join(missing) + "; a rule that cannot be read cannot be converted"), None
    listed = str(found["id"]) in (manifest_ids or [])
    line = ("RULE " + repr(found["id"]) + ": fields present — title " + repr(found["title"]) +
            ", logsource " + repr(found["logsource"]) + ", " +
            ("listed in the manifest" if listed else "NOT listed in the manifest") +
            " (field presence by text; conversion is pySigma's job, not this module's)")
    if not listed:
        return NO_MATCH, line + "; the pack and the manifest do not agree", found
    return 0, line, found


def verify(pack_dir, manifest_path=None):
    """Every rule the manifest names must be present; every file present must be named by the manifest."""
    manifest_path = manifest_path or os.path.join(pack_dir, "manifest.json")
    code, ids, line = read_manifest(manifest_path)
    if code != 0:
        return code, line, []
    files = sorted(f for f in os.listdir(pack_dir) if f.endswith(".yml") or f.endswith(".yaml"))
    if not files:
        # We did look at the pack, so an empty pack against a manifest that names rules is a real absence,
        # not an inability to look.
        if ids:
            return NO_MATCH, line + "\n" + ("NOT PRESENT: the pack holds no rule files, so " + ",".join(ids) +
                                            " are not there; a manifest that names a rule the pack does not have is not a pass"), []
        return NOT_READ, line + "\n" + describe(NOT_READ, "rule files to check", "the pack holds none and the manifest names none, so nothing can be compared"), []
    facts = [line]
    codes = [0]
    checked = []
    for f in files:
        c, l, parsed = check(os.path.join(pack_dir, f), ids)
        codes.append(c)
        facts.append(l)
        if parsed:
            checked.append(parsed["id"])
    absent = [i for i in ids if i not in checked]
    if absent:
        codes.append(NO_MATCH)
        facts.append("NOT PRESENT: the manifest names " + ",".join(absent) + " and the pack does not contain them; a manifest that names a rule the pack does not have is not a pass")
    worst = NOT_READ if NOT_READ in codes else (NO_MATCH if NO_MATCH in codes else 0)
    return worst, "\n".join(facts), checked
