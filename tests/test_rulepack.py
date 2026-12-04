import os
import tempfile

from zdp import rulepack
from zdp.outcomes import NO_MATCH, NOT_READ

PACK = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "detections", "sigma")


def test_the_example_pack_agrees_with_its_manifest():
    code, line, ids = rulepack.verify(PACK)
    assert code == 0 and len(ids) == 2 and "fields present" in line and "listed in the manifest" in line


def test_a_manifest_naming_a_rule_the_pack_does_not_have_is_not_a_pass():
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "manifest.json"), "w", encoding="utf-8") as fh:
            fh.write('{"rules": ["ghost-rule"]}')
        code, line, ids = rulepack.verify(d)
        assert code == NO_MATCH and "ghost-rule" in line and "not a pass" in line


def test_a_rule_file_the_manifest_does_not_list_is_named_not_skipped():
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "manifest.json"), "w", encoding="utf-8") as fh:
            fh.write('{"rules": []}')
        with open(os.path.join(d, "r.yml"), "w", encoding="utf-8") as fh:
            fh.write("id: extra-rule\ntitle: t\nlogsource: mail\ndetection: x\n")
        code, _, ids = rulepack.verify(d)
        assert code == NOT_READ, "a manifest that lists nothing cannot be checked against anything"
        code2, line2, _ = rulepack.check(os.path.join(d, "r.yml"), ["other"])
        assert code2 == NO_MATCH and "NOT listed in the manifest" in line2


def test_a_rule_missing_a_field_the_converter_needs_cannot_be_converted():
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "r.yml")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("id: r\ntitle: t\n")
        code, line, _ = rulepack.check(path, ["r"])
        assert code == NOT_READ and "missing logsource,detection" in line and "cannot be converted" in line


def test_control_a_rule_with_the_fields_the_converter_needs_is_read_as_a_fact():
    code, line, parsed = rulepack.check(os.path.join(PACK, "zdp-inbox-redirect-changed.yml"),
                                        ["zdp-inbox-redirect-changed"])
    assert code == 0 and parsed["id"] == "zdp-inbox-redirect-changed"
    assert "pySigma's job, not this module's" in line, "the claim is field presence, not that the rule translates"


def test_an_empty_pack_against_a_manifest_that_names_rules_is_a_real_absence():
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "manifest.json"), "w", encoding="utf-8") as fh:
            fh.write('{"rules": ["ghost-rule"]}')
        code, line, _ = rulepack.verify(d)
        assert code == NO_MATCH and "the pack holds no rule files" in line and "ghost-rule" in line
