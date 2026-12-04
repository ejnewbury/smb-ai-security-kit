from zdp import selfaudit
from zdp.outcomes import NO_MATCH, NOT_READ

SCOPE = {"assets": [{"asset": "edge-01", "kind": "network"}, {"asset": "mail.example", "kind": "domain"}],
         "allow_write": False}
CATALOG = {"spf": {"fix": "publish the missing SPF record", "kind": "write"},
           "certificate_expiry": {"fix": "report it in the daily brief", "kind": "read"}}


def test_an_asset_outside_the_written_scope_is_refused_not_scanned():
    code, line, findings = selfaudit.selfscan([{"asset": "somewhere-else", "check": "spf", "observed": "missing"}],
                                             None, SCOPE)
    assert code == NOT_READ, "an empty observation list proves nothing"
    code, line, findings = selfaudit.selfscan([{"asset": "somewhere-else", "check": "spf", "observed": "missing"}],
                                              [{"asset": "somewhere-else", "check": "spf", "observed": "missing"}], SCOPE)
    assert code == NO_MATCH and "outside the written scope" in line and "somewhere-else" in line
    assert not findings


def test_read_only_by_default_a_write_needs_a_named_approval():
    finding = {"asset": "mail.example", "check": "spf", "observed": "missing"}
    code, line, _ = selfaudit.suggest(finding, CATALOG, SCOPE)
    assert code == 0 and "SUGGESTED (not applied)" in line and "needs an explicit approval" in line
    code2, line2, applied = selfaudit.approve(finding, CATALOG["spf"], None)
    assert code2 == NO_MATCH and "no named approval exists" in line2 and "a suggestion is not a permission" in line2
    assert not applied
    code3, line3, _ = selfaudit.approve(finding, CATALOG["spf"], {"for": "edge-01.spf", "approved_by": "the operator"})
    assert code3 == NO_MATCH and "not for mail.example.spf" in line3


def test_nothing_new_is_reported_as_nothing_new_not_as_a_risk():
    code, matched, line = selfaudit.brief([{"cve": "CVE-1", "product": "something the client does not run",
                                            "affected": ["9.9"]}], [{"product": "Fortinet FortiOS", "version": "7.4.1",
                                                                    "asset": "edge-01"}])
    assert code == NO_MATCH and line.startswith("SILENT") and "nothing is sent" in line and not matched


def test_a_matched_brief_names_the_cve_and_the_asset():
    code, matched, line = selfaudit.brief([{"cve": "CVE-2", "product": "Fortinet FortiOS", "affected": ["7.4.1"]}],
                                          [{"product": "Fortinet FortiOS", "version": "7.4.1", "asset": "edge-01"}])
    assert code == 0 and "CVE-2 on edge-01" in line and len(matched) == 1


def test_an_unevaluated_check_is_not_counted_as_passing():
    code, line, findings = selfaudit.selfscan([{"asset": "edge-01"}], [{"asset": "edge-01", "check": "spf"}], SCOPE)
    assert code == NOT_READ and "cannot be evaluated" in line and "not counted as passing" in line
    assert not findings


def test_a_finding_is_not_closed_without_a_re_scan_that_shows_the_change():
    finding = {"asset": "mail.example", "check": "spf", "observed": "missing"}
    code, line, closed = selfaudit.verify(finding, None, True)
    assert code == NOT_READ and "nothing is closed" in line and not closed
    code2, line2, closed2 = selfaudit.verify(finding, {"observed": "missing", "at": "2026-12-04T10:00:00Z"}, True)
    assert code2 == NO_MATCH and "stays open" in line2 and not closed2
    code3, line3, closed3 = selfaudit.verify(finding, {"observed": "ok", "at": "2026-12-04T10:00:00Z"}, True)
    assert code3 == 0 and "CLOSED" in line3 and closed3


def test_control_a_check_that_is_actually_ok_passes_on_purpose():
    code, line, findings = selfaudit.selfscan([{"asset": "edge-01"}],
                                              [{"asset": "edge-01", "check": "dmarc", "observed": "present"}], SCOPE)
    assert code == 0 and "present as observed" in line and not findings
