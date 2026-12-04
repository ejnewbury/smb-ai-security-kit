from zdp import match
from zdp.outcomes import NO_MATCH, NOT_READ

INV = [{"product": "nginx-ingress", "version": "1.19", "asset": "proxy-01", "asset_class": "edge_device"},
       {"product": "open-remote-mfa", "asset": "vpn-01"}]
ADV = [{"cve": "CVE-9", "product": "nginx", "affected": ["1.19"], "published": "2026-12-01T00:00:00Z"}]


def test_a_similar_name_is_not_the_same_product():
    code, hits, line = match.match(INV, ADV)
    assert code == NO_MATCH and not hits
    assert "considered and not matched" in line and "proxy-01" in line


def test_a_row_without_a_version_is_an_absence_not_a_clean_result():
    inv = [{"product": "nginx", "asset": "proxy-02"}]
    code, hits, line = match.match([{"product": "nginx", "asset": "proxy-02"}], ADV)
    # the row is not usable as data, so the run reports the absence instead of a no-match
    assert code == NOT_READ and "could not be judged" in line


def test_a_version_outside_the_affected_set_is_a_useful_no_match():
    inv = [{"product": "nginx", "version": "1.25", "asset": "proxy-03", "asset_class": "edge_device"}]
    code, hits, line = match.match(inv, ADV)
    assert code == NO_MATCH and "outside the affected set" in line


def test_the_two_kinds_of_silence_do_not_share_a_code():
    inv = [{"product": "nginx", "version": "1.19", "asset": "a", "asset_class": "edge_device"},
           {"product": "open-remote-mfa", "asset": "b"}]
    code, hits, line = match.match(inv, [ADV[0],
                                         {"cve": "CVE-8", "product": "open-remote-mfa", "affected": ["x"], "published": "t"}])
    assert code == NOT_READ and hits, "a real match and an unreadable row must both be in the report"
    assert "NO MATCH" not in line or "could not be judged" in line
