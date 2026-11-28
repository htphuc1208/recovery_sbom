"""Multi-label gap classification and factorial attribution of lost alerts (study/)."""
import json
import pytest
from study.inventory import parse_sbom, label_components
from study.analyze import attribute

REF = {"org.example:library-a": {"g": "org.example", "a": "library-a", "v": "1.2.0", "scope": "compile", "depth": 0,
                                 "source": "pom", "confidence": "code", "parent": None}}


def _labels(tmp_path, comp):
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.5",
           "metadata": {"component": {"group": "org.example", "name": "app", "version": "1", "bom-ref": "root"}},
           "components": [comp]}
    p = tmp_path / "s.json"
    p.write_text(json.dumps(doc))
    sb = parse_sbom(p)
    labels, _ = label_components(sb["components"], REF, set(), False)
    return labels[0]["flags"]


def test_no_group_no_purl_unknown_version_carries_both_labels(tmp_path):
    # the example from the review: identifier and version missing on the same component
    flags = _labels(tmp_path, {"name": "library-a", "version": "UNKNOWN", "bom-ref": "x"})
    assert "D1" not in flags
    assert {"D2-nogroup", "D2-nopurl", "D3-missing"} <= set(flags)


def test_identifier_only_and_version_only(tmp_path):
    assert _labels(tmp_path, {"name": "library-a", "version": "1.2.0", "bom-ref": "x"}) == ["D2-nogroup", "D2-nopurl"]
    assert _labels(tmp_path, {"group": "org.example", "name": "library-a", "version": "UNKNOWN",
                              "purl": "pkg:maven/org.example/library-a", "bom-ref": "x"}) == ["D3-missing"]


def test_no_group_wrong_version(tmp_path):
    assert _labels(tmp_path, {"name": "library-a", "version": "1.0.0", "bom-ref": "x"}) == ["D2-nogroup", "D2-nopurl", "D3-wrong"]


def test_other_group_with_other_concrete_version_is_another_library(tmp_path):
    # asm:asm 3.1 vs org.ow2.asm:asm 9.1
    flags = _labels(tmp_path, {"group": "other", "name": "library-a", "version": "0.9",
                               "purl": "pkg:maven/other/library-a@0.9", "bom-ref": "x"})
    assert flags == ["D1"]


AL = ("org.example:library-a", "CVE-1")


def _A(found_in, scanner="osv"):
    variants = ("pub", "canon", "ref", "fixD1", "fixD2", "fixD3", "fixD23", "fixall")
    return {(scanner, v): ({AL} if v in found_in or v == "ref" else set()) for v in variants}


FL = ["D2-nogroup", "D2-nopurl", "D3-missing"]


@pytest.mark.parametrize("found_in,att,mech,s2,s3", [
    ({"fixD23", "fixall"}, "D2&D3", "M-absent", 0.5, 0.5),              # only the joint repair works
    ({"fixD2", "fixD23", "fixall"}, "D2&D3", "M-absent", 0.5, 0.5),     # identifier alone: name-only match
    ({"fixD3", "fixD23", "fixall"}, "D3", "M-absent", 0.0, 1.0),
    ({"fixD2", "fixD3", "fixD23", "fixall"}, "D3", "M-absent", 0.0, 1.0),      # D2 alone is name-only
    (set(), "none", "M-other", 0.0, 0.0),
])
def test_attribution_two_labels(found_in, att, mech, s2, s3):
    r = attribute(AL, "osv", _A(found_in), FL)
    assert (r["attribution"], r["mechanism"]) == (att, mech)
    assert (r["share_D2"], r["share_D3"], r["share_D1"]) == (s2, s3, 0.0)


def test_either_repair_suffices():
    # non-canonical purl and version only in the field: canonicalising the purl or filling the version both work
    r = attribute(AL, "osv", _A({"fixD2", "fixD3", "fixD23", "fixall"}), ["D2-purlform", "D3-fieldonly"])
    assert (r["attribution"], r["share_D2"], r["share_D3"]) == ("D2|D3", 0.5, 0.5)


def test_mixed_mechanism_and_canon():
    r = attribute(AL, "osv", _A({"fixD23", "fixall"}), ["D2-nogroup", "D3-wrong"])
    assert r["mechanism"] == "M-absent+M-wrong"
    r = attribute(AL, "osv", _A({"canon", "fixD2", "fixD23", "fixall"}), ["D2-purlform"])
    assert (r["attribution"], r["mechanism"]) == ("D2", "M-ignored")
    # same missing field, different mechanism: version only in the purl (information present) vs nowhere
    r = attribute(AL, "trivy", _A({"canon", "fixD3", "fixD23", "fixall"}, "trivy"), ["D3-fieldonly"])
    assert (r["attribution"], r["mechanism"]) == ("D3", "M-ignored")
    r = attribute(AL, "osv", _A({"canon", "fixD3", "fixD23", "fixall"}), ["D3-missing"])
    assert (r["attribution"], r["mechanism"], r["name_only_match"]) == ("D3", "M-absent", True)


def test_name_only_match_does_not_count_as_recovery():
    # no groupId, no purl, version UNKNOWN; repairing the identifier alone lets the scanner match the name only
    r = attribute(AL, "osv", _A({"fixD2", "fixD23", "fixall"}), FL)
    assert (r["attribution"], r["share_D2"], r["share_D3"], r["name_only_match"]) == ("D2&D3", 0.5, 0.5, True)


def test_single_label():
    r = attribute(AL, "osv", _A({"fixD1", "fixall"}), ["D1"])
    assert (r["attribution"], r["mechanism"], r["share_D1"]) == ("D1", "M-absent", 1.0)
