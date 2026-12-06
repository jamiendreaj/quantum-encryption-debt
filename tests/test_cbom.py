"""Guards on the CycloneDX output. "Emits CycloneDX 1.6" is only worth saying
if something checks it, so these validate real output against the vendored
schema rather than trusting the shape of the dict."""
import json
import pathlib
import sys

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "src"))

import cbom as cbom_mod  # noqa: E402
import scan_grep  # noqa: E402
from taxonomy import Taxonomy  # noqa: E402

T = Taxonomy()


def corpus_findings():
    findings = []
    for rel in ("corpus/python/pyca_basic.py", "corpus/python/tricky_aliases.py",
                "corpus/javascript/node_crypto.js"):
        p = REPO / rel
        lang = scan_grep.LANG_BY_SUFFIX[p.suffix.lower()]
        findings.extend(scan_grep.scan_text(p.read_text(), lang, T, rel))
    return findings


def test_the_vendored_schema_is_the_real_cyclonedx_schema():
    s = json.loads(cbom_mod.SCHEMA_PATH.read_text())
    assert s["$id"] == "http://cyclonedx.org/schema/bom-1.6.schema.json"
    assert "cryptoProperties" in s["definitions"]


def test_cbom_validates_against_the_schema():
    bom = cbom_mod.build(corpus_findings(), T, REPO / "corpus", "test")
    errors = cbom_mod.validate(bom)
    assert errors == [], "CBOM failed schema validation: %s" % errors[:5]


def test_cbom_is_not_empty_for_a_corpus_full_of_crypto():
    bom = cbom_mod.build(corpus_findings(), T, REPO / "corpus", "test")
    assert len(bom["components"]) >= 6
    assert bom["specVersion"] == "1.6"
    assert bom["bomFormat"] == "CycloneDX"


def test_every_component_is_a_cryptographic_asset_with_a_known_primitive():
    schema = json.loads(cbom_mod.SCHEMA_PATH.read_text())
    allowed = set(schema["definitions"]["cryptoProperties"]["properties"]
                  ["algorithmProperties"]["properties"]["primitive"]["enum"])
    bom = cbom_mod.build(corpus_findings(), T, REPO / "corpus", "test")
    for c in bom["components"]:
        assert c["type"] == "cryptographic-asset"
        assert c["cryptoProperties"]["assetType"] == "algorithm"
        assert c["cryptoProperties"]["algorithmProperties"]["primitive"] in allowed


def test_every_family_maps_to_a_primitive():
    """A family added to the rules without a CycloneDX primitive would crash
    the CBOM writer on the first repo that uses it."""
    for fid in T.families:
        assert fid in cbom_mod.PRIMITIVE, "family %s has no CycloneDX primitive" % fid
        assert cbom_mod.PRIMITIVE[fid] in cbom_mod.FUNCTIONS


def test_security_level_is_zero_only_where_nist_says_so():
    """The schema defines 0 as 'none of the categories are met'. Saying that
    about AES-256 would be a lie in a machine-readable field."""
    for fid in T.families:
        level = cbom_mod._security_level(T, fid)
        if T.status_of(fid) in ("quantum_vulnerable", "already_weak"):
            assert level == 0, "%s should be level 0" % fid
        else:
            assert level is None, (
                "%s claims a security category, but the category depends on a "
                "parameter set a text scan does not recover" % fid)


def test_cbom_is_deterministic_so_two_runs_can_be_diffed():
    f = corpus_findings()
    a = cbom_mod.build(f, T, REPO / "corpus", "test")
    b = cbom_mod.build(f, T, REPO / "corpus", "test")
    assert a["serialNumber"] == b["serialNumber"]
    assert [c["bom-ref"] for c in a["components"]] == [c["bom-ref"] for c in b["components"]]


def test_the_cbom_records_where_its_classification_came_from():
    bom = cbom_mod.build(corpus_findings(), T, REPO / "corpus", "test")
    props = {p["name"]: p["value"] for p in bom["metadata"]["properties"]}
    assert "NIST IR 8547" in props["quantum-encryption-debt:classification-source"]
    assert props["quantum-encryption-debt:classification-url"].startswith("https://csrc.nist.gov/")


def test_every_component_carries_evidence():
    """A CBOM entry with no file and line is an assertion. With them it is a
    finding somebody can go and check."""
    bom = cbom_mod.build(corpus_findings(), T, REPO / "corpus", "test")
    for c in bom["components"]:
        occ = c["evidence"]["occurrences"]
        assert occ
        for o in occ:
            assert ":" in o["location"]
