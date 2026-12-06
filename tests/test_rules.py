"""Guards on the rules files. These exist because every claim this tool makes
about NIST guidance comes from rules/, so a typo there is a wrong answer
delivered confidently."""
import json
import pathlib
import re
import sys

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "src"))

from taxonomy import STATUS_ORDER, Taxonomy  # noqa: E402

T = Taxonomy()


def test_taxonomy_is_self_consistent():
    assert T.sanity_check() == []


def test_every_pattern_compiles_and_names_a_real_family():
    for lang in ("python", "javascript"):
        pats = T.patterns_for(lang)
        assert pats, "no patterns for %s" % lang
        for p in pats:
            re.compile(p["regex"])
            assert p["family"] in T.families
            assert p["confidence"] in ("high", "medium")
            assert p["kind"] in ("import", "call", "literal")


def test_classification_cites_a_primary_source():
    s = T.source
    for field in ("document", "status", "date_published", "landing_page", "pdf", "retrieved"):
        assert s.get(field), "missing provenance field %r" % field
    assert s["landing_page"].startswith("https://csrc.nist.gov/")
    assert s["status"] == "Final"


def test_every_family_has_a_status_that_exists():
    for fid, f in T.families.items():
        assert f["status"] in T.statuses
        assert f["status"] in STATUS_ORDER


def test_quantum_vulnerable_families_name_a_migration_target():
    """A finding with no replacement named is a complaint, not advice."""
    for fid, f in T.families.items():
        if f["status"] == "quantum_vulnerable":
            assert f["migrate_to"], "%s is vulnerable but names nothing to move to" % fid


def test_post_quantum_families_are_not_told_to_migrate():
    for fid, f in T.families.items():
        if f["status"] == "quantum_resistant":
            assert f["migrate_to"] == [], "%s is already a target" % fid


def test_the_nist_timeline_is_the_one_in_ir_8547():
    """2030 and 2035 are the two dates the whole report turns on. If either
    changes, that is a real change to the product and not a silent edit."""
    dates = {d["id"]: d["date"] for d in T.deadlines()}
    assert dates["nist-2030"] == "2030-12-31"
    assert dates["nist-2035"] == "2035-12-31"
    for d in T.deadlines():
        assert d["source"], "deadline %s has no source" % d["id"]


def test_the_three_vulnerable_signature_families_are_present():
    """IR 8547 Table 2 lists exactly ECDSA, EdDSA and RSA. Missing one means a
    scan reports a clean bill of health it has not earned."""
    sig = {T.families[f]["name"] for f in T.families
           if T.families[f]["status"] == "quantum_vulnerable"
           and T.families[f]["primitive"] == "signature"}
    assert {"ECDSA", "EdDSA", "RSA"} <= sig


def test_ed25519_is_not_mistaken_for_post_quantum():
    """The most tempting wrong answer in the whole domain: Ed25519 is modern,
    fast and widely recommended, and IR 8547 Table 2 deprecates it anyway."""
    assert T.status_of("eddsa") == "quantum_vulnerable"


def test_symmetric_algorithms_are_not_flagged_for_migration():
    for fid in ("aes", "sha2", "sha3"):
        assert T.status_of(fid) == "not_quantum_vulnerable"


def test_classically_broken_hashes_are_not_counted_as_quantum_findings():
    """Reporting SHA-1 as a post-quantum problem would inflate the headline
    number with something that has been broken since 2017 for other reasons."""
    for fid in ("sha1", "md5", "dsa"):
        assert T.status_of(fid) == "already_weak"
