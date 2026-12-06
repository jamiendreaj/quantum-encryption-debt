"""Guards on the measured numbers.

The README publishes a precision, a recall and an F1 for each arm. If a rule or
pattern edit moves those, this suite fails and the number gets re-published on
purpose rather than drifting quietly. Nothing is an improvement without a
measurement, and no measurement survives without a guard on it.
"""
import json
import pathlib
import sys

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "src"))

import grade as grade_mod  # noqa: E402
from taxonomy import Taxonomy  # noqa: E402

T = Taxonomy()
LABELS = grade_mod.load_labels()

# The published figures. Changing these is a deliberate act, not a side effect.
PUBLISHED = {
    "grep": {"precision": 0.846, "recall": 0.880, "f1": 0.863},
    "ast": {"precision": 1.000, "recall": 1.000, "f1": 1.000},
    "llm:claude-haiku-5-5": {"precision": 1.000, "recall": 1.000, "f1": 1.000},
    "llm:claude-sonnet-5-5": {"precision": 1.000, "recall": 1.000, "f1": 1.000},
    "llm:claude-opus-5-5": {"precision": 1.000, "recall": 1.000, "f1": 1.000},
}
TOLERANCE = 0.002


def scores():
    results, _ = grade_mod.grade_all(T, LABELS)
    return results


def test_every_arm_matches_its_published_numbers():
    r = scores()
    for arm, expected in PUBLISHED.items():
        for k, want in expected.items():
            assert abs(r[arm][k] - want) <= TOLERANCE, (
                "%s %s is %.4f, README publishes %.3f. If this change is "
                "intended, update both." % (arm, k, r[arm][k], want))


def test_the_parser_arm_beats_the_cheap_arm():
    """The claim the project rests on. If this ever flips, the recommendation
    in the README is wrong and has to change."""
    r = scores()
    assert r["ast"]["f1"] > r["grep"]["f1"]


def test_no_paid_model_beats_the_free_parser():
    """The headline finding, and the written prediction it confirmed.

    Paying bought no accuracy on this corpus. If a model ever does beat the
    parser here, that is a result worth publishing and this guard should fail
    loudly rather than let it pass unnoticed.
    """
    r = scores()
    for arm in r:
        if arm.startswith("llm:"):
            assert r[arm]["f1"] <= r["ast"]["f1"] + 1e-9, (
                "%s now beats the free parser (%.4f vs %.4f). That is a real "
                "finding: re-publish it instead of silencing this test."
                % (arm, r[arm]["f1"], r["ast"]["f1"]))


def test_the_model_arms_never_call_the_api_during_grading():
    """Grading reads cached responses. A test suite that could spend money on
    every run is a test suite nobody runs."""
    import scan_llm
    assert scan_llm.scan_text.__doc__ and "never calls the API" in scan_llm.scan_text.__doc__
    missing = [rel for rel in LABELS["files"]
               if scan_llm.load_cached("claude-opus-5-5", rel) is None]
    assert not missing, "no cached response for %s" % missing


def test_the_corpus_can_no_longer_separate_the_arms():
    """Four arms tie at 1.000, so the corpus is exhausted as a discriminator.

    This is stated as a limitation rather than a win, and this guard keeps the
    README from quietly dropping it while the tie stands.
    """
    r = scores()
    perfect = [a for a, v in r.items() if v["f1"] >= 1.0]
    if len(perfect) > 1:
        readme = (REPO / "README.md").read_text().lower()
        assert "exhausted" in readme or "cannot separate" in readme or "too easy" in readme, (
            "%d arms tie at 1.000 and the README no longer says the corpus "
            "cannot separate them" % len(perfect))


def test_the_perfect_score_is_treated_as_a_warning_not_a_result():
    """An arm scoring 1.000 on a corpus written by the same person means the
    corpus is exhausted as a discriminator, not that the arm is finished. This
    guard exists so the README caveat cannot be deleted while the score stands.
    """
    r = scores()
    if r["ast"]["f1"] >= 1.0:
        readme = (REPO / "README.md").read_text()
        assert "too easy" in readme or "exhausted" in readme, (
            "the parser arm scores 1.000 and the README no longer says the "
            "corpus is too small to separate the arms")


def test_the_corpus_has_not_shrunk():
    r = scores()
    assert r["grep"]["truth"] == 25, "labelled occurrences changed to %d" % r["grep"]["truth"]


def test_no_file_silently_fails_to_parse():
    """A file the parser cannot read is not a clean file."""
    r = scores()
    assert r["ast"]["unparsed_files"] == []


def test_the_decoy_lines_are_not_also_labelled_as_real():
    for rel, info in LABELS["files"].items():
        real = {o["line"] for o in info["occurrences"]}
        decoy = {d["line"] for d in info["decoy_lines"]}
        assert not (real & decoy), "%s: lines %s are labelled both ways" % (rel, real & decoy)


def test_every_labelled_file_exists_and_every_line_is_in_range():
    for rel, info in LABELS["files"].items():
        p = REPO / rel
        assert p.exists(), "labelled file missing: %s" % rel
        n = len(p.read_text().splitlines())
        for entry in info["occurrences"] + info["decoy_lines"]:
            assert 1 <= entry["line"] <= n, "%s:%d is outside the file (%d lines)" % (
                rel, entry["line"], n)


def test_the_labels_record_that_they_were_written_by_hand():
    policy = LABELS["_policy"]
    assert "hand-labelled" in policy["labelled_by"].lower()
    assert policy["unit"] and policy["decoys"]


def test_the_cheap_arms_known_weaknesses_are_still_the_known_weaknesses():
    """All three misses are aliased imports and all four wrong hits are
    comments or strings. That specific shape is the argument for the parser
    arm, so a change in it changes the argument."""
    r = scores()["grep"]
    missed = {(rel, line) for rel, line, _ in r["_fn"]}
    assert missed == {
        ("corpus/python/tricky_aliases.py", 13),
        ("corpus/python/tricky_aliases.py", 17),
        ("corpus/python/tricky_aliases.py", 21),
    }, "the misses changed: %s" % sorted(missed)
    assert r["false_positives"] == r["false_positives_on_decoy_lines"], (
        "a wrong hit landed somewhere other than a decoy line, which means the "
        "corpus is under-labelled rather than the scanner being imprecise")


def test_results_file_on_disk_agrees_with_a_fresh_run():
    """results/arms.json is what the README quotes. It must not go stale."""
    path = REPO / "results" / "arms.json"
    assert path.exists(), "results/arms.json is missing"
    saved = json.loads(path.read_text())
    fresh = scores()
    assert saved["corpus"]["occurrences"] == fresh["grep"]["truth"]
    for arm in PUBLISHED:
        assert arm in saved["arms"], "results file has no %s arm" % arm
        for k in ("precision", "recall", "f1", "true_positives",
                  "false_positives", "false_negatives"):
            assert saved["arms"][arm][k] == fresh[arm][k], (
                "%s %s on disk is %r, a fresh run gives %r"
                % (arm, k, saved["arms"][arm][k], fresh[arm][k]))
