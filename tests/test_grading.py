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
