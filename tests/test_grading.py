"""Guards on the measured numbers.

The README publishes a precision, a recall and an F1 for the cheap arm. If a
pattern edit moves those, this suite fails and the number gets re-published on
purpose rather than drifting quietly. Same rule as the baseline that the
headline claim rests on: nothing is an improvement without a measurement.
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

# The published figures for the grep arm. Changing these is a deliberate act.
PUBLISHED = {"precision": 0.846, "recall": 0.880, "f1": 0.863}
TOLERANCE = 0.002


def scores():
    found, _ = grade_mod.run_grep_arm(T, LABELS)
    return grade_mod.grade(found, LABELS)


def test_grep_arm_matches_the_published_numbers():
    r = scores()
    for k, expected in PUBLISHED.items():
        assert abs(r[k] - expected) <= TOLERANCE, (
            "%s is %.4f, README publishes %.3f. If this change is intended, "
            "update both." % (k, r[k], expected))


def test_the_corpus_has_not_shrunk():
    r = scores()
    assert r["truth"] == 25, "labelled occurrences changed to %d" % r["truth"]


def test_the_decoy_lines_are_not_also_labelled_as_real():
    """A line cannot be both a genuine occurrence and a decoy. If it were, the
    precision figure would be meaningless."""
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
    """Grading against labels produced by the tool under test proves only that
    the tool agrees with itself. The policy block says this did not happen, and
    this guard keeps that statement from being deleted quietly."""
    policy = LABELS["_policy"]
    assert "hand-labelled" in policy["labelled_by"].lower()
    assert policy["unit"] and policy["decoys"]


def test_the_known_weaknesses_are_still_the_known_weaknesses():
    """The three misses are all aliased imports and the four wrong hits are all
    comments or strings. That is the specific gap the parser arm exists to
    close, so if the shape of the failure changes, the plan changes with it."""
    r = scores()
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
    """results/grep-arm.json is what the README quotes. It must not go stale."""
    path = REPO / "results" / "grep-arm.json"
    assert path.exists(), "results/grep-arm.json is missing"
    saved = json.loads(path.read_text())
    r = scores()
    for k in ("precision", "recall", "f1", "truth", "true_positives",
              "false_positives", "false_negatives"):
        assert saved[k] == r[k], "%s on disk is %r, a fresh run gives %r" % (k, saved[k], r[k])
