"""Grade every arm against the hand-labelled corpus, on one scoreboard.

The whole point of the project is this file. Anyone can write a crypto scanner;
the question is whether it finds what is there without inventing what is not.
Precision and recall against labels written by hand are the only way to say,
and running both arms on one fixed corpus is the only way to compare them.

Run:  python src/grade.py
"""
import argparse
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import functools

import scan_ast
import scan_grep
import scan_llm
from taxonomy import Taxonomy

REPO = pathlib.Path(__file__).resolve().parent.parent

ARMS = {
    "grep": ("regular expressions over raw text", scan_grep.scan_text),
    "ast": ("Python AST with resolved imports; comment-stripped JavaScript", scan_ast.scan_text),
}

# One arm per model whose responses are cached on disk. Models that were never
# run simply do not appear, so the scoreboard never shows a model a zero it did
# not earn.
for _model in scan_llm.PRICING:
    if (scan_llm.CACHE_DIR / _model).is_dir():
        ARMS["llm:" + _model] = (
            "%s, effort high, from cached responses" % _model,
            functools.partial(scan_llm.scan_text, model=_model),
        )


def load_labels():
    return json.loads((REPO / "corpus" / "labels.json").read_text())


def run_arm(arm, taxonomy, labels):
    """Scan exactly the labelled files, so every arm faces one fixed set."""
    _, scan_text = ARMS[arm]
    found = set()
    unparsed = []
    for rel in labels["files"]:
        path = REPO / rel
        lang = scan_grep.LANG_BY_SUFFIX[path.suffix.lower()]
        hits = scan_text(path.read_text(encoding="utf-8"), lang, taxonomy, rel)
        if hits is None:
            unparsed.append(rel)
            continue
        for h in hits:
            found.add((rel, h.line, h.family))
    return found, unparsed


def truth_and_decoys(labels):
    """The three sets grading needs.

    required   one entry per labelled occurrence, each with the set of families
               that satisfy it: the labelled one plus any alternates
    acceptable every (line, family) that is not an error: required families,
               their alternates, and the permissible extras
    decoys     lines that name an algorithm without using one
    """
    required = {}
    acceptable = set()
    decoys = {}
    for rel, info in labels["files"].items():
        for o in info["occurrences"]:
            fams = {o["family"]} | set(o.get("alternates", []))
            required[(rel, o["line"], o["family"])] = fams
            for f in fams:
                acceptable.add((rel, o["line"], f))
        for perm in info.get("permissible", []):
            acceptable.add((rel, perm["line"], perm["family"]))
        decoys[rel] = {d["line"]: d["why"] for d in info["decoy_lines"]}
    return required, acceptable, decoys


def grade(found, labels):
    """Precision and recall with alternates honoured.

    An occurrence is satisfied by any family that identifies it, because both
    members of each alternate pair are quantum-vulnerable on the same NIST
    timeline: the migration answer is the same either way. A reported pair is
    wrong only if it is neither required, nor an alternate, nor permissible.

    Before alternates existed, this function marked three arms wrong for
    answers that were defensible, which flattered the two free arms.
    """
    required, acceptable, decoys = truth_and_decoys(labels)

    satisfied = set()
    for key, fams in required.items():
        rel, line, _ = key
        if any((rel, line, f) in found for f in fams):
            satisfied.add(key)

    fp = {x for x in found if x not in acceptable}
    fn = {k for k in required if k not in satisfied}
    # Hits that are defensible but not required: neither credited nor charged.
    neutral = {x for x in found if x in acceptable} - {
        (rel, line, fam) for (rel, line, fam) in satisfied}

    charged = len(found) - len(neutral)
    precision = (charged - len(fp)) / charged if charged else 0.0
    recall = len(satisfied) / len(required) if required else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    on_decoy = [x for x in fp if x[1] in decoys.get(x[0], {})]

    return {
        "found": len(found), "truth": len(required),
        "true_positives": len(satisfied), "false_positives": len(fp),
        "false_negatives": len(fn), "neutral_hits": len(neutral),
        "precision": round(precision, 4), "recall": round(recall, 4), "f1": round(f1, 4),
        "false_positives_on_decoy_lines": len(on_decoy),
        "_fp": sorted(fp), "_fn": sorted(fn), "_decoys": decoys,
    }


def _costs():
    """What each arm cost to run on this corpus. The free arms are free."""
    path = REPO / "results" / "llm-cost.json"
    if not path.exists():
        return {}
    data = json.loads(path.read_text())
    return {"llm:" + m: v["cost_usd"] for m, v in data["per_model"].items()}


def grade_all(taxonomy=None, labels=None):
    taxonomy = taxonomy or Taxonomy()
    labels = labels or load_labels()
    out = {}
    for arm in ARMS:
        found, unparsed = run_arm(arm, taxonomy, labels)
        r = grade(found, labels)
        r["unparsed_files"] = unparsed
        r["cost_usd"] = _costs().get(arm)
        if arm.startswith("llm:"):
            model = arm.split(":", 1)[1]
            r["invented_families"] = scan_llm.invalid_families(model, labels["files"], taxonomy)
        out[arm] = r
    return out, labels


def main(argv=None):
    ap = argparse.ArgumentParser(description="Grade scanner arms against the labelled corpus.")
    ap.add_argument("--json", dest="json_out", metavar="FILE", help="write the scores here")
    ap.add_argument("--detail", action="store_true", help="list every miss and wrong hit")
    args = ap.parse_args(argv)

    results, labels = grade_all()
    n_decoy = sum(len(v["decoy_lines"]) for v in labels["files"].values())

    print("corpus: %d labelled occurrences across %d files, %d decoy lines"
          % (results["grep"]["truth"], len(labels["files"]), n_decoy))
    print()
    costs = _costs()
    print("%-24s %9s %7s %7s %6s %6s %10s" %
          ("arm", "precision", "recall", "F1", "wrong", "missed", "cost"))
    print("-" * 78)
    for arm, r in results.items():
        c = costs.get(arm)
        print("%-24s %9.3f %7.3f %7.3f %6d %6d %10s"
              % (arm, r["precision"], r["recall"], r["f1"],
                 r["false_positives"], r["false_negatives"],
                 ("$%.4f" % c) if c is not None else "free"))
    print()
    for arm, r in results.items():
        print("%-24s %s" % (arm, ARMS[arm][0]))
        if r.get("invented_families"):
            print("%-24s   invented %d algorithm name(s) not in the taxonomy"
                  % ("", len(r["invented_families"])))
    print()

    if args.detail:
        for arm, r in results.items():
            if r["_fn"]:
                print("%s MISSED:" % arm)
                for rel, line, fam in r["_fn"]:
                    print("  %s:%d  %s" % (rel, line, fam))
            if r["_fp"]:
                print("%s WRONG:" % arm)
                for rel, line, fam in r["_fp"]:
                    why = r["_decoys"].get(rel, {}).get(line)
                    print("  %s:%d  %s%s" % (rel, line, fam,
                                             "  <-- decoy: " + why if why else ""))
            if not r["_fn"] and not r["_fp"]:
                print("%s: no misses, no wrong hits on this corpus." % arm)
            print()

    if args.json_out:
        payload = {
            "corpus": {"occurrences": results["grep"]["truth"],
                       "files": sorted(labels["files"]),
                       "decoy_lines": n_decoy},
            "arms": {arm: {k: v for k, v in r.items() if not k.startswith("_")}
                     for arm, r in results.items()},
        }
        pathlib.Path(args.json_out).write_text(json.dumps(payload, indent=2) + "\n")
        print("wrote %s" % args.json_out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
