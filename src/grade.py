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

import scan_ast
import scan_grep
from taxonomy import Taxonomy

REPO = pathlib.Path(__file__).resolve().parent.parent

ARMS = {
    "grep": ("regular expressions over raw text", scan_grep.scan_text),
    "ast": ("Python AST with resolved imports; comment-stripped JavaScript", scan_ast.scan_text),
}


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
    truth = set()
    decoys = {}
    for rel, info in labels["files"].items():
        for o in info["occurrences"]:
            truth.add((rel, o["line"], o["family"]))
        decoys[rel] = {d["line"]: d["why"] for d in info["decoy_lines"]}
    return truth, decoys


def grade(found, labels):
    truth, decoys = truth_and_decoys(labels)
    tp, fp, fn = found & truth, found - truth, truth - found

    precision = len(tp) / len(found) if found else 0.0
    recall = len(tp) / len(truth) if truth else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    on_decoy = [x for x in fp if x[1] in decoys.get(x[0], {})]

    return {
        "found": len(found), "truth": len(truth),
        "true_positives": len(tp), "false_positives": len(fp), "false_negatives": len(fn),
        "precision": round(precision, 4), "recall": round(recall, 4), "f1": round(f1, 4),
        "false_positives_on_decoy_lines": len(on_decoy),
        "_fp": sorted(fp), "_fn": sorted(fn), "_decoys": decoys,
    }


def grade_all(taxonomy=None, labels=None):
    taxonomy = taxonomy or Taxonomy()
    labels = labels or load_labels()
    out = {}
    for arm in ARMS:
        found, unparsed = run_arm(arm, taxonomy, labels)
        r = grade(found, labels)
        r["unparsed_files"] = unparsed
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
    print("%-6s %9s %9s %9s %7s %7s %7s" %
          ("arm", "precision", "recall", "F1", "found", "wrong", "missed"))
    print("-" * 62)
    for arm, r in results.items():
        print("%-6s %9.3f %9.3f %9.3f %7d %7d %7d"
              % (arm, r["precision"], r["recall"], r["f1"],
                 r["found"], r["false_positives"], r["false_negatives"]))
    print()
    for arm, r in results.items():
        print("%s: %s" % (arm, ARMS[arm][0]))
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
