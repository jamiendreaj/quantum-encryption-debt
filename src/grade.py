"""Grade an arm against the hand-labelled corpus.

The whole point of the project is this file. Anyone can write a crypto scanner;
the question is whether it finds what is there without inventing what is not.
Precision and recall against labels written by hand are the only way to say.

Run:  python src/grade.py
"""
import argparse
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import scan_grep
from taxonomy import Taxonomy

REPO = pathlib.Path(__file__).resolve().parent.parent


def load_labels():
    return json.loads((REPO / "corpus" / "labels.json").read_text())


def run_grep_arm(taxonomy, labels):
    """Scan exactly the labelled files, so the comparison is on one fixed set."""
    found = set()
    by_file = {}
    for rel in labels["files"]:
        path = REPO / rel
        lang = scan_grep.LANG_BY_SUFFIX[path.suffix.lower()]
        text = path.read_text(encoding="utf-8")
        hits = scan_grep.scan_text(text, lang, taxonomy, rel)
        by_file[rel] = hits
        for h in hits:
            found.add((rel, h.line, h.family))
    return found, by_file


def grade(found, labels):
    truth = set()
    decoys = {}
    for rel, info in labels["files"].items():
        for o in info["occurrences"]:
            truth.add((rel, o["line"], o["family"]))
        decoys[rel] = {d["line"]: d["why"] for d in info["decoy_lines"]}

    tp = found & truth
    fp = found - truth
    fn = truth - found

    precision = len(tp) / len(found) if found else 0.0
    recall = len(tp) / len(truth) if truth else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0

    on_decoy = [x for x in fp if x[1] in decoys.get(x[0], {})]

    return {
        "found": len(found), "truth": len(truth),
        "true_positives": len(tp), "false_positives": len(fp), "false_negatives": len(fn),
        "precision": round(precision, 4), "recall": round(recall, 4), "f1": round(f1, 4),
        "false_positives_on_decoy_lines": len(on_decoy),
        "_fp": sorted(fp), "_fn": sorted(fn), "_fp_decoy": sorted(on_decoy),
        "_decoys": decoys,
    }


def main(argv=None):
    ap = argparse.ArgumentParser(description="Grade scanner arms against the labelled corpus.")
    ap.add_argument("--json", dest="json_out", metavar="FILE", help="write the scores here")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args(argv)

    taxonomy = Taxonomy()
    labels = load_labels()
    found, _ = run_grep_arm(taxonomy, labels)
    r = grade(found, labels)

    if not args.quiet:
        print("corpus: %d labelled occurrences across %d files, %d decoy lines"
              % (r["truth"], len(labels["files"]), sum(len(v) for v in r["_decoys"].values())))
        print()
        print("arm: grep (regular expressions over raw text)")
        print("  reported          %d" % r["found"])
        print("  correct           %d" % r["true_positives"])
        print("  wrong             %d  (of which %d landed on a decoy line)"
              % (r["false_positives"], r["false_positives_on_decoy_lines"]))
        print("  missed            %d" % r["false_negatives"])
        print("  precision         %.3f" % r["precision"])
        print("  recall            %.3f" % r["recall"])
        print("  F1                %.3f" % r["f1"])
        print()
        if r["_fn"]:
            print("MISSED:")
            for rel, line, fam in r["_fn"]:
                print("  %s:%d  %s" % (rel, line, fam))
            print()
        if r["_fp"]:
            print("WRONG:")
            for rel, line, fam in r["_fp"]:
                tag = "  <-- decoy line: " + r["_decoys"][rel][line] if line in r["_decoys"].get(rel, {}) else ""
                print("  %s:%d  %s%s" % (rel, line, fam, tag))
            print()

    if args.json_out:
        out = {k: v for k, v in r.items() if not k.startswith("_")}
        out["arm"] = "grep"
        out["corpus_files"] = sorted(labels["files"])
        pathlib.Path(args.json_out).write_text(json.dumps(out, indent=2) + "\n")
        print("wrote %s" % args.json_out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
