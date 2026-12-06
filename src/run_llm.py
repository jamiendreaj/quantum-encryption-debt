"""Run the model arm against the corpus. This is the only script that spends money.

    ANTHROPIC_ENV_FILE=~/path/.env python src/run_llm.py --model claude-opus-5-5

Responses are cached under results/llm-cache/, so grading, the test suite and
CI all read from disk and never call the API. Re-running with the same model
and the same files overwrites the cache, which is the only way a published
number here changes.
"""
import argparse
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import scan_grep
import scan_llm
from taxonomy import Taxonomy

REPO = pathlib.Path(__file__).resolve().parent.parent


def main(argv=None):
    ap = argparse.ArgumentParser(description="Run the model arm. Spends money.")
    ap.add_argument("--model", action="append", default=None,
                    help="repeatable; defaults to all three priced models")
    ap.add_argument("--effort", default="high",
                    choices=("low", "medium", "high", "xhigh", "max"),
                    help="high by default, so a loss cannot be blamed on a cheap setting")
    ap.add_argument("--dry-run", action="store_true",
                    help="list what would be sent and stop")
    args = ap.parse_args(argv)

    models = args.model or list(scan_llm.PRICING)
    for m in models:
        if m not in scan_llm.PRICING:
            ap.error("no price on file for %s; add it to scan_llm.PRICING first, "
                     "because an uncosted run cannot answer the question" % m)

    taxonomy = Taxonomy()
    labels = json.loads((REPO / "corpus" / "labels.json").read_text())["files"]

    jobs = []
    for rel in sorted(labels):
        path = REPO / rel
        lang = scan_grep.LANG_BY_SUFFIX[path.suffix.lower()]
        jobs.append((rel, path.read_text(encoding="utf-8"), lang))

    print("%d files x %d models = %d calls, effort %s"
          % (len(jobs), len(models), len(jobs) * len(models), args.effort))
    for rel, text, lang in jobs:
        print("  %-42s %4d lines  %s" % (rel, len(text.splitlines()), lang))
    if args.dry_run:
        return 0

    import anthropic
    client = anthropic.Anthropic(api_key=scan_llm._load_key())

    grand_total = 0.0
    summary = {}
    for model in models:
        records = []
        print("\n=== %s ===" % model)
        for rel, text, lang in jobs:
            rec = scan_llm.run_one(client, model, rel, text, lang, taxonomy, args.effort)
            records.append(rec)
            print("  %-42s %3d findings  %5d in / %5d out  %5.1fs  %s"
                  % (rel, len(rec["findings"]),
                     rec["usage"]["input_tokens"], rec["usage"]["output_tokens"],
                     rec["seconds"], rec["stop_reason"]))
        cost, tokens = scan_llm.cost_of(records)
        grand_total += cost
        summary[model] = {
            "cost_usd": round(cost, 6),
            "input_tokens": tokens["input"],
            "output_tokens": tokens["output"],
            "files": len(records),
            "effort": args.effort,
        }
        print("  cost: $%.4f  (%d in, %d out)" % (cost, tokens["input"], tokens["output"]))

    out = REPO / "results" / "llm-cost.json"
    out.write_text(json.dumps(
        {"effort": args.effort, "per_model": summary,
         "total_usd": round(grand_total, 6),
         "pricing_per_mtok": scan_llm.PRICING,
         "pricing_read": "2026-12-06"}, indent=2) + "\n")
    print("\nTOTAL: $%.4f   wrote %s" % (grand_total, out.relative_to(REPO)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
