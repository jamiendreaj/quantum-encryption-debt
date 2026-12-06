"""quantum-encryption-debt: find the encryption a codebase will have to replace."""
import argparse
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import cbom as cbom_mod
import scan_ast
import scan_grep
from taxonomy import STATUS_ORDER, Taxonomy

VERSION = "0.2.0"

def scan_repo(root, taxonomy, arm):
    """Scan with the chosen arm.

    The default is the parser, because it is measurably better: 1.000 against
    0.863 on the corpus, and 2.2 times more findings on real code with every
    disagreement in the cheap arm's favour turning out to be a comment.

    Fallback is per file, not per run. A single file with a syntax error should
    not silently drop to the weaker arm for the whole repository, and should
    not vanish from the report either, so the files that fell back are counted
    and reported.
    """
    findings = []
    files_scanned = 0
    fell_back = []
    for path, lang in scan_grep.iter_source_files(root):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        files_scanned += 1
        try:
            label = str(path.relative_to(root))
        except ValueError:
            label = str(path)

        hits = None
        if arm in ("ast", "best"):
            hits = scan_ast.scan_text(text, lang, taxonomy, label)
            if hits is None:                      # unparseable
                if arm == "ast":
                    fell_back.append((label, "not scanned, could not be parsed"))
                    continue
                hits = scan_grep.scan_text(text, lang, taxonomy, label)
                fell_back.append((label, "could not be parsed, fell back to text search"))
        else:
            hits = scan_grep.scan_text(text, lang, taxonomy, label)
        findings.extend(hits)
    return findings, files_scanned, fell_back


ARM_DESCRIPTION = {
    "best": "parser, with a per-file fallback to text search",
    "ast": "parser only (Python AST; comment-stripped JavaScript)",
    "grep": "text search (the measured baseline)",
}

HEADLINE = {
    "quantum_vulnerable": "MUST BE REPLACED",
    "already_weak": "WEAK TODAY, SEPARATE PROBLEM",
    "quantum_resistant": "ALREADY POST-QUANTUM",
    "not_quantum_vulnerable": "FINE, NO ACTION",
}


def report(findings, files_scanned, taxonomy, root, show_lines, arm, fell_back):
    by_status = {}
    for f in findings:
        by_status.setdefault(taxonomy.status_of(f.family), []).append(f)

    out = []
    out.append("quantum-encryption-debt %s" % VERSION)
    out.append("scanned %s -- %d source files, %d findings"
               % (pathlib.Path(root).resolve().name, files_scanned, len(findings)))
    out.append("classified against %s (%s, %s)"
               % (taxonomy.source["document"], taxonomy.source["status"],
                  taxonomy.source["date_published"]))
    out.append("arm: %s" % ARM_DESCRIPTION[arm])
    if fell_back:
        out.append("")
        out.append("%d file%s the parser could not read:"
                   % (len(fell_back), "" if len(fell_back) == 1 else "s"))
        for label, why in fell_back[:10]:
            out.append("  %s  (%s)" % (label, why))
        if len(fell_back) > 10:
            out.append("  ... and %d more" % (len(fell_back) - 10))
    out.append("")

    vulnerable = len(by_status.get("quantum_vulnerable", []))
    if vulnerable:
        out.append("%d place%s use%s encryption that NIST deprecates after 2030."
                   % (vulnerable, "" if vulnerable == 1 else "s",
                      "s" if vulnerable == 1 else ""))
    else:
        out.append("No quantum-vulnerable public-key cryptography found.")
    out.append("")

    for status in STATUS_ORDER:
        hits = by_status.get(status)
        if not hits:
            continue
        out.append("%s  (%s)" % (HEADLINE[status], taxonomy.statuses[status]["label"]))
        out.append("-" * 72)
        by_family = {}
        for h in hits:
            by_family.setdefault(h.family, []).append(h)
        for fid in sorted(by_family):
            fam_hits = by_family[fid]
            line = "  %-28s %4d hit%s   %s" % (
                taxonomy.name_of(fid), len(fam_hits),
                " " if len(fam_hits) == 1 else "s",
                taxonomy.citation(fid))
            out.append(line)
            targets = taxonomy.migrate_to(fid)
            if targets and status == "quantum_vulnerable":
                out.append("  %-28s replace with: %s" % ("", ", ".join(targets)))
            if show_lines:
                for h in sorted(fam_hits, key=lambda h: (h.path, h.line))[:show_lines]:
                    out.append("      %s:%d  [%s]  %s" % (h.path, h.line, h.confidence, h.evidence[:90]))
                if len(fam_hits) > show_lines:
                    out.append("      ... and %d more" % (len(fam_hits) - show_lines))
        out.append("")

    if vulnerable:
        out.append("Deadlines that apply:")
        for d in taxonomy.deadlines():
            out.append("  %s  %s" % (d["date"], d["requirement"]))
            out.append("              applies to: %s" % d["applies_to"])
        out.append("")
    return "\n".join(out)


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="quantum-encryption-debt",
        description="Find the encryption a codebase will have to replace, "
                    "classified against NIST IR 8547.")
    ap.add_argument("path", help="repository or directory to scan")
    ap.add_argument("--cbom", metavar="FILE",
                    help="write a CycloneDX 1.6 cryptographic bill of materials here")
    ap.add_argument("--json", metavar="FILE", dest="json_out",
                    help="write raw findings as JSON here")
    ap.add_argument("--arm", choices=("best", "ast", "grep"), default="best",
                    help="which scanner to use. 'best' is the parser with a "
                         "per-file fallback to text search, and is the default. "
                         "'grep' is the measured baseline, kept so the two can "
                         "be compared on your own code.")
    ap.add_argument("--show", type=int, default=0, metavar="N",
                    help="show up to N example lines per algorithm")
    ap.add_argument("--fail-on-vulnerable", action="store_true",
                    help="exit 1 if any quantum-vulnerable algorithm is found (for CI)")
    ap.add_argument("--quiet", action="store_true", help="suppress the report")
    args = ap.parse_args(argv)

    root = pathlib.Path(args.path)
    if not root.exists():
        ap.error("no such path: %s" % args.path)

    taxonomy = Taxonomy()
    problems = taxonomy.sanity_check()
    if problems:
        print("rules are inconsistent:", file=sys.stderr)
        for p in problems:
            print("  " + p, file=sys.stderr)
        return 2

    findings, files_scanned, fell_back = scan_repo(root, taxonomy, args.arm)

    if not args.quiet:
        print(report(findings, files_scanned, taxonomy, root, args.show,
                     args.arm, fell_back))

    if args.json_out:
        pathlib.Path(args.json_out).write_text(json.dumps(
            {"tool": "quantum-encryption-debt", "version": VERSION, "arm": args.arm,
             "files_scanned": files_scanned,
             "files_not_parsed": [l for l, _ in fell_back],
             "findings": [f.as_dict() for f in findings]}, indent=2))
        print("wrote %s" % args.json_out)

    if args.cbom:
        bom = cbom_mod.build(findings, taxonomy, root, VERSION)
        errors = cbom_mod.validate(bom)
        pathlib.Path(args.cbom).write_text(json.dumps(bom, indent=2))
        if errors:
            print("WARNING: CBOM does not validate against CycloneDX 1.6:", file=sys.stderr)
            for e in errors[:10]:
                print("  " + e, file=sys.stderr)
            return 2
        print("wrote %s -- %d cryptographic assets, validates against CycloneDX 1.6"
              % (args.cbom, len(bom["components"])))

    if args.fail_on_vulnerable:
        if any(taxonomy.status_of(f.family) == "quantum_vulnerable" for f in findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
