"""old-locks: find the encryption a codebase will have to replace."""
import argparse
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import cbom as cbom_mod
import scan_grep
from taxonomy import STATUS_ORDER, Taxonomy

VERSION = "0.1.0"

HEADLINE = {
    "quantum_vulnerable": "MUST BE REPLACED",
    "already_weak": "WEAK TODAY, SEPARATE PROBLEM",
    "quantum_resistant": "ALREADY POST-QUANTUM",
    "not_quantum_vulnerable": "FINE, NO ACTION",
}


def report(findings, files_scanned, taxonomy, root, show_lines):
    by_status = {}
    for f in findings:
        by_status.setdefault(taxonomy.status_of(f.family), []).append(f)

    out = []
    out.append("old-locks %s" % VERSION)
    out.append("scanned %s -- %d source files, %d findings"
               % (pathlib.Path(root).resolve().name, files_scanned, len(findings)))
    out.append("classified against %s (%s, %s)"
               % (taxonomy.source["document"], taxonomy.source["status"],
                  taxonomy.source["date_published"]))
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
        prog="old-locks",
        description="Find the encryption a codebase will have to replace, "
                    "classified against NIST IR 8547.")
    ap.add_argument("path", help="repository or directory to scan")
    ap.add_argument("--cbom", metavar="FILE",
                    help="write a CycloneDX 1.6 cryptographic bill of materials here")
    ap.add_argument("--json", metavar="FILE", dest="json_out",
                    help="write raw findings as JSON here")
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

    findings, files_scanned = scan_grep.scan(root, taxonomy)

    if not args.quiet:
        print(report(findings, files_scanned, taxonomy, root, args.show))

    if args.json_out:
        pathlib.Path(args.json_out).write_text(json.dumps(
            {"tool": "old-locks", "version": VERSION,
             "files_scanned": files_scanned,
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
