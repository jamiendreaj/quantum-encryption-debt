"""Break one guarded fact at a time and check the suite notices.

A test suite nobody has tried to defeat is decoration. This deletes or corrupts
one thing the tests are supposed to protect, runs them, and reports whether
anything failed. Anything listed as NOT CAUGHT is a fact with no guard on it.

    python tools/mutate.py

WARNING: this reverts the working tree with `git checkout -- .` between
mutations, so uncommitted work is destroyed. It refuses to start on a dirty
tree, because during development it silently reverted the very test fix it had
just prompted, and the run then reported the same hole twice.
"""
import json
import pathlib
import re
import subprocess
import sys

REPO = pathlib.Path(__file__).resolve().parent.parent
PY_BIN = str(REPO / ".venv" / "bin" / "python")
if not pathlib.Path(PY_BIN).exists():
    PY_BIN = sys.executable


def run_tests():
    r = subprocess.run([PY_BIN, "-I", "-m", "pytest", "tests/", "-q", "--no-header", "-x"],
                       cwd=REPO, capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr


def revert():
    subprocess.run(["git", "checkout", "--", "."], cwd=REPO, check=True)


def require_clean_tree():
    out = subprocess.run(["git", "status", "--porcelain"], cwd=REPO,
                         capture_output=True, text=True).stdout.strip()
    if out:
        print("refusing to run: the working tree has uncommitted changes, and this\n"
              "script reverts the tree between mutations, which would destroy them.\n")
        print(out)
        sys.exit(2)


def edit_json(rel, fn):
    p = REPO / rel
    d = json.loads(p.read_text())
    fn(d)
    p.write_text(json.dumps(d, indent=2) + "\n")


def edit_text(rel, old, new):
    p = REPO / rel
    s = p.read_text()
    assert old in s, "mutation target not found in %s" % rel
    p.write_text(s.replace(old, new, 1))


def m_eddsa_safe():
    def f(d):
        for x in d["families"]:
            if x["id"] == "eddsa":
                x["status"] = "quantum_resistant"
                x["migrate_to"] = []
    edit_json("rules/nist_ir_8547.json", f)


def m_wrong_deadline():
    def f(d):
        for x in d["deadlines"]:
            if x["id"] == "nist-2035":
                x["date"] = "2036-12-31"
    edit_json("rules/nist_ir_8547.json", f)


def m_drop_dedup():
    edit_text("src/scan_grep.py",
              "            if (lineno, family) in seen:\n                continue\n", "")


def m_aes_claims_security_level():
    edit_text("src/cbom.py",
              'if status in ("quantum_vulnerable", "already_weak"):\n        return 0',
              'if status in ("quantum_vulnerable", "already_weak", "not_quantum_vulnerable"):\n        return 0')


def m_drop_hashlib_import_pattern():
    def f(d):
        d["python"] = [x for x in d["python"]
                       if not (x["family"] == "sha1" and "from\\s+hashlib" in x["regex"])]
    edit_json("rules/patterns.json", f)


def m_scan_node_modules():
    edit_text("src/scan_grep.py", '".git", "node_modules",', '".git",')


def m_break_primitive_map():
    edit_text("src/cbom.py", '    "ml-kem": "kem",\n', "")


def m_decoy_also_labelled_real():
    def f(d):
        d["files"]["corpus/python/tricky_aliases.py"]["occurrences"].append(
            {"line": 26, "family": "rsa-sig", "why": "mutation"})
    edit_json("corpus/labels.json", f)


def m_delete_provenance():
    def f(d):
        d["_source"]["landing_page"] = ""
    edit_json("rules/nist_ir_8547.json", f)


def m_stale_results_file():
    def f(d):
        d["arms"]["grep"]["f1"] = 0.999
    edit_json("results/arms.json", f)


# -- the parser arm: revert each fix that comparing arms on real code forced --

def m_forget_the_mlkem_module():
    """The worst possible failure: reporting no post-quantum cryptography in a
    file that has it."""
    def f(d):
        d["python"].pop("cryptography.hazmat.primitives.asymmetric.mlkem", None)
    edit_json("rules/qualified_names.json", f)


def m_let_ecdh_be_swallowed_by_ecdsa():
    def f(d):
        d["python"].pop("cryptography.hazmat.primitives.asymmetric.ec.ECDH", None)
    edit_json("rules/qualified_names.json", f)


def m_treat_optional_import_as_a_rebind():
    edit_text("src/scan_ast.py",
              "        if isinstance(node.value, ast.Constant) and node.value.value is None:\n"
              "            self.generic_visit(node)\n            return\n", "")


def m_walk_into_a_matched_chain():
    edit_text("src/scan_ast.py",
              '                self._add(node.lineno, fam, "call")\n                return\n',
              '                self._add(node.lineno, fam, "call")\n')


def m_report_collection_line_instead_of_element_line():
    edit_text("src/scan_ast.py",
              "            return [(e.value, e.lineno) for e in node.elts",
              "            return [(e.value, node.lineno) for e in node.elts")


def m_drop_the_unparseable_guard():
    """Returning no findings for a file that could not be parsed reports a
    clean bill of health the tool has not earned."""
    edit_text("src/scan_ast.py",
              "        except SyntaxError:\n", "        except SyntaxError:\n            return []\n")


MUTATIONS = [
    ("Ed25519 reclassified as post-quantum", m_eddsa_safe),
    ("the 2035 disallow date moved to 2036", m_wrong_deadline),
    ("per-line de-duplication removed", m_drop_dedup),
    ("AES claims a NIST security category", m_aes_claims_security_level),
    ("the hashlib import pattern deleted", m_drop_hashlib_import_pattern),
    ("node_modules no longer skipped", m_scan_node_modules),
    ("ML-KEM loses its CycloneDX primitive", m_break_primitive_map),
    ("a decoy line also labelled as real", m_decoy_also_labelled_real),
    ("the NIST source URL emptied", m_delete_provenance),
    ("the published F1 on disk falsified", m_stale_results_file),
    ("the ML-KEM module forgotten by the parser", m_forget_the_mlkem_module),
    ("ec.ECDH swallowed by the ECDSA prefix", m_let_ecdh_be_swallowed_by_ecdsa),
    ("an optional import treated as a rebind", m_treat_optional_import_as_a_rebind),
    ("a matched attribute chain walked into", m_walk_into_a_matched_chain),
    ("a tuple element reported on the tuple's line", m_report_collection_line_instead_of_element_line),
    ("an unparseable file reported as clean", m_drop_the_unparseable_guard),
]


def main():
    require_clean_tree()
    rc, _ = run_tests()
    if rc != 0:
        print("baseline suite is not green; fix that before mutating")
        return 1
    print("baseline: green\n")

    unnoticed = []
    for name, fn in MUTATIONS:
        revert()
        try:
            fn()
        except AssertionError as e:
            print("  SKIP        %-45s (%s)" % (name, e))
            continue
        rc, out = run_tests()
        if rc == 0:
            print("  NOT CAUGHT  %s" % name)
            unnoticed.append(name)
        else:
            first = ""
            for line in out.splitlines():
                m = re.match(r"FAILED (\S+)", line) or re.match(r"(tests/\S+::\S+)", line)
                if m:
                    first = m.group(1)
                    break
            print("  caught      %-45s %s" % (name, first.split("::")[-1]))
    revert()
    print("\n%d of %d mutations caught" % (len(MUTATIONS) - len(unnoticed), len(MUTATIONS)))
    if unnoticed:
        print("NOT CAUGHT:", unnoticed)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
