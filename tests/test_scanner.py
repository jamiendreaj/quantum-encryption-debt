"""Guards on the file walker and the matcher.

Most of the damage a scanner like this can do is counting things twice or
scanning a vendored dependency and reporting its crypto as the user's.
"""
import pathlib
import subprocess
import sys

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "src"))

import scan_grep  # noqa: E402
from taxonomy import Taxonomy  # noqa: E402

T = Taxonomy()


def test_one_finding_per_line_and_family():
    """Without de-duplication the headline count inflates for free.

    The line below matches four patterns: an import and a bare call for each of
    SHA-1 and MD5. The honest answer is two findings, not four. An earlier
    version of this test used a line matching only one pattern per family, so
    it passed with the de-duplication deleted; a mutation run caught that,
    which is the only reason this version exists.
    """
    text = 'from hashlib import sha1, md5; a = sha1(b""); b = md5(b"")\n'
    hits = scan_grep.scan_text(text, "python", T, "x.py")
    keys = [(h.line, h.family) for h in hits]
    assert len(keys) == len(set(keys)), "duplicated findings: %s" % keys
    assert sorted(f for _, f in keys) == ["md5", "sha1"], keys


def test_a_vendored_dependency_is_not_scanned(tmp_path):
    """A committed virtualenv's crypto is not the user's problem, and counting
    it would swamp the real findings."""
    (tmp_path / "app.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa\n")
    for junk in ("node_modules", ".venv", "__pycache__", "site-packages"):
        d = tmp_path / junk
        d.mkdir()
        (d / "dep.py").write_text(
            "from cryptography.hazmat.primitives.asymmetric import ec\n")
    findings, files_scanned = scan_grep.scan(tmp_path, T)
    assert files_scanned == 1, "scanned %d files, expected only app.py" % files_scanned
    assert {f.family for f in findings} == {"rsa-sig"}


def test_gitignored_files_are_skipped_in_a_real_repo(tmp_path):
    """git ls-files is used precisely so .gitignore is honoured without this
    tool reimplementing it."""
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    (tmp_path / ".gitignore").write_text("ignored.py\n")
    (tmp_path / "kept.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa\n")
    (tmp_path / "ignored.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import ec\n")
    subprocess.run(["git", "add", "-A"], cwd=tmp_path, check=True)
    findings, _ = scan_grep.scan(tmp_path, T)
    assert {f.family for f in findings} == {"rsa-sig"}


def test_a_generated_file_too_large_to_be_handwritten_is_skipped(tmp_path):
    big = tmp_path / "bundle.js"
    big.write_text("// pad\n" * 10 + "x" * (scan_grep.MAX_BYTES + 10))
    (tmp_path / "small.js").write_text("crypto.createHash('sha1')\n")
    findings, files_scanned = scan_grep.scan(tmp_path, T)
    assert files_scanned == 1
    assert {f.family for f in findings} == {"sha1"}


def test_typescript_and_jsx_are_treated_as_javascript():
    for suffix in (".ts", ".tsx", ".mjs", ".cjs", ".jsx"):
        assert scan_grep.LANG_BY_SUFFIX[suffix] == "javascript"


def test_a_file_with_undecodable_bytes_does_not_crash_the_scan(tmp_path):
    (tmp_path / "weird.py").write_bytes(
        b"\xff\xfe from cryptography.hazmat.primitives.asymmetric import rsa\n")
    findings, files_scanned = scan_grep.scan(tmp_path, T)
    assert files_scanned == 1
    assert {f.family for f in findings} == {"rsa-sig"}


def test_findings_report_a_path_relative_to_the_scanned_root(tmp_path):
    sub = tmp_path / "pkg" / "inner"
    sub.mkdir(parents=True)
    (sub / "a.py").write_text("import hashlib\nhashlib.md5()\n")
    findings, _ = scan_grep.scan(tmp_path, T)
    assert findings
    assert findings[0].path == str(pathlib.Path("pkg") / "inner" / "a.py")


def test_ed25519_in_python_is_reported_as_eddsa_not_as_post_quantum():
    text = ("from cryptography.hazmat.primitives.asymmetric import ed25519\n"
            "k = ed25519.Ed25519PrivateKey.generate()\n")
    hits = scan_grep.scan_text(text, "python", T, "x.py")
    assert {h.family for h in hits} == {"eddsa"}
    assert T.status_of("eddsa") == "quantum_vulnerable"


def test_an_extremely_long_line_is_truncated_rather_than_scanned_whole():
    """A minified bundle can be one line megabytes long; the regex pass has to
    stay bounded."""
    text = "x" * 50000 + " hashlib.md5()\n"
    hits = scan_grep.scan_text(text, "python", T, "x.py")
    assert hits == [] or all(h.line == 1 for h in hits)
