"""The cheap arm: regular expressions over the raw text of each file.

This is the baseline the other arms have to beat. It is deliberately the
dumbest thing that could work -- no parsing, no imports resolved, no
understanding of aliases. If it wins anyway, that is the finding.
"""
import os
import pathlib
import re
import subprocess

LANG_BY_SUFFIX = {
    ".py": "python", ".pyi": "python",
    ".js": "javascript", ".jsx": "javascript",
    ".ts": "javascript", ".tsx": "javascript",
    ".mjs": "javascript", ".cjs": "javascript",
}

SKIP_DIRS = {
    ".git", "node_modules", ".venv", "venv", "env", "__pycache__",
    "dist", "build", ".next", ".tox", ".mypy_cache", ".pytest_cache",
    "site-packages", ".terraform", "vendor", "coverage",
}

MAX_BYTES = 2_000_000  # a file bigger than this is generated, not written


class Finding:
    __slots__ = ("path", "line", "family", "confidence", "kind", "evidence", "arm")

    def __init__(self, path, line, family, confidence, kind, evidence, arm):
        self.path = path
        self.line = line
        self.family = family
        self.confidence = confidence
        self.kind = kind
        self.evidence = evidence
        self.arm = arm

    def key(self):
        """What counts as the same finding when two arms are compared."""
        return (self.path, self.line, self.family)

    def as_dict(self):
        return {
            "path": self.path, "line": self.line, "family": self.family,
            "confidence": self.confidence, "kind": self.kind,
            "evidence": self.evidence, "arm": self.arm,
        }


def iter_source_files(root):
    """Prefer git's own file list: it already honours .gitignore, which is
    how we avoid scanning a committed virtualenv and reporting its crypto."""
    root = pathlib.Path(root).resolve()
    tracked = None
    if (root / ".git").exists():
        try:
            out = subprocess.run(
                ["git", "-C", str(root), "ls-files", "-z"],
                capture_output=True, check=True, timeout=60,
            ).stdout
            tracked = [root / p for p in out.decode("utf-8", "replace").split("\0") if p]
        except (subprocess.SubprocessError, OSError):
            tracked = None

    if tracked is not None:
        candidates = tracked
    else:
        candidates = []
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
            for fn in filenames:
                candidates.append(pathlib.Path(dirpath) / fn)

    for p in candidates:
        lang = LANG_BY_SUFFIX.get(p.suffix.lower())
        if not lang:
            continue
        if any(part in SKIP_DIRS for part in p.parts):
            continue
        try:
            if not p.is_file() or p.stat().st_size > MAX_BYTES:
                continue
        except OSError:
            continue
        yield p, lang


def scan_text(text, lang, taxonomy, path_label):
    """Apply every pattern for this language. One finding per (line, family)
    so that two patterns matching the same RSA call do not inflate the count."""
    compiled = [
        (p["family"], p["confidence"], p["kind"], re.compile(p["regex"]))
        for p in taxonomy.patterns_for(lang)
    ]
    seen = set()
    out = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        if len(line) > 4000:
            line = line[:4000]
        for family, confidence, kind, rx in compiled:
            if (lineno, family) in seen:
                continue
            m = rx.search(line)
            if m:
                seen.add((lineno, family))
                out.append(Finding(
                    path=path_label, line=lineno, family=family,
                    confidence=confidence, kind=kind,
                    evidence=line.strip()[:200], arm="grep",
                ))
    return out


def scan(root, taxonomy):
    root = pathlib.Path(root).resolve()
    findings = []
    files_scanned = 0
    for path, lang in iter_source_files(root):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        files_scanned += 1
        try:
            label = str(path.relative_to(root))
        except ValueError:
            label = str(path)
        findings.extend(scan_text(text, lang, taxonomy, label))
    return findings, files_scanned
