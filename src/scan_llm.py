"""The model arm: ask Claude to find the encryption, and record what it cost.

This arm exists to answer one question with a number rather than a feeling:
does paying a frontier model find quantum-vulnerable encryption better than a
free parser does?

Three design choices that keep the comparison fair:

  1. The model is given the same algorithm families the other arms use, from
     the same rules file. It is not asked to invent a taxonomy and then graded
     against mine, which would measure agreement rather than ability.
  2. It runs at high effort. A cheap setting would make a loss meaningless, and
     the whole point is that a loss should be hard to argue with.
  3. Responses are cached to disk. Grading reads the cache, so the test suite
     and CI never spend money, and a published number can be re-checked
     without paying for it again.
"""
import json
import os
import pathlib
import sys
import time
from typing import List

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

from scan_grep import Finding
from taxonomy import Taxonomy

REPO = pathlib.Path(__file__).resolve().parent.parent
CACHE_DIR = REPO / "results" / "llm-cache"

# Per million tokens, from the Claude API pricing table, read 2026-12-06.
# Stored here so a cost in the README can be recomputed rather than trusted.
PRICING = {
    "claude-haiku-5-5": {"input": 0.10, "output": 0.50},
    "claude-sonnet-5-5": {"input": 2.00, "output": 10.00},
    "claude-opus-5-5": {"input": 4.00, "output": 20.00},
}

DEFAULT_MODEL = "claude-opus-5-5"

SYSTEM = """\
You are auditing source code for a post-quantum cryptography migration.

Your job: report every line that USES or INTRODUCES one of the algorithm
families listed below. Both the import and the call site count, because a
migration has to change both.

Rules that decide correctness here:

- Report a line only if that line actually uses or introduces the algorithm.
  A comment, a docstring, a variable name, or a string that merely MENTIONS an
  algorithm is not a use. Do not report those.
- If a line uses cryptography without naming any algorithm, do not report it.
  You cannot identify the family from that line alone.
- An aliased import still counts. If a module is imported under another name,
  report both the import line and the lines that use the alias.
- Report each (line, family) pair at most once.

Use only these family ids:
{families}
"""

USER = """\
File: {path}
Language: {lang}

{numbered}
"""


def _load_key():
    """Key from the environment, or from a .env file the caller names.

    Deliberately not a hardcoded path. An earlier project of mine shipped the
    location of a personal key file in a public repository, which is a thing
    you only publish once.
    """
    key = os.environ.get("ANTHROPIC_API_KEY")
    if key:
        return key
    override = os.environ.get("ANTHROPIC_ENV_FILE")
    candidates = [pathlib.Path(override)] if override else [REPO / ".env"]
    for path in candidates:
        try:
            for line in path.read_text().splitlines():
                line = line.strip()
                if line.startswith("ANTHROPIC_API_KEY="):
                    return line.split("=", 1)[1].strip().strip("'\"")
        except OSError:
            continue
    raise SystemExit(
        "No API key. Set ANTHROPIC_API_KEY, or point ANTHROPIC_ENV_FILE at a "
        "file containing ANTHROPIC_API_KEY=..."
    )


def _schema():
    from pydantic import BaseModel

    class Hit(BaseModel):
        line: int
        family: str
        why: str

    class FileFindings(BaseModel):
        findings: List[Hit]

    return FileFindings


def _numbered(text):
    return "\n".join("%4d | %s" % (i, l) for i, l in enumerate(text.splitlines(), 1))


def cache_path(model, rel):
    safe = rel.replace("/", "__")
    return CACHE_DIR / model / (safe + ".json")


def load_cached(model, rel):
    p = cache_path(model, rel)
    if p.exists():
        return json.loads(p.read_text())
    return None


def run_one(client, model, rel, text, lang, taxonomy, effort="high"):
    """One API call for one file. Returns the raw record, and caches it."""
    FileFindings = _schema()
    families = "\n".join(
        "  %-16s %s" % (fid, taxonomy.name_of(fid)) for fid in sorted(taxonomy.families)
    )
    t0 = time.perf_counter()
    response = client.messages.parse(
        model=model,
        max_tokens=8000,
        system=SYSTEM.format(families=families),
        output_config={"effort": effort},
        messages=[{
            "role": "user",
            "content": USER.format(path=rel, lang=lang, numbered=_numbered(text)),
        }],
        output_format=FileFindings,
    )
    elapsed = time.perf_counter() - t0

    parsed = response.parsed_output
    u = response.usage
    record = {
        "model": model,
        "effort": effort,
        "path": rel,
        "stop_reason": response.stop_reason,
        "usage": {
            "input_tokens": u.input_tokens,
            "output_tokens": u.output_tokens,
        },
        "seconds": round(elapsed, 3),
        "findings": [h.model_dump() for h in parsed.findings] if parsed else [],
    }
    p = cache_path(model, rel)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(record, indent=2) + "\n")
    return record


def cost_of(records):
    """Dollars, from token counts times list prices. No estimates."""
    total = 0.0
    tokens = {"input": 0, "output": 0}
    for r in records:
        price = PRICING[r["model"]]
        tokens["input"] += r["usage"]["input_tokens"]
        tokens["output"] += r["usage"]["output_tokens"]
        total += r["usage"]["input_tokens"] / 1e6 * price["input"]
        total += r["usage"]["output_tokens"] / 1e6 * price["output"]
    return total, tokens


def scan_text(text, lang, taxonomy, path_label, model=None):
    """Grading entry point. Reads the cache only; never calls the API.

    A grading pass that could silently spend money is a grading pass nobody
    runs twice.
    """
    model = model or os.environ.get("QED_LLM_MODEL") or DEFAULT_MODEL
    record = load_cached(model, path_label)
    if record is None:
        return None
    known = set(taxonomy.families)
    out = []
    seen = set()
    for h in record["findings"]:
        fam = h.get("family")
        line = h.get("line")
        if fam not in known or not isinstance(line, int):
            continue            # a hallucinated family is dropped, and counted below
        if (line, fam) in seen:
            continue
        seen.add((line, fam))
        out.append(Finding(path=path_label, line=line, family=fam,
                           confidence="high", kind="llm",
                           evidence=(h.get("why") or "")[:200], arm="llm"))
    return out


def invalid_families(model, labels, taxonomy):
    """Families the model invented that are not in the taxonomy.

    Worth counting separately: a scanner that returns an algorithm nobody asked
    about is a different failure from one that misses a line.
    """
    bad = []
    known = set(taxonomy.families)
    for rel in labels:
        rec = load_cached(model, rel)
        if not rec:
            continue
        for h in rec["findings"]:
            if h.get("family") not in known:
                bad.append((rel, h.get("line"), h.get("family")))
    return bad
