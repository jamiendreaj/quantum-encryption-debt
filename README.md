# old-locks

Finds the encryption a codebase will have to replace, and says so against a
published standard instead of an opinion.

In December 2026 the NSA told organisations to move faster to post-quantum
encryption, Cloudflare's CEO said to treat RSA and elliptic-curve cryptography
as potentially compromised, and Bitcoin fell to a two-year low. None of that
told anybody which lines of their own code were the problem.

That is the gap this fills. It is not new cryptography. Nobody should write new
cryptography, and a tool claiming to would be a reason not to trust it. The
replacement algorithms already exist as US federal standards. The hard part,
and the part almost nobody has done, is finding out what you currently have.

```
$ old-locks ./paramiko
scanned paramiko -- 70 source files, 149 findings
classified against NIST IR 8547, Transition to Post-Quantum Cryptography Standards (Final, October 2026)

103 places use encryption that NIST deprecates after 2030.

MUST BE REPLACED  (Quantum-vulnerable)
------------------------------------------------------------------------
  Elliptic Curve DH and MQV (key-establishment)    4 hits   NIST IR 8547 Table 4, SP 800-56A
                               replace with: ML-KEM (FIPS 203)
  ECDSA (signature)              32 hits   NIST IR 8547 Table 2, FIPS 186
                               replace with: ML-DSA (FIPS 204), SLH-DSA (FIPS 205)
  EdDSA (signature)              16 hits   NIST IR 8547 Table 2, FIPS 186
                               replace with: ML-DSA (FIPS 204), SLH-DSA (FIPS 205)
  RSA (signature)                51 hits   NIST IR 8547 Table 2, FIPS 186
                               replace with: ML-DSA (FIPS 204), SLH-DSA (FIPS 205)

[trimmed: the report continues with the weak, post-quantum and no-action sections]
```

## What it classifies against

Every verdict comes from **NIST IR 8547, Transition to Post-Quantum
Cryptography Standards**, final, published October 2026
([landing page](https://csrc.nist.gov/pubs/ir/8547/final),
[PDF](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf)).

| Found in your code | IR 8547 says | Source |
|---|---|---|
| RSA, ECDSA, EdDSA signatures | Deprecated after 2030, disallowed after 2035 | Table 2 |
| RSA, finite-field DH, elliptic-curve DH key exchange | Deprecated after 2030, disallowed after 2035 | Table 4 |
| ML-KEM, ML-DSA, SLH-DSA, LMS, XMSS | Quantum-resistant, these are the targets | Tables 3 and 5 |
| AES, SHA-2, SHA-3 | Not quantum-vulnerable, no action | Tables 6 and 8 |
| SHA-1, MD5, DSA | Weak already, for reasons that have nothing to do with quantum | Table 8 and FIPS 186-5 |

Those statuses live in [`rules/nist_ir_8547.json`](rules/nist_ir_8547.json),
one entry per algorithm family, each naming the table it came from. Nothing is
hardcoded in the scanner, so every claim the tool makes is auditable in one
file against one document.

Two deliberate choices in that file:

- **Ed25519 counts as quantum-vulnerable.** It is modern, fast and widely
  recommended, and IR 8547 Table 2 deprecates EdDSA after 2030 exactly like
  RSA. This is the most tempting wrong answer in the whole domain.
- **SHA-1 and MD5 are reported separately, not as post-quantum findings.**
  They are broken for classical reasons. Folding them into the headline number
  would inflate it with problems that predate quantum computing by decades.

## How well does it actually work

The scanner is graded against a hand-labelled corpus: 25 occurrences across
three files, plus 9 decoy lines that mention an algorithm without using it,
which exist to catch a scanner inflating its score on comments and docstrings.
Labels were written by reading the files, not by running the tool, because
grading against its own output would only prove it agrees with itself.

**Arm 1, text search (regular expressions over raw source):**

| | |
|---|---|
| precision | 0.846 |
| recall | 0.880 |
| F1 | **0.863** |
| wrong hits | 4, all four on decoy lines |
| missed | 3, all three aliased imports |

Reproduce with `python src/grade.py`. The figures are stored in
[`results/grep-arm.json`](results/grep-arm.json) and a test fails if a fresh
run disagrees with them, so the published number cannot drift quietly.

The failure modes are not random, which is the interesting part:

- Everything it **missed** was an aliased import: `from ... import rsa as _pk`,
  then `_pk.generate_private_key(...)`. The algorithm is never spelled at the
  call site, so a text search cannot see it.
- Everything it got **wrong** was prose: a comment describing a call that was
  removed, a docstring mentioning ML-KEM as a future plan.

Both are limits of not parsing the code, and both are what the next arm is for.

### Arms not built yet

- **Arm 2, AST parsing.** Resolve imports and aliases, ignore comments and
  docstrings. Should fix all 7 errors above. Not yet written.
- **Arm 3, an LLM.** Same corpus, same scoreboard, and a real cost per
  thousand files, so the question "is the model worth it over text search"
  gets an answer with a number attached rather than a vibe.

The honest expectation, written down before the measurement: text search will
be close enough that the model is hard to justify on these three files, and the
gap will open up on real repositories where crypto is reached through a project's
own wrapper rather than the library directly. If that turns out to be wrong, the
reason goes here next to it.

## Output: a CycloneDX 1.6 CBOM

`--cbom` writes a **cryptographic bill of materials**: an SBOM, but listing
algorithms, key sizes and certificates instead of packages. It is the artefact
an auditor or a federal programme actually asks for, and CycloneDX 1.6 added
cryptographic assets for exactly this purpose.

```
$ old-locks ./my-service --cbom crypto.json
wrote crypto.json -- 9 cryptographic assets, validates against CycloneDX 1.6
```

The schema is vendored in [`schema/`](schema/) and the test suite validates
real output against it, so "emits CycloneDX 1.6" is a checked claim and not a
README sentence. Serial numbers are deterministic, so two scans of the same
repo can be diffed to show migration progress.

One honesty note in that output: `nistQuantumSecurityLevel` is written as `0`,
meaning "meets none of the categories", only for the vulnerable and broken
families where NIST says so. For AES and the post-quantum families the category
depends on a parameter set that a text scan does not reliably recover, so the
field is left out rather than guessed. An absent field is honest. A wrong
integer in a machine-readable document is not.

## Tried on a real codebase

Against [paramiko](https://github.com/paramiko/paramiko), the Python SSH
library, 70 source files:

| | |
|---|---|
| quantum-vulnerable | 103 |
| weak already (SHA-1, MD5) | 18 |
| already post-quantum | 10 |
| fine, no action | 18 |
| **total findings** | **149** |

Which is what an SSH library should look like: RSA, ECDSA and Ed25519 host
keys, elliptic-curve key exchange. The 10 post-quantum hits are real and are
the more interesting result, because paramiko has already shipped an
ML-KEM-768 with X25519 hybrid key exchange. The migration this tool measures
is not hypothetical; it has started.

## Usage

Python 3.9 or newer. The scanner itself needs nothing but the standard library.

```
git clone https://github.com/jamiendreaj/old-locks
cd old-locks
python src/cli.py /path/to/repo                     # report
python src/cli.py /path/to/repo --show 3            # with example lines
python src/cli.py /path/to/repo --cbom crypto.json  # CycloneDX 1.6 output
python src/cli.py /path/to/repo --fail-on-vulnerable  # exit 1, for CI
python src/grade.py                                 # reproduce the scores
```

Languages: Python and JavaScript, including TypeScript, JSX and the `.mjs` and
`.cjs` forms. Files are taken from `git ls-files` when the target is a git
repository, so `.gitignore` is honoured and a committed virtualenv is not
scanned and reported as your problem.

Development:

```
python -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python -m pytest tests/ -q      # 36 tests
.venv/bin/python tools/mutate.py          # check the tests actually bite
```

`tools/mutate.py` breaks one guarded fact at a time and checks the suite
notices: it reclassifies Ed25519 as post-quantum, moves the 2035 date, deletes
a detection pattern, falsifies the published F1 on disk, and seven others.
Currently 10 of 10 are caught. It found one test that passed with the thing it
guarded deleted, which is the only reason that test is now worth having.

## What this does not do

Stated plainly, because a security tool that oversells its coverage is worse
than no tool.

- **It reads source code only.** Not binaries, not TLS configuration, not
  certificates on disk, not what your load balancer actually negotiates. A
  clean report here does not mean a clean system.
- **It will miss crypto reached through your own wrapper.** If your code calls
  `our_crypto.sign(...)` and the algorithm is chosen three files away, no arm
  of this tool currently follows that.
- **It cannot see key sizes reliably,** so it cannot tell RSA-2048 from
  RSA-4096. IR 8547 deprecates both after 2030, so for the headline question
  this does not change the answer, but it does mean the tool cannot rank by
  urgency within a family.
- **Python and JavaScript only.** Tools already exist for .NET and Java, which
  is why those are not here.
- **It is not a compliance certificate.** It produces an inventory. Deciding
  what to migrate first, and proving you did, is work this does not do.

## Licence

MIT, see [LICENSE](LICENSE). The vendored CycloneDX schema is Apache-2.0, see
[NOTICE](NOTICE).
