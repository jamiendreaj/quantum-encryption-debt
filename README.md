# quantum-encryption-debt

Every codebase carries encryption debt: the algorithms a quantum computer
breaks, which NIST stops allowing after 2030. This finds yours, counts it, and
names what to replace each one with, against a published standard rather than
an opinion.

In December 2026 the NSA told organisations to move faster to post-quantum
encryption, Cloudflare's CEO said to treat RSA and elliptic-curve cryptography
as potentially compromised, and Bitcoin fell to a two-year low. None of that
told anybody which lines of their own code were the problem.

That is the gap this fills. It is not new cryptography. Nobody should write new
cryptography, and a tool claiming to would be a reason not to trust it. The
replacement algorithms already exist as US federal standards. The hard part,
and the part almost nobody has done, is finding out what you currently have.

```
$ quantum-encryption-debt ./paramiko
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

Both arms are graded against a hand-labelled corpus: 25 occurrences across
three files, plus 9 decoy lines that mention an algorithm without using it,
which exist to catch a scanner inflating its score on comments and docstrings.
Labels were written by reading the files, not by running either arm, because
grading against its own output would only prove a tool agrees with itself.

| arm | precision | recall | F1 | wrong | missed |
|---|---|---|---|---|---|
| **grep**, regular expressions over raw text | 0.846 | 0.880 | **0.863** | 4 | 3 |
| **parser**, Python AST with resolved imports | 1.000 | 1.000 | **1.000** | 0 | 0 |

Reproduce with `python src/grade.py --detail`. Figures are stored in
[`results/arms.json`](results/arms.json) and a test fails if a fresh run
disagrees with them, so a published number cannot drift quietly.

### The 1.000 is a warning, not a result

A perfect score means **the corpus is too easy and is exhausted as a way to
separate the arms.** The same person wrote the corpus and the parser, which is
exactly the setup in which a perfect score proves nothing. It is reported
because hiding it would be worse, not because the parser is finished.

What the corpus did do is explain the cheap arm's failures, and they are
structural rather than random:

- Everything grep **missed** was an aliased import: `from ... import rsa as _pk`
  then `_pk.generate_private_key(...)`. The algorithm is never spelled at the
  call site, so a text search cannot see it.
- Everything grep got **wrong** was prose: a comment describing a call that had
  been deleted, a docstring naming ML-KEM as a future plan.

The parser fixes both by construction, which is the honest reason it wins here,
and is also why beating it needs a harder corpus rather than a better score.

### What a real codebase said instead

So both arms were run over paramiko, which neither was tuned against. 70 Python
files:

| | |
|---|---|
| grep found | 149 |
| parser found | **332** |
| both agreed | 139 |
| parser only | 193 |
| grep only | 10, every one of them a comment or docstring |

The parser finds **2.2 times more** on real code, and the only things the cheap
arm sees that it does not are prose. That is a far more useful result than the
corpus score, and it is the number worth quoting.

### Comparing the arms found four bugs in the better one

This is the part worth keeping. Every disagreement on paramiko was checked by
hand, and in four cases the parser was wrong:

1. **It reported no post-quantum cryptography in a file that plainly had it.**
   paramiko reaches ML-KEM through `from ... .asymmetric import mlkem`, which
   the rules did not list. A scanner saying "nothing here" about a file that
   has something is the worst failure this tool can have.
2. **It named elliptic-curve key agreement as a signature algorithm.** The
   `ec` module maps to ECDSA and the shorter prefix was swallowing `ec.ECDH`.
   Both are quantum-vulnerable on the same timeline, so the count was right and
   the algorithm name was wrong, which is the kind of error a headline hides.
3. **It went blind to optionally imported modules.** The `try: import x /
   except ImportError: x = None` idiom is everywhere, and treating the `None`
   fallback as a rebind lost real X25519 usage in paramiko's own test suite.
4. **It pointed at the wrong line.** A multi-line tuple has one line number in
   the AST, so every algorithm in paramiko's MAC list was reported on the
   tuple's opening line.

A fifth, found by the regression test written for the second: a matched
attribute chain was also being walked into, so `ec.ECDH()` reported both ECDH
and ECDSA on one line.

None of these were visible from the corpus, where the parser scored 1.000. They
were visible only because a worse arm disagreed with a better one on real code.
That is the argument for keeping the baseline rather than deleting it once
something better exists, and each one now has a regression test in
[`tests/test_ast_arm.py`](tests/test_ast_arm.py).

### Arm 3, the model: paying bought nothing

All three frontier models were run over the same corpus, at high effort so a
loss could not be blamed on a cheap setting, with every cost read from token
counts times list prices rather than estimated.

| arm | precision | recall | F1 | cost | time for the corpus |
|---|---|---|---|---|---|
| grep, text search | 0.846 | 0.880 | 0.863 | free | 0.0023 s |
| **parser** | **1.000** | **1.000** | **1.000** | **free** | **0.0016 s** |
| Claude Haiku 5.5 | 1.000 | 1.000 | 1.000 | $0.0033 | 26.2 s |
| Claude Sonnet 5.5 | 1.000 | 1.000 | 1.000 | $0.0388 | 22.3 s |
| Claude Opus 5.5 | 1.000 | 1.000 | 1.000 | $0.0596 | 19.9 s |

**Four arms tie at 1.000.** No model beat the free parser, which is what the
prediction above said would happen and the reason it was written down first.
The parser is about **12,000 times faster** and costs nothing.

Two secondary results worth more than the headline:

- **Haiku matched Opus at one eighteenth the cost.** If a model is used for
  this job, the expensive one bought nothing over the cheap one.
- **The tie means the corpus is exhausted, not that the problem is solved.**
  Five arms and only one of them separable is a measurement that has run out
  of resolution. The next useful step is a harder corpus, not a better arm.

Reproduce the free arms with `python src/grade.py --detail`. The model arm's
responses are cached in [`results/llm-cache/`](results/llm-cache/), so grading,
the tests and CI read from disk and never spend money; re-running it costs
about ten cents in total and needs `python src/run_llm.py`.

### The model arm found a bug in the ground truth

This is the part that changed the project rather than just scoring it.

On the first grading pass the models looked bad: Haiku 0.750, Sonnet 0.833,
Opus 0.980, all three below the free parser. Every one of their "errors" was
then checked by hand, and they were not errors:

- They reported **RSA key-establishment** where the corpus labelled only RSA
  signature. But `rsa.generate_private_key()` makes a key that can do either,
  and in `pyca_basic.py` the key is never used for either, so nothing on that
  line settles it.
- They reported **ECDH** where the corpus labelled only ECDSA. In the same
  file the EC key is used to sign on line 17 **and** to agree on line 25, so
  both families are genuinely present.
- Opus's single remaining error was reporting **SHA-2** on the line
  `algorithm: 'RS256'`. RS256 *is* RSASSA-PKCS1-v1_5 with SHA-256
  ([RFC 7518 §3.1](https://www.rfc-editor.org/rfc/rfc7518#section-3.1)), so
  SHA-2 is on that line and the corpus was wrong to penalise it.

The corpus now carries **alternates**: where a line genuinely serves two
families, reporting either satisfies it and reporting both is not penalised.
Both members of each pair are quantum-vulnerable on the same NIST timeline, so
the migration answer is identical either way.

The honest reading: an under-specified corpus was flattering the two arms whose
rules it was written alongside. The paid arm was the only thing that caught it,
and that is worth more than the ten cents it cost.

## Output: a CycloneDX 1.6 CBOM

`--cbom` writes a **cryptographic bill of materials**: an SBOM, but listing
algorithms, key sizes and certificates instead of packages. It is the artefact
an auditor or a federal programme actually asks for, and CycloneDX 1.6 added
cryptographic assets for exactly this purpose.

```
$ quantum-encryption-debt ./my-service --cbom crypto.json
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
library, 70 source files, using the default parser arm:

| | |
|---|---|
| quantum-vulnerable | 248 |
| weak already (SHA-1, MD5) | 38 |
| already post-quantum | 6 |
| fine, no action | 40 |
| **total findings** | **332** |

Which is what an SSH library should look like: RSA, ECDSA and Ed25519 host
keys, elliptic-curve key exchange. The post-quantum hits are real and are the
more interesting result, because paramiko has already shipped an ML-KEM-768
with X25519 hybrid key exchange. The migration this tool measures is not
hypothetical; it has started.

The cheap arm reports 149 findings on the same repository and 10 post-quantum
hits, all 10 of which are comments. The parser reports 6, all of which are
code. More findings and fewer of them prose, in the same pass.

## Usage

Python 3.9 or newer. The scanner itself needs nothing but the standard library.

```
git clone https://github.com/jamiendreaj/quantum-encryption-debt
cd quantum-encryption-debt
python src/cli.py /path/to/repo                       # report, parser arm
python src/cli.py /path/to/repo --arm grep            # the baseline, to compare
python src/cli.py /path/to/repo --show 3              # with example lines
python src/cli.py /path/to/repo --cbom crypto.json    # CycloneDX 1.6 output
python src/cli.py /path/to/repo --fail-on-vulnerable  # exit 1, for CI
python src/grade.py --detail                          # reproduce the scores
```

The default arm is the parser, with a per-file fallback to text search, so one
file with a syntax error does not drop the whole repository to the weaker arm.
Files the parser could not read are listed in the report rather than counted as
clean. `--arm grep` runs the measured baseline, kept so the two can be compared
on your own code, which is how four bugs in the parser were found.

Languages: Python and JavaScript, including TypeScript, JSX and the `.mjs` and
`.cjs` forms. The parser arm is a real AST for Python only; for JavaScript it
strips comments and then applies the baseline's patterns, which fixes comment
false positives without claiming a parser. Files are taken from `git ls-files` when the target is a git
repository, so `.gitignore` is honoured and a committed virtualenv is not
scanned and reported as your problem.

Development:

```
python -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python -m pytest tests/ -q      # 51 tests
.venv/bin/python tools/mutate.py          # check the tests actually bite
```

`tools/mutate.py` breaks one guarded fact at a time and checks the suite
notices. It reclassifies Ed25519 as post-quantum, moves the 2035 date, deletes
a detection pattern, falsifies the published F1 on disk, and reverts each of
the five parser fixes listed above. Currently **16 of 16 are caught**.

It has twice found a guard nothing was testing: one test passed with the thing
it guarded deleted, and one mutation exposed that the first version of this
script silently reverted uncommitted work, which is why it now refuses to run
on a dirty tree.

## What this does not do

Stated plainly, because a security tool that oversells its coverage is worse
than no tool.

- **It reads source code only.** Not binaries, not TLS configuration, not
  certificates on disk, not what your load balancer actually negotiates. A
  clean report here does not mean a clean system.
- **It will miss crypto reached through your own wrapper.** If your code calls
  `our_crypto.sign(...)` and the algorithm is chosen three files away, neither
  arm follows that. The parser resolves names within one file; it does not
  resolve across modules. This is the specific gap arm 3 is meant to probe.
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
