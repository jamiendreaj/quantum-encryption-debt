"""Guards on the parsing arm, and regression tests for the four bugs that
comparing it against the cheap arm on real code exposed.

Every test below named "found by comparing arms" is here because the parser and
the regex disagreed on paramiko and the parser turned out to be wrong. That
disagreement is the only reason any of them were noticed, which is the argument
for keeping both arms rather than deleting the baseline once a better arm exists.
"""
import pathlib
import sys

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "src"))

import scan_ast  # noqa: E402
from taxonomy import Taxonomy  # noqa: E402

T = Taxonomy()


def fams(text, lang="python"):
    hits = scan_ast.scan_text(text, lang, T, "x" + (".py" if lang == "python" else ".js"))
    assert hits is not None, "file failed to parse"
    return {(h.line, h.family) for h in hits}


# -- what the arm exists for -----------------------------------------------

def test_an_aliased_import_is_resolved():
    """The cheap arm cannot do this, and it is why this arm exists."""
    text = ("from cryptography.hazmat.primitives.asymmetric import rsa as _pk\n"
            "k = _pk.generate_private_key(public_exponent=65537, key_size=2048)\n")
    assert (2, "rsa-sig") in fams(text)


def test_a_comment_describing_a_removed_call_is_not_a_finding():
    text = ("import hashlib\n"
            "# we used to call hashlib.md5() here, do not reintroduce it\n")
    assert fams(text) == set()


def test_a_docstring_naming_algorithms_is_not_a_finding():
    text = '"""We plan to move to ML-KEM and drop RSA and SHA-1 in 2027."""\n'
    assert fams(text) == set()


def test_a_rebound_name_stops_counting_as_the_module():
    """`rsa = "our billing service"` after importing rsa means later uses are
    not the algorithm."""
    text = ("import rsa\n"
            "rsa = 'the name of our billing service'\n"
            "print(rsa.newkeys)\n")
    assert (3, "rsa-sig") not in fams(text)


def test_a_lookalike_string_is_not_matched():
    """Exact matching is what keeps string handling safe. 'RS256-lookalike' is
    not RS256."""
    text = "ALGS = ['RS256-lookalike', 'not-really-ES256']\n"
    assert fams(text) == set()


# -- regressions found by comparing arms on paramiko -----------------------

def test_ecdh_is_not_reported_as_ecdsa():
    """Found by comparing arms. The `ec` module maps to ECDSA, and the shorter
    prefix was swallowing ec.ECDH, so elliptic-curve key agreement was being
    named as a signature algorithm. Both are quantum-vulnerable on the same
    timeline, so the count was right and the algorithm was wrong, which is the
    kind of error a headline number hides."""
    text = ("from cryptography.hazmat.primitives.asymmetric import ec\n"
            "shared = private.exchange(ec.ECDH(), peer)\n")
    found = fams(text)
    assert (2, "ecdh") in found
    assert (2, "ecdsa") not in found


def test_an_optionally_imported_module_is_still_tracked():
    """Found by comparing arms. This idiom is everywhere, and treating the
    `= None` fallback as a rebind made the parser blind to every later use.
    It lost real X25519 usage in paramiko's own tests."""
    text = ("try:\n"
            "    from cryptography.hazmat.primitives.asymmetric import x25519\n"
            "except ImportError:\n"
            "    x25519 = None\n"
            "\n"
            "key = x25519.X25519PrivateKey.generate()\n")
    assert (6, "ecdh") in fams(text)


def test_a_string_in_a_multiline_tuple_reports_its_own_line():
    """Found by comparing arms. ast gives a collection one lineno, so every
    algorithm in paramiko's MAC tuple was reported on the tuple's opening
    line, pointing a reader at the wrong place in the file."""
    text = ("MACS = (\n"
            "    'hmac-sha2-256',\n"
            "    'hmac-sha1',\n"
            ")\n")
    found = fams(text)
    assert (3, "sha1") in found, found
    assert (1, "sha1") not in found


def test_the_post_quantum_modules_are_recognised():
    """Found by comparing arms. The parser reported no post-quantum
    cryptography in a module that plainly had it, because the rules did not
    list the mlkem module. Saying 'nothing here' about a file that has
    something is the worst failure this tool can have."""
    text = ("from cryptography.hazmat.primitives.asymmetric import mlkem\n"
            "ek, dk = mlkem.generate_key(mlkem.MLKEM.mlkem768)\n")
    assert any(f == "ml-kem" for _, f in fams(text))


# -- behaviour under bad input ---------------------------------------------

def test_an_unparseable_file_is_reported_as_unparsed_not_as_clean():
    """Returning no findings for a file that could not be parsed would report
    a clean bill of health the tool has not earned."""
    assert scan_ast.scan_text("def (:\n", "python", T, "broken.py") is None


def test_a_relative_import_is_not_guessed_at():
    """`from . import crypto` leaves the package unknown, and inventing a
    qualified path for it would invent findings."""
    text = "from . import rsa\nk = rsa.generate_private_key()\n"
    assert fams(text) == set()


def test_javascript_comments_are_stripped_but_strings_survive():
    """JS keeps the algorithm inside a string literal, so the comment pass must
    not touch string contents."""
    js = ("// crypto.createHash('sha1') in a comment\n"
          "const h = crypto.createHash('sha1');\n"
          "const u = 'https://example.com/a//b';\n")
    found = fams(js, "javascript")
    assert (2, "sha1") in found
    assert (1, "sha1") not in found
