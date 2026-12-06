"""The adversarial file. Everything here is designed to separate a text search
from something that understands Python. Each case is labelled in labels.json
with whether it is a real occurrence or a decoy."""

# Case 1: aliased import. The algorithm is never spelled at the call site.
from cryptography.hazmat.primitives.asymmetric import rsa as _pk
from cryptography.hazmat.primitives.asymmetric import ec as curve
from hashlib import sha1 as legacy_digest


def issue_key():
    # A text search keyed on "rsa.generate_private_key" never sees this.
    return _pk.generate_private_key(public_exponent=65537, key_size=2048)


def issue_curve_key():
    return curve.generate_private_key(curve.SECP384R1())


def fingerprint(blob):
    return legacy_digest(blob).hexdigest()


# Case 2: decoys. None of the following is a use of cryptography.
#
# We used to call rsa.generate_private_key() here before the 2027 migration,
# and the old ECDSA signing path lived in sign_legacy(). Do not reintroduce
# hashlib.md5() for cache keys.
#
# The names below are variables and strings, not algorithms.
rsa = "the name of our billing service, unrelated to the algorithm"
ecdsa_enabled = False
SUPPORTED_LABELS = ["RS256-lookalike", "not-really-ES256"]


def describe():
    """Docstring mentioning ML-KEM, RSA and SHA-1 as prose, not as calls."""
    return "we plan to move to ML-KEM in 2027"
