"""Straightforward pyca/cryptography usage. The easy case: every algorithm is
named by a qualified call, which any arm should find."""
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def make_rsa():
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)


def make_ec():
    return ec.generate_private_key(ec.SECP256R1())


def sign_ec(key, data):
    return key.sign(data, ec.ECDSA(hashes.SHA256()))


def make_ed():
    return ed25519.Ed25519PrivateKey.generate()


def agree(private, peer_public):
    return private.exchange(peer_public)


def make_x():
    return x25519.X25519PrivateKey.generate()


def encrypt(key, nonce, data):
    return AESGCM(key).encrypt(nonce, data, None)
