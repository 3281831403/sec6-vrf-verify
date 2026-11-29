"""Public contract tests for the secp256k1 VRF."""

from __future__ import annotations

import pytest

from vrf import hash_to_curve, keygen, proof_to_hash, prove, verify

KAT_PUBLIC = bytes.fromhex(
    "02313494b14f23e5ca15b74ad7e51b286dffa0f4303f2554779c3ff59408c5161f"
)
KAT_PROOF = bytes.fromhex(
    "03d02d6e228edf2c903728fd8cfc74d56f31290dd1d87d08f9bc0f1083a417f4"
    "38d1467e902d6de9d7396146eedf17b3f0dc4b44508b474673600cbe63bfbe746a"
    "0b47d01fe5df4437f566d8e74b73ade6db5e3e5136822cd920d7bd9371c0bb96"
)
KAT_HASH = bytes.fromhex("0285a7d64d56977bc11222bce1d623fa8cb032aa76a13158ac6838a5bf6970998c")
KAT_OUTPUT = bytes.fromhex("229916002c8fa3e6a0c04ab63fdd619879241c358e4d10f873b59d32f7cd310f")


def test_public_proof_roundtrip() -> None:
    assert verify(KAT_PUBLIC, b"message", KAT_PROOF) is True
    assert verify(KAT_PUBLIC, b"other", KAT_PROOF) is False


def test_public_proof_known_answer() -> None:
    public, secret = keygen(b"vrf-seed")
    assert public == KAT_PUBLIC
    assert prove(secret, b"message") == KAT_PROOF


def test_public_seed_must_not_be_empty() -> None:
    with pytest.raises(ValueError):
        keygen(b"")
    public, _ = keygen(b"vrf-seed")
    assert public == KAT_PUBLIC


def test_public_hash_to_curve_known_answer() -> None:
    assert hash_to_curve(KAT_PUBLIC, b"message") == KAT_HASH
    assert hash_to_curve(KAT_PUBLIC, b"message") != hash_to_curve(KAT_PUBLIC, b"other")


def test_public_output_is_domain_separated() -> None:
    assert len(proof_to_hash(KAT_PROOF)) == 32
    assert proof_to_hash(KAT_PROOF) == KAT_OUTPUT
    assert verify(KAT_PUBLIC, b"message", KAT_PROOF) is True