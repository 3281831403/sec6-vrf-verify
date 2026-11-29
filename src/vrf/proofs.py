"""Verifiable random function over secp256k1 (Chaum-Pedersen style).

The proof is the VRF image gamma, a challenge and a response; verification
rebuilds the two commitment points, and the output is a domain separated
digest of the image.
"""

from __future__ import annotations

import hashlib

_P = 2 ** 256 - 2 ** 32 - 977
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
_G = (_GX, _GY)
_ERROR = "invalid vrf proof"
_PROOF_LEN = 33 + 32 + 32
_OUTPUT_LEN = 32
_KEY_DST = b"vrf-key"
_H2C_DST = b"vrf-h2c"
_NONCE_DST = b"vrf-nonce"
_CHALLENGE_DST = b"vrf-challenge"
_OUTPUT_DST = b"vrf-output"


def _is_bytes(value):
    return isinstance(value, (bytes, bytearray))


def _inverse(value):
    return pow(value % _P, _P - 2, _P)


def _add(left, right):
    if left is None:
        return right
    if right is None:
        return left
    x1, y1 = left
    x2, y2 = right
    if x1 == x2:
        if (y1 + y2) % _P == 0:
            return None
        slope = 3 * x1 * x1 % _P * _inverse(2 * y1) % _P
    else:
        slope = (y2 - y1) * _inverse(x2 - x1) % _P
    x3 = (slope * slope - x1 - x2) % _P
    return (x3, (slope * (x1 - x3) - y1) % _P)


def _multiply(scalar, point):
    result = None
    addend = point
    scalar %= _N
    while scalar > 0:
        if scalar & 1:
            result = _add(result, addend)
        addend = _add(addend, addend)
        scalar >>= 1
    return result


def _encode(point):
    if point is None:
        raise ValueError(_ERROR)
    x, y = point
    return bytes([2 + (y & 1)]) + x.to_bytes(32, "big")


def _decode(raw):
    if not _is_bytes(raw) or len(raw) != 33:
        raise ValueError(_ERROR)
    prefix = raw[0]
    if prefix not in (2, 3):
        raise ValueError(_ERROR)
    x = int.from_bytes(raw[1:], "big")
    if x >= _P:
        raise ValueError(_ERROR)
    alpha = (x * x * x + 7) % _P
    beta = pow(alpha, (_P + 1) // 4, _P)
    if beta * beta % _P != alpha:
        raise ValueError(_ERROR)
    y = beta if beta & 1 == prefix - 2 else _P - beta
    return (x, y)


def _hash_to_curve(public, message):
    # Absorb the domain separator, the compressed public key and the message
    # so distinct tenants with the same message land on distinct points.
    seed = hashlib.sha256(_H2C_DST + bytes(public) + bytes(message)).digest()
    counter = 0
    while True:
        material = (
            int.from_bytes(
                hashlib.sha256(seed + bytes([counter])).digest(), "big"
            )
            % _P
        )
        alpha = (material * material * material + 7) % _P
        beta = pow(alpha, (_P + 1) // 4, _P)
        if beta * beta % _P == alpha:
            y = beta
            # Canonicalise: the hash-to-curve point always carries an even y.
            if y & 1:
                y = _P - y
            return (material, y)
        counter += 1


def hash_to_curve(public, message):
    """Public wrapper: hash a public key and message onto the curve."""
    if not _is_bytes(public) or len(public) != 33:
        raise ValueError(_ERROR)
    if not _is_bytes(message):
        raise ValueError(_ERROR)
    _decode(public)
    return _encode(_hash_to_curve(public, message))


def keygen(seed):
    """Return a deterministic compressed public key and the secret scalar."""
    if not _is_bytes(seed) or len(seed) == 0:
        raise ValueError(_ERROR)
    scalar = int.from_bytes(
        hashlib.sha256(_KEY_DST + bytes(seed)).digest(), "big"
    ) % _N
    if not 0 < scalar < _N:
        raise ValueError(_ERROR)
    return _encode(_multiply(scalar, _G)), scalar


def _challenge_digest(commitment_g, commitment_h, image):
    # Domain separator, first commitment (base point), second commitment
    # (hashed point), then the VRF image -- all four are bound.
    return hashlib.sha256(
        _CHALLENGE_DST
        + _encode(commitment_g)
        + _encode(commitment_h)
        + _encode(image)
    ).digest()


def prove(secret, message):
    """Return the ninety-seven byte proof."""
    if not isinstance(secret, int) or not 0 < secret < _N:
        raise ValueError(_ERROR)
    if not _is_bytes(message):
        raise ValueError(_ERROR)
    raw_message = bytes(message)
    public = _encode(_multiply(secret, _G))
    hashed = _hash_to_curve(public, raw_message)
    image = _multiply(secret, hashed)
    nonce = int.from_bytes(
        hashlib.sha256(
            _NONCE_DST + secret.to_bytes(32, "big") + raw_message
        ).digest(),
        "big",
    ) % _N
    if not 0 < nonce < _N:
        raise ValueError(_ERROR)
    commitment_g = _multiply(nonce, _G)
    commitment_h = _multiply(nonce, hashed)
    challenge_raw = _challenge_digest(commitment_g, commitment_h, image)
    challenge = int.from_bytes(challenge_raw, "big") % _N
    if not 0 < challenge < _N:
        raise ValueError(_ERROR)
    response = (nonce + challenge * secret) % _N
    if not 0 < response < _N:
        raise ValueError(_ERROR)
    return _encode(image) + challenge_raw + response.to_bytes(32, "big")


def verify(public, message, proof):
    """Return True only for a canonical proof against this key and message."""
    if not _is_bytes(public) or not _is_bytes(message) or not _is_bytes(proof):
        return False
    raw_proof = bytes(proof)
    if len(raw_proof) != _PROOF_LEN:
        return False
    try:
        point = _decode(public)
        image = _decode(raw_proof[:33])
    except ValueError:
        return False
    challenge = int.from_bytes(raw_proof[33:65], "big")
    response = int.from_bytes(raw_proof[65:], "big")
    if not 0 < challenge < _N:
        return False
    if not 0 < response < _N:
        return False
    hashed = _hash_to_curve(public, bytes(message))
    try:
        # s*G - c*Y
        left = _multiply(response, _G)
        right = _multiply(challenge, point)
        commitment_g = _add(left, (right[0], (-right[1]) % _P))
        # s*H - c*Gamma
        left_h = _multiply(response, hashed)
        right_h = _multiply(challenge, image)
        commitment_h = _add(left_h, (right_h[0], (-right_h[1]) % _P))
        expected = _challenge_digest(commitment_g, commitment_h, image)
    except ValueError:
        # A commitment at infinity cannot be encoded, so the proof is invalid.
        return False
    # External and recomputed challenges must be byte-for-byte identical.
    return expected == raw_proof[33:65]


def proof_to_hash(proof):
    """Return the thirty-two byte VRF output for a proof."""
    if not _is_bytes(proof) or len(proof) != _PROOF_LEN:
        raise ValueError(_ERROR)
    raw_proof = bytes(proof)
    image = raw_proof[:33]
    _decode(image)
    return hashlib.sha256(_OUTPUT_DST + image).digest()
