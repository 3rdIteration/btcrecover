# ed25519_backend.py - Ed25519 group operations for BIP32-Ed25519 derivation.
#
# BIP32-Ed25519 (Cardano) needs raw base-point scalar multiplications
# (kL*G) and point additions on every derivation step. The bundled pure
# Python ecpy library takes ~1.2 ms per scalar multiply, which dominated
# Cardano recovery. libsodium (via PyNaCl, a common transitive dependency)
# does the same operations ~70x faster and produces byte-identical
# encodings, so it is preferred when installed; ecpy remains the fallback
# so BTCRecover keeps working without PyNaCl.
#
# Copyright (C) 2021 Stephen Rothery
#
# btcrecover is free software: you can redistribute it and/or
# modify it under the terms of the GNU General Public License
# as published by the Free Software Foundation; either version
# 2 of the License, or (at your option) any later version.
#
# btcrecover is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see http://www.gnu.org/licenses/

BACKEND = "ecpy"

try:
    from nacl.bindings import (crypto_scalarmult_ed25519_base_noclamp,
                               crypto_core_ed25519_add)
    BACKEND = "libsodium"
except ImportError:  # pragma: no cover - exercised on PyNaCl-free installs
    _curve = None

    def crypto_scalarmult_ed25519_base_noclamp(scalar):
        global _curve
        if _curve is None:
            from lib.ecpy.curves import Curve
            _curve = Curve.get_curve("Ed25519")
        return _curve.encode_point(
            int.from_bytes(scalar, "little") * _curve.generator)

    def crypto_core_ed25519_add(p, q):
        global _curve
        if _curve is None:
            from lib.ecpy.curves import Curve
            _curve = Curve.get_curve("Ed25519")
        return _curve.encode_point(
            _curve.decode_point(p) + _curve.decode_point(q))


def scalarmult_base(scalar_bytes):
    """Multiply the Ed25519 base point by a 32-byte little-endian scalar.

    The scalar is used as-is (no clamping/hashing), matching the raw
    integer scalar multiplication the ecpy fallback performs. Returns the
    32-byte compressed (y-coordinate) encoding of the resulting point.
    """
    return crypto_scalarmult_ed25519_base_noclamp(bytes(scalar_bytes))


def point_add(p_bytes, q_bytes):
    """Add two Ed25519 points given in compressed encoding.

    Returns the compressed encoding of p + q.
    """
    return crypto_core_ed25519_add(bytes(p_bytes), bytes(q_bytes))
