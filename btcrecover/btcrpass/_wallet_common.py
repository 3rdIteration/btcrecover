# _wallet_common.py -- btcrecover wallet classes
#
# This file is part of btcrecover.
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

"""Shared import header for the btcrecover.btcrpass wallet family modules.

The wallet classes were split out of :mod:`btcrecover.btcrpass.wallets`
(now a re-export shim). This module performs the imports every family
module needs: the standard library, the stable helpers imported from
:mod:`._engine`, and the optional third-party libraries whose absence is
signalled by the name simply not existing (historical NameError-based
fallbacks). _engine globals that are reassigned at runtime (by
load_aes256_library(), load_pbkdf2_library(), parse_arguments() and the
security-warning flags) are always read as ``_engine.<name>`` in the
family modules, never imported by value.
"""

from . import _engine, wallet_dump

import base64
import binascii
import collections
import contextlib
import datetime
import functools
import hashlib
import io
import itertools
import json
import math
import os
import re
import struct
import sys

import btcrecover.opencl_helpers  # binds the `btcrecover` package name (btcrecover.btcrseed etc.)

from ._engine import (
    AES,
    GROUP_ORDER_INT,
    MAX_WALLET_FILE_SIZE,
    Mnemonic,
    _BlockIODecryptionError,
    _base58_bytes,
    _block_io_extract_pubkey,
    bytes_to_int,
    cardano,
    chacha20_poly1305_new,
    error_exit,
    est_entropy_bits,
    hashlib_ripemd160_available,
    int_to_bytes_padded,
    keccak,
    load_aes256_library,
    load_pbkdf2_library,
    module_eth_keyfile_available,
    multiply_pubkey,
    nacl_available,
    privkey_to_pubkey,
    prompt_unicode_password,
    pubkey_from_bytes,
    pubkey_to_bytes,
    register_wallet_class,
    ripemd160,
    shamir_mnemonic_available,
    sjcl_available,
)

# Optional dependencies: bind each only if _engine managed to import it, so the
# wallet code keeps its historical NameError-based fallbacks when one is missing.
try:
    from ._engine import SJCL
except ImportError:
    pass
try:
    from ._engine import ccl_leveldb
except ImportError:
    pass
try:
    from ._engine import eth_keyfile
except ImportError:
    pass
try:
    from ._engine import nacl
except ImportError:
    pass
try:
    from ._engine import EMPTY, FINISHED, INPROGRESS, click, error, shamir_mnemonic, style
except ImportError:
    pass

__all__ = [
    "_engine", "btcrecover", "wallet_dump",
    "base64", "binascii", "collections", "contextlib", "datetime", "functools",
    "hashlib", "io", "itertools", "json", "math", "os", "re", "struct", "sys",
    "AES", "GROUP_ORDER_INT", "MAX_WALLET_FILE_SIZE", "Mnemonic",
    "_BlockIODecryptionError", "_base58_bytes", "_block_io_extract_pubkey",
    "bytes_to_int", "cardano", "chacha20_poly1305_new", "error_exit",
    "est_entropy_bits", "hashlib_ripemd160_available", "int_to_bytes_padded",
    "keccak", "load_aes256_library", "load_pbkdf2_library",
    "module_eth_keyfile_available", "multiply_pubkey", "nacl_available",
    "privkey_to_pubkey", "prompt_unicode_password", "pubkey_from_bytes",
    "pubkey_to_bytes", "register_wallet_class", "ripemd160",
    "shamir_mnemonic_available", "sjcl_available",
]

# Optional libraries: only re-exported when _engine managed to import them,
# preserving the historical NameError-based fallbacks in the wallet code.
for _optional in ("SJCL", "ccl_leveldb", "eth_keyfile", "nacl", "EMPTY",
                  "FINISHED", "INPROGRESS", "click", "error",
                  "shamir_mnemonic", "style"):
    if _optional in globals():
        __all__.append(_optional)
del _optional
