# _base.py -- Base wallet class shared by all btcrseed wallet types for the btcrseed (seed/mnemonic recovery) engine
# Copyright (C) 2014-2017 Christopher Gurnee
#               2019-2021 Stephen Rothery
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

"""Base wallet class shared by all btcrseed wallet types.

Wallet classes split out of :mod:`btcrecover.btcrseed.wallets` (now a
re-export shim); see that module's docstring for the proxy/identity and
runtime-reassigned-globals notes that apply to all of these modules.
"""

from . import _engine
from ._engine import *  # noqa: F401,F403 -- stable helpers/constants/modules
from ._engine import register_selectable_wallet_class

class ValidSeedsQueue(object):
    """Where wallets put the seeds with a valid checksum if these should just be saved (--savevalidseeds).
    This isn't a real queue any longer, instead they become a part of the result of a batch."""

    @staticmethod
    def put(mnemonic_ids):
        btcrpass.save_valid_seed(mnemonic_ids)


############### WalletBase ###############

# Methods common to most wallets, but overridden by WalletEthereum
class WalletBase(object):
    opencl = False
    opencl_algo = -1
    opencl_context_pbkdf2_sha512 = -1
    pre_start_benchmark = False
    _skip_worker_checksum = False
    _savevalidseeds = False
    worker_out_queue = ValidSeedsQueue

    def __init__(self, loading = False):
        if not hashlib_ripemd160_available:
            print("Warning: Native RIPEMD160 not available via Hashlib, using Pure-Python (This will significantly reduce performance)")
        assert loading, "use load_from_filename or create_from_params to create a " + self.__class__.__name__

    @staticmethod
    def set_securityWarningsFlag(setflag):
        _engine.disable_security_warnings = setflag

    @staticmethod
    def _pubkey_hex_to_hash160(pubkey_hex):
        """Convert a public key, as found in P2PK outputs, to the hash160 of its P2PKH address

        :param pubkey_hex: a compressed or uncompressed public key in hex
        :return: the hash160, or None if it isn't formatted like a public key
        """
        if not ((len(pubkey_hex) == 66 and pubkey_hex[:2] in ("02", "03")) or
                (len(pubkey_hex) == 130 and pubkey_hex[:2] == "04")):
            return None
        try:
            pubkey = binascii.unhexlify(pubkey_hex)
        except binascii.Error as e:
            raise ValueError("invalid public key '{}'".format(pubkey_hex)) from e
        # Check for typos, i.e. that it's on the curve y^2 = x^3 + 7 (not all of the crypto backends do)
        field_size = 2**256 - 2**32 - 977
        x = int.from_bytes(pubkey[1:33], "big")
        y_squared = (pow(x, 3, field_size) + 7) % field_size
        if len(pubkey) == 65:
            y = int.from_bytes(pubkey[33:], "big")
            is_valid = max(x, y) < field_size and y * y % field_size == y_squared
        else:
            is_valid = x < field_size and pow(y_squared, (field_size - 1) // 2, field_size) == 1
        if not is_valid:
            raise ValueError("invalid public key '{}'".format(pubkey_hex))
        # The other (un)compressed form of the public key intentionally isn't matched, because
        # that would cause the private key to be reported in the wrong format for this one
        return ripemd160(hashlib.sha256(pubkey).digest())

    @staticmethod
    def _addresses_to_hash160s(addresses):
        hash160s = set()
        for address in addresses:
            hash160 = None
            pubkey_hash160 = WalletBase._pubkey_hex_to_hash160(address)
            if pubkey_hash160:
                hash160s.add(pubkey_hash160)
                continue
            if address[:1] == "r": # Convert XRP addresses to standard Bitcoin Legacy Addresses
                address = base58_tools.b58encode(
                    base58_tools.b58decode(address, alphabet=base58_tools.XRP_ALPHABET)).decode()
            try:
                # Check if we are getting BCH Cashaddresses and if so, convert them to standard legacy addresses
                if address[:12].lower() == "bitcoincash:":
                    address = convert.to_legacy_address(address)
                else:
                    try:
                        address = convert.to_legacy_address("bitcoincash:" + address)
                    except convert.InvalidAddress:
                        pass
                hash160 = binascii.unhexlify(encoding.addr_base58_to_pubkeyhash(address, True)) #assume we have a P2PKH (Legacy) or Segwit (P2SH) so try a Base58 conversion
            except (encoding.EncodingError, AssertionError) as e:
                try:
                    hash160 = binascii.unhexlify(encoding.grs_addr_base58_to_pubkeyhash(address, True)) #assume we have a P2PKH (Legacy) or Segwit (P2SH) so try a Base58 conversion
                except Exception as e:
                    try:
                        hash160 = binascii.unhexlify(encoding.addr_bech32_to_pubkeyhash(address, prefix=None,  include_witver=False, as_hex=True)) #Base58 conversion above will give a keyError if attempted with a Bech32 address for things like BTC
                    except Exception as e:
                        if bundled_bitcoinlib_mod_available:
                            # Try for some obscure altcoins which require modified versions of Bitcoinlib
                            try:
                                hash160 = binascii.unhexlify(encoding_mod.grs_addr_base58_to_pubkeyhash(address, True))
                            except Exception as e:
                                try:
                                    hash160 = binascii.unhexlify(encoding_mod.addr_bech32_to_pubkeyhash(address, prefix=None,  include_witver=False, as_hex=True))
                                except Exception:
                                    hash160 = None

            if hash160 is None:
                message = "invalid address: " + address
                if not bundled_bitcoinlib_mod_available:
                    message += " (or its type isn't supported, as the modified bitcoinlib can't be loaded)"
                raise ValueError(message)
            hash160s.add(hash160)
        return hash160s

    # When False (the Bitcoin-family default), the address hot loop may hash the
    # compressed public key directly, since hash160 is defined over the
    # compressed form. Wallets whose pubkey hash is defined over the
    # uncompressed form (Ethereum's keccak, Zilliqa's sha256) set this True so
    # the hot loop keeps passing those the uncompressed key.
    _hash160_needs_uncompressed = False

    @staticmethod
    def pubkey_to_hash160(uncompressed_pubkey):
        """convert from an uncompressed public key to its Bitcoin compressed-pubkey hash160 form

        :param uncompressed_pubkey: SEC 1 EllipticCurvePoint OctetString
        :type uncompressed_pubkey: str
        :return: ripemd160(sha256(compressed_pubkey))
        :rtype: str
        """
        return ripemd160(hashlib.sha256(compress_pubkey(uncompressed_pubkey)).digest())

    # Simple accessor to be able to identify the BIP44 coin number of the wallet
    def get_path_coin(self):
        coin = 0  # Just assume bitcoin by default
        try:
            coin = self._path_indexes[0][1] - 2 ** 31
        except:
            pass

        return coin

