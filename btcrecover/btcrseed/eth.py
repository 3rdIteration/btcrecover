# eth.py -- Ethereum and Ethereum validator (EIP-2334) wallets for the btcrseed (seed/mnemonic recovery) engine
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

"""Ethereum and Ethereum validator (EIP-2334) wallets.

Wallet classes split out of :mod:`btcrecover.btcrseed.wallets` (now a
re-export shim); see that module's docstring for the proxy/identity and
runtime-reassigned-globals notes that apply to all of these modules.
"""

from . import _engine
from ._engine import *  # noqa: F401,F403 -- stable helpers/constants/modules
from ._engine import register_selectable_wallet_class
from .bip39 import WalletBIP39

############### Ethereum ###############

@register_selectable_wallet_class('Ethereum Standard BIP39/BIP44 (Or Most EVM Wallets)')
class WalletEthereum(WalletBIP39):

    _has_change_addresses = False

    def __init__(self, path = None, loading = False):
        if not path: path = load_pathlist("./derivationpath-lists/ETH.txt")
        super(WalletEthereum, self).__init__(path, loading)


    def __setstate__(self, state):
        import lib.eth_hash.auto
        super(WalletEthereum, self).__setstate__(state)
        # (re-)load the required libraries after being unpickled

    @staticmethod
    def _addresses_to_hash160s(addresses):
        hash160s = set()
        for address in addresses:
            if address[:2].lower() == "0x":
                address = address[2:]
            if len(address) != 40:
                raise ValueError("length (excluding any '0x' prefix) of Ethereum addresses must be 40")
            cur_hash160 = base64.b16decode(address, casefold=True)
            if not address.islower():  # verify the EIP55 checksum unless all letters are lowercase
                checksum = keccak(base64.b16encode(cur_hash160).lower())
                for nibble, c in enumerate(address, 0):
                    if c.isalpha() and \
                       c.isupper() != bool(checksum[nibble // 2] & (0b1000 if nibble&1 else 0b10000000)):
                            raise ValueError("invalid EIP55 checksum")
            hash160s.add( (cur_hash160) )
        return hash160s

    _hash160_needs_uncompressed = True

    @staticmethod
    def pubkey_to_hash160(uncompressed_pubkey):
        """convert from an uncompressed public key to its Ethereum hash160 form

        :param uncompressed_pubkey: SEC 1 EllipticCurvePoint OctetString
        :type uncompressed_pubkey: str
        :return: last 20 bytes of keccak256(raw_64_byte_pubkey)
        :rtype: str
        """
        assert len(uncompressed_pubkey) == 65 and uncompressed_pubkey[0] == 4
        return keccak(uncompressed_pubkey[1:])[-20:]

############### Ethereum Validator ###############

@register_selectable_wallet_class('Ethereum Validator BIP39')
class WalletEthereumValidator(WalletBIP39):

    _has_change_addresses = False

    def __init__(self, path = None, loading = False):
        if not eth2_staking_deposit_available:
            exit("Ethereum Validator Seed Recovery requires the staking-deposit and py_ecc modules, please see the installation documentation at http://btcrecover.readthedocs.io/INSTALL/#staking-deposit for further information")
        super(WalletEthereumValidator, self).__init__(None, loading)

    # Default method for adding addresses, doesn't worry about validating the addresses
    @staticmethod
    def _addresses_to_hash160s(addresses):
        hash160s = set()

        #With Py_Crypto_HD_Wallet type wallets we don't worry about converting to hash160
        # (Minor performancce hit, but not an issue)
        for address in addresses:
            if address[:2].lower() == "0x":
                address = address[2:]
            if len(address) == 96:
                hash160s.add(address)
            else:
                raise ValueError("length (excluding any '0x' prefix) of Ethereum Validator pubkey must be 96")

        return hash160s

    def passwords_per_seconds(self, seconds):
        if self._savevalidseeds:
            exit("Error: Save Valid Seeds not supported for Ethereum Validator wallets")
        # Eth2 validator derivation is *very* slow when compared to BIP39, the below figure is a realistic minimum for an i5 laptop from 2021
        return 40 / self._checksum_ratio / self._addrs_to_generate / len(self._derivation_salts)


    def _verify_seed(self, mnemonic, passphrase = None):
        if passphrase:
            testSaltList = [passphrase]
        else:
            testSaltList = self._derivation_salts

        for salt in testSaltList:

            for account_index in range(self._address_start_index, self._address_start_index + self._addrs_to_generate):

                # Set path as EIP-2334 format
                # https://eips.ethereum.org/EIPS/eip-2334
                purpose = '12381'
                coin_type = '3600'
                account = account_index
                withdrawal_key_path = f'm/{purpose}/{coin_type}/{account}/0'
                signing_key_path = f'{withdrawal_key_path}/0'

                signing_sk = mnemonic_and_path_to_key(mnemonic=" ".join(mnemonic), path=signing_key_path,
                                                      password=salt.decode())

                signing_pk = bls.SkToPk(signing_sk)

                if signing_pk.hex() in self._known_hash160s:
                    return True

        return False

    def return_verified_password_or_false(self, mnemonic_list):

        for count, mnemonic in enumerate(mnemonic_list, 1):

            if self.pre_start_benchmark or (not self._checksum_in_generator and not self._skip_worker_checksum):
                # Check the (BIP39 or Electrum2) checksum; most guesses will fail this test (Only required at the benchmark step, this is handled in the password generator now)
                if not self._verify_checksum(mnemonic):
                    continue

            if self._verify_seed(mnemonic):
                return mnemonic, count  # found it

        return False, len(mnemonic_list)

