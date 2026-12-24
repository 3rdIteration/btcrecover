# pchd.py -- Wallet types based on the py_crypto_hd_wallet library (Solana, Avalanche, Stellar, Tron, Polkadot, Cosmos, Tezos, Secret Network, MultiversX) for the btcrseed (seed/mnemonic recovery) engine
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

"""Wallet types based on the py_crypto_hd_wallet library (Solana, Avalanche, Stellar, Tron, Polkadot, Cosmos, Tezos, Secret Network, MultiversX).

Wallet classes split out of :mod:`btcrecover.btcrseed.wallets` (now a
re-export shim); see that module's docstring for the proxy/identity and
runtime-reassigned-globals notes that apply to all of these modules.
"""

from . import _engine
from ._engine import *  # noqa: F401,F403 -- stable helpers/constants/modules
from ._engine import register_selectable_wallet_class
from .bip39 import WalletBIP39

############### Py_Crypto_HD_Wallet Based Wallets ####################
class WalletPyCryptoHDWallet(WalletBIP39):
    _has_change_addresses = False

    # Subclass configuration for the shared _verify_seed implementation:
    #   _pchd_coin:          the HdWalletBip44Coins member name for the coin
    #   _pchd_name:          the label passed to CreateFromMnemonic
    #   _pchd_address_paths: tuple of key paths into wallet2.ToDict() where
    #                        each generated address is found; set to None for
    #                        coins whose library batch-generates a list of
    #                        addresses under the top-level "address" key
    _pchd_coin = None
    _pchd_name = "Wallet"
    _pchd_address_paths = (("address", "address_0", "address"),)

    def __init__(self, path = None, loading = False):
        if not py_crypto_hd_wallet_available:
            exit("Error: Cannot import py_crypto_hd_wallet which is required for this wallet type, "
                 "install it via 'pip3 install py_crypto_hd_wallet'")

        super(WalletPyCryptoHDWallet, self).__init__(None, loading)


    def __setstate__(self, state):
        super(WalletPyCryptoHDWallet, self).__setstate__(state)
        # (re-)load the required libraries after being unpickled

    def passwords_per_seconds(self, seconds):
        if self.opencl:
            exit("Error: Wallet Type does not support OpenCL acceleration")

        if not self._passwords_per_second:
            scalar_multiplies = 0
            for i in self._path_indexes[0]: # Just use the first derivation path for this...
                if i < 2147483648:          # if it's a normal child key
                    scalar_multiplies += 1  # then it requires a scalar multiply
            if not self._chaincode:
                scalar_multiplies += self._addrs_to_generate + 1  # each addr. to generate req. a scalar multiply
            self._passwords_per_second = \
                calc_passwords_per_second(self._checksum_ratio, self._kdf_overhead, scalar_multiplies)
        passwords_per_second = max(int(round(self._passwords_per_second * seconds)), 1)
        # Divide the speed by however many passphrases we are testing for each seed (Otherwise the benchmarking step takes ages)
        # (and the py_crypto_hd_wallet library is significantly slower than the
        # native backends that calc_passwords_per_second assumes)
        return  passwords_per_second / len(self._derivation_salts) / 10

    # Default method for adding addresses, doesn't worry about validating the addresses
    @staticmethod
    def _addresses_to_hash160s(addresses):
        hash160s = set()

        #With Py_Crypto_HD_Wallet type wallets we don't worry about converting to hash160
        #(Minor performancce hit, but not an issue)
        for address in addresses:
            hash160s.add(address)

        return hash160s

    def _pchd_target(self, address):
        # Converts a generated address to the form stored in _known_hash160s;
        # identity for the wallets that compare full address strings
        return address

    # This is the time-consuming function executed by worker thread(s). It returns a tuple: if a mnemonic
    # is correct return it, else return False for item 0; return a count of mnemonics checked for item 1
    def return_verified_password_or_false(self, mnemonic_ids_list):

        for count, mnemonic_ids in enumerate(mnemonic_ids_list, 1):

            if self.pre_start_benchmark or (not self._checksum_in_generator and not self._skip_worker_checksum):
                # Check the (BIP39 or Electrum2) checksum; most guesses will fail this test (Only required at the benchmark step, this is handled in the password generator now)
                if not self._verify_checksum(mnemonic_ids):
                    continue

            # If we are writing out the checksummed seeds, add them to the queue
            if self._savevalidseeds and not self.pre_start_benchmark:
                self.worker_out_queue.put(mnemonic_ids)
                continue

            if self._verify_seed(mnemonic_ids):
                return mnemonic_ids, count  # found it

        return False, len(mnemonic_ids_list)

    def _verify_seed(self, mnemonic, passphrase = None):
        if passphrase:
            testSaltList = [passphrase]
        else:
            testSaltList = self._derivation_salts

        coin = getattr(py_crypto_hd_wallet.HdWalletBip44Coins, self._pchd_coin)
        for salt in testSaltList:

            wallet = py_crypto_hd_wallet.HdWalletBipFactory(coin)
            wallet2 = wallet.CreateFromMnemonic(self._pchd_name, mnemonic = " ".join(mnemonic), passphrase = salt.decode())

            if self._pchd_address_paths is None:
                # This coin's library batch-generates all addresses at once
                wallet2.Generate(addr_num=self._addrs_to_generate, addr_off=self._address_start_index, acc_idx=0,
                                 change_idx=py_crypto_hd_wallet.HdWalletBipChanges.CHAIN_EXT)
                candidates = [entry['address'] for entry in wallet2.ToDict()['address'].values()]
            else:
                candidates = []
                for account_index in range(self._address_start_index, self._address_start_index + self._addrs_to_generate):
                    wallet2.Generate(addr_num=1, addr_off=0, acc_idx=account_index,
                                     change_idx=py_crypto_hd_wallet.HdWalletBipChanges.CHAIN_EXT)
                    wallet_dict = wallet2.ToDict()
                    for keys in self._pchd_address_paths:
                        value = wallet_dict
                        for key in keys:
                            value = value[key]
                        candidates.append(value)

            for candidate in candidates:
                if self._pchd_target(candidate) in self._known_hash160s:
                    return True

        return False

############### Solana ###############

@register_selectable_wallet_class('Solana BIP39/44 (Currently only on m/44\'/501\'/0\'/0\' derivation path)')
class WalletSolana(WalletPyCryptoHDWallet):
    _pchd_coin = "SOLANA"
    _pchd_name = "Solana"
    _pchd_address_paths = (("change_key", "address"),)

    @staticmethod
    def _addresses_to_hash160s(addresses):
        hash160s = set()
        for address in addresses:
            try:
                decoded = base58.b58decode(address)
            except Exception:
                decoded = b""
            if len(decoded) != 32:  # Solana addresses are the raw 32-byte ed25519 public key
                raise ValueError("Invalid Solana address: " + address)
            hash160s.add(address)
        return hash160s

############### Avax ###############

@register_selectable_wallet_class('Avalanche BIP39/44 (X-Addresses)')
class WalletAvalanche(WalletPyCryptoHDWallet):
    _pchd_coin = "AVAX_X_CHAIN"
    _pchd_name = "Avalanche"
    _pchd_address_paths = None  # library batch-generates the address list

    @staticmethod
    def _addresses_to_hash160s(addresses):
        hash160s = set()
        for address in addresses:
            if not address.startswith("X-"):
                raise ValueError("Invalid Avalanche X-address (must start with 'X-'): " + address)
            hrp, data = bech32.bech32_decode(address[2:])
            if hrp != "avax" or data is None:
                raise ValueError("Invalid Avalanche X-address: " + address)
            hash160s.add(address)
        return hash160s


############### Stellar ###############

@register_selectable_wallet_class('Stellar BIP39/44')
class WalletStellar(WalletPyCryptoHDWallet):
    _pchd_coin = "STELLAR"
    _pchd_name = "Stellar"
    _pchd_address_paths = (("account_key", "address"),)

    # Stellar "G..." addresses are a base32 encoding of a 1-byte version, a
    # 32-byte ed25519 public key and a CRC16-CCITT (XMODEM) checksum
    # (strkey format).
    @staticmethod
    def _strkey_crc16(payload):
        crc = 0
        for byte in payload:
            crc ^= byte << 8
            for _ in range(8):
                if crc & 0x8000:
                    crc = (crc << 1) ^ 0x1021
                else:
                    crc <<= 1
                crc &= 0xffff
        return crc

    @staticmethod
    def _addresses_to_hash160s(addresses):
        hash160s = set()
        for address in addresses:
            try:
                decoded = base64.b32decode(address)
            except (binascii.Error, ValueError):
                decoded = b""
            if (len(decoded) != 35 or not address.startswith("G")
                    or decoded[0] != 6 << 3):  # ed25519 public key version byte
                raise ValueError("Invalid Stellar address: " + address)
            checksum = WalletStellar._strkey_crc16(decoded[:-2])
            if checksum != decoded[-2] | (decoded[-1] << 8):
                raise ValueError("Invalid Stellar address (checksum mismatch): " + address)
            hash160s.add(address)
        return hash160s

############### Tron ###############

@register_selectable_wallet_class('Tron BIP39/44')
class WalletTron(WalletPyCryptoHDWallet):
    _pchd_coin = "TRON"
    _pchd_name = "Tron"

    # Tron addresses are compared in their decoded (base58-check stripped)
    # form, matching the conversion done in _addresses_to_hash160s below.
    def _pchd_target(self, address):
        return base58_tools.b58decode_check(address)[1:]

    @staticmethod
    def _addresses_to_hash160s(addresses):
        hash160s = set()
        # Convert Tron addresses back to their equivalant HEX representation

        for address in addresses:
            if not address.startswith("T"):
                raise ValueError("Invalid Tron address (must start with 'T'): " + address)
            try:
                address_hex = base58_tools.b58decode_check(address)[1:]
            except Exception:
                raise ValueError("Invalid Tron address: " + address)
            if len(address_hex) != 20:
                raise ValueError("Invalid Tron address: " + address)
            hash160s.add(address_hex)

        return hash160s

############### Polkadot (Substrate) ###############

@register_selectable_wallet_class('Polkdadot Substrate Wallet (sr25519)')
class WalletPolkadotSubstrate(WalletPyCryptoHDWallet):
    substratePaths = [""]

    def __init__(self, path = None, loading = False):
        if path:
            self.substratePaths = path

        super(WalletPyCryptoHDWallet, self).__init__(None, loading)

    @staticmethod
    def _addresses_to_hash160s(addresses):
        hash160s = set()
        for address in addresses:
            try:
                decoded = base58.b58decode(address)
            except Exception:
                decoded = b""
            # Polkadot ss58: 1-byte prefix (0), 32-byte public key,
            # 2-byte blake2b checksum
            if len(decoded) != 35 or decoded[0] != 0:
                raise ValueError("Invalid Polkadot address: " + address)
            checksum = hashlib.blake2b(b"SS58PRE" + decoded[:-2], digest_size=64).digest()[:2]
            if checksum != decoded[-2:]:
                raise ValueError("Invalid Polkadot address (checksum mismatch): " + address)
            hash160s.add(address)
        return hash160s

    def _verify_seed(self, mnemonic, passphrase = None):
        if passphrase:
            testSaltList = [passphrase]
        else:
            testSaltList = self._derivation_salts

        for salt in testSaltList:
            wallet = py_crypto_hd_wallet.HdWalletSubstrateFactory(py_crypto_hd_wallet.HdWalletSubstrateCoins.POLKADOT)

            wallet2 = wallet.CreateFromMnemonic("PolkadotSubstrate", mnemonic = " ".join(mnemonic), passphrase = salt.decode())

            for path in self.substratePaths:
                wallet2.Generate(path = path)
                if wallet2.ToDict()['key']['address'] in self._known_hash160s:
                    return True

        return False

############### Cosmos ###############

@register_selectable_wallet_class('Cosmos BIP44 + Any many other Cosmos Chains (Nym, GravityBridge, etc)')
class WalletCosmos(WalletPyCryptoHDWallet):
    _pchd_coin = "COSMOS"
    _pchd_name = "Cosmos"

    # Override method for adding addresses, allows easy use of Cosmos Clones (
    @staticmethod
    def _addresses_to_hash160s(addresses):
        hash160s = set()

        #With Py_Crypto_HD_Wallet type wallets we don't worry about converting to hash160
        #(Minor performancce hit, but not an issue)
        for address in addresses:
            hrp, pkey = bech32.bech32_decode(address)
            if hrp is None or pkey is None:
                raise ValueError("Invalid bech32 address: " + address)

            # Basically just convert all addresses to the equivalent cosmos address
            cosmos_address = bech32.bech32_encode('cosmos', pkey)

            hash160s.add(cosmos_address)

        return hash160s

############### Tezos ###############

@register_selectable_wallet_class('Tezos BIP44')
class WalletTezos(WalletPyCryptoHDWallet):
    _pchd_coin = "TEZOS"
    _pchd_name = "Tezos"
    _pchd_address_paths = (("change_key", "address"),)

    @staticmethod
    def _addresses_to_hash160s(addresses):
        hash160s = set()
        for address in addresses:
            try:
                decoded = base58.b58decode_check(address)
            except Exception:
                decoded = b""
            # tz1 (ed25519) addresses: 3-byte base58check prefix + 20-byte key hash
            if not address.startswith("tz1") or decoded[:3] != b"\x06\xa1\x9f" or len(decoded) != 23:
                raise ValueError("Invalid Tezos tz1 address: " + address)
            hash160s.add(address)
        return hash160s

def _bech32_addresses_to_hash160s(addresses, expected_hrp, label):
    # Shared validation for bech32-addressed chains: returns the addresses
    # unchanged (as the py_crypto_hd_wallet comparison expects) after
    # checking the encoding and human-readable prefix.
    hash160s = set()
    for address in addresses:
        hrp, data = bech32.bech32_decode(address)
        if hrp is None or data is None or hrp != expected_hrp:
            raise ValueError("Invalid " + label + " address: " + address)
        hash160s.add(address)
    return hash160s

############### Secret Network ###############

@register_selectable_wallet_class('Secret Network BIP44 (Old/Ledger Derivation Path)')
class WalletSecretNetworkOld(WalletPyCryptoHDWallet):
    _pchd_coin = "SECRET_NETWORK_OLD"
    _pchd_name = "Cosmos"

    @staticmethod
    def _addresses_to_hash160s(addresses):
        return _bech32_addresses_to_hash160s(addresses, "secret", "Secret Network bech32")

@register_selectable_wallet_class('Secret Network BIP44 (New Derivation Path)')
class WalletSecretNetworkNew(WalletPyCryptoHDWallet):
    _pchd_coin = "SECRET_NETWORK_NEW"
    _pchd_name = "Cosmos"

    @staticmethod
    def _addresses_to_hash160s(addresses):
        return _bech32_addresses_to_hash160s(addresses, "secret", "Secret Network bech32")


############### MultiverseX ###############

@register_selectable_wallet_class('MultiversX BIP39/44')
class WalletMultiversX(WalletPyCryptoHDWallet):
    _pchd_coin = "ELROND"
    _pchd_name = "Elrond"
    _pchd_address_paths = None  # library batch-generates the address list

    @staticmethod
    def _addresses_to_hash160s(addresses):
        return _bech32_addresses_to_hash160s(addresses, "erd", "MultiversX erd1... bech32")


# This uses the PyCryptoHDWallet implementation of Cardano Shelly, which is a bit more limited in terms of derivation path
# and wallet support, but is also several times faster. (ToDo: Implement speed improvement in to other implementation)
#
# ############### pyhd-cardano-shelly-ledger ###############
# @register_selectable_wallet_class('PyCryptoHD-Cardano-Shelly-Ledger')
# class WalletPyCryptoCardanoShellyLedger(WalletPyCryptoHDWallet):
#
#     def _verify_seed(self, mnemonic, passphrase = None):
#         if passphrase:
#             testSaltList = [passphrase]
#         else:
#             testSaltList = self._derivation_salts
#
#         for salt in testSaltList:
#
#             wallet = py_crypto_hd_wallet.HdWalletCardanoShelleyFactory(py_crypto_hd_wallet.HdWalletCardanoShelleyCoins.CARDANO_LEDGER)
#
#             wallet2 = wallet.CreateFromMnemonic("Tron", mnemonic = " ".join(mnemonic), passphrase = salt.decode())
#
#             for account_index in range(self._address_start_index, self._address_start_index + self._addrs_to_generate):
#                 wallet2.Generate(addr_num=1, addr_off=0, acc_idx=account_index,
#                                  change_idx=py_crypto_hd_wallet.HdWalletBipChanges.CHAIN_EXT)
#
#                 if wallet2.ToDict()['address']['address_0']['address'] in self._known_hash160s:
#                     return True
#
#                 if wallet2.ToDict()['staking_key']['address'] in self._known_hash160s:
#                     return True
#
#         return False

