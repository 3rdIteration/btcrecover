#!/usr/bin/env python
# -*- coding: utf-8 -*-

# test_seeds.py -- unit tests for seedrecover.py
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


import warnings, unittest, os, tempfile, shutil, filecmp, sys, hashlib, random, mmap, pickle, binascii

if __name__ == '__main__':
    sys.path.append(os.path.join(os.path.dirname(__file__), "..", ".."))
from btcrecover import aezeed, btcrpass, btcrseed
from btcrecover.addressset import AddressSet
import btcrecover.opencl_helpers

wallet_dir = os.path.join(os.path.dirname(__file__), "test-wallets")


# def setUpModule():
#     global orig_warnings
#     orig_warnings = warnings.catch_warnings()
#     orig_warnings.__enter__()  # save the current warnings settings (it's a context manager)
#     # Convert warnings to errors:
#     warnings.simplefilter("error")
#
#
# def tearDownModule():
#     orig_warnings.__exit__(None, None, None)  # restore the original warnings settings

opencl_device_count = None
def has_any_opencl_devices():
    if os.environ.get("BTCRECOVER_SKIP_GPU_TESTS") == "1":
        return False
    global opencl_device_count
    if opencl_device_count is None:
        try:
            devs = list(btcrpass.get_opencl_devices())
        except ImportError:
            devs = ()
        opencl_device_count = len(devs)
    return opencl_device_count > 0


is_groestlcoin_hash_loadable = None
def can_load_groestlcoin_hash():
    global is_groestlcoin_hash_loadable
    if is_groestlcoin_hash_loadable is None:
        is_groestlcoin_hash_loadable = False
        try:
            import groestlcoin_hash
            is_groestlcoin_hash_loadable = True
        except ModuleNotFoundError:
            pass

    return is_groestlcoin_hash_loadable

is_PyCryptoHDWallet_loadable = None
def can_load_PyCryptoHDWallet():
    global is_PyCryptoHDWallet_loadable
    if is_PyCryptoHDWallet_loadable is None:
        try:
            import py_crypto_hd_wallet
            is_PyCryptoHDWallet_loadable = True
        except:
            is_PyCryptoHDWallet_loadable = False
    return is_PyCryptoHDWallet_loadable

is_nacl_loadable = None
def can_load_nacl():
    global is_nacl_loadable
    if is_nacl_loadable is None:
        try:
            import nacl.bindings
            is_nacl_loadable = True
        except:
            is_nacl_loadable = False
    return is_nacl_loadable

is_bitstring_loadable = None
def can_load_bitstring():
    global is_bitstring_loadable
    if is_bitstring_loadable is None:
        try:
            import bitstring
            is_bitstring_loadable = True
        except:
            is_bitstring_loadable = False
    return is_bitstring_loadable

is_protobuf_loadable = None
def can_load_protobuf():
    global is_protobuf_loadable
    if is_protobuf_loadable is None:
        try:
            import google.protobuf  # noqa: F401
            is_protobuf_loadable = True
        except ImportError:
            is_protobuf_loadable = False
    return is_protobuf_loadable

eth2_staking_deposit_available = None
def can_load_staking_deposit():
    global eth2_staking_deposit_available
    if eth2_staking_deposit_available is None:
        try:
            from staking_deposit.key_handling.key_derivation.path import mnemonic_and_path_to_key
            from py_ecc.bls import G2ProofOfPossession as bls

            eth2_staking_deposit_available = True
        except:
            eth2_staking_deposit_available = False
    return eth2_staking_deposit_available

# import bundled modules that won't work in some environments
bundled_bitcoinlib_mod_available = None
def can_load_bundled_bitcoinlib_mod():
    global bundled_bitcoinlib_mod_available
    if bundled_bitcoinlib_mod_available is None:
        try:
            from lib.bitcoinlib_mod import encoding as encoding_mod

            bundled_bitcoinlib_mod_available = True
        except:
            bundled_bitcoinlib_mod_available = False
    return bundled_bitcoinlib_mod_available

is_stellarsdk_loadable = None
def can_load_stellarsdk():
    global is_stellarsdk_loadable
    if is_stellarsdk_loadable is None:
        try:
            import stellar_sdk
            is_stellarsdk_loadable = True
        except:
            is_stellarsdk_loadable = False
    return is_stellarsdk_loadable

is_slip10_loadable = None
def can_load_slip10():
    global can_load_slip10
    if can_load_slip10 is None:
        try:
            import slip10
            can_load_slip10 = True
        except:
            can_load_slip10 = False
    return can_load_slip10

is_bip_utils_loadable = None
def can_load_bip_utils():
    global is_bip_utils_loadable
    if is_bip_utils_loadable is None:
        try:
            from bip_utils import Bip32Slip10Ed25519  # noqa: F401
            is_bip_utils_loadable = True
        except Exception:
            is_bip_utils_loadable = False
    return is_bip_utils_loadable

is_py_crypto_hd_wallet_loadable = None
def can_load_py_crypto_hd_wallet():
    global is_py_crypto_hd_wallet_loadable
    if is_py_crypto_hd_wallet_loadable is None:
        try:
            import py_crypto_hd_wallet  # noqa: F401
            is_py_crypto_hd_wallet_loadable = True
        except Exception:
            is_py_crypto_hd_wallet_loadable = False
    return is_py_crypto_hd_wallet_loadable

is_ShamirMnemonic_loadable = None
def can_load_ShamirMnemonic():
    global is_ShamirMnemonic_loadable
    if is_ShamirMnemonic_loadable is None:
        try:
            import shamir_mnemonic
            is_ShamirMnemonic_loadable = True
        except Exception:
            is_ShamirMnemonic_loadable = False
    return is_ShamirMnemonic_loadable


# Similar to unittest.skipUnless, except the first arg is a function returning a bool instead
# of just a bool. This function isn't called until just before the test is to be run. This
# permits checking the character mode (which isn't set until later) and prevents multiprocessing
# under Windows from calling skipUnless which would otherwise produce spurious warning messages.
def skipUnless(condition_func, reason):
    assert callable(condition_func)

    def decorator(test_func):
        def skip_or_test(self):
            if not condition_func():
                self.skipTest(reason)
            test_func(self)

        return skip_or_test

    return decorator


_AEZEED_DEFAULT_MNEMONIC = (
    "absorb original enlist once climb erode kid thrive kitchen giant define tube "
    "orange leader harbor comfort olive fatal success suggest drink penalty chimney ritual"
)
_AEZEED_CUSTOM_MNEMONIC = (
    "above gap bronze point damp name group actress idea festival cream during "
    "bid blanket dumb wage foster merit success suggest drink protect autumn box"
)
_AEZEED_ENTROPY = bytes.fromhex("81b637d86359e6960de795e41e0b4cfd")
_AEZEED_SALT = b"salt1"
_AEZEED_BIRTHDAY = 3365


class TestAezeedModule(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        wordlist = btcrseed.load_wordlist("bip39", "en")
        cls.word_to_index = {word: idx for idx, word in enumerate(wordlist)}

    def test_validate_mnemonic(self):
        words = _AEZEED_DEFAULT_MNEMONIC.split()
        self.assertTrue(aezeed.validate_mnemonic(words, self.word_to_index))
        tampered = list(words)
        tampered[-1] = "foobar"
        self.assertFalse(aezeed.validate_mnemonic(tampered, self.word_to_index))

    def test_decode_default_passphrase(self):
        seed = aezeed.decode_mnemonic(
            _AEZEED_DEFAULT_MNEMONIC.split(), "", self.word_to_index
        )
        self.assertEqual(seed.entropy, _AEZEED_ENTROPY)
        self.assertEqual(seed.salt, _AEZEED_SALT)
        self.assertEqual(seed.internal_version, 0)
        self.assertEqual(seed.birthday, _AEZEED_BIRTHDAY)

    def test_decode_custom_passphrase(self):
        seed = aezeed.decode_mnemonic(
            _AEZEED_CUSTOM_MNEMONIC.split(), "!very_safe_55345_password*", self.word_to_index
        )
        self.assertEqual(seed.entropy, _AEZEED_ENTROPY)
        self.assertEqual(seed.salt, _AEZEED_SALT)
        self.assertEqual(seed.birthday, _AEZEED_BIRTHDAY)

    def test_decode_with_incorrect_passphrase(self):
        with self.assertRaises(aezeed.InvalidPassphraseError):
            aezeed.decode_mnemonic(
                _AEZEED_CUSTOM_MNEMONIC.split(), "wrong", self.word_to_index
            )

    def test_wallet_derivation(self):
        wallet = btcrseed.WalletAezeed.create_from_params(
            addresses=["1Hp6UXuJjzt9eSBa9LhtW97KPb44bq4CAQ"],
            address_limit=1,
        )
        wallet.config_mnemonic(_AEZEED_DEFAULT_MNEMONIC, passphrases=[u""])
        mnemonic_ids = btcrseed.mnemonic_ids_guess
        derived = wallet._derive_seed(mnemonic_ids)
        self.assertEqual(len(derived), 1)
        self.assertEqual(derived[0][0], _AEZEED_ENTROPY)

    def test_wallet_checksum_only_mode(self):
        wallet = btcrseed.WalletAezeed.create_from_params()
        self.assertTrue(wallet._checksum_only_mode)
        wallet.config_mnemonic(_AEZEED_DEFAULT_MNEMONIC, passphrases=[u""])
        mnemonic_ids = btcrseed.mnemonic_ids_guess
        result, count = wallet.return_verified_password_or_false((mnemonic_ids,))
        self.assertEqual(result, mnemonic_ids)
        self.assertEqual(count, 1)


class TestMissingWordsWithKnownLength(unittest.TestCase):
    """A guess shorter than an explicitly specified mnemonic length must be accepted"""

    def missing_word_tester(self, wallet_class, mnemonic, expected_len):
        guess = mnemonic.split()[:-1]
        # An address is only given here to avoid being prompted for one
        wallet = wallet_class.create_from_params(
            addresses=["1Hp6UXuJjzt9eSBa9LhtW97KPb44bq4CAQ"], address_limit=1)
        wallet.config_mnemonic(" ".join(guess), lang="en", expected_len=expected_len)
        self.assertEqual(btcrseed.num_inserts, expected_len - len(guess))
        self.assertEqual(btcrseed.num_deletes, 0)

    def test_bip39(self):
        self.missing_word_tester(btcrseed.WalletBIP39, "abandon " * 11 + "about", 12)

    def test_electrum2(self):
        self.missing_word_tester(
            btcrseed.WalletElectrum2,
            "eagle pair eager human cage forget pony fall robot vague later bright acid", 13)

    def test_aezeed(self):
        # aezeed always specifies a length of 24 words
        self.missing_word_tester(btcrseed.WalletAezeed, "abandon " * 24, 24)


class TestRecoveryFromWallet(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        btcrseed.register_autodetecting_wallets()

    # Checks a test wallet against the known mnemonic, and ensures
    # that the library doesn't make any changes to the wallet file
    def wallet_tester(self, wallet_basename, correct_mnemonic, **kwds):
        assert os.path.basename(wallet_basename) == wallet_basename
        wallet_filename = os.path.join(wallet_dir, wallet_basename)

        temp_dir = tempfile.mkdtemp("-test-btcr")
        try:
            temp_wallet_filename = os.path.join(temp_dir, wallet_basename)
            shutil.copyfile(wallet_filename, temp_wallet_filename)

            wallet = btcrseed.btcrpass.load_wallet(temp_wallet_filename)

            # Convert the mnemonic string into a mnemonic_ids_guess
            wallet.config_mnemonic(correct_mnemonic, **kwds)
            correct_mnemonic = btcrseed.mnemonic_ids_guess

            # Creates wrong mnemonic id guesses
            wrong_mnemonic_iter = wallet.performance_iterator()

            self.assertEqual(wallet.return_verified_password_or_false(
                (wrong_mnemonic_iter.__next__(), wrong_mnemonic_iter.__next__())), (False, 2))
            self.assertEqual(wallet.return_verified_password_or_false(
                (wrong_mnemonic_iter.__next__(), correct_mnemonic, wrong_mnemonic_iter.__next__())),
                (correct_mnemonic, 2))

            del wallet
            self.assertTrue(
                filecmp.cmp(wallet_filename, temp_wallet_filename, False))  # False == always compare file contents
        finally:
            shutil.rmtree(temp_dir)

    def test_electrum1_legacy(self):
        self.wallet_tester("electrum-wallet",
                           "straight subject wild ask clean possible age hurt squeeze cost stuck softly")

    def test_electrum2_legacy(self):
        self.wallet_tester("electrum2-wallet",
                           "eagle pair eager human cage forget pony fall robot vague later bright acid",
                           expected_len=13)

    def test_electrum27_legacy(self):
        self.wallet_tester("electrum27-wallet",
                           "spot deputy pencil nasty fire boss moral rubber bacon thumb thumb icon",
                           expected_len=12)

    def test_electrum2_upgradedfrom_electrum1_legacy(self):
        self.wallet_tester("electrum1-upgradedto-electrum2-wallet",
                           "straight subject wild ask clean possible age hurt squeeze cost stuck softly")

    def test_electrum27_upgradedfrom_electrum1_legacy(self):
        self.wallet_tester("electrum1-upgradedto-electrum27-wallet",
                           "straight subject wild ask clean possible age hurt squeeze cost stuck softly")


class TestRecoveryFromMPK(unittest.TestCase):

    def mpk_tester(self, wallet_type, the_mpk, correct_mnemonic, test_path=None, **kwds):

        # Don't call the wallet create with a path parameter if we don't have to. (for the same of compatibility across wallet types)
        if test_path == None:
            wallet = wallet_type.create_from_params(mpk=the_mpk)
        else:
            wallet = wallet_type.create_from_params(mpk=the_mpk, path=[test_path])

        # Convert the mnemonic string into a mnemonic_ids_guessde
        wallet.config_mnemonic(correct_mnemonic, **kwds)
        correct_mnemonic = btcrseed.mnemonic_ids_guess

        # Creates wrong mnemonic id guesses
        wrong_mnemonic_iter = wallet.performance_iterator()

        self.assertEqual(wallet.return_verified_password_or_false(
            (wrong_mnemonic_iter.__next__(), wrong_mnemonic_iter.__next__())), (False, 2))
        self.assertEqual(wallet.return_verified_password_or_false(
            (wrong_mnemonic_iter.__next__(), correct_mnemonic, wrong_mnemonic_iter.__next__())), (correct_mnemonic, 2))

    def test_electrum1_xpub_legacy(self):
        self.mpk_tester(btcrseed.WalletElectrum1,
                        "c79b02697b32d9af63f7d2bd882f4c8198d04f0e4dfc5c232ca0c18a87ccc64ae8829404fdc48eec7111b99bda72a7196f9eb8eb42e92514a758f5122b6b5fea",
                        "straight subject wild ask clean possible age hurt squeeze cost stuck softly")

    def test_electrum2_xpub_legacy(self):
        self.mpk_tester(btcrseed.WalletElectrum2,
                        "xpub661MyMwAqRbcGsUXkGBkytQkYZ6M16bFWwTocQDdPSm6eJ1wUsxG5qty1kTCUq7EztwMscUstHVo1XCJMxWyLn4PP1asLjt4gPt3HkA81qe",
                        "eagle pair eager human cage forget pony fall robot vague later bright acid",
                        expected_len=13)

    def test_electrum27_xpub_legacy(self):
        self.mpk_tester(btcrseed.WalletElectrum2,
                        "xpub661MyMwAqRbcGt6qtQ19Ttwvo5Dbf2cQdA2GMf9Xkjth8NqYXXordg3gLK1npATRm9Fr7d7fA5ziCwqEVMmzeRezofp8CEaru8pJ57zV8hN",
                        "spot deputy pencil nasty fire boss moral rubber bacon thumb thumb icon",
                        expected_len=12)

    def test_electrum27_xpub_keystore1_2fa_legacy(self):
        self.mpk_tester(btcrseed.WalletElectrum2,
                        "xpub69RkaG6zUND7ofAxz1GMsd5hAzYkwCV3zrGwfjmYyxDpzivHcRBSqAkYLsfe7MKWpgWBUGxtbj3Zd2bW6orp1tbWR2hVY37G7HYRzgbhdp9",
                        "carry parade soul sell peace sphere upgrade tackle length tomorrow stick cactus",
                        expected_len=12)

    def test_electrum27_xpub_keystore1_2fa_segwit(self):
        self.mpk_tester(btcrseed.WalletElectrum2,
                        "Zpub6yEjvzHB3gpxx9S4fb1LZHn8FpFSYkoWifyv81zEYwJEA8c24J7NDqYsa4sFnHgkR2CrAe7pdXuoSkqAR6BMe6nukMnbPnsNRuBtqfmYZsd",
                        "sunny innocent mail hen act wire wash wish divorce adjust toward canoe",
                        expected_len=12)

    def test_electrum2_xpub_legacy_ja(self):
        self.mpk_tester(btcrseed.WalletElectrum2,
                        "xpub661MyMwAqRbcFAyy6MaWCK5uGHhgvMZNaFbKy1TbSrcEm8oCgD3N2AfzPC8ndmdvcQbY8EbU414X4xNrs9dcNgcntShiBFJYJ6HJy7zKnQV",
                        u"すんぽう うけつけ ぬいくぎ きどう ごはん たかね いてざ よしゅう なにもの われる たんき さとる あじわう",
                        expected_len=13)

    TEST_ELECTRUM2_PASS_XPUB = "xpub661MyMwAqRbcG4s8buUEpDeeBMZeXxnroY3i9jZJNQuDrWQaCyR5Mvk9pmRK5q5WrEKTwSuYwBiSjcp3ZkM2ujhngFQXxvrTyv2uFCryyii"

    def test_electrum2_xpub_pass_legacy(self):
        self.mpk_tester(btcrseed.WalletElectrum2,
                        self.TEST_ELECTRUM2_PASS_XPUB,
                        "eagle pair eager human cage forget pony fall robot vague later bright acid",
                        expected_len=13, passphrases=[u"btcr test password 测试密码",])

    def test_electrum28_xpub_pass_legacy(self):
        self.mpk_tester(btcrseed.WalletElectrum2,
                        "xpub661MyMwAqRbcEa7eRrwnfAmhDAKBzFiuNxjcUKhwk18J3z1muMxnm1AKYjUo3VEUfYBDshhyxcUqpvqJEgacEMYyGRa7TUNXbieqrKibhCg",
                        "water wait table horse smooth birth identify food favorite depend brother hand",
                        expected_len=12, passphrases=["btcr-test-password",])

    def test_electrum28_xpub_pass_segwit(self):
        self.mpk_tester(btcrseed.WalletElectrum2,
                        "zpub6oCYZXxa8YvFyR51r12U7q5B2cbeY25MqRnWTdXYex1EPuTvbfmeJmCFoo88xbqkgHyitfK1UW2q5CTPUW8fWqpZtsDF3jVwk6PTdGTbX2w",
                        "quote voice evidence aspect warfare hire system black rate wing ask rug",
                        expected_len=12, passphrases=["btcr-test-password",])

    def test_electrum2_xpub_pass_normalize_legacy(self):
        p = u" btcr  TEST  ℙáⓢⓢᵂöṝⅆ  测试  密码 "
        assert p == u" btcr  TEST  \u2119\xe1\u24e2\u24e2\u1d42\xf6\u1e5d\u2146  \u6d4b\u8bd5  \u5bc6\u7801 "
        self.mpk_tester(btcrseed.WalletElectrum2,
                        self.TEST_ELECTRUM2_PASS_XPUB,
                        "eagle pair eager human cage forget pony fall robot vague later bright acid",
                        expected_len=13, passphrases=[p,])

    def test_electrum2_xpub_pass_wide_legacy(self):
        p = u"𝔅tcr 𝔗est 𝔓assword 测试密码"
        assert p == u"\U0001d505tcr \U0001d517est \U0001d513assword \u6d4b\u8bd5\u5bc6\u7801"
        self.mpk_tester(btcrseed.WalletElectrum2,
                        # for narrow Unicode builds, check that we reproduce the same Electrum 2.x bugs:
                        "xpub661MyMwAqRbcGYwDPmhGppsmr2NxcoFNAzGy3qRcE9wrtQhF6tCjtitFnizWKHv684AfshexRAiByRFX3VHpugBcAMYpwQezeYroi53KEKM"
                        if sys.maxunicode < 65536 else
                        # for wide Unicode builds, there are no bugs:
                        self.TEST_ELECTRUM2_PASS_XPUB,
                        "eagle pair eager human cage forget pony fall robot vague later bright acid",
                        expected_len=13, passphrases=[p,])

    def test_bitcoinj_xpub_legacy(self):
        # an xpub at path m/0', as Bitcoin Wallet for Android/BlackBerry would export
        self.mpk_tester(btcrseed.WalletBitcoinj,
                        "xpub67tjk7ug7iNivs1f1pmDswDDbk6kRCe4U1AXSiYLbtp6a2GaodSUovt3kNrDJ2q18TBX65aJZ7VqRBpnVJsaVQaBY2SANYw6kgZf4QLCpPu",
                        "laundry foil reform disagree cotton hope loud mix wheel snow real board")

    def test_bitcoinj_root_xpub_chaincode_match(self):
        # Regression test: bitcoinj wallet files store the root (depth 0)
        # xpub, so the loaded wallet has an empty derivation path and is
        # matched on the master chaincode alone.
        import hmac
        wallet = btcrseed.WalletBitcoinj(loading=True)
        wallet._derivation_salts = [b""]
        mnemonic = "laundry foil reform disagree cotton hope loud mix wheel snow real board".split()
        seed_bytes = next(iter(wallet._derive_seed(mnemonic)))[0]
        master = hmac.new(b"Bitcoin seed", seed_bytes, hashlib.sha512).digest()
        wallet._chaincode = master[32:]
        wallet._path_indexes = ()  # as load_from_filename sets for a root xpub
        wallet._path_plan = None
        self.assertTrue(wallet._verify_seed(master))
        wallet._chaincode = bytes((b ^ 0xff) for b in master[32:])
        self.assertFalse(wallet._verify_seed(master))

    @skipUnless(can_load_protobuf, "requires protobuf")
    def test_bitcoinj_load_from_filename(self):
        # Regression test: load_from_filename previously imported a
        # nonexistent wallet_pb2 module (the generated file is bitcoinj_pb2).
        import tempfile
        from btcrecover import bitcoinj_pb2
        chaincode = bytes(range(32))
        pb = bitcoinj_pb2.Wallet()
        pb.network_identifier = "org.bitcoin.production"
        pb.encryption_type = bitcoinj_pb2.Wallet.ENCRYPTED_SCRYPT_AES
        key = pb.key.add()
        key.type = bitcoinj_pb2.Key.DETERMINISTIC_KEY
        key.deterministic_key.chain_code = chaincode  # empty path = root
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "root-xpub.wallet")
            with open(path, "wb") as f:
                f.write(pb.SerializeToString())
            wallet = btcrseed.WalletBitcoinj.load_from_filename(path)
        self.assertEqual(wallet._chaincode, chaincode)
        self.assertEqual(wallet._path_indexes, ())

    def test_bip39_xpub(self):
        # an xpub at path m/44'/0'/0', as any native segwit BIP39 wallet would export
        self.mpk_tester(btcrseed.WalletBIP39,
                        "xpub6BgCDhMefYxRS1gbVbxyokYzQji65v1eGJXGEiGdoobvFBShcNeJt97zoJBkNtbASLyTPYXJHRvkb3ahxaVVGEtC1AD4LyuBXULZcfCjBZx",
                        "certain come keen collect slab gauge photo inside mechanic deny leader drop")

    def test_bip39_ypub(self):
        # an ypub at path m/49'/0'/0', as any native segwit BIP39 wallet would export
        self.mpk_tester(btcrseed.WalletBIP39,
                        "ypub6X4G7a9RYWheXmmhfrMR8Nt5XeThiupghvdiYyZFsRWUKKSfzamAUM66Ay9P8XsD7asG6PqSBBDbGihKQndHfgkg2HnHfx2fN69AYzpcxVT",
                        "ice stool great wine enough odor vocal crane owner magnet absent scare",
                        "m/49'/0'/0'/0")

    def test_bip39_zpub(self):
        # an zpub at path m/84'/0'/0', as any native segwit BIP39 wallet would export
        self.mpk_tester(btcrseed.WalletBIP39,
                        "zpub6rpXnwsvpxao28enE4M3xMbHuEkMfhqQc3o1uXp8pBYUA7wG2Ez4SBDFJCWJr3vaP2ysauHX6f68iWzVBzWMkc4BBz9DhFZ9MpKVZHGBLKo",
                        "ice stool great wine enough odor vocal crane owner magnet absent scare",
                        "m/84'/0'/0'/0")

    def test_bip44_firstfour(self):
        # an xpub at path m/44'/0'/0', as Mycelium for Android would export
        self.mpk_tester(btcrseed.WalletBIP39,
                        "xpub6BgCDhMefYxRS1gbVbxyokYzQji65v1eGJXGEiGdoobvFBShcNeJt97zoJBkNtbASLyTPYXJHRvkb3ahxaVVGEtC1AD4LyuBXULZcfCjBZx",
                        "cert come keen coll slab gaug phot insi mech deny lead drop")

    def test_bip44_ja(self):
        # an xpub at path m/44'/0'/0'
        self.mpk_tester(btcrseed.WalletBIP39,
                        "xpub6BfYc7HCQuKNxRMfmUhtkJ8HQ5A4t4zTy8cAQWjD7x5SZAdUD2QM2WoymmGfAD84mgbXbxyWiR922dyRtZUK2JPtBr8YLTzcQod3orvGB3k",
                        u"あんまり　おんがく　いとこ　ひくい　こくはく　あらゆる　てあし　げどく　はしる　げどく　そぼろ　はみがき")

    def test_bip44_pass(self):
        # an xpub at path m/44'/0'/0', as Mycelium for Android would export
        self.mpk_tester(btcrseed.WalletBIP39,
                        "xpub6D3uXJmdUg4xVnCUkNXJPCkk18gZAB8exGdQeb2rDwC5UJtraHHARSCc2Nz7rQ14godicjXiKxhUn39gbAw6Xb5eWb5srcbkhqPgAqoTMEY",
                        "certain come keen collect slab gauge photo inside mechanic deny leader drop",
                        passphrases=[u"btcr-test-password",])

    def test_bip44_pass_unicode(self):
        # an xpub at path m/44'/0'/0', as Mycelium for Android would export
        self.mpk_tester(btcrseed.WalletBIP39,
                        "xpub6CZe1G1A1CaaSepbekLMSk1sBRNA9kHZzEQCedudHAQHHB21FW9fYpQWXBevrLVQfL8JFQVFWEw3aACdr6szksaGsLiHDKyRd1rPJ6ev5ig",
                        "certain come keen collect slab gauge photo inside mechanic deny leader drop",
                        passphrases=[u"btcr-тест-пароль",])

    @skipUnless(can_load_groestlcoin_hash, "requires groestlcoin_hash")
    @skipUnless(can_load_bundled_bitcoinlib_mod, "Unable to load modified bitcoinlib in this environment")
    def test_groestlcoinj_xpub_legacy(self):
        # an xpub at path m/0', as Bitcoin Wallet for Android/BlackBerry would export
        self.mpk_tester(btcrseed.WalletBitcoinj,
                        "xpub67tjk7ug7iNivs1f1pmDswDDbk6kRCe4U1AXSiYLbtp6a2GaodSUovt3kNrDJ2q18TBX65aJZ7VqRBpnVJsaVQaBY2SANYw6kgZf4PGcxjU",
                        "laundry foil reform disagree cotton hope loud mix wheel snow real board")

    @skipUnless(can_load_groestlcoin_hash, "requires groestlcoin_hash")
    @skipUnless(can_load_bundled_bitcoinlib_mod, "Unable to load modified bitcoinlib in this environment")
    def test_grs_bip39_xpub(self):
        # an xpub at path m/44'/17'/0', as any native segwit BIP39 wallet would export
        self.mpk_tester(btcrseed.WalletBIP39,
                        "xpub6FPF487W2VhCCKBUXuSAVtSTe8MxEJikuQTxicJxfHHAZbBQLsGHNdCYCHEbNmpzaXMvJWKQ6y93BtXSkte2oRmtvuYbm8bKcUUL5LCuQbo",
                        "certain come keen collect slab gauge photo inside mechanic deny leader drop",
                        "m/44'/17'/0'/0")

    @skipUnless(can_load_groestlcoin_hash, "requires groestlcoin_hash")
    @skipUnless(can_load_bundled_bitcoinlib_mod, "Unable to load modified bitcoinlib in this environment")
    def test_grs_bip39_ypub(self):
        # an ypub at path m/49'/17'/0', as any native segwit BIP39 wallet would export
        self.mpk_tester(btcrseed.WalletBIP39,
                        "ypub6YwUoVLhxxKrNrvireT1onpSWXFRGvp4kHGceUqhK8Xja99tGAdmQqUSQceyGMAhK1c5mnFKMVUBokmS2Ka2C2jRTGZrm4nHzxVyDM48egV",
                        "ice stool great wine enough odor vocal crane owner magnet absent scare",
                        "m/49'/17'/0'/0")

    @skipUnless(can_load_groestlcoin_hash, "requires groestlcoin_hash")
    @skipUnless(can_load_bundled_bitcoinlib_mod, "Unable to load modified bitcoinlib in this environment")
    def test_grs_bip39_zpub(self):
        # an zpub at path m/84'/17'/0', as any native segwit BIP39 wallet would export
        self.mpk_tester(btcrseed.WalletBIP39,
                        "zpub6u5Ro8kyXwV3zueN2G8fUwJ1hHAjYN6Ld1VCK9KGMw6m2R5M8ZtqBCrp6aQXZVh9cJWGvSm4J8mBwSsYboYfR5Ybsv8LeSYYWQk5ZhHJE4a",
                        "ice stool great wine enough odor vocal crane owner magnet absent scare",
                        "m/84'/17'/0'/0")
        
class TestRecoveryFromCheckSum(unittest.TestCase):

    def checksum_tester(self, wallet_type, expected_len, correct_mnemonic, **kwds):

        # Don't call the wallet create with a path parameter if we don't have to. (for the same of compatibility across wallet types)
        btcrseed.loaded_wallet = wallet_type.create_from_params()

        # Convert the mnemonic string into a mnemonic_ids_guessde
        btcrseed.loaded_wallet.config_mnemonic(mnemonic_guess=correct_mnemonic, expected_len=expected_len, **kwds)
        correct_mnemonic = btcrseed.mnemonic_ids_guess

        # Creates wrong mnemonic id guesses
        wrong_mnemonic_iter = btcrseed.loaded_wallet.performance_iterator()

        self.assertEqual(btcrseed.loaded_wallet.return_verified_password_or_false(
            (wrong_mnemonic_iter.__next__(), wrong_mnemonic_iter.__next__())), (False, 2))
        self.assertEqual(btcrseed.loaded_wallet.return_verified_password_or_false(
            (wrong_mnemonic_iter.__next__(), correct_mnemonic, wrong_mnemonic_iter.__next__())), (correct_mnemonic, 2))

    def blockchain_auto_tester(self, mnemonic, expected_handler_classes):
        wallet = btcrseed.WalletBlockchainLegacyMnemonic.create_from_params()
        wallet.config_mnemonic(mnemonic_guess=mnemonic, expected_len=len(mnemonic.split()))
        mnemonic_ids = btcrseed.mnemonic_ids_guess

        self.assertEqual(wallet.return_verified_password_or_false((mnemonic_ids,)), (mnemonic_ids, 1))
        attempted = set(wallet._last_attempted_wallet_classes)
        for expected_handler in expected_handler_classes:
            self.assertIn(expected_handler, attempted)

    # The original repository carried this commented-out V2 test note:
    #   "I don't have a test v2 seed to test"
    # The string in the original comment ("hill long stupid ... sanity serve") is not a
    # real V2 mnemonic - its checksum doesn't validate under the canonical Blockchain.com
    # mnemonic.js algorithm. Instead we generate a real V2 mnemonic on the fly using the
    # canonical encoder and verify that BTCRecover's V2 decoder accepts it. This both
    # exercises BlockChainPasswordV2 and guards against regressions in the V2 algorithm.
    #
    # Canonical encoder shared by all mnemonic version tests. Matches the algorithm in
    # https://github.com/blockchain/unused-My-Wallet/blob/master/mnemonic.js

    @staticmethod
    def _make_blockchain_encoder():
        """Return (encode_v2, encode_v3, build_mnemonic) functions matching mnemonic.js exactly."""
        v2 = list(map(str, btcrseed.load_wordlist("blockchainpassword_words_v2", "en")))
        v3 = list(map(str, btcrseed.load_wordlist("blockchainpassword_words_v3", "en")))
        n2 = len(v2)

        def encode_v2(x):
            w1 = x % n2
            w2 = ((x // n2) + w1) % n2
            w3 = ((x // n2 // n2) + w2) % n2
            return [v2[w1], v2[w2], v2[w3]]

        def encode_v3(x):
            # Each 32-bit word is encoded as two 16-bit indices into the V3 list.
            # r2 == 0 means only one word is emitted (trailing null byte handling).
            b = x.to_bytes(4, "big")
            r1 = (b[0] << 8) | b[1]
            r2 = (b[2] << 8) | b[3]
            return [v3[r1]] if r2 == 0 else [v3[r1], v3[r2]]

        def _checksum(version, payload):
            sha = hashlib.sha256(payload).digest()
            c = (version << 24) | (sha[0] << 16) | (sha[1] << 8) | sha[2]
            # JavaScript bytesToWords returns a signed 32-bit int; negate if negative
            if c >= 0x80000000:
                c = 0x100000000 - c
            return c

        def _pack(payload):
            pad = (4 - len(payload) % 4) % 4
            padded = payload + bytes(pad)
            return [int.from_bytes(padded[i:i+4], "big") for i in range(0, len(padded), 4)]

        def build_mnemonic(version, payload):
            cs = _checksum(version, payload)
            prefix = encode_v2(cs)
            if version == 2:
                body = [w for word in _pack(payload) for w in encode_v2(word)]
            else:
                body = [w for word in _pack(payload) for w in encode_v3(word)]
            return " ".join(prefix + body)

        return build_mnemonic

    def test_blockchain_password_seedv2(self):
        build_mnemonic = self._make_blockchain_encoder()
        # V2: password-only payload encoded with the 1626-word V2 list.
        password = "btcr-test-password"
        mnemonic = build_mnemonic(2, password.encode("utf-8"))
        self.checksum_tester(btcrseed.BlockChainPasswordV2, len(mnemonic.split()), mnemonic)

    def test_blockchain_password_seedv3(self):
        # Hard-coded reference vector (present since the original repo)
        self.checksum_tester(btcrseed.BlockChainPasswordV3, 17,
            "carve witch manage yerevan yerevan yerevan yerevan yerevan yerevan yerevan yerevan hardly hamburgers insiders hamburgers ignite infernal")

    def test_blockchain_password_seedv3_generated(self):
        # Generated vector using the canonical encoder – V3: password-only.
        build_mnemonic = self._make_blockchain_encoder()
        password = "btcr-test-password"
        mnemonic = build_mnemonic(3, password.encode("utf-8"))
        self.checksum_tester(btcrseed.BlockChainPasswordV3, len(mnemonic.split()), mnemonic)

    def test_blockchain_password_seedv4(self):
        # V4: 16-byte wallet GUID prepended to the password, then V3-encoded.
        # This is the "wallet identifier mnemonic" used in Blockchain.com's
        # forgot-password page to recover both the Wallet ID and the password.
        build_mnemonic = self._make_blockchain_encoder()
        guid = "feedfeed-feed-feed-feed-feedfeedfeed"
        password = "btcr-test-password"
        guid_bytes = binascii.unhexlify(guid.replace("-", ""))
        payload = guid_bytes + password.encode("utf-8")
        mnemonic = build_mnemonic(4, payload)
        self.checksum_tester(btcrseed.BlockChainPasswordV3, len(mnemonic.split()), mnemonic)

    def test_blockchain_password_seedv5(self):
        # V5: 4-byte creation timestamp prepended to the password, then V3-encoded.
        build_mnemonic = self._make_blockchain_encoder()
        timestamp = 1406647434   # a representative blockchain.info creation timestamp
        password = "btcr-test-password"
        ts_bytes = timestamp.to_bytes(4, "big")
        payload = ts_bytes + password.encode("utf-8")
        mnemonic = build_mnemonic(5, payload)
        self.checksum_tester(btcrseed.BlockChainPasswordV3, len(mnemonic.split()), mnemonic)

    def test_blockchain_password_auto_detect_v2_to_v5(self):
        build_mnemonic = self._make_blockchain_encoder()
        password = "btcr-test-password"
        guid = "feedfeed-feed-feed-feed-feedfeedfeed"
        guid_bytes = binascii.unhexlify(guid.replace("-", ""))
        timestamp = 1406647434

        # V2 should route through BlockChainPasswordV2.
        mnemonic_v2 = build_mnemonic(2, password.encode("utf-8"))
        self.blockchain_auto_tester(mnemonic_v2, {"BlockChainPasswordV2"})

        # V3/V4/V5 should route through BlockChainPasswordV3 (which handles v3/4/5/6).
        mnemonic_v3 = build_mnemonic(3, password.encode("utf-8"))
        self.blockchain_auto_tester(mnemonic_v3, {"BlockChainPasswordV3"})

        mnemonic_v4 = build_mnemonic(4, guid_bytes + password.encode("utf-8"))
        self.blockchain_auto_tester(mnemonic_v4, {"BlockChainPasswordV3"})

        mnemonic_v5 = build_mnemonic(5, timestamp.to_bytes(4, "big") + password.encode("utf-8"))
        self.blockchain_auto_tester(mnemonic_v5, {"BlockChainPasswordV3"})

    def test_blockchain_password_auto_detect_ambiguous_checks_both(self):
        # Canonical-generated edge vector: all words are present in both V2 and V3 wordlists,
        # so auto-detection should attempt both handlers.
        build_mnemonic = self._make_blockchain_encoder()
        mnemonic = build_mnemonic(2, b"amb-2-0")
        self.blockchain_auto_tester(mnemonic, {"BlockChainPasswordV2", "BlockChainPasswordV3"})

    def test_blockchain_legacy_mnemonic_id_to_word(self):
        # Regression test: id_to_word is a @classmethod that reads the class-level _words.
        # WalletBlockchainLegacyMnemonic must set _words on its class, not just as an instance attr.
        wallet = btcrseed.WalletBlockchainLegacyMnemonic.create_from_params()
        word = wallet.id_to_word(0)
        self.assertIsInstance(word, str)
        self.assertTrue(len(word) > 0)

is_sha3_loadable = None
def can_load_keccak():
    global is_sha3_loadable
    if is_sha3_loadable is None:
        try:
            from lib.eth_hash.auto import keccak
            keccak(b'')
            is_sha3_loadable = True
        except ImportError:
            is_sha3_loadable = False
    return is_sha3_loadable


class TestRecoveryFromAddress(unittest.TestCase):

    def address_tester(self, wallet_type, the_address, the_address_limit, correct_mnemonic, test_path=None,
                       pathlist_file=None, addr_start_index = 0, force_p2sh = False, checksinglexpubaddress = False, force_p2tr = False, **kwds):

        if pathlist_file:
            test_path = btcrseed.load_pathlist("./derivationpath-lists/" + pathlist_file)

        if isinstance(the_address, (list, tuple, set)):
            address_list = list(the_address)
        else:
            address_list = [the_address]

        # Don't call the wallet create with a path parameter if we don't have to. (for the same of compatibility across wallet types)
        if test_path == None:
            wallet = wallet_type.create_from_params(addresses=address_list,
                                                    address_limit=the_address_limit,
                                                    address_start_index=addr_start_index,
                                                    force_p2sh=force_p2sh,
                                                    checksinglexpubaddress=checksinglexpubaddress,
                                                    force_p2tr=force_p2tr)
        else:
            wallet = wallet_type.create_from_params(addresses=address_list,
                                                    address_limit=the_address_limit,
                                                    address_start_index=addr_start_index,
                                                    force_p2sh=force_p2sh,
                                                    path=test_path,
                                                    checksinglexpubaddress=checksinglexpubaddress,
                                                    force_p2tr=force_p2tr,)

        # Convert the mnemonic string into a mnemonic_ids_guess
        wallet.config_mnemonic(correct_mnemonic, **kwds)
        correct_mnemonic_ids = btcrseed.mnemonic_ids_guess

        # Creates wrong mnemonic id guesses
        wrong_mnemonic_iter = wallet.performance_iterator()

        self.assertEqual(wallet.return_verified_password_or_false(
            (wrong_mnemonic_iter.__next__(), wrong_mnemonic_iter.__next__())), (False, 2))
        self.assertEqual(wallet.return_verified_password_or_false(
            (wrong_mnemonic_iter.__next__(), correct_mnemonic_ids, wrong_mnemonic_iter.__next__())),
            (correct_mnemonic_ids, 2))

        if the_address_limit > 1:
            # Make sure the address_limit is respected (note the "the_address_limit-1" below)
            if test_path == None:
                wallet = wallet_type.create_from_params(addresses=[the_address], address_limit=the_address_limit - 1)
            else:
                wallet = wallet_type.create_from_params(addresses=[the_address], address_limit=the_address_limit - 1,
                                                        path=test_path)

            wallet.config_mnemonic(correct_mnemonic, **kwds)
            self.assertEqual(wallet.return_verified_password_or_false(
                (correct_mnemonic_ids,)), (False, 1))

    def address_tester_cardano(self, the_address, correct_mnemonic):

        test_path = btcrseed.load_pathlist("./derivationpath-lists/ADA.txt")

        wallet = btcrseed.WalletCardano.create_from_params(addresses=[the_address])

        # Convert the mnemonic string into a mnemonic_ids_guess
        wallet.config_mnemonic(correct_mnemonic)
        correct_mnemonic_ids = btcrseed.mnemonic_ids_guess

        # Creates wrong mnemonic id guesses
        wrong_mnemonic_iter = wallet.performance_iterator()

        self.assertEqual(wallet._return_verified_password_or_false_cpu(
            (wrong_mnemonic_iter.__next__(), wrong_mnemonic_iter.__next__())), (False, 2))
        self.assertEqual(wallet._return_verified_password_or_false_cpu(
            (wrong_mnemonic_iter.__next__(), correct_mnemonic_ids, wrong_mnemonic_iter.__next__())),
            (correct_mnemonic_ids, 2))

    def address_tester_cardano_opencl(self, the_address, correct_mnemonic):

        test_path = btcrseed.load_pathlist("./derivationpath-lists/ADA.txt")

        wallet = btcrseed.WalletCardano.create_from_params(addresses=[the_address])

        # Convert the mnemonic string into a mnemonic_ids_guess
        wallet.config_mnemonic(correct_mnemonic)
        correct_mnemonic_ids = btcrseed.mnemonic_ids_guess

        btcrecover.opencl_helpers.auto_select_opencl_platform(wallet)

        btcrecover.opencl_helpers.init_opencl_contexts(wallet)

        # Creates wrong mnemonic id guesses
        wrong_mnemonic_iter = wallet.performance_iterator()

        self.assertEqual(wallet._return_verified_password_or_false_opencl(
            (wrong_mnemonic_iter.__next__(), wrong_mnemonic_iter.__next__())), (False, 2))
        self.assertEqual(wallet._return_verified_password_or_false_opencl(
            (wrong_mnemonic_iter.__next__(), correct_mnemonic_ids, wrong_mnemonic_iter.__next__())),
            (correct_mnemonic_ids, 2))

    def test_cardano_icarus_baseaddress(self):
        self.address_tester_cardano("addr1q9pv008mvhh22rney454j4z07nyyj9ygal57juv9xct4kayyk6y9htlyut67pks8j3s0jjs3f5z40rd9afd35ehwny4s4va2du",
                                    "cave table seven there praise limit fat decorate middle gold ten battle trigger luggage demand")

    def test_cardano_icarus_stakeaddress(self):
        self.address_tester_cardano("stake1uxztdzzm4ljw9a0qmgregc8efgg56p2h3kj75kc6vmhfj2cyg0jmy",
                                    "cave table seven there praise limit fat decorate middle gold ten battle trigger luggage demand")

    def test_cardano_ledger_baseaddress(self):
        self.address_tester_cardano("addr1q9wwzskx6c3mc4zh4mud9wrcg6yhj6pv96apf9hed0ewjr7aeyz04x3n0hpuw4c9882chhndfc47gk77kyqml5f4s38qeqlxk7",
                                    "ocean hidden kidney famous rich season gloom husband spring convince attitude boy")

    def test_cardano_trezor_12word_baseaddress(self):
        self.address_tester_cardano("addr1q8k0u70k6sxkcl6x539k84ntldh32de47ac8tn4us9q7hufv7g4xxwuezu9q6xqnx7mr3ejhg0jdlczkyv3fs6p477fqxwz930",
                                    "ocean hidden kidney famous rich season gloom husband spring convince attitude boy")

    def test_cardano_trezor_24word_baseaddress(self):
        self.address_tester_cardano("addr1q97tp64cz7ec7gx09a7caucf0drglwtane9v23f8g0w5yxj727mx0j8stldrvcuh6zh6dfkj407enp3hc39s338982xq5c0yaq",
                                    "wood blame garbage one federal jaguar slogan movie thunder seed apology trigger spoon depth basket fine culture boil render special enforce dish middle antique")

    # def test_cardano_icarus_15word_baseaddress_opencl(self):
    #     self.address_tester_cardano_opencl("addr1q9pv008mvhh22rney454j4z07nyyj9ygal57juv9xct4kayyk6y9htlyut67pks8j3s0jjs3f5z40rd9afd35ehwny4s4va2du",
    #                                 "cave table seven there praise limit fat decorate middle gold ten battle trigger luggage demand")

    # def test_cardano_icarus_15word_stakeaddress_opencl(self):
    #     self.address_tester_cardano_opencl("stake1uxztdzzm4ljw9a0qmgregc8efgg56p2h3kj75kc6vmhfj2cyg0jmy",
    #                                 "cave table seven there praise limit fat decorate middle gold ten battle trigger luggage demand")

    @skipUnless(has_any_opencl_devices, "requires OpenCL and a compatible device")
    def test_cardano_ledger_baseaddress_opencl(self):
        self.address_tester_cardano_opencl("addr1q9wwzskx6c3mc4zh4mud9wrcg6yhj6pv96apf9hed0ewjr7aeyz04x3n0hpuw4c9882chhndfc47gk77kyqml5f4s38qeqlxk7",
                                    "ocean hidden kidney famous rich season gloom husband spring convince attitude boy")

    @skipUnless(has_any_opencl_devices, "requires OpenCL and a compatible device")
    def test_cardano_trezor_12word_baseaddress_opencl(self):
        self.address_tester_cardano_opencl("addr1q8k0u70k6sxkcl6x539k84ntldh32de47ac8tn4us9q7hufv7g4xxwuezu9q6xqnx7mr3ejhg0jdlczkyv3fs6p477fqxwz930",
                                    "ocean hidden kidney famous rich season gloom husband spring convince attitude boy")

    # @skipUnless(has_any_opencl_devices, "requires OpenCL and a compatible device")
    # def test_cardano_trezor_24word_baseaddress_opencl(self):
    #     self.address_tester_cardano_opencl("addr1q97tp64cz7ec7gx09a7caucf0drglwtane9v23f8g0w5yxj727mx0j8stldrvcuh6zh6dfkj407enp3hc39s338982xq5c0yaq",
    #                                 "wood blame garbage one federal jaguar slogan movie thunder seed apology trigger spoon depth basket fine culture boil render special enforce dish middle antique")

    @skipUnless(has_any_opencl_devices, "requires OpenCL and a compatible device")
    def test_cardano_icarus_18word_baseaddress_opencl(self):
        self.address_tester_cardano_opencl("addr1qypv06cpahxc0lv9az2wlexeupzztfdnnag5swgrjwp40eppwhmrsyru6y7auplxrautystcsav5e4hssr8pte2l6khsxeehlc",
                                    "around lawn weird blanket sense near west depth speak boy tourist found chief easy cheese pulp stand coast")

    # @skipUnless(has_any_opencl_devices, "requires OpenCL and a compatible device")
    # def test_cardano_icarus_21word_baseaddress_opencl(self):
    #     self.address_tester_cardano_opencl("addr1q902er275re9qg9p7zdu7dud64px7uzkqxn53vyqnykz3rtkpsj7jrzhlwqh4x3u23cgn23jpkxhsualemyylfqxc60snmt3xp",
    #                                 "despair chimney canyon rather crunch crumble night write lab chest shove check pear spatial craft faint brother amused pony tank neutral")

    @skipUnless(has_any_opencl_devices, "requires OpenCL and a compatible device")
    def test_cardano_icarus_24word_baseaddress_opencl(self):
        self.address_tester_cardano_opencl("addr1qx3f4r3qqvynsnvhxrkkycp83v93jg2fqkn7scxnvpe6t99f4evt0tdad8cvsdvenma8t68gfdkyvf3efjzslcn7r4ys72w3qh",
                                    "wood blame garbage one federal jaguar slogan movie thunder seed apology trigger spoon depth basket fine culture boil render special enforce dish middle antique")

    def test_electrum1_addr_legacy_12word_BTC(self):
        self.address_tester(btcrseed.WalletElectrum1, "12zAz6pAB6LhzGSZFCc6g9uBSWzwESEsPT", 3,
                            "straight subject wild ask clean possible age hurt squeeze cost stuck softly")

    def test_electrum1_addr_legacy_24_word_BTC(self):
        self.address_tester(btcrseed.WalletElectrum1, "1MFu6Wyp6Gy3PDpz2PtoNVdiFWDHR8TMuS", 3,
                            "bowl especially tomorrow fan sail defeat scary knock ripple third cheek blind join mark rock scratch truth interest bone perfection curve milk taint terror")

    def test_electrum2_addr_legacy_BTC(self):
        self.address_tester(btcrseed.WalletElectrum2, "14dpd9nayyoyCTNki5UUsm1KnAZ1x7o83E", 5,
                            "eagle pair eager human cage forget pony fall robot vague later bright acid",
                            expected_len=13)

    def test_electrum27_addr_legacy_BTC(self):
        self.address_tester(btcrseed.WalletElectrum2, "1HQrNUBEsEqwEaZZzMqqLqCHSVCGF7dTVS", 5,
                            "spot deputy pencil nasty fire boss moral rubber bacon thumb thumb icon",
                            expected_len=12)

    def test_electrum27_addr_legacy_LTC(self):
        self.address_tester(btcrseed.WalletElectrum2, "LcgWmmHWX3FdysFCFaNGDTywQBcCepvrQ8", 5,
                            "fiber bubble warm green banana blood program ship barrel tennis cigar song",
                            expected_len=12)

    def test_electrum27_addr_segwit_BTC(self):
        self.address_tester(btcrseed.WalletElectrum2, "bc1qztc99re7ml7hv4q4ds3jv29w7u4evwqd6t76kz", 5,
                            "first focus motor give search custom grocery suspect myth popular trigger praise",
                            expected_len=12)

    def test_electrum27_addr_segwit_LTC(self):
        self.address_tester(btcrseed.WalletElectrum2, "ltc1qk3rqeum7p9xn8kcr0hx8mapr8mgc5exx7fypeh", 5,
                            "reduce cactus invite ask athlete address area earth place price rural usual",
                            expected_len=12)

    def test_electrum27_electroncash_cashaddr_BCH(self):

        self.address_tester(btcrseed.WalletElectrum2, "bitcoincash:qqvnr88mcqff3uzyjgc2e87ncwpsjth9yyyqmhq457", 5,
                            "huge rifle suffer segment ankle negative turkey inhale notable bullet forest run",
                            expected_len=12)

    def test_bitcoinj_addr_legacy_BTC(self):
        self.address_tester(btcrseed.WalletBitcoinj, "17Czu38CcLwWr8jFZrDJBHWiEDd2QWhPSU", 4,
                            "skin join dog sponsor camera puppy ritual diagram arrow poverty boy elbow")

    def test_bip44_addr_BTC_defaultderivationpaths(self):
        self.address_tester(btcrseed.WalletBIP39, "1AiAYaVJ7SCkDeNqgFz7UDecycgzb6LoT3", 2,
                            "certain come keen collect slab gauge photo inside mechanic deny leader drop", )

    def test_bip44_addr_BTC_passphraseList(self):
        testPassphrases = btcrseed.load_passphraselist("./btcrecover/test/test-listfiles/BIP39PassphraseListTest.txt")
        self.address_tester(btcrseed.WalletBIP39, "1FB1Zr39YefYVEQ8s3V9SWsaN8pxpLkboD", 2,
                            "helmet quote motor network swear rude horse fault throw egg atom assault", passphrases = testPassphrases)

    def test_bip49_addr_BTC_defaultderivationpaths(self):
        self.address_tester(btcrseed.WalletBIP39, "3NiRFNztVLMZF21gx6eE1nL3Q57GMGuunG", 2,
                            "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate "
                            "sister uniform advice pen praise soap lizard festival connect baby")

    def test_p2sh_addr_BTC_forceP2SH(self):
        self.address_tester(btcrseed.WalletBIP39, "37WQFyiQkMTcbzWfmWGRxD92EcnTvwiTDg", 2,
                            "ring age mushroom empty rib suggest empower taste exile cloud harbor elbow visual fence "
                            "loyal deposit drink lend inhale employ tissue swallow fresh kangaroo", force_p2sh=True)

    def test_bip49_addr_BTC_force_start_index(self):
        self.address_tester(btcrseed.WalletBIP39, "3MtDzhXzsSSkn49WdYCno7o5ZqAVxsFmqj", 2,
                            "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate "
                            "sister uniform advice pen praise soap lizard festival connect baby", addr_start_index = 18)

    def test_bip84_addr_BTC_defaultderivationpaths(self):
        self.address_tester(btcrseed.WalletBIP39, "bc1qv87qf7prhjf2ld8vgm7l0mj59jggm6ae5jdkx2", 2,
                            "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate "
                            "sister uniform advice pen praise soap lizard festival connect baby")
    def test_p2tr_bip86_addr_BTC_defaultderivationpaths(self):
        self.address_tester(btcrseed.WalletBIP39, "bc1prg35cfxqc23zwqfpnt3qxmay2xyw76jngxag0agpzj24lhs85qfqr8ualh", 1,
                            "word hurdle hello session tail grace police castle minimum equal apple crunch")

    def test_p2tr_addr_BTC_forceP2TR(self):
        self.address_tester(btcrseed.WalletBIP39, "bc1pqgsnwqe99ug0ygndc3g4cpc680ze9fraex6ud2lcpktphr0xxkusq2tmpj", 1,
                            "calm great hip soda enhance abuse tiny summer gloom depth shrug chronic", force_p2tr=True)

    def test_p2tr_bip86_addr_BTC_ordinalswallet(self):
        self.address_tester(btcrseed.WalletBIP39, "bc1pmpa44tpufkq0fhw4m09el9uh98jchnhky62mrqwa74du6k5hy4xs43606x", 1,
                            "basket manage solve glide gravity deliver black wire spice gospel narrow seven",
                            ["m/86'/0'/0'"])

    def test_bip44_addr_XRP(self):
        self.address_tester(btcrseed.WalletBIP39, "rJGNUmwiYDwXEsLzUFV9njhP3syrDvA6hs", 2,
                            "certain come keen collect slab gauge photo inside mechanic deny leader drop",
                            ["m/44'/144'/0'/0"])

    def test_bip44_addr_BTC(self):
        self.address_tester(btcrseed.WalletBIP39, "1AiAYaVJ7SCkDeNqgFz7UDecycgzb6LoT3", 2,
                            "certain come keen collect slab gauge photo inside mechanic deny leader drop",
                            ["m/44'/0'/0'/0"])

    @skipUnless(can_load_bundled_bitcoinlib_mod,"Unable to load modified bitcoinlib in this environment")
    def test_bip44_addr_TerraLuna(self):
        self.address_tester(btcrseed.WalletBIP39, "terra1negkjtkr6wu2uzcwcuz0kj8w4z64uax3w0dv5u", 2,
                            "earth jelly weapon word focus shaft danger cruel inflict strong palace barrel peace strike timber orbit orphan tower size series scatter kiwi fat filter",
                            ["m/44'/330'/0'/0"])

    def test_bip44_addr_BTC_multi_coin_derivationpaths(self):
        self.address_tester(btcrseed.WalletBIP39, "1AiAYaVJ7SCkDeNqgFz7UDecycgzb6LoT3", 2,
                            "certain come keen collect slab gauge photo inside mechanic deny leader drop",
                            ["m/44'/4'/0'/0","m/44'/3'/0'/0","m/44'/2'/0'/0","m/44'/1'/0'/0","m/44'/0'/0'/0"])

    def test_bip44_addr_BTC_multi_account_derivationpaths(self):
        self.address_tester(btcrseed.WalletBIP39, "1Bi4fRZTPna1nbBJ8KLxaFfWV3BFDV9xj3", 2,
                            "certain come keen collect slab gauge photo inside mechanic deny leader drop",
                            ["m/44'/0'/0'/0","m/44'/0'/1'/0","m/44'/0'/2'/0","m/44'/0'/3'/0","m/44'/0'/4'/0"])

    def test_bip49_addr_BTC(self):
        self.address_tester(btcrseed.WalletBIP39, "3NiRFNztVLMZF21gx6eE1nL3Q57GMGuunG", 2,
                            "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform "
                            "advice pen praise soap lizard festival connect baby",
                            ["m/49'/0'/0'/0"])

    def test_bip84_addr_BTC(self):
        self.address_tester(btcrseed.WalletBIP39, "bc1qv87qf7prhjf2ld8vgm7l0mj59jggm6ae5jdkx2", 2,
                            "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform "
                            "advice pen praise soap lizard festival connect baby",
                            ["m/84'/0'/0'/0"])

    def test_bip44_addr_LTC(self):
        self.address_tester(btcrseed.WalletBIP39, "LhHbcBk84JpB41otvD7qqWzyGgyr8yDJ2a", 2,
                            "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform "
                            "advice pen praise soap lizard festival connect baby",
                            ["m/44'/2'/0'/0"])

    def test_bip49_addr_LTC(self):
        self.address_tester(btcrseed.WalletBIP39, "MQT8szKNYyJU1hUPLnsfCYXkqLQbTewsj9", 2,
                            "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform "
                            "advice pen praise soap lizard festival connect baby",
                            ["m/49'/2'/0'/0"])

    def test_bip84_addr_LTC(self):
        self.address_tester(btcrseed.WalletBIP39, "ltc1q2dzc0u75p5aule30w5t5hjdzhgh2kmgqyh2t0f", 2,
                            "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform "
                            "advice pen praise soap lizard festival connect baby",
                            ["m/84'/2'/0'/0"])

    def test_bip44_addr_VTC(self):
        self.address_tester(btcrseed.WalletBIP39, "VwrYFHeKbneYZdkPWTpXsUs3ZQ4ERan9tG", 2,
                            "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform "
                            "advice pen praise soap lizard festival connect baby",
                            ["m/44'/28'/0'/0"])

    def test_bip49_addr_VTC(self):
        self.address_tester(btcrseed.WalletBIP39, "33DUUsVoodofnbrxFhqCSBkKaqjCHzQyYU", 2,
                            "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform "
                            "advice pen praise soap lizard festival connect baby",
                            ["m/49'/28'/0'/0"])

    def test_bip84_addr_VTC(self):
        self.address_tester(btcrseed.WalletBIP39, "vtc1q4r6d6w0xnd4t2rlj8njcl7m7a9k0ezk9rjnc77", 2,
                            "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform "
                            "advice pen praise soap lizard festival connect baby",
                            ["m/84'/28'/0'/0"])

    def test_bip44_addr_MONA(self):
        self.address_tester(btcrseed.WalletBIP39, "M9BBjQC5vWktdbrfZZorybzUY75wtNB7JC", 2,
                            "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform "
                            "advice pen praise soap lizard festival connect baby",
                            ["m/44'/22'/0'/0"])

    def test_bip49_addr_MONA(self):
        self.address_tester(btcrseed.WalletBIP39, "P8gv2vrMyVhDdjHgJf6yxH3vGarM9fCZ9f", 2,
                            "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform "
                            "advice pen praise soap lizard festival connect baby",
                            ["m/49'/22'/0'/0"])

    def test_bip84_addr_MONA(self):
        self.address_tester(btcrseed.WalletBIP39, "monacoin1q9v93ngm8srxtq7lwzypehax7xvewh2vch68m2f", 2,
                            "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform "
                            "advice pen praise soap lizard festival connect baby",
                            ["m/84'/22'/0'/0"])

    def test_bip44_addr_DGB(self):
        self.address_tester(btcrseed.WalletBIP39, "D8uui9mGXztcpZy5t5jWpSimCCyEDjYRHY", 5,
                            "barrel tag debate reopen federal fee soda fog twelve garage sweet current",
                            ["m/44'/20'/0'/0"])

    def test_bip49_addr_DGB(self):
        self.address_tester(btcrseed.WalletBIP39, "SjM4p9vWB7GvsiNMgyZef67SJz3SgmPwhj", 5,
                            "barrel tag debate reopen federal fee soda fog twelve garage sweet current",
                            ["m/49'/20'/0'/0"])

    def test_bip84_addr_DGB(self):
        self.address_tester(btcrseed.WalletBIP39, "dgb1qmtpcmpt5amuvvwvpelh220ec2ck7q4prsy2tqy", 5,
                            "barrel tag debate reopen federal fee soda fog twelve garage sweet current",
                            ["m/84'/20'/0'/0"])

    def test_bip44_addr_BCH_CashAddr(self):
        self.address_tester(btcrseed.WalletBIP39, "bitcoincash:qrdupm96x04u3ssjnuj7lpy7adt9y34p5vzh95y0y7", 2,
                            "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform "
                            "advice pen praise soap lizard festival connect baby",
                            ["m/44'/145'/0'/0"])

    def test_bip44_addr_BCH_CashAddr_NoPrefix(self):
        self.address_tester(btcrseed.WalletBIP39, "qrdupm96x04u3ssjnuj7lpy7adt9y34p5vzh95y0y7", 2,
                            "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform "
                            "advice pen praise soap lizard festival connect baby",
                            ["m/44'/145'/0'/0"])

    def test_bip44_addr_DASH(self):
        self.address_tester(btcrseed.WalletBIP39, "XkRVBsXz1UG7LP48QKT4ZEbyUS54oRjYpM", 2,
                            "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform "
                            "advice pen praise soap lizard festival connect baby",
                            ["m/44'/5'/0'/0"])

    def test_bip44_addr_DOGE(self):
        self.address_tester(btcrseed.WalletBIP39, "DANb1e9B2WtHJNDJUsiu1fTrtAzGJhqkPa", 2,
                            "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform "
                            "advice pen praise soap lizard festival connect baby",
                            ["m/44'/3'/0'/0"])

    @skipUnless(can_load_groestlcoin_hash, "requires groestlcoin_hash")
    @skipUnless(can_load_bundled_bitcoinlib_mod, "Unable to load modified bitcoinlib in this environment")
    def test_bip44_addr_GRS(self):
        self.address_tester(btcrseed.WalletBIP39, "FqGMQvKCb2idGbDd6SUBFuugynXRACEzuQ", 2,
                            "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform "
                            "advice pen praise soap lizard festival connect baby",
                            ["m/44'/17'/0'/0"])

    @skipUnless(can_load_groestlcoin_hash, "requires groestlcoin_hash")
    @skipUnless(can_load_bundled_bitcoinlib_mod, "Unable to load modified bitcoinlib in this environment")
    def test_bip49_addr_GRS(self):
        self.address_tester(btcrseed.WalletBIP39, "384swZndJ7CjZhqx7JL29Whnommy9s9phF", 2,
                            "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform "
                            "advice pen praise soap lizard festival connect baby",
                            ["m/49'/17'/0'/0"])

    @skipUnless(can_load_groestlcoin_hash, "requires groestlcoin_hash")
    def test_bip84_addr_GRS(self):
        self.address_tester(btcrseed.WalletBIP39, "grs1qy9qewq3x843gss8z6h22gmc03gfzuuj7hz505a", 2,
                            "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform "
                            "advice pen praise soap lizard festival connect baby",
                            ["m/84'/17'/0'/0"])

    @unittest.skipUnless(can_load_keccak(), "requires pycryptodome")
    def test_ethereum_addr(self):
        self.address_tester(btcrseed.WalletEthereum, "0x9544a5BD7D9AACDc0A12c360C1ec6182C84bab11", 3,
                            "cable top mango offer mule air lounge refuse stove text cattle opera")

    # tests for a bug affecting certain seeds/wallets in v0.7.1
    @unittest.skipUnless(can_load_keccak(), "requires pycryptodome")
    def test_ethereum_addr_padding_bug(self):
        self.address_tester(btcrseed.WalletEthereum, "0xaeaa91ba7235dc2d90e28875d3e466aaa27e076d", 2,
                            "appear section card oak mercy output person grab rotate sort where rural")

    @skipUnless(can_load_bip_utils, "requires bip_utils")
    def test_hedera_ed25519_private_key(self):
        self.address_tester(
            btcrseed.WalletHederaEd25519,
            "41f7d3cf6db29968d2ec6b74cc70530ebeb5adb65ee9196be69f44b9184e10d1",
            1,
            "edit bean area disagree subway group reunion garage egg pave endless outdoor now egg alien victory metal staff ship surprise winter birth source cup",
        )

    @skipUnless(can_load_bip_utils, "requires bip_utils")
    def test_hedera_ed25519_evm_address(self):
        self.address_tester(
            btcrseed.WalletHederaEd25519,
            [
                "0x000000000000000000000000000000000098d10f",
                "f5b22efd7869364a2b4af38c91324427ef1d291a",
            ],
            1,
            "edit bean area disagree subway group reunion garage egg pave endless outdoor now egg alien victory metal staff ship surprise winter birth source cup",
            addr_start_index=10014991,
        )

    @skipUnless(can_load_bip_utils, "requires bip_utils")
    def test_hedera_ed25519_account_id(self):
        self.address_tester(
            btcrseed.WalletHederaEd25519,
            [
                "0.0.10014991",
                "f5b22efd7869364a2b4af38c91324427ef1d291a",
            ],
            1,
            "edit bean area disagree subway group reunion garage egg pave endless outdoor now egg alien victory metal staff ship surprise winter birth source cup",
            addr_start_index=10014991,
        )

    @skipUnless(can_load_bip_utils, "requires bip_utils")
    def test_hedera_ed25519_account_id_with_checksum(self):
        self.address_tester(
            btcrseed.WalletHederaEd25519,
            [
                "0.0.10014991-coiln",
                "f5b22efd7869364a2b4af38c91324427ef1d291a",
            ],
            1,
            "edit bean area disagree subway group reunion garage egg pave endless outdoor now egg alien victory metal staff ship surprise winter birth source cup",
            addr_start_index=10014991,
        )

    @skipUnless(can_load_bip_utils, "requires bip_utils")
    def test_hedera_ed25519_infers_start_index(self):
        wallet = btcrseed.WalletHederaEd25519.create_from_params(
            addresses=["0.0.10014995", "0.0.10014991"],
            address_limit=1,
        )

        self.assertEqual(wallet._address_start_index, 10014991)
        self.assertEqual((wallet._hedera_shard, wallet._hedera_realm), (0, 0))

    @skipUnless(can_load_bip_utils, "requires bip_utils")
    def test_hedera_ed25519_preserves_manual_start_index(self):
        wallet = btcrseed.WalletHederaEd25519.create_from_params(
            addresses=["0.0.10014991", "0.0.10014995"],
            address_limit=1,
            address_start_index=42,
        )

        self.assertEqual(wallet._address_start_index, 42)

    # Fixtures for the py_crypto_hd_wallet-based wallet types. All of them
    # derive the checked address at account index 0 (chain: change/external),
    # so one mnemonic is shared across the tests below.
    PCHD_MNEMONIC = "legal winner thank year wave sausage worth useful legal winner thank yellow"

    @skipUnless(can_load_py_crypto_hd_wallet, "requires py_crypto_hd_wallet")
    def test_pchd_solana_addr(self):
        self.address_tester(btcrseed.WalletSolana, "BLeUXTx9thHGT7VJUtF9vHEmfMDgW1nnKZ9UVer2CoLX",
                            1, self.PCHD_MNEMONIC)

    @skipUnless(can_load_py_crypto_hd_wallet, "requires py_crypto_hd_wallet")
    def test_pchd_avalanche_addr(self):
        self.address_tester(btcrseed.WalletAvalanche, "X-avax1hdr9wmz4r3la4t6qxfysnfwvzg97f9v6sm8ttl",
                            1, self.PCHD_MNEMONIC)

    @skipUnless(can_load_py_crypto_hd_wallet, "requires py_crypto_hd_wallet")
    def test_pchd_stellar_addr(self):
        self.address_tester(btcrseed.WalletStellar, "GAFOIIMIXWLSN66RYL32JHCI7AMKWZ3TYYSZTOXSTLPHJWPMZDERMXUO",
                            1, self.PCHD_MNEMONIC)

    @skipUnless(can_load_py_crypto_hd_wallet, "requires py_crypto_hd_wallet")
    def test_pchd_tron_addr(self):
        self.address_tester(btcrseed.WalletTron, "TUJ2YbSDGtCqzRz7quPQidRCMC98jDAPXc",
                            1, self.PCHD_MNEMONIC)

    @skipUnless(can_load_py_crypto_hd_wallet, "requires py_crypto_hd_wallet")
    def test_pchd_cosmos_addr(self):
        self.address_tester(btcrseed.WalletCosmos, "cosmos1avgyh77ycn997ja45q5q8ss8y9mr424jq6zn4p",
                            1, self.PCHD_MNEMONIC)

    @skipUnless(can_load_py_crypto_hd_wallet, "requires py_crypto_hd_wallet")
    def test_pchd_tezos_addr(self):
        self.address_tester(btcrseed.WalletTezos, "tz1NU18MKx17QCrYkJGq9b7wHGbRmN1KVdfd",
                            1, self.PCHD_MNEMONIC)

    @skipUnless(can_load_py_crypto_hd_wallet, "requires py_crypto_hd_wallet")
    def test_pchd_secret_network_old_addr(self):
        self.address_tester(btcrseed.WalletSecretNetworkOld, "secret1avgyh77ycn997ja45q5q8ss8y9mr424jzlk6ga",
                            1, self.PCHD_MNEMONIC)

    @skipUnless(can_load_py_crypto_hd_wallet, "requires py_crypto_hd_wallet")
    def test_pchd_secret_network_new_addr(self):
        self.address_tester(btcrseed.WalletSecretNetworkNew, "secret10qeg6y8avpat89qmq67kqca8sc0ke9ekz3kd8h",
                            1, self.PCHD_MNEMONIC)

    @skipUnless(can_load_py_crypto_hd_wallet, "requires py_crypto_hd_wallet")
    def test_pchd_multiversx_addr(self):
        self.address_tester(btcrseed.WalletMultiversX, "erd1etu7vz4lpledzcga239sgf4c78l5txvx2c92rjvgh8jxapmulnlsv4e3ww",
                            1, self.PCHD_MNEMONIC)

    @skipUnless(can_load_py_crypto_hd_wallet, "requires py_crypto_hd_wallet")
    def test_pchd_polkadot_addr(self):
        self.address_tester(btcrseed.WalletPolkadotSubstrate, "13DyfGHEWo6GF98AxoBbovBHy82rrr4H3LrWaxggtEpgku8o",
                            1, self.PCHD_MNEMONIC)

    def test_walletripple_bip44(self):
        self.address_tester(btcrseed.WalletRipple, "rJGNUmwiYDwXEsLzUFV9njhP3syrDvA6hs", 2,
                            "certain come keen collect slab gauge photo inside mechanic deny leader drop")

    def test_walletripple_family_seed_entropy(self):
        # ELLIPAL-style: the 12 word BIP39 entropy is used directly as the XRP family seed
        self.address_tester(btcrseed.WalletRippleFamilySeed, "rPucM9Rs6nuUKYDXT7qDjAJYVASXhVCPDk", 1,
                            "hurry fame stable post defense struggle venture asthma tortoise key prize void")

    def test_walletripple_family_seed_entropy_24_words(self):
        # For 24 words the last 16 bytes of the 32 byte entropy are the XRP family seed
        self.address_tester(btcrseed.WalletRippleFamilySeed, "rGFwKGpDTnwShZA3Pe2T6Uuvd2cq67sg9i", 1,
                            "unveil canyon staff nice derive cram series rose satisfy page soul march "
                            "jacket mass picnic hip siren apple address easy donor fiber great rebuild")

    def test_walletripple_family_seed_known_vector(self):
        # Family seed shEXmGSPCb1LcoimroMz6UkLcDC4Q is the entropy of the mnemonic above
        entropy = bytes.fromhex("6faa4f4f545397aebc9070e58f42ad7a")
        self.assertEqual(btcrseed.xrp_encode_family_seed(entropy), "shEXmGSPCb1LcoimroMz6UkLcDC4Q")
        account_index, privkey, pubkey = next(btcrseed.xrp_family_seed_keys(entropy))
        self.assertEqual(account_index, 0)
        self.assertEqual(privkey.hex(), "e02437b0c3be74935ad6f09de73d3ef510a9bbf311691fd8d352f71f6950230a")

    def test_walletripple_family_seed_rejects_opencl(self):
        wallet = btcrseed.WalletRippleFamilySeed.create_from_params(
            addresses=["rPucM9Rs6nuUKYDXT7qDjAJYVASXhVCPDk"], address_limit=1)
        self.assertFalse(hasattr(wallet, "_return_verified_password_or_false_opencl"))

    def test_walletripple_atomic(self):
        # Atomic Wallet: first 16 bytes of the chain code at m/44'/144'/0'/0/0 used as the XRP family seed
        self.address_tester(btcrseed.WalletRippleAtomic, "r9doXsrUkunFHNNiTNCfU2ypLkDcxvPw1q", 1,
                            "certain come keen collect slab gauge photo inside mechanic deny leader drop")

    def test_walletstacks_bip44(self):
        self.address_tester(btcrseed.WalletStacks, "SP11KHP08F4KQ06MWESBY48VMXRBK5NB0FSCRP779", 2,
                            "ocean hidden kidney famous rich season gloom husband spring convince attitude boy")

    def test_walletvertcoin_addr_bip44(self):
        self.address_tester(btcrseed.WalletVertcoin, "VwrYFHeKbneYZdkPWTpXsUs3ZQ4ERan9tG", 2,
                            "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform "
                            "advice pen praise soap lizard festival connect baby")

    def test_walletvertcoin_addr_bip49(self):
        self.address_tester(btcrseed.WalletVertcoin, "33DUUsVoodofnbrxFhqCSBkKaqjCHzQyYU", 2,
                            "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform "
                            "advice pen praise soap lizard festival connect baby")

    def test_walletvertcoin_addr_bip84(self):
        self.address_tester(btcrseed.WalletVertcoin, "vtc1q4r6d6w0xnd4t2rlj8njcl7m7a9k0ezk9rjnc77", 2,
                            "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform "
                            "advice pen praise soap lizard festival connect baby")

    def test_walletmonacoin_addr_bip44(self):
        self.address_tester(btcrseed.WalletMonacoin, "M9BBjQC5vWktdbrfZZorybzUY75wtNB7JC", 2,
                            "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform "
                            "advice pen praise soap lizard festival connect baby")

    def test_walletmonacoin_addr_bip49(self):
        self.address_tester(btcrseed.WalletMonacoin, "P8gv2vrMyVhDdjHgJf6yxH3vGarM9fCZ9f", 2,
                            "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform "
                            "advice pen praise soap lizard festival connect baby")

    def test_walletmonacoin_addr_bip84(self):
        self.address_tester(btcrseed.WalletMonacoin, "monacoin1q9v93ngm8srxtq7lwzypehax7xvewh2vch68m2f", 2,
                            "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform "
                            "advice pen praise soap lizard festival connect baby")

    def test_walletdigibyte_addr_bip44(self):
        self.address_tester(btcrseed.WalletDigiByte, "D8uui9mGXztcpZy5t5jWpSimCCyEDjYRHY", 5,
                            "barrel tag debate reopen federal fee soda fog twelve garage sweet current")

    def test_walletdigibyte_addr_bip49(self):
        self.address_tester(btcrseed.WalletDigiByte, "SjM4p9vWB7GvsiNMgyZef67SJz3SgmPwhj", 5,
                            "barrel tag debate reopen federal fee soda fog twelve garage sweet current")

    def test_walletdigibyte_addr_bip84(self):
        self.address_tester(btcrseed.WalletDigiByte, "dgb1qmtpcmpt5amuvvwvpelh220ec2ck7q4prsy2tqy", 5,
                            "barrel tag debate reopen federal fee soda fog twelve garage sweet current")

    def test_walletbch_addr_bip44_CashAddr(self):
        self.address_tester(btcrseed.WalletBCH, "bitcoincash:qrdupm96x04u3ssjnuj7lpy7adt9y34p5vzh95y0y7", 2,
                            "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform "
                            "advice pen praise soap lizard festival connect baby")

    def test_walletbch_addr_bip44_CashAddr_NoPrefix(self):
        self.address_tester(btcrseed.WalletBCH, "qrdupm96x04u3ssjnuj7lpy7adt9y34p5vzh95y0y7", 2,
                            "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform "
                            "advice pen praise soap lizard festival connect baby")

    def test_walletdash_addr_bip44(self):
        self.address_tester(btcrseed.WalletDash, "XkRVBsXz1UG7LP48QKT4ZEbyUS54oRjYpM", 2,
                            "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform "
                            "advice pen praise soap lizard festival connect baby")

    def test_walletdogecoin_addr_bip44(self):
        self.address_tester(btcrseed.WalletDogecoin, "DANb1e9B2WtHJNDJUsiu1fTrtAzGJhqkPa", 2,
                            "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform "
                            "advice pen praise soap lizard festival connect baby")

    @skipUnless(can_load_groestlcoin_hash, "requires groestlcoin_hash")
    @skipUnless(can_load_bundled_bitcoinlib_mod, "Unable to load modified bitcoinlib in this environment")
    def test_walletgroestlecoin_addr_bip44(self):
        self.address_tester(btcrseed.WalletGroestlecoin, "FqGMQvKCb2idGbDd6SUBFuugynXRACEzuQ", 2,
                            "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform "
                            "advice pen praise soap lizard festival connect baby")

    @skipUnless(can_load_groestlcoin_hash, "requires groestlcoin_hash")
    @skipUnless(can_load_bundled_bitcoinlib_mod, "Unable to load modified bitcoinlib in this environment")
    def test_walletgroestlecoin_addr_bip49(self):
        self.address_tester(btcrseed.WalletGroestlecoin, "384swZndJ7CjZhqx7JL29Whnommy9s9phF", 2,
                            "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform "
                            "advice pen praise soap lizard festival connect baby")

    @skipUnless(can_load_groestlcoin_hash, "requires groestlcoin_hash")
    @skipUnless(can_load_bundled_bitcoinlib_mod, "Unable to load modified bitcoinlib in this environment")
    def test_walletgroestlecoin_addr_bip84(self):
        self.address_tester(btcrseed.WalletGroestlecoin, "grs1qy9qewq3x843gss8z6h22gmc03gfzuuj7hz505a", 2,
                            "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform "
                            "advice pen praise soap lizard festival connect baby")

    def test_walletzilliqa_addr_legacy(self):
        self.address_tester(btcrseed.WalletZilliqa, "0x61cac31f637fa3a7e7b0984efe930cddf2070171", 3,
                            "perfect pottery lens service hurry wood danger cannon empower know cloth buffalo")

    def test_walletzilliqa_addr_bech32(self):
        self.address_tester(btcrseed.WalletZilliqa, "zil1v89vx8mr07360easnp80aycvmheqwqt3880guh", 3,
                            "perfect pottery lens service hurry wood danger cannon empower know cloth buffalo")

    def test_walletlitecoin_addr_bip44(self):
        self.address_tester(btcrseed.WalletLitecoin, "LhHbcBk84JpB41otvD7qqWzyGgyr8yDJ2a", 2,
                            "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate"
                            " sister uniform advice pen praise soap lizard festival connect baby")

    def test_walletlitecoin_addr_atomic(self):
        self.address_tester(btcrseed.WalletLitecoin, "LZzJsDgidaRQXicyd5Rb2LbRZd5SR6QqrS", 2,
                            "keen term crouch physical together vital oak predict royal quantum tomorrow chunk")

    def test_walletlitecoin_addr_bip49(self):
        self.address_tester(btcrseed.WalletLitecoin, "MQT8szKNYyJU1hUPLnsfCYXkqLQbTewsj9", 2,
                            "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate"
                            " sister uniform advice pen praise soap lizard festival connect baby")

    def test_walletlitecoin_addr_bip84(self):
        self.address_tester(btcrseed.WalletLitecoin, "ltc1q2dzc0u75p5aule30w5t5hjdzhgh2kmgqyh2t0f", 2,
                            "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate"
                            " sister uniform advice pen praise soap lizard festival connect baby")

    def test_walletbch_BCH_Unsplit(self):
        self.address_tester(btcrseed.WalletBCH, "1AiAYaVJ7SCkDeNqgFz7UDecycgzb6LoT3", 2,
                            "certain come keen collect slab gauge photo inside mechanic deny leader drop")

    def test_walletbch(self):
        self.address_tester(btcrseed.WalletBCH, "bitcoincash:qz7753xzek843j50cgtc526wdmlpm5v5eyt92gznrt", 2,
                            "certain come keen collect slab gauge photo inside mechanic deny leader drop")

    def test_singlexpubaddress_atomic_eth(self):
        self.address_tester(wallet_type = btcrseed.WalletEthereum,
                            the_address = "0xfa5E4Bb54b4f45841140b2EF03198EBA64ABa9DD",
                            the_address_limit = 1,
                            correct_mnemonic = "keen term crouch physical together vital oak predict royal quantum tomorrow chunk",
                            checksinglexpubaddress = True)

    def test_singlexpubaddress_mybitcoinwallet_single_legacy(self):
        self.address_tester(wallet_type = btcrseed.WalletBIP39,
                            the_address = "1EaGSR7uWp2hok3jTtNypjUuV3G4YyMxgt",
                            the_address_limit = 1,
                            correct_mnemonic = "spatial stereo thrive reform shallow blouse minimum foster eagle game answer worth size stumble theme crater bounce stay extra duty man weather awesome search",
                            checksinglexpubaddress = True)

    def test_singlexpubaddress_mybitcoinwallet_single_bech32(self):
        self.address_tester(wallet_type = btcrseed.WalletBIP39,
                            the_address = "bc1qymj3j8qkyk8ukhczg80tm0jyfh4rzxyqnngsqh",
                            the_address_limit = 1,
                            correct_mnemonic = "spatial stereo thrive reform shallow blouse minimum foster eagle game answer worth size stumble theme crater bounce stay extra duty man weather awesome search",
                            checksinglexpubaddress = True)

    @skipUnless(can_load_PyCryptoHDWallet, "requires Py_Crypto_HD_Wallet module")
    def test_WalletPyCryptoHDWallet_MultiverseX(self):
        self.address_tester(btcrseed.WalletMultiversX, "erd16jn439kmwgqj9j0xjnwk2swg0p7j2jrnvpp4p7htc7wypnx27ttqe9l98m", 2,
                            "agree process hard hello artefact govern obtain wedding become robust fish bar alcohol about speak unveil mind bike shift latin pole base ugly artefact")

    @skipUnless(can_load_PyCryptoHDWallet, "requires Py_Crypto_HD_Wallet module")
    def test_WalletPyCryptoHDWallet_Tron(self):
        self.address_tester(btcrseed.WalletTron, "TLDrhbxkBGa1doxtez2bEx4iQ3DmKg9UdM", 2,
                            "have hint welcome skate cinnamon rabbit cable payment gift uncover column duck scissors wedding decorate under marine hurry scrub rapid change roast print arch")

    @skipUnless(can_load_PyCryptoHDWallet, "requires Py_Crypto_HD_Wallet module")
    def test_WalletPyCryptoHDWallet_Cosmos(self):
        self.address_tester(btcrseed.WalletCosmos, "cosmos1t47f66q50ft66ypwn9x7laeectyvh23aqedfmq", 1,
                            "doctor giant eternal huge improve suit service poem logic dynamic crane summer exhibit describe later suit dignity ahead unknown fall syrup mirror nurse season")

    @skipUnless(can_load_PyCryptoHDWallet, "requires Py_Crypto_HD_Wallet module")
    def test_WalletPyCryptoHDWallet_Cosmos_NYM(self):
        self.address_tester(btcrseed.WalletCosmos, "n1g35xm8264cw8gay757ctyqeuqyc0st2muvktx9", 1,
                            "ocean hidden kidney famous rich season gloom husband spring convince attitude boy")
    @skipUnless(can_load_PyCryptoHDWallet, "requires Py_Crypto_HD_Wallet module")
    def test_WalletPyCryptoHDWallet_Cosmos_GravityBridge(self):
        self.address_tester(btcrseed.WalletCosmos, "gravity1g35xm8264cw8gay757ctyqeuqyc0st2m2cn3ug", 1,
                            "ocean hidden kidney famous rich season gloom husband spring convince attitude boy")

    @skipUnless(can_load_PyCryptoHDWallet, "requires Py_Crypto_HD_Wallet module")
    def test_WalletPyCryptoHDWallet_SecretNetworkNew(self):
        self.address_tester(btcrseed.WalletSecretNetworkNew, "secret1788gts0a69v5fckayds5cz9n3y4zfmtqct5qxc", 1,
                            "doctor giant eternal huge improve suit service poem logic dynamic crane summer exhibit describe later suit dignity ahead unknown fall syrup mirror nurse season")

    @skipUnless(can_load_PyCryptoHDWallet, "requires Py_Crypto_HD_Wallet module")
    def test_WalletPyCryptoHDWallet_SecretNetworkOld(self):
        self.address_tester(btcrseed.WalletSecretNetworkOld, "secret1t47f66q50ft66ypwn9x7laeectyvh23azueqxu", 1,
                            "doctor giant eternal huge improve suit service poem logic dynamic crane summer exhibit describe later suit dignity ahead unknown fall syrup mirror nurse season")
    @skipUnless(can_load_PyCryptoHDWallet, "requires Py_Crypto_HD_Wallet module")
    def test_WalletPyCryptoHDWallet_Tezos(self):
        self.address_tester(btcrseed.WalletTezos, "tz1UXZKEq7SsveAi1jpKBeigcdoFHmVopHKq", 1,
                            "cake return enhance slender swap butter code cram fashion warm uphold adapt swarm slight misery enhance almost ability artefact lava sugar regret example lake")



    @skipUnless(can_load_PyCryptoHDWallet, "requires Py_Crypto_HD_Wallet module")
    def test_WalletPyCryptoHDWallet_Avalanche(self):
        self.address_tester(btcrseed.WalletAvalanche, "X-avax1mpf7j47w7t3xt32g3vzm0zvzy35d7t5twv2ax3", 2,
                            "have hint welcome skate cinnamon rabbit cable payment gift uncover column duck scissors wedding decorate under marine hurry scrub rapid change roast print arch")

    @skipUnless(can_load_PyCryptoHDWallet, "requires Py_Crypto_HD_Wallet module")
    def test_WalletPyCryptoHDWallet_Solana(self):
        self.address_tester(btcrseed.WalletSolana, "HDnS8HELzQ4oef1TLzxyifhiWgmnWALvJXBjkva9JMyU", 2,
                            "have hint welcome skate cinnamon rabbit cable payment gift uncover column duck scissors wedding decorate under marine hurry scrub rapid change roast print arch")

    @skipUnless(can_load_PyCryptoHDWallet, "requires Py_Crypto_HD_Wallet module")
    def test_WalletPyCryptoHDWallet_Stellar(self):
        self.address_tester(btcrseed.WalletStellar, "GAV7E2PHIPDS3PM3BWN6DIHC623ONTZUDGXPJ7TT3EREYJRLTMENCK6Z", 2,
                            "doctor giant eternal huge improve suit service poem logic dynamic crane summer exhibit describe later suit dignity ahead unknown fall syrup mirror nurse season")

    @skipUnless(can_load_slip10, "requires slip10 module")
    @skipUnless(can_load_stellarsdk, "requires stellar_sdk module")
    def test_WalletXLM(self):
        self.address_tester(btcrseed.WalletXLM, "GAV7E2PHIPDS3PM3BWN6DIHC623ONTZUDGXPJ7TT3EREYJRLTMENCK6Z", 2,
                            "doctor giant eternal huge improve suit service poem logic dynamic crane summer exhibit describe later suit dignity ahead unknown fall syrup mirror nurse season")

    @skipUnless(can_load_PyCryptoHDWallet, "requires Py_Crypto_HD_Wallet module")
    def test_WalletPyCryptoHDWallet_PolkadotSubstrate(self):
        self.address_tester(btcrseed.WalletPolkadotSubstrate, "13SsWBQSN6Se72PCaMa6huPXEosRNUXN3316yAycS6rpy3tK", 1,
                            "toilet assume drama keen dust warrior stick quote palace imitate music disease")

    @skipUnless(can_load_nacl, "requires nacl module")
    @skipUnless(can_load_bitstring, "requires bitstring module")
    def test_Helium_mobile(self):
        self.address_tester(btcrseed.WalletHelium, "13hP2Vb1XVcMYrVNdwUW4pF3ZDj8CnET92zzUHqYp7DxxzVASbB", 1,
                            "arm hundred pride female steel describe tip physical weapon peace write advice")

    @skipUnless(can_load_nacl, "requires nacl module")
    @skipUnless(can_load_bitstring, "requires bitstring module")
    def test_Helium_bip39(self):
        self.address_tester(btcrseed.WalletHelium, "14qWwWH3JZcYkqvbmziU4J12nKQPabp5GkKUmmZi4n94YQ7LbwS", 1,
                            "rather ensure noble bargain armor hold embody friend ahead senior earth result")

    # Test to ensure that bundled derivation path files work correctly
    def test_pathfile_BTC_Electrum_Legacy(self):
        self.address_tester(btcrseed.WalletElectrum2, "LcgWmmHWX3FdysFCFaNGDTywQBcCepvrQ8", 5,
                            "fiber bubble warm green banana blood program ship barrel tennis cigar song",
                            pathlist_file="Electrum.txt",
                            expected_len=12)

    def test_pathfile_BTC_Electrum_Segwit(self):
        self.address_tester(btcrseed.WalletElectrum2, "bc1qztc99re7ml7hv4q4ds3jv29w7u4evwqd6t76kz", 5,
                            "first focus motor give search custom grocery suspect myth popular trigger praise",
                            pathlist_file="Electrum.txt",
                            expected_len=12)

    def test_pathfile_BTC_Electrum_Cakewallet(self):
        self.address_tester(btcrseed.WalletElectrum2, "bc1qdffmstsyhg36z3quqr36e0qupn28eazwnctpa7", 5,
                            "index convince purpose truly warfare super vendor cheap maid juice runway normal virus toddler invite hammer trumpet health heavy relax degree glide unveil fury",
                            pathlist_file="Electrum.txt",
                            expected_len=24)

    def test_pathfile_BTC_BRD(self):
        self.address_tester(btcrseed.WalletBIP39, "1FpWokPArYJKkWWiTqsnoVaFJL4PM3Nqdf", 2,
                            "talk swamp tool right wide vital midnight cushion fiber blouse field transfer",
                            pathlist_file="BTC.txt")

    def test_pathfile_BTC_BIP44(self):
        self.address_tester(btcrseed.WalletBIP39, "1AiAYaVJ7SCkDeNqgFz7UDecycgzb6LoT3", 2,
                            "certain come keen collect slab gauge photo inside mechanic deny leader drop",
                            pathlist_file="BTC.txt")

    def test_pathfile_BTC_BIP49(self):
        self.address_tester(btcrseed.WalletBIP39, "3NiRFNztVLMZF21gx6eE1nL3Q57GMGuunG", 2,
                            "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform advice pen praise soap lizard festival connect baby",
                            pathlist_file="BTC.txt")

    def test_pathfile_BTC_BIP84(self):
        self.address_tester(btcrseed.WalletBIP39, "bc1qv87qf7prhjf2ld8vgm7l0mj59jggm6ae5jdkx2", 2,
                            "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform advice pen praise soap lizard festival connect baby",
                            pathlist_file="BTC.txt")

    def test_pathfile_LTC_BIP44(self):
        self.address_tester(btcrseed.WalletBIP39, "LhHbcBk84JpB41otvD7qqWzyGgyr8yDJ2a", 2,
                            "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform advice pen praise soap lizard festival connect baby",
                            pathlist_file="LTC.txt")

    def test_pathfile_LTC_Atomic(self):
        self.address_tester(btcrseed.WalletBIP39, "LZzJsDgidaRQXicyd5Rb2LbRZd5SR6QqrS", 2,
                            "keen term crouch physical together vital oak predict royal quantum tomorrow chunk",
                            pathlist_file="LTC.txt")

    def test_pathfile_LTC_BIP49(self):
        self.address_tester(btcrseed.WalletBIP39, "MQT8szKNYyJU1hUPLnsfCYXkqLQbTewsj9", 2,
                            "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform advice pen praise soap lizard festival connect baby",
                            pathlist_file="LTC.txt")

    def test_pathfile_LTC_BIP84(self):
        self.address_tester(btcrseed.WalletBIP39, "ltc1q2dzc0u75p5aule30w5t5hjdzhgh2kmgqyh2t0f", 2,
                            "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform advice pen praise soap lizard festival connect baby",
                            pathlist_file="LTC.txt")

    @unittest.skipUnless(can_load_keccak(), "requires pycryptodome")
    def test_pathfile_Eth_Coinomi(self):
        self.address_tester(btcrseed.WalletEthereum, "0xE16fCCbBa5EC2C2e4584A846ce3b77a6F37E863c", 2,
                            "talk swamp tool right wide vital midnight cushion fiber blouse field transfer",
                            pathlist_file="ETH.txt")

    @unittest.skipUnless(can_load_keccak(), "requires pycryptodome")
    def test_pathfile_Eth_Default(self):
        self.address_tester(btcrseed.WalletEthereum, "0x1a05a75E4041eFB46A34F208b677F82C079197D8", 2,
                            "talk swamp tool right wide vital midnight cushion fiber blouse field transfer",
                            pathlist_file="ETH.txt")

    @unittest.skipUnless(can_load_staking_deposit(), "requires staking-deposit and py_ecc")
    def test_eth_validator(self):
        self.address_tester(btcrseed.WalletEthereumValidator, "94172eb62472af0fb61dc8f66cde031d06b7bd39bda86dd2213b2eb283f710d16f38009bc2e03dc967b2c3548dd4f73f", 2,
                            "spatial evolve range inform burst screen session kind clap goat force sort")

    def test_pathfile_BCH_Unsplit(self):
        self.address_tester(btcrseed.WalletBIP39, "1AiAYaVJ7SCkDeNqgFz7UDecycgzb6LoT3", 2,
                            "certain come keen collect slab gauge photo inside mechanic deny leader drop",
                            pathlist_file="BCH.txt")

    def test_pathfile_BCH(self):
        self.address_tester(btcrseed.WalletBIP39, "bitcoincash:qz7753xzek843j50cgtc526wdmlpm5v5eyt92gznrt", 2,
                            "certain come keen collect slab gauge photo inside mechanic deny leader drop",
                            pathlist_file="BCH.txt")

    def test_pathfile_bip44_addr_VTC(self):
        self.address_tester(btcrseed.WalletBIP39, "VwrYFHeKbneYZdkPWTpXsUs3ZQ4ERan9tG", 2,
                            "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform advice pen praise soap lizard festival connect baby",
                            pathlist_file="VTC.txt")

    def test_pathfile_bip49_addr_VTC(self):
        self.address_tester(btcrseed.WalletBIP39, "33DUUsVoodofnbrxFhqCSBkKaqjCHzQyYU", 2,
                            "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform advice pen praise soap lizard festival connect baby",
                            pathlist_file="VTC.txt")

    def test_pathfile_bip84_addr_VTC(self):
        self.address_tester(btcrseed.WalletBIP39, "vtc1q4r6d6w0xnd4t2rlj8njcl7m7a9k0ezk9rjnc77", 2,
                            "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform advice pen praise soap lizard festival connect baby",
                            pathlist_file="VTC.txt")

    def test_pathfile_bip44_addr_MONA(self):
        self.address_tester(btcrseed.WalletBIP39, "M9BBjQC5vWktdbrfZZorybzUY75wtNB7JC", 2,
                            "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform advice pen praise soap lizard festival connect baby",
                            pathlist_file="MONA.txt")

    def test_pathfile_bip49_addr_MONA(self):
        self.address_tester(btcrseed.WalletBIP39, "P8gv2vrMyVhDdjHgJf6yxH3vGarM9fCZ9f", 2,
                            "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform advice pen praise soap lizard festival connect baby",
                            pathlist_file="MONA.txt")

    def test_pathfile_bip84_addr_MONA(self):
        self.address_tester(btcrseed.WalletBIP39, "monacoin1q9v93ngm8srxtq7lwzypehax7xvewh2vch68m2f", 2,
                            "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform advice pen praise soap lizard festival connect baby",
                            pathlist_file="MONA.txt")

    def test_bip44_addr_DGB(self):
        self.address_tester(btcrseed.WalletBIP39, "D8uui9mGXztcpZy5t5jWpSimCCyEDjYRHY", 5,
                            "barrel tag debate reopen federal fee soda fog twelve garage sweet current",
                            pathlist_file="DGB.txt")

    def test_pathfile_bip49_addr_DGB(self):
        self.address_tester(btcrseed.WalletBIP39, "SjM4p9vWB7GvsiNMgyZef67SJz3SgmPwhj", 5,
                            "barrel tag debate reopen federal fee soda fog twelve garage sweet current",
                            pathlist_file="DGB.txt")

    def test_pathfile_bip84_addr_DGB(self):
        self.address_tester(btcrseed.WalletBIP39, "dgb1qmtpcmpt5amuvvwvpelh220ec2ck7q4prsy2tqy", 5,
                            "barrel tag debate reopen federal fee soda fog twelve garage sweet current",
                            pathlist_file="DGB.txt")

    def test_pathfile_bip44_addr_DASH(self):
        self.address_tester(btcrseed.WalletBIP39, "XkRVBsXz1UG7LP48QKT4ZEbyUS54oRjYpM", 2,
                            "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform advice pen praise soap lizard festival connect baby",
                            pathlist_file="DASH.txt")

    def test_pathfile_bip44_addr_DOGE(self):
        self.address_tester(btcrseed.WalletBIP39, "DANb1e9B2WtHJNDJUsiu1fTrtAzGJhqkPa", 2,
                            "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform advice pen praise soap lizard festival connect baby",
                            pathlist_file="DOGE.txt")

    @skipUnless(can_load_groestlcoin_hash, "requires groestlcoin_hash")
    @skipUnless(can_load_bundled_bitcoinlib_mod, "Unable to load modified bitcoinlib in this environment")
    def test_pathfile_bip44_addr_GRS(self):
        self.address_tester(btcrseed.WalletBIP39, "FqGMQvKCb2idGbDd6SUBFuugynXRACEzuQ", 2,
                            "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform advice pen praise soap lizard festival connect baby",
                            pathlist_file="GRS.txt")

    @skipUnless(can_load_groestlcoin_hash, "requires groestlcoin_hash")
    @skipUnless(can_load_bundled_bitcoinlib_mod, "Unable to load modified bitcoinlib in this environment")
    def test_pathfile_bip49_addr_GRS(self):
        self.address_tester(btcrseed.WalletBIP39, "384swZndJ7CjZhqx7JL29Whnommy9s9phF", 2,
                            "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform advice pen praise soap lizard festival connect baby",
                            pathlist_file="GRS.txt")

    @skipUnless(can_load_groestlcoin_hash, "requires groestlcoin_hash")
    def test_pathfile_bip84_addr_GRS(self):
        self.address_tester(btcrseed.WalletBIP39, "grs1qy9qewq3x843gss8z6h22gmc03gfzuuj7hz505a", 2,
                            "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform advice pen praise soap lizard festival connect baby",
                            pathlist_file="GRS.txt")

    def test_bip44_addr_en(self):
        self.address_tester(btcrseed.WalletBIP39, "14phjB1jQKNvXnuq16f7rMe2uz87j8mxoq", 2,
                            "juice exchange session account protect pottery immense satisfy wood arm old hello", )

    def test_bip44_addr_en_firstfour(self):
        self.address_tester(btcrseed.WalletBIP39, "14phjB1jQKNvXnuq16f7rMe2uz87j8mxoq", 2,
                            "juic exch sess acco prot pott imme sati wood arm old hell", )

    def test_bip44_addr_en(self):
        self.address_tester(btcrseed.WalletBIP39, "1N1nFiNA7fXAoRNXfLZTQDtbNCoZKMV3hF", 2,
                            "kilo equipo reducir academia pasta pájaro imitar queja voraz ámbito nevar hebra", )

    def test_bip44_addr_en_firstfour(self):
        self.address_tester(btcrseed.WalletBIP39, "1N1nFiNA7fXAoRNXfLZTQDtbNCoZKMV3hF", 2,
                            "kilo equi redu acad past pája imit quej vora ámbi neva hebr", )

    def test_bip44_addr_fr(self):
        self.address_tester(btcrseed.WalletBIP39, "1E59dAh2q7mbJM5eu1w3DojN9m71P5vfyw", 2,
                            "harmonie effectif pulpe abrupt opinion observer géranium pouce vivipare amidon mercredi fortune", )

    def test_bip44_addr_fr_firstfour(self):
        self.address_tester(btcrseed.WalletBIP39, "1E59dAh2q7mbJM5eu1w3DojN9m71P5vfyw", 2,
                            "harm effe pulp abru opin obse géra pouc vivi amid mercr fort", )

    def test_bip44_addr_it(self):
        self.address_tester(btcrseed.WalletBIP39, "14DiUcMBtnj9Hzn1j6rVEHr4sJGaf6uydm", 2,
                            "mangiare fascia scatenare achille quasi privato letterale salivare volpe analista partire intasato", )

    def test_bip44_addr_it_firstfour(self):
        self.address_tester(btcrseed.WalletBIP39, "14DiUcMBtnj9Hzn1j6rVEHr4sJGaf6uydm", 2,
                            "mang fasc scat achi quas priv lett sali volp anal part inta", )

    def test_bip44_addr_cs(self):
        self.address_tester(btcrseed.WalletBIP39, "13q5tRryW8FZ1qhrS8AmN5sxqa8ntEWLEa", 2,
                            "jahoda budka podepsat sledovat zubr heslo maminka humr bezmoc trubec vibrace povaha", )

    def test_bip44_addr_cs_firstfour(self):
        self.address_tester(btcrseed.WalletBIP39, "13q5tRryW8FZ1qhrS8AmN5sxqa8ntEWLEa", 2,
                            "jaho budk pode sled zubr hesl mami humr bezm trub vibr pova", )

    def test_bip44_addr_ja(self):
        self.address_tester(btcrseed.WalletBIP39, "18yGPGc5TvjmancDMTnPNCFyjMJRrUXZnZ", 2,
                            "くやくしょ　いふく　つよい　はいち　わかめ　ぎじたいけん　しのぐ　くさき　いきもの　ふりる　みがく　でんりょく", )

    def test_bip44_addr_ja(self):
        self.address_tester(btcrseed.WalletBIP39, "18yGPGc5TvjmancDMTnPNCFyjMJRrUXZnZ", 2,
                            "くやくしょ　いふく　つよい　はいち　わかめ　ぎじたいけん　しのぐ　くさき　いきもの　ふりる　みがく　でんりょく", )

    def test_bip44_addr_zh_hans(self):
        self.address_tester(btcrseed.WalletBIP39, "1H47vZSaZ25LqcJSmK6eZokgWL4cXfJ248", 2,
                            "端 悉 瘦 任 鸿 纠 诸 罩 斤 与 语 柔", )

    def test_bip44_addr_zh_hans(self):
        self.address_tester(btcrseed.WalletBIP39, "1Hc8Pf86Zy52qY1Pp2fdSvvewfXcp1k6CM", 2,
                            "退 命 倆 冠 扇 往 雛 句 振 鉤 登 葡", )

    def test_bip44_addr_ko(self):
        self.address_tester(btcrseed.WalletBIP39, "1BDvMRDwM9ht5SrooQ4uVKhwYAyz5Z2e64", 2,
                            "암시 관념 형제 차선 칠십 마누라 학습 성별 수면 횡단보도 위법 한눈", )

    def test_bip44_addr_pt(self):
        self.address_tester(btcrseed.WalletBIP39, "1QmUCi3yv1A8ZWd3Xd14D5dVKdCEQruKi", 2,
                            "fanfarra tubular boxeador almofada quarto beldade campanha gasoduto arenito pasmo roseira crua", )

    def test_bip44_addr_pt_firstfour(self):
        self.address_tester(btcrseed.WalletBIP39, "1QmUCi3yv1A8ZWd3Xd14D5dVKdCEQruKi", 2,
                            "fanf tubu boxe almo quar beld camp gaso aren pasm rose crua", )

    @skipUnless(has_any_opencl_devices, "requires OpenCL and a compatible device")
    def test_BIP39_BTC_OpenCL_Brute(self):
        the_address = "1AiAYaVJ7SCkDeNqgFz7UDecycgzb6LoT3"
        the_address_limit = 2
        correct_mnemonic = "certain come keen collect slab gauge photo inside mechanic deny leader drop"
        wallet = btcrseed.WalletBIP39.create_from_params(addresses=[the_address], address_limit=the_address_limit)

        # Convert the mnemonic string into a mnemonic_ids_guess
        wallet.config_mnemonic(correct_mnemonic)
        correct_mnemonic_ids = btcrseed.mnemonic_ids_guess

        # Creates wrong mnemonic id guesses
        wrong_mnemonic_iter = wallet.performance_iterator()

        btcrecover.opencl_helpers.auto_select_opencl_platform(wallet)

        btcrecover.opencl_helpers.init_opencl_contexts(wallet)

        self.assertEqual(btcrseed.WalletBIP39._return_verified_password_or_false_opencl(wallet,
                                                                                        (wrong_mnemonic_iter.__next__(),
                                                                                         wrong_mnemonic_iter.__next__())),
                         (False, 2))
        self.assertEqual(btcrseed.WalletBIP39._return_verified_password_or_false_opencl(wallet,
                                                                                        (wrong_mnemonic_iter.__next__(),
                                                                                         correct_mnemonic_ids,
                                                                                         wrong_mnemonic_iter.__next__())),
                         (correct_mnemonic_ids, 2))

        # Make sure the address_limit is respected (note the "the_address_limit-1" below)
        wallet = btcrseed.WalletBIP39.create_from_params(addresses=[the_address], address_limit=the_address_limit - 1)
        wallet.config_mnemonic(correct_mnemonic)

        btcrecover.opencl_helpers.auto_select_opencl_platform(wallet)

        btcrecover.opencl_helpers.init_opencl_contexts(wallet)

        self.assertEqual(btcrseed.WalletBIP39._return_verified_password_or_false_opencl(wallet,
                                                                                        (correct_mnemonic_ids,)),
                         (False, 1))

        del wallet

    @skipUnless(has_any_opencl_devices, "requires OpenCL and a compatible device")
    def test_BIP39_Eth_OpenCL_Brute(self):
        the_address = "0x38b132519c151f602964Bf6bF348aF6C92d35d28"
        the_address_limit = 2
        correct_mnemonic = "certain come keen collect slab gauge photo inside mechanic deny leader drop"
        wallet = btcrseed.WalletEthereum.create_from_params(addresses=[the_address], address_limit=the_address_limit)

        # Convert the mnemonic string into a mnemonic_ids_guess
        wallet.config_mnemonic(correct_mnemonic)
        correct_mnemonic_ids = btcrseed.mnemonic_ids_guess

        # Creates wrong mnemonic id guesses
        wrong_mnemonic_iter = wallet.performance_iterator()

        btcrecover.opencl_helpers.auto_select_opencl_platform(wallet)

        btcrecover.opencl_helpers.init_opencl_contexts(wallet)

        self.assertEqual(btcrseed.WalletEthereum._return_verified_password_or_false_opencl(wallet,
                                                                                           (
                                                                                           wrong_mnemonic_iter.__next__(),
                                                                                           wrong_mnemonic_iter.__next__())),
                         (False, 2))
        self.assertEqual(btcrseed.WalletEthereum._return_verified_password_or_false_opencl(wallet,
                                                                                           (
                                                                                           wrong_mnemonic_iter.__next__(),
                                                                                           correct_mnemonic_ids,
                                                                                           wrong_mnemonic_iter.__next__())),
                         (correct_mnemonic_ids, 2))

        # Make sure the address_limit is respected (note the "the_address_limit-1" below)
        wallet = btcrseed.WalletEthereum.create_from_params(addresses=[the_address],
                                                            address_limit=the_address_limit - 1)
        wallet.config_mnemonic(correct_mnemonic)

        btcrecover.opencl_helpers.auto_select_opencl_platform(wallet)

        btcrecover.opencl_helpers.init_opencl_contexts(wallet)

        self.assertEqual(btcrseed.WalletEthereum._return_verified_password_or_false_opencl(wallet,
                                                                                           (correct_mnemonic_ids,)),
                         (False, 1))

        del wallet

    @skipUnless(has_any_opencl_devices, "requires OpenCL and a compatible device")
    def test_Electrum_OpenCL_Brute(self):
        the_address = "bc1qztc99re7ml7hv4q4ds3jv29w7u4evwqd6t76kz"
        the_address_limit = 5
        correct_mnemonic = "first focus motor give search custom grocery suspect myth popular trigger praise"
        wallet = btcrseed.WalletElectrum2.create_from_params(addresses=[the_address], address_limit=the_address_limit)

        # Convert the mnemonic string into a mnemonic_ids_guess
        wallet.config_mnemonic(correct_mnemonic, expected_len=12)
        correct_mnemonic_ids = btcrseed.mnemonic_ids_guess

        # Creates wrong mnemonic id guesses
        wrong_mnemonic_iter = wallet.performance_iterator()

        btcrecover.opencl_helpers.auto_select_opencl_platform(wallet)

        btcrecover.opencl_helpers.init_opencl_contexts(wallet)

        self.assertEqual(btcrseed.WalletElectrum2._return_verified_password_or_false_opencl(wallet,
                                                                                            (
                                                                                            wrong_mnemonic_iter.__next__(),
                                                                                            wrong_mnemonic_iter.__next__())),
                         (False, 2))
        self.assertEqual(btcrseed.WalletElectrum2._return_verified_password_or_false_opencl(wallet,
                                                                                            (
                                                                                            wrong_mnemonic_iter.__next__(),
                                                                                            correct_mnemonic_ids,
                                                                                            wrong_mnemonic_iter.__next__())),
                         (correct_mnemonic_ids, 2))

        # Make sure the address_limit is respected (note the "the_address_limit-1" below)
        wallet = btcrseed.WalletElectrum2.create_from_params(addresses=[the_address],
                                                             address_limit=the_address_limit - 1)
        wallet.config_mnemonic(correct_mnemonic, expected_len=12)

        btcrecover.opencl_helpers.auto_select_opencl_platform(wallet)

        btcrecover.opencl_helpers.init_opencl_contexts(wallet)

        self.assertEqual(btcrseed.WalletElectrum2._return_verified_password_or_false_opencl(wallet,
                                                                                            (correct_mnemonic_ids,)),
                         (False, 1))

        del wallet


class TestChangeAddresses(unittest.TestCase):
    """Tests for the change-address (internal /1 chain) derivation path
    expansion feature. Verifies both the structural path-list handling
    and end-to-end seed recovery when the only known address is a change
    address."""

    # Mnemonic whose BTC BIP44 external address 0 is 1AiAYaVJ7SCkDeNqgFz7UDecycgzb6LoT3
    # and whose BTC BIP44 internal (change) address 0 is 15c6cdDwdpzb6vLFmZMhzKTdjTXoqkh9Xc
    BTC_BIP44_MNEMONIC = (
        "certain come keen collect slab gauge photo inside mechanic deny leader drop"
    )
    BTC_BIP44_CHANGE_ADDRESS = "15c6cdDwdpzb6vLFmZMhzKTdjTXoqkh9Xc"

    # Mnemonic shared by a number of existing BTC/LTC tests. BIP49 change: 3MZZPF57JvtxuA3JbcyYS6Berzp126gneC,
    # BIP84 change: bc1qz96h9nj9la8p636njg5rh0hckaukk7qa9326d5, LTC BIP44 change: LZ6Sk1E6tVZEm4a8nHtEut9yjHxzmva6qD.
    SHARED_MNEMONIC = (
        "element entire sniff tired miracle solve shadow scatter hello never "
        "tank side sight isolate sister uniform advice pen praise soap lizard "
        "festival connect baby"
    )
    BTC_BIP49_CHANGE_ADDRESS = "3MZZPF57JvtxuA3JbcyYS6Berzp126gneC"
    BTC_BIP84_CHANGE_ADDRESS = "bc1qz96h9nj9la8p636njg5rh0hckaukk7qa9326d5"
    LTC_BIP44_CHANGE_ADDRESS = "LZ6Sk1E6tVZEm4a8nHtEut9yjHxzmva6qD"

    # ------------------------------------------------------------------ #
    # Structural tests: _path_strings / _has_change_addresses wiring.
    # ------------------------------------------------------------------ #

    def test_btc_default_expands_change_paths(self):
        """Supplying a BTC receive address should also produce matching /1 paths by default."""
        wallet = btcrseed.WalletBIP39.create_from_params(
            addresses=["1AiAYaVJ7SCkDeNqgFz7UDecycgzb6LoT3"], address_limit=1,
        )
        # Baseline /0 receive path must still be present and each one must
        # have a corresponding /1 change path appended after it.
        self.assertIn("m/44'/0'/0'/0", wallet._path_strings)
        self.assertIn("m/44'/0'/0'/1", wallet._path_strings)
        # The expansion is always appended after the original paths.
        idx_recv = wallet._path_strings.index("m/44'/0'/0'/0")
        idx_chg = wallet._path_strings.index("m/44'/0'/0'/1")
        self.assertLess(idx_recv, idx_chg)
        # Script type must be preserved between sibling paths.
        self.assertEqual(wallet._path_script_types[idx_recv],
                         wallet._path_script_types[idx_chg])

    def test_btc_opt_out_does_not_expand(self):
        """--no-check-change-addresses / check_change_addresses=False must suppress expansion."""
        wallet = btcrseed.WalletBIP39.create_from_params(
            addresses=["1AiAYaVJ7SCkDeNqgFz7UDecycgzb6LoT3"], address_limit=1,
            check_change_addresses=False,
        )
        self.assertIn("m/44'/0'/0'/0", wallet._path_strings)
        self.assertNotIn("m/44'/0'/0'/1", wallet._path_strings)
        for p in wallet._path_strings:
            self.assertFalse(p.endswith("/1"),
                             "no /1 change paths should be present when opted out")

    def test_explicit_pathlist_still_expands(self):
        """--pathlist / explicit path argument should also mirror /0 → /1."""
        wallet = btcrseed.WalletBIP39.create_from_params(
            addresses=["1AiAYaVJ7SCkDeNqgFz7UDecycgzb6LoT3"], address_limit=1,
            path=["m/44'/0'/0'/0"],
        )
        self.assertEqual(sorted(wallet._path_strings),
                         ["m/44'/0'/0'/0", "m/44'/0'/0'/1"])

    def test_existing_change_path_not_duplicated(self):
        """A supplied path that already contains the /1 sibling must not be duplicated."""
        wallet = btcrseed.WalletBIP39.create_from_params(
            addresses=["1AiAYaVJ7SCkDeNqgFz7UDecycgzb6LoT3"], address_limit=1,
            path=["m/44'/0'/0'/0", "m/44'/0'/0'/1"],
        )
        self.assertEqual(wallet._path_strings.count("m/44'/0'/0'/1"), 1)

    @unittest.skipUnless(can_load_keccak(), "requires pycryptodome")
    def test_eth_never_expands(self):
        """Account-model wallets (ETH) must never gain /1 paths regardless of the flag."""
        # lowercase address skips EIP55 checksum so the test doesn't depend on case.
        wallet = btcrseed.WalletEthereum.create_from_params(
            addresses=["0x1a05a75e4041efb46a34f208b677f82c079197d8"], address_limit=1,
        )
        self.assertFalse(wallet._has_change_addresses)
        for p in wallet._path_strings:
            self.assertFalse(p.endswith("/1"),
                             "ETH wallet must not have /1 change paths")

    def test_hardened_last_index_is_not_mirrored(self):
        """A path whose last index is hardened must not be rewritten as /1."""
        wallet = btcrseed.WalletBIP39.create_from_params(
            addresses=["1AiAYaVJ7SCkDeNqgFz7UDecycgzb6LoT3"], address_limit=1,
            path=["m/44'/0'/0'"],
        )
        self.assertEqual(wallet._path_strings, ["m/44'/0'/0'"])

    # ------------------------------------------------------------------ #
    # End-to-end behavioural tests: supplying only a change address.
    # Each scenario confirms the seed is found with the default setting
    # and is NOT found when change-address checking is opted out.
    # ------------------------------------------------------------------ #

    def _run_change_address_scenario(self, wallet_type, change_address,
                                     correct_mnemonic, pathlist_file,
                                     check_change_addresses, **kwds):
        test_path = btcrseed.load_pathlist("./derivationpath-lists/" + pathlist_file)
        wallet = wallet_type.create_from_params(
            addresses=[change_address],
            address_limit=2,
            path=test_path,
            check_change_addresses=check_change_addresses,
        )
        wallet.config_mnemonic(correct_mnemonic, **kwds)
        correct_mnemonic_ids = btcrseed.mnemonic_ids_guess
        return wallet.return_verified_password_or_false((correct_mnemonic_ids,))

    def _assert_found_only_with_default(self, wallet_type, change_address,
                                        correct_mnemonic, pathlist_file, **kwds):
        # With the default (change-address checking enabled) the correct
        # mnemonic must be identified.
        result_default = self._run_change_address_scenario(
            wallet_type, change_address, correct_mnemonic, pathlist_file,
            check_change_addresses=True, **kwds)
        self.assertNotEqual(
            result_default[0], False,
            "Seed should be found when change addresses are being checked")

        # With --no-check-change-addresses / check_change_addresses=False
        # the same setup must fail to find the seed because only change
        # paths would have matched.
        result_disabled = self._run_change_address_scenario(
            wallet_type, change_address, correct_mnemonic, pathlist_file,
            check_change_addresses=False, **kwds)
        self.assertEqual(
            result_disabled, (False, 1),
            "Seed must NOT be found when change-address checking is disabled")

    def test_btc_bip44_change_address_default_vs_opt_out(self):
        self._assert_found_only_with_default(
            btcrseed.WalletBIP39,
            self.BTC_BIP44_CHANGE_ADDRESS,
            self.BTC_BIP44_MNEMONIC,
            pathlist_file="BTC.txt",
        )

    def test_btc_bip49_change_address_default_vs_opt_out(self):
        self._assert_found_only_with_default(
            btcrseed.WalletBIP39,
            self.BTC_BIP49_CHANGE_ADDRESS,
            self.SHARED_MNEMONIC,
            pathlist_file="BTC.txt",
        )

    def test_btc_bip84_change_address_default_vs_opt_out(self):
        self._assert_found_only_with_default(
            btcrseed.WalletBIP39,
            self.BTC_BIP84_CHANGE_ADDRESS,
            self.SHARED_MNEMONIC,
            pathlist_file="BTC.txt",
        )

    def test_ltc_bip44_change_address_default_vs_opt_out(self):
        self._assert_found_only_with_default(
            btcrseed.WalletBIP39,
            self.LTC_BIP44_CHANGE_ADDRESS,
            self.SHARED_MNEMONIC,
            pathlist_file="LTC.txt",
        )


class OpenCL_Tests(unittest.TestSuite):
    def __init__(self):
        super(OpenCL_Tests, self).__init__()
        self.addTest(unittest.defaultTestLoader.loadTestsFromNames(("TestRecoveryFromAddress." + method_name
                                                                    for method_name in (
                                                                        "test_BIP39_BTC_OpenCL_Brute",
                                                                        "test_BIP39_Eth_OpenCL_Brute",
                                                                        "test_Electrum_OpenCL_Brute")),
                                                                   module=sys.modules[__name__]
                                                                   ))


class TestAddressSet(unittest.TestCase):
    HASH_BYTES = 1
    TABLE_LEN = 2 ** (8 * HASH_BYTES)
    BYTES_PER_ADDR = AddressSet(1)._bytes_per_addr

    def test_add(self):
        aset = AddressSet(self.TABLE_LEN)
        addr = "".join(chr(b) for b in range(20))
        self.assertNotIn(addr, aset)
        aset.add(addr)
        self.assertIn(addr, aset)
        self.assertEqual(len(aset), 1)

    def collision_tester(self, aset, addr1, addr2):
        aset.add(addr1)
        self.assertIn(addr1, aset)
        self.assertNotIn(addr2, aset)
        self.assertEqual(len(aset), 1)
        aset.add(addr2)
        self.assertIn(addr1, aset)
        self.assertIn(addr2, aset)
        self.assertEqual(len(aset), 2)
        return aset

    #
    def test_collision(self):
        aset = AddressSet(self.TABLE_LEN)
        # the last HASH_BYTES (1) bytes are the "hash", and only the next BYTES_PER_ADDR (8) rightmost bytes are stored
        addr1 = "".join(chr(b) for b in range(20))
        addr2 = addr1.replace(chr(20 - self.HASH_BYTES - self.BYTES_PER_ADDR), "\0")  # the leftmost byte that's stored
        self.collision_tester(aset, addr1, addr2)

    #
    def test_collision_fail(self):
        aset = AddressSet(self.TABLE_LEN)
        # the last 1 (HASH_BYTES) bytes are the "hash", and only the next 8 (BYTES_PER_ADDR) rightmost bytes are stored
        addr1 = "".join(chr(b) for b in range(20))
        addr2 = addr1.replace(chr(20 - self.HASH_BYTES - self.BYTES_PER_ADDR - 1),
                              "\0")  # the rightmost byte not stored
        self.assertRaises(unittest.TestCase.failureException, self.collision_tester, aset, addr1, addr2)
        self.assertEqual(len(aset), 1)

    def test_null(self):
        aset = AddressSet(self.TABLE_LEN)
        addr = 20 * "\0"
        aset.add(addr)
        self.assertNotIn(addr, aset)
        self.assertEqual(len(aset), 0)

    # very unlikely to fail, though it isn't deterministic, so may fail somtimes.
    # If it fails repeatedly, there's probably a significant problem
    def test_false_positives(self):
        aset = AddressSet(1024, bytes_per_addr=8)
        rand_byte_count = aset._hash_bytes + aset._bytes_per_addr
        nonrand_prefix = (20 - rand_byte_count) * "\0"
        for i in range(aset._max_len):
            aset.add(nonrand_prefix + "".join(chr(random.randrange(256)) for i in range(rand_byte_count)))
        for i in range(8192):
            self.assertNotIn(
                nonrand_prefix + "".join(chr(random.randrange(256)) for i in range(rand_byte_count)),
                aset)

    def test_file(self):
        aset = AddressSet(self.TABLE_LEN)
        addr = "".join(chr(b) for b in range(20))
        aset.add(addr)
        dbfile = tempfile.TemporaryFile()
        aset.tofile(dbfile)
        dbfile.seek(0)
        aset = AddressSet.fromfile(dbfile)
        self.assertIn(addr, aset)
        self.assertEqual(len(aset), 1)
        aset.close()
        self.assertTrue(dbfile.closed)  # should be closed by AddressSet.close()

    def test_file_update(self):
        aset = AddressSet(self.TABLE_LEN)
        dbfile = tempfile.NamedTemporaryFile(delete=False)
        try:
            aset.tofile(dbfile)
            dbfile.seek(0)
            aset = AddressSet.fromfile(dbfile, mmap_access=mmap.ACCESS_WRITE)
            addr = "".join(chr(b) for b in range(20))
            aset.add(addr)
            aset.close()
            self.assertTrue(dbfile.closed)
            dbfile = open(dbfile.name, "rb")
            aset = AddressSet.fromfile(dbfile)
            self.assertIn(addr, aset)
            self.assertEqual(len(aset), 1)
        finally:
            aset.close()
            dbfile.close()
            os.remove(dbfile.name)

    def test_pickle_mmap(self):
        aset = AddressSet(self.TABLE_LEN)
        addr = "".join(chr(b) for b in range(20))
        aset.add(addr)
        dbfile = tempfile.NamedTemporaryFile(delete=False)
        try:
            aset.tofile(dbfile)
            dbfile.seek(0)
            aset = AddressSet.fromfile(dbfile)  # now it's an mmap
            pickled = pickle.dumps(aset, protocol=pickle.HIGHEST_PROTOCOL)
            aset.close()  # also closes the file
            aset = pickle.loads(pickled)
            self.assertIn(addr, aset)
            self.assertEqual(len(aset), 1)
        finally:
            aset.close()
            dbfile.close()
            os.remove(dbfile.name)


class TestRecoveryFromAddressDB(unittest.TestCase):

    def addressdb_tester(self, wallet_type, the_address_limit, correct_mnemonic, test_path, test_address_db, **kwds):
        assert the_address_limit > 1

        # Check to see if the AddressDB exists (and if not, skip)
        if not os.path.isfile("./btcrecover/test/test-addressdbs/" + test_address_db):
            raise unittest.SkipTest("requires ./btcrecover/test/test-addressdbs/" + test_address_db)

        # Test Basic BIP44 AddressDB Search
        addressdb = AddressSet.fromfile(open("./btcrecover/test/test-addressdbs/" + test_address_db, "rb"),
                                        preload=False)
        wallet = wallet_type.create_from_params(hash160s=addressdb, address_limit=the_address_limit, path=[test_path])

        # Convert the mnemonic string into a mnemonic_ids_guess
        wallet.config_mnemonic(correct_mnemonic, **kwds)
        correct_mnemonic_ids = btcrseed.mnemonic_ids_guess

        # Creates wrong mnemonic id guesses
        wrong_mnemonic_iter = wallet.performance_iterator()

        self.assertEqual(wallet.return_verified_password_or_false(
            (wrong_mnemonic_iter.__next__(), wrong_mnemonic_iter.__next__())), (False, 2))
        self.assertEqual(wallet.return_verified_password_or_false(
            (wrong_mnemonic_iter.__next__(), correct_mnemonic_ids, wrong_mnemonic_iter.__next__())),
            (correct_mnemonic_ids, 2))

        # Make sure the address_limit is respected (note the "the_address_limit-1" below)
        wallet = wallet_type.create_from_params(hash160s=addressdb, address_limit=the_address_limit - 1, path=[test_path])
        wallet.config_mnemonic(correct_mnemonic, **kwds)
        self.assertEqual(wallet.return_verified_password_or_false(
            (correct_mnemonic_ids,)), (False, 1))

    # BCH AddressDB Tests
    # m/44'/145'/0'/0/1	bitcoincash:qrdupm96x04u3ssjnuj7lpy7adt9y34p5vzh95y0y7
    def test_addressdb_bip44_bch(self):
        self.addressdb_tester(btcrseed.WalletBIP39, 2,
                              "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform advice pen praise soap lizard festival connect baby",
                              "m/44'/145'/0'/0", "addresses-BCH-Test.db")

    # BCH AddressDB + BIP39 Passphrase Test
    # m/44'/145'/0'/0/1	bitcoincash:qprwa49yg44mj7geswgdmlylkp9pff32c5kr8a2wq3
    def test_addressdb_bip44_bch_passphrase(self):
        self.addressdb_tester(btcrseed.WalletBIP39, 2,
                              "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform advice pen praise soap lizard festival connect baby",
                              "m/44'/145'/0'/0", "addresses-BCH-Test.db", passphrases=[u"youtube",])

    # BTC AddressDB Tests
    # m/44'/0'/1'/0/1	1Bi3vKepTDmrRYC59WjaGDVDrg8qPsrc31
    def test_addressdb_bip44_btc(self):
        self.addressdb_tester(btcrseed.WalletBIP39, 2,
                              "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform advice pen praise soap lizard festival connect baby",
                              "m/44'/0'/1'/0", "addresses-BTC-Test.db")

    # m/49'/0'/1'/0/1	3GHFddEy3hPdwqh6gsTRfAZX83FfHKDNqF
    def test_addressdb_bip49_btc(self):
        self.addressdb_tester(btcrseed.WalletBIP39, 2,
                              "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform advice pen praise soap lizard festival connect baby",
                              "m/49'/0'/1'/0", "addresses-BTC-Test.db")

    # m/84'/0'/1'/0/1	bc1ql4vgz4f8qef29x224935yxtun44prgr3eh06jh
    def test_addressdb_bip84_btc(self):
        self.addressdb_tester(btcrseed.WalletBIP39, 2,
                              "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform advice pen praise soap lizard festival connect baby",
                              "m/84'/0'/1'/0", "addresses-BTC-Test.db")

    # m/86'/0'/0'/0/1   bc1pqx93u4lpl38fkqe7z89tuswahzug0zvtc4jzpecw0c420n0n9wlq4euhxp
    def test_addressdb_bip86_btc(self):
        self.addressdb_tester(btcrseed.WalletBIP39, 2,
                              "swing wedding strike accuse walk reduce immense blur rotate south myself memory",
                              "m/86'/0'/0'/0", "addresses-BTC-P2TR.db")

    # LTC AddressDB Tests
    # m/44'/2'/1'/0/1	LgXiUTLMKcoaqvUPMNJo1RmpAGFMHD75tr
    def test_addressdb_bip44_ltc(self):
        self.addressdb_tester(btcrseed.WalletBIP39, 2,
                              "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform advice pen praise soap lizard festival connect baby",
                              "m/44'/2'/1'/0", "addresses-LTC-Test.db")

    # m/49'/2'/1'/0/1	MQ9ucyhhaEncRmdL3uq9XhzDre37mvFTCf
    def test_addressdb_bip49_ltc(self):
        self.addressdb_tester(btcrseed.WalletBIP39, 2,
                              "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform advice pen praise soap lizard festival connect baby",
                              "m/49'/2'/1'/0", "addresses-LTC-Test.db")

    # m/84'/2'/1'/0/1	ltc1qgpn2phk8c7k966xjufrrll59qa8wnvnx68jtt6
    def test_addressdb_bip84_ltc(self):
        self.addressdb_tester(btcrseed.WalletBIP39, 2,
                              "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform advice pen praise soap lizard festival connect baby",
                              "m/84'/2'/1'/0", "addresses-LTC-Test.db")

    # VTC AddressDB Tests
    # m/44'/28'/1'/0/1	VuMksxrDy48HZr15WR3Lwn6yvLKhuHgEUc
    def test_addressdb_bip44_vtc(self):
        self.addressdb_tester(btcrseed.WalletBIP39, 2,
                              "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform advice pen praise soap lizard festival connect baby",
                              "m/44'/28'/1'/0", "addresses-VTC-Test.db")

    # m/49'/28'/1'/0/1	3LSAzLG2WuzHABHoi3FiGvv4BqvvwnADCq
    def test_addressdb_bip49_vtc(self):
        self.addressdb_tester(btcrseed.WalletBIP39, 2,
                              "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform advice pen praise soap lizard festival connect baby",
                              "m/49'/28'/1'/0", "addresses-VTC-Test.db")

    # m/84'/28'/1'/0/1	vtc1qpuw3nh0xfa4tcvxp3q8dc2cqhqtgsf4xg6r273
    def test_addressdb_bip84_vtc(self):
        self.addressdb_tester(btcrseed.WalletBIP39, 2,
                              "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform advice pen praise soap lizard festival connect baby",
                              "m/84'/28'/1'/0", "addresses-VTC-Test.db")

    # MONA AddressDB Tests
    # m/44'/22'/1'/0/1	MPEbQUqKXPf8A9TCQTiGPhMcRBPwySroHg
    def test_addressdb_bip44_mona(self):
        self.addressdb_tester(btcrseed.WalletBIP39, 2,
                              "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform advice pen praise soap lizard festival connect baby",
                              "m/44'/22'/1'/0", "addresses-MONA-Test.db")

    # m/49'/22'/1'/0/1	PNJmRN936aqgzuyXaRKiEHsy5mHKw4QWqn
    def test_addressdb_bip49_mona(self):
        self.addressdb_tester(btcrseed.WalletBIP39, 2,
                              "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform advice pen praise soap lizard festival connect baby",
                              "m/49'/22'/1'/0", "addresses-MONA-Test.db")

    # m/84'/22'/1'/0/1	mona1qx9kllhxc4u4evjdhyejsseyqntjursxtewdcmm
    def test_addressdb_bip84_mona(self):
        self.addressdb_tester(btcrseed.WalletBIP39, 2,
                              "element entire sniff tired miracle solve shadow scatter hello never tank side sight isolate sister uniform advice pen praise soap lizard festival connect baby",
                              "m/84'/22'/1'/0", "addresses-MONA-Test.db")

    # DGB AddressDB Tests
    # m/44'/20'/0'/4	D8uui9mGXztcpZy5t5jWpSimCCyEDjYRHY
    def test_addressdb_bip44_dgb(self):
        self.addressdb_tester(btcrseed.WalletBIP39, 5,
                              "barrel tag debate reopen federal fee soda fog twelve garage sweet current",
                              "m/44'/20'/0'/0", "addresses-DGB-Test.db")

    # m/49'/20'/0'/4	SjM4p9vWB7GvsiNMgyZef67SJz3SgmPwhj
    def test_addressdb_bip49_dgb(self):
        self.addressdb_tester(btcrseed.WalletBIP39, 5,
                              "barrel tag debate reopen federal fee soda fog twelve garage sweet current",
                              "m/49'/20'/0'/0", "addresses-DGB-Test.db")

    # m/84'/20'/0'/4	dgb1qmtpcmpt5amuvvwvpelh220ec2ck7q4prsy2tqy
    def test_addressdb_bip84_dgb(self):
        self.addressdb_tester(btcrseed.WalletBIP39, 5,
                              "barrel tag debate reopen federal fee soda fog twelve garage sweet current",
                              "m/84'/20'/0'/0", "addresses-DGB-Test.db")


class TestSeedTypos(unittest.TestCase):
    XPUB = "xpub6BgCDhMefYxRS1gbVbxyokYzQji65v1eGJXGEiGdoobvFBShcNeJt97zoJBkNtbASLyTPYXJHRvkb3ahxaVVGEtC1AD4LyuBXULZcfCjBZx"

    def seed_tester(self, the_mpk, correct_mnemonic, mnemonic_guess, typos=None, big_typos=0, mnemonic_length=None):
        correct_mnemonic = correct_mnemonic.split()
        assert mnemonic_guess.split() != correct_mnemonic
        assert typos or big_typos
        btcrseed.loaded_wallet = btcrseed.WalletBIP39.create_from_params(mpk=the_mpk)
        if mnemonic_length:
            btcrseed.loaded_wallet.config_mnemonic(mnemonic_guess, expected_len=mnemonic_length)
        else:
            btcrseed.loaded_wallet.config_mnemonic(mnemonic_guess)
        self.assertEqual(
            btcrseed.run_btcrecover(typos or big_typos, big_typos, extra_args="--threads 1".split()),
            tuple(correct_mnemonic))

    def test_delete(self):
        self.seed_tester(self.XPUB,
                         "certain      come keen collect slab gauge photo inside mechanic deny leader drop",  # correct
                         "certain come come keen collect slab gauge photo inside mechanic deny leader drop",  # guess
                         typos=1,
                         mnemonic_length=12)

    def test_replacewrong(self):
        self.seed_tester(self.XPUB,
                         "certain come keen collect slab gauge photo inside mechanic deny leader drop",  # correct
                         "certain X    keen collect slab gauge photo inside mechanic deny leader drop",  # guess
                         big_typos=1)

    def test_insert(self):
        self.seed_tester(self.XPUB,
                         "certain come keen collect slab gauge photo inside mechanic deny leader drop",  # correct
                         "        come keen collect slab gauge photo inside mechanic deny leader drop",  # guess
                         big_typos=1)

    def test_swap(self):
        self.seed_tester(self.XPUB,
                         "certain come keen collect slab gauge photo inside mechanic deny leader drop",  # correct
                         "certain keen come collect slab gauge photo inside mechanic deny leader drop",  # guess
                         typos=1)

    def test_replace(self):
        self.seed_tester(self.XPUB,
                         "certain  come keen collect slab gauge photo inside mechanic deny leader drop",  # correct
                         "disagree come keen collect slab gauge photo inside mechanic deny leader drop",  # guess
                         big_typos=1)

    def test_replaceclose(self):
        self.seed_tester(self.XPUB,
                         "certain come   keen collect slab gauge photo inside mechanic deny leader drop",  # correct
                         "certain become keen collect slab gauge photo inside mechanic deny leader drop",  # guess
                         typos=1)

    def test_replaceclose_firstfour(self):
        self.seed_tester(self.XPUB,
                         "certain come keen collect slab gauge photo inside mechanic deny leader drop",  # correct
                         "cere    come keen coll    slab gaug  phot  insi   mech     deny lead   drop",  # guess
                         # "cere" is close to "cert" in the en-firstfour language, even though "cereal" is not close to "certain"
                         typos=1)


class TestRecoverySeedListsGenerators(unittest.TestCase):
    # Both the tokenlist generator and seedlist generator should generate the same output, the list of passwords below.
    expected_passwordlist = [[
        ['ocean', 'hidden', 'kidney', 'famous', 'rich', 'season', 'gloom', 'husband', 'spring', 'boy', 'attitude',
         'convince'],
        ['ocean', 'hidden', 'kidney', 'famous', 'rich', 'season', 'gloom', 'husband', 'spring', 'boy', 'convince',
         'attitude'],
        ['ocean', 'hidden', 'kidney', 'famous', 'rich', 'season', 'gloom', 'husband', 'spring', 'attitude', 'boy',
         'convince'],
        ['ocean', 'hidden', 'kidney', 'famous', 'rich', 'season', 'gloom', 'husband', 'spring', 'attitude', 'convince',
         'boy'],
        ['ocean', 'hidden', 'kidney', 'famous', 'rich', 'season', 'gloom', 'husband', 'spring', 'convince', 'boy',
         'attitude'],
        ['ocean', 'hidden', 'kidney', 'famous', 'rich', 'season', 'gloom', 'husband', 'spring', 'convince', 'attitude',
         'boy']
    ]]

    def seedlist_tester(self, seedlistfile, correct_seedlist=None):
        if correct_seedlist is None:
            correct_seedlist = self.expected_passwordlist
        # Check to see if the Seed List file exists (and if not, skip)
        if not os.path.isfile("./btcrecover/test/test-listfiles/" + seedlistfile):
            raise unittest.SkipTest("requires ./btcrecover/test/test-listfiles/" + seedlistfile)

        args = " --listpass --seedgenerator".split()

        btcrpass.parse_arguments(["--passwordlist"] + ["./btcrecover/test/test-listfiles/" + seedlistfile] + args,
                                 disable_security_warning_param=True)
        pwl_it, skipped = btcrpass.password_generator_factory(sys.maxsize)
        generated_passwords = list(pwl_it)
        self.assertEqual(generated_passwords, correct_seedlist)
    def test_seedlist_allpositional(self):
        self.tokenlist_tester("tokenlist-allpositional.txt", [[['elbow', 'text', 'print', 'census', 'battle', 'push',
                                                                'oyster', 'team', 'home', 'april', 'travel',
                                                                'barrel']]])

    def test_seedlist_allpositional_tokenblocks(self):
        self.tokenlist_tester("tokenlist-tokenblocks.txt",
                              [[['elbow', 'text', 'print', 'census', 'battle', 'push',
                                                                'oyster', 'team', 'home', 'april', 'travel',
                                                                'barrel']]],
                              max_tokens = 3,
                              min_tokens = 3)

    def test_tokenlist(self):
        self.tokenlist_tester("SeedTokenListTest.txt")

    def tokenlist_tester(self, tokenlistfile, correct_seedlist=None, max_tokens = 12, min_tokens = 12):
        if correct_seedlist is None:
            correct_seedlist = self.expected_passwordlist
        # Check to see if the Token List file exists (and if not, skip)
        if not os.path.isfile("./btcrecover/test/test-listfiles/" + tokenlistfile):
            raise unittest.SkipTest("requires ./btcrecover/test/test-listfiles/" + tokenlistfile)

        args = (" --listpass --seedgenerator --max-tokens " + str(max_tokens) + " --min-tokens " +  str(min_tokens)).split()

        btcrpass.parse_arguments(["--tokenlist"] + ["./btcrecover/test/test-listfiles/" + tokenlistfile] + args,
                                 disable_security_warning_param=True)
        tok_it, skipped = btcrpass.password_generator_factory(sys.maxsize)
        generated_passwords = list(tok_it)
        self.assertEqual(generated_passwords, correct_seedlist)

    def test_seed_transforms_swaps_1(self):
        self.seed_transform_tester(correct_seedlist=
                                   [[('1', '2', '3'),
                                     ('2', '1', '3'),
                                     ('3', '2', '1'),
                                     ('1', '3', '2')]],
                              transformArgument = "--seed-transform-wordswaps 1")

    def test_seed_transforms_swaps_2(self):
        self.seed_transform_tester(correct_seedlist=
                                   [[('1', '2', '3'),
                                     ('2', '1', '3'),
                                     ('1', '2', '3'),
                                     ('3', '1', '2'),
                                     ('2', '3', '1'),
                                     ('3', '2', '1'),
                                     ('2', '3', '1'),
                                     ('1', '2', '3'),
                                     ('3', '1', '2'),
                                     ('1', '3', '2'),
                                     ('3', '1', '2'),
                                     ('2', '3', '1'),
                                     ('1', '2', '3')]],
                              transformArgument = "--seed-transform-wordswaps 2")

    def test_seed_transforms_trezor_common_mistakes_1(self):
        self.seed_transform_tester(
            correct_seedlist=[
                [
                    ('able', 'across', 'age'),
                    ('cable', 'across', 'age'),
                    ('table', 'across', 'age'),
                    ('able', 'cross', 'age'),
                    ('able', 'across', 'cage'),
                    ('able', 'across', 'page'),
                    ('able', 'across', 'wage'),
                ]
            ],
            transformArgument="--seed-transform-trezor-common-mistakes 1",
            tokenlist_filename="Seed-Transform-Trezor.txt",
        )

    def test_seed_transforms_trezor_common_mistakes_2(self):
        self.seed_transform_tester(
            correct_seedlist=[
                [
                    ('able', 'across', 'age'),
                    ('cable', 'across', 'age'),
                    ('cable', 'cross', 'age'),
                    ('cable', 'across', 'cage'),
                    ('cable', 'across', 'page'),
                    ('cable', 'across', 'wage'),
                    ('table', 'across', 'age'),
                    ('table', 'cross', 'age'),
                    ('table', 'across', 'cage'),
                    ('table', 'across', 'page'),
                    ('table', 'across', 'wage'),
                    ('able', 'cross', 'age'),
                    ('able', 'cross', 'cage'),
                    ('able', 'cross', 'page'),
                    ('able', 'cross', 'wage'),
                    ('able', 'across', 'cage'),
                    ('able', 'across', 'page'),
                    ('able', 'across', 'wage'),
                ]
            ],
            transformArgument="--seed-transform-trezor-common-mistakes 2",
            tokenlist_filename="Seed-Transform-Trezor.txt",
        )
    def seed_transform_tester(
        self,
        correct_seedlist=None,
        transformArgument=None,
        tokenlist_filename="Seed-Transform-Base.txt",
    ):
        if correct_seedlist is None:
            correct_seedlist = self.expected_passwordlist

        # Check to see if the Token List file exists (and if not, skip)
        tokenlist_path = "./btcrecover/test/test-listfiles/" + tokenlist_filename
        if not os.path.isfile(tokenlist_path):
            raise unittest.SkipTest("requires " + tokenlist_path)

        if transformArgument is None:
            transformArgument = ""

        args = (
            " --listpass --seedgenerator --max-tokens 1 --min-tokens 1 "
            + transformArgument
        ).split()

        btcrpass.parse_arguments(["--tokenlist", tokenlist_path] + args,
                                 disable_security_warning_param=True)

        tok_it, skipped = btcrpass.password_generator_factory(sys.maxsize)
        generated_passwords = list(tok_it)
        self.assertEqual(generated_passwords, correct_seedlist)

class TestPhaseTransforms(unittest.TestCase):
    class DummyWallet:
        def __init__(self, speed):
            self._speed = speed

        def passwords_per_seconds(self, _):
            return self._speed

    def test_wordswap_transform_preserves_default_typos(self):
        wallet = self.DummyWallet(100)
        phases = btcrseed.build_search_phases(
            wallet, {}, {"seed_transform_wordswaps": 2}
        )

        self.assertEqual(len(phases), 4)
        self.assertTrue(all("typos" in phase for phase in phases))
        self.assertTrue(
            all(phase["seed_transform_wordswaps"] == 2 for phase in phases)
        )

    def test_trezor_transform_preserves_default_typos(self):
        wallet = self.DummyWallet(1)
        phases = btcrseed.build_search_phases(
            wallet, {}, {"seed_transform_trezor_common_mistakes": 3}
        )

        self.assertEqual(len(phases), 5)
        self.assertEqual(phases[0]["typos"], 1)
        self.assertEqual(phases[1]["typos"], 2)
        self.assertTrue(all("typos" in phase for phase in phases))
        self.assertTrue(
            all(
                phase["seed_transform_trezor_common_mistakes"] == 3
                for phase in phases
            )
        )

    def test_custom_phase_keeps_typos_with_transform(self):
        wallet = self.DummyWallet(50)
        phase = {"typos": 3}
        phases = btcrseed.build_search_phases(
            wallet, phase, {"seed_transform_wordswaps": 1}
        )

        self.assertEqual(len(phases), 1)
        self.assertIs(phases[0], phase)
        self.assertEqual(phase["typos"], 3)
        self.assertEqual(phase["seed_transform_wordswaps"], 1)

# All seed tests except TestAddressSet.test_false_positives are quick
class QuickTests(unittest.TestSuite):
    def __init__(self):
        super(QuickTests, self).__init__()
        for suite in unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__]):
            if isinstance(suite._tests[0], TestAddressSet):
                for test_num in range(len(suite._tests)):
                    if suite._tests[test_num]._testMethodName == "test_false_positives":
                        del suite._tests[test_num]
                        break
            self.addTests(suite)
@unittest.skipUnless(can_load_ShamirMnemonic(), "requires Shamir-Mnemonic module")
class TestSLIP39Seed(unittest.TestCase):
    """Tests for SLIP39 share recovery"""
    def test_share_checksum(self):
        share = "hearing echo academic acid deny bracelet playoff exact fancy various evidence standard adjust muscle parcel sled crucial amazing mansion losing"
        wallet = btcrseed.WalletSLIP39Seed.create_from_params()
        wallet.config_mnemonic(share)
        self.assertEqual(wallet.return_verified_password_or_false((btcrseed.mnemonic_ids_guess,)),
                         (btcrseed.mnemonic_ids_guess, 1))

    def test_insert_missing_word(self):
        share = "hearing echo academic acid deny bracelet playoff exact fancy various evidence standard adjust muscle parcel sled crucial amazing mansion"
        wallet = btcrseed.WalletSLIP39Seed.create_from_params()
        wallet.config_mnemonic(share)
        # append the missing word to create the correct mnemonic ids
        missing_id = wallet._word_to_id["losing"]
        candidate = btcrseed.mnemonic_ids_guess + (missing_id,)
        self.assertTrue(wallet.verify_mnemonic_syntax(candidate))
        self.assertEqual(wallet.return_verified_password_or_false((candidate,)),
                         (candidate, 1))

    def test_assume_33_word_share(self):
        share = (
            "hearing echo academic acid deny bracelet playoff exact fancy various evidence standard "
            "adjust muscle parcel sled crucial amazing mansion losing admit adorn adult advance advocate "
            "afraid again agency agree aide"
        )
        wallet = btcrseed.WalletSLIP39Seed.create_from_params()
        wallet.config_mnemonic(share)
        self.assertEqual(btcrseed.num_inserts, 33 - len(share.split()))



if __name__ == '__main__':
    import argparse

    # Add one new argument to those already provided by unittest.main()
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--no-buffer", action="store_true")
    args, unittest_args = parser.parse_known_args()
    sys.argv[1:] = unittest_args

    unittest.main(buffer=not args.no_buffer)
