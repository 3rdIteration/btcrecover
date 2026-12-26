"""Find the passwords of wallets that are made on the fly, for every wallet type.

Hash functions work on blocks of a fixed size, so mistakes in how a password is
padded, copied, encoded or cut short only show up at particular lengths or with
particular characters. They are also silent: the search tries the right password
and reports that it is wrong. So the tests take the wallets of wallet_generators.py
and check that BTCRecover tells the right password from similar ones:

* with every password length, or those around block boundaries for slow wallets
* with different styles of passwords, such as accented letters and emoji
* from the command line to the result, just like a user would do it

each time both with the CPU and with every OpenCL platform there is, and for a few
passwords also with the Python code that replaces pycryptodome if it isn't installed.
"""

import contextlib
import importlib
import io
import itertools
import os
import sys
import tempfile
import unicodedata
import unittest
from unittest import mock

from btcrecover import aes_backends, btcrpass, btcrseed, opencl_helpers
from btcrecover.btcrpass import _engine
from btcrecover.test import wallet_generators
from btcrecover.test.test_opencl_hashes import opencl_platforms
from btcrecover.test.wallet_generators import GENERATORS, NO_LIMIT

# Characters that take 1, 1, 1, 1, 2, 3 and 4 bytes, those of the last three styles
# being in the normalized form that keyboards normally give (NFC)
STYLES = {
    "printable": "".join(map(chr, range(33, 127))),
    "digits": "3141592653589793238462643383279502884197",
    "words": "Correct Horse battery Staple ",
    "symbols": "\"'\\%^$#&{}[]<>|;:,.?/~`@!*()-_=+",
    "accented": "éÀñüÇøßåÖêž",
    "asian": "密码パスワード비밀번호",
    "emoji": "😀🔑🚀🌍🎉",
}
STYLE_LENGTHS = (14, 60)
SLOW_STYLES = (("accented", 14), ("asian", 14), ("emoji", 14))
COMMAND_LINE_PASSWORDS = (("accented", 21), ("words", 40), ("symbols", 64))


def password_of_length(length, style="printable"):
    """Return a password that takes this many bytes, different for each length."""
    characters = STYLES[style]
    password = ""
    size = 0
    while True:
        position = (len(password) * 7 + len(password) // 90 + length) % len(characters)
        if style == "words":
            position = len(password) % len(characters)
        size += len(characters[position].encode())
        if size > length:
            break
        password += characters[position]
    return password + "x" * (length - len(password.encode()))  # to get the right size


def similar_passwords(password):
    """Return wrong passwords that a length mistake could confuse with this one."""
    if not password:
        return ["!"]
    # Electrum's seeds ignore spaces at the end, accents and capitals
    text = password.rstrip(" ")
    spaces = password[len(text):]
    last = "q" if text[-1] not in "qQ" else "w"
    return [text[:-1] + last + spaces, text[:-1] + spaces, password + "z"]


def normalized(password):
    return password and unicodedata.normalize("NFC", password)


def has_module(name):
    try:
        importlib.import_module(name)
        return True
    except ImportError:
        return False


@contextlib.contextmanager
def quiet():
    """Hide the output, unless there is an error."""
    output = io.StringIO()
    try:
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            yield
    except SystemExit as e:
        raise AssertionError("exited: {}\n{}".format(e, output.getvalue())) from e


def cheap_scrypt(password, salt, N, r, p, olen=64):
    return wallet_generators.hashlib.scrypt(password, salt=salt, n=16, r=r, p=p, dklen=olen)


def platforms_for(generator):
    """Return (index, name) of the OpenCL platforms that can check this wallet type."""
    platforms = opencl_platforms()
    if generator.wallet_class is btcrpass.WalletBIP38:
        # Its scrypt kernel can hang integrated AMD GPUs until the next reboot
        platforms = [
            (index, name) for index, name in platforms
            if not opencl_helpers._has_amd_unified_memory_gpu(index)
        ]
    return platforms


class GeneratedWalletTest(unittest.TestCase):

    def setUp(self):
        btcrpass.load_aes256_library()
        btcrpass.load_pbkdf2_library()
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = folder.name

    def prepare(self, generator):
        missing = [name for name in generator.needs if not has_module(name)]
        if missing:
            self.skipTest("requires " + ", ".join(missing))
        if "scrypt_n" in generator.options:  # WarpWallet, see its generator
            patch = mock.patch("lib.pylibscrypt.scrypt", cheap_scrypt)
            patch.start()
            self.addCleanup(patch.stop)

    def load(self, generator, password):
        with quiet():
            wallet = generator.wallet(password).load(self.folder, generator.wallet_class)
        if isinstance(wallet, btcrpass.WalletBitcoinj):
            # Some other wallets use the same encryption and class
            self.assertIn(generator.wallet_class, (
                btcrpass.WalletBitcoinj, btcrpass.WalletBither, btcrpass.WalletCoinomi,
                btcrpass.WalletAndroidSpendingPIN, btcrpass.WalletMultiBitHD,
            ))
        else:
            self.assertIsInstance(wallet, generator.wallet_class)
        wallet._savepossiblematches = False
        wallet.opencl = False
        return wallet

    @staticmethod
    def search(wallet, password, wrong_passwords):
        """Return None if this finds the password, otherwise what is wrong."""
        passwords = [*wrong_passwords, password]
        try:
            with quiet():
                found, count = wallet.return_verified_password_or_false(passwords)
        except Exception as e:
            return "{}: {}".format(type(e).__name__, e)
        if normalized(found) != normalized(password):
            return "found {!r} instead of {!r}".format(found, password)
        if count != len(passwords):
            return "found it, but as number {} of {}".format(count, len(passwords))
        return None

    def check_passwords(self, generator, passwords):
        """passwords: pairs of a description and a password"""
        self.assert_all_found({
            key: self.search(
                self.load(generator, password), password,
                similar_passwords(password)[:generator.wrong_count],
            )
            for key, password in passwords
        })

    def assert_all_found(self, results):
        self.assertTrue(results)
        wrong = {key: result for key, result in results.items() if result}
        self.assertEqual(wrong, {}, "wrong results for these passwords")


@contextlib.contextmanager
def without_pycryptodome():
    """Use the slower Python code that BTCRecover comes with instead."""
    # Not with mock.patch.dict, as that also forgets other modules imported meanwhile
    modules = {
        name: module for name, module in sys.modules.items()
        if name.split(".")[0] == "Crypto"
    }
    try:
        sys.modules.update(dict.fromkeys(["Crypto", *modules]))
        with mock.patch.object(aes_backends, "_HAS_CRYPTO", False):
            btcrpass.load_aes256_library()
            yield
    finally:
        del sys.modules["Crypto"]
        sys.modules.update(modules)
        btcrpass.load_aes256_library()


def style_passwords(generator):
    styles = itertools.product(STYLES, STYLE_LENGTHS)
    for style, length in SLOW_STYLES if generator.wrong_count < 3 else styles:
        password = password_of_length(length, style)
        if password.isascii() or not generator.ascii_only:
            yield (style, length), password


class TestCPU(GeneratedWalletTest):

    def check_lengths(self, generator):
        self.prepare(generator)
        self.check_passwords(
            generator, ((length, password_of_length(length)) for length in generator.lengths)
        )

    def check_styles(self, generator):
        self.prepare(generator)
        self.check_passwords(generator, style_passwords(generator))


class TestWithoutPyCryptoDome(GeneratedWalletTest):

    # These don't work without it
    USED_BY = {"eth_keyfile", "py_crypto_hd_wallet", "sjcl", "staking_deposit"}

    def check_few(self, generator):
        self.prepare(generator)
        passwords = {length: password_of_length(length) for length in (1, 33, 64)}
        for password in passwords.values():
            generator.wallet(password)  # these can use it
        with without_pycryptodome():
            self.check_passwords(generator, passwords.items())


@unittest.skipUnless(opencl_platforms(), "requires OpenCL and a compatible device")
class TestOpenCL(GeneratedWalletTest):

    def check(self, generator):
        self.prepare(generator)
        platforms = platforms_for(generator)
        if not platforms:
            self.skipTest("requires another type of OpenCL device")
        for platform, name in platforms:
            with self.subTest(platform=name):
                wallet = self.load(generator, "password")
                wallet.opencl = True
                wallet.opencl_platform = platform
                wallet.chunksize = 512
                with quiet():
                    opencl_helpers.init_opencl_contexts(wallet)
                self.assertNotIsInstance(wallet.opencl_algo, int, "OpenCL is not used")
                self.check_lengths(wallet, generator)
                if generator.first_version:
                    self.check_styles(wallet, generator)

    def search_with(self, wallet, generator, password):
        # Turn it into another wallet, but keep the kernels, which are slow to build
        other_wallet = self.load(generator, password)
        other_wallet.opencl = True
        vars(wallet).update(vars(other_wallet))
        size = len(password.encode())
        with mock.patch.object(
            generator.wallet_class, "_return_verified_password_or_false_cpu",
            side_effect=RuntimeError("used the CPU instead of OpenCL"),
        ):
            return self.search(wallet, password, [
                wrong for wrong in similar_passwords(password)[:generator.wrong_count]
                if len(wrong.encode()) <= max(size, generator.opencl)
            ])

    def check_lengths(self, wallet, generator):
        self.assert_all_found({
            length: self.search_with(wallet, generator, password_of_length(length))
            for length in generator.lengths if length <= generator.opencl
        })
        # BTCRecover may refuse longer passwords, but mustn't say that they are wrong
        if generator.opencl < NO_LIMIT:
            for length in range(generator.opencl + 1, generator.opencl + 4):
                result = self.search_with(wallet, generator, password_of_length(length))
                if result and not result.startswith("RuntimeError: used the CPU"):
                    self.assertTrue(result.startswith("AssertionError"), result)

    def check_styles(self, wallet, generator):
        self.assert_all_found({
            key: self.search_with(wallet, generator, password)
            for key, password in style_passwords(generator)
        })


class TestCommandLine(GeneratedWalletTest):
    """Run the whole program, apart from starting a new process."""

    def check(self, generator, passwords, *options):
        self.prepare(generator)
        for style, length in passwords:
            password = password_of_length(length, style)
            if generator.ascii_only and not password.isascii():
                continue
            with self.subTest(style=style, options=options):
                password_list = os.path.join(self.folder, "passwords.txt")
                with open(password_list, "w", encoding="utf-8", newline="\n") as list_file:
                    for candidate in [*similar_passwords(password), password]:
                        list_file.write(candidate + "\n")
                wallet = generator.wallet(password)
                with quiet(), mock.patch(
                    "getpass.getpass", return_value=getattr(wallet, "file_password", None)
                ):
                    btcrpass.parse_arguments([
                        *wallet.arguments(self.folder),
                        "--passwordlist", password_list, "--utf8", "--threads", "1",
                        "--skip-pre-start", "--no-eta", "--no-dupchecks", "--no-progress",
                        "--disable-save-possible-passwords", "--disablesecuritywarnings",
                        *options,
                    ])
                    found, message = btcrpass.main()
                    _engine.passwordlist_file.close()
                self.assertEqual(normalized(found), normalized(password), message)

    def check_cpu(self, generator):
        fast = generator.wrong_count == 3 and generator.first_version
        self.check(generator, COMMAND_LINE_PASSWORDS[:3 if fast else 1])

    def check_opencl(self, generator):
        platforms = platforms_for(generator)
        if not platforms:
            self.skipTest("requires OpenCL and a compatible device")
        for platform, _ in platforms:
            self.check(
                generator, COMMAND_LINE_PASSWORDS[:1],
                "--enable-opencl", "--opencl-platform", str(platform),
                "--opencl-workgroup-size", "512",
            )


def add_tests():
    """Add test methods for each generator, to get a result for each."""

    def add(test_class, check, generator, name):
        def test(self):
            getattr(self, check)(generator)

        assert name.isidentifier() and not hasattr(test_class, name), name
        setattr(test_class, name, test)

    for name, generator in GENERATORS.items():
        add(TestCPU, "check_lengths", generator, "test_{}_lengths".format(name))
        if generator.first_version:
            add(TestCPU, "check_styles", generator, "test_{}_styles".format(name))
        if not TestWithoutPyCryptoDome.USED_BY.intersection(generator.needs):
            add(TestWithoutPyCryptoDome, "check_few", generator, "test_{}".format(name))
        add(TestCommandLine, "check_cpu", generator, "test_{}_cpu".format(name))
        if generator.opencl:
            add(TestOpenCL, "check", generator, "test_{}".format(name))
            add(TestCommandLine, "check_opencl", generator, "test_{}_opencl".format(name))


add_tests()


class TestSeedRecovery(unittest.TestCase):
    """Find a mnemonic instead of its passphrase, with all lengths of both.

    Here the mnemonics are the passwords (for some types of Cardano wallets, the salts).
    In Japanese, they have up to four times as many bytes as in English.
    """

    PASSPHRASE_LENGTHS = (0, 64, 128, 7, 65, 129, 63, 127, 200)

    def check(self, wallet_class, mnemonics, make_address, languages=("en",),
              normalize_word=str, opencl=True):
        """Search for each of the mnemonics, using a few of the passphrase lengths.

        mnemonics: functions that take a number and a language, and return a mnemonic
        make_address: takes a mnemonic and a passphrase
        """
        def make_guess(mnemonic):
            return tuple(map(normalize_word, mnemonic.split()))

        passphrase_lengths = itertools.cycle(self.PASSPHRASE_LENGTHS)
        for language, make_mnemonic in itertools.product(languages, mnemonics):
            mnemonic = make_mnemonic(0, language)
            for length in itertools.islice(passphrase_lengths, 2):
                passphrase = password_of_length(length)
                with quiet():
                    wallet = wallet_class.create_from_params(
                        addresses=[make_address(mnemonic, passphrase)], address_limit=1
                    )
                    wallet.config_mnemonic(
                        mnemonic, language, [passphrase], len(mnemonic.split())
                    )
                right = make_guess(mnemonic)
                self.assertEqual(btcrseed.mnemonic_ids_guess, right)
                guesses = [
                    make_guess(make_mnemonic(1, language)),
                    right[::-1],  # most likely with a wrong checksum
                    right,
                    make_guess(make_mnemonic(2, language)),
                ]
                with self.subTest(words=len(right), language=language, passphrase=length):
                    self.check_wallet(wallet, guesses, (right, 3), opencl)

    def check_wallet(self, wallet, guesses, expected, opencl):
        with self.subTest(platform="CPU"), quiet():
            result = wallet.return_verified_password_or_false(guesses)
            self.assertEqual(result, expected)
        for platform, name in opencl_platforms() if opencl else ():
            with self.subTest(platform=name), quiet():
                wallet.opencl_platform = platform
                wallet.chunksize = 64
                opencl_helpers.init_opencl_contexts(wallet)
                result = wallet._return_verified_password_or_false_opencl(guesses)
                self.assertEqual(result, expected)

    BIP39_MNEMONICS = [
        lambda number, language, size=size: wallet_generators.bip39_mnemonic(
            bytes(range(9 + number, 9 + number + size)), language
        ) for size in (16, 20, 24, 28, 32)
    ]

    def test_bip39(self):
        def make_address(mnemonic, passphrase):
            seed = wallet_generators.bip39_seed(mnemonic, passphrase)
            return wallet_generators.bip32_address(seed, -45, -1, -1, 0, 0)

        self.check(
            btcrseed.WalletBIP39, self.BIP39_MNEMONICS, make_address, ("en", "ja")
        )

    def test_electrum(self):
        def make_address(mnemonic, passphrase):
            seed = wallet_generators.bip39_seed(
                wallet_generators.electrum_normalize(mnemonic),
                wallet_generators.electrum_normalize(passphrase), "electrum",
            )
            return wallet_generators.bip32_address(seed, 0, 0)

        self.check(
            btcrseed.WalletElectrum2, [wallet_generators.electrum_mnemonic], make_address,
            ("en", "es", "ja", "zh-hans"), wallet_generators.electrum_normalize,
        )

    def check_cardano(self, make_key):
        self.check(
            btcrseed.WalletCardano, self.BIP39_MNEMONICS,
            lambda mnemonic, passphrase: wallet_generators.cardano_address(
                make_key(mnemonic, passphrase)
            ),
        )

    def test_cardano_icarus(self):
        self.check_cardano(lambda mnemonic, passphrase: wallet_generators.cardano_icarus_key(
            wallet_generators.cardano_entropy(mnemonic, False), passphrase.encode()
        ))

    def test_cardano_trezor(self):
        self.check_cardano(lambda mnemonic, passphrase: wallet_generators.cardano_icarus_key(
            wallet_generators.cardano_entropy(mnemonic, len(mnemonic.split()) == 24),
            passphrase.encode(),
        ))

    def test_cardano_ledger(self):
        self.check_cardano(wallet_generators.cardano_ledger_key)

    @unittest.skipUnless(
        has_module("staking_deposit") and has_module("py_ecc"),
        "requires staking_deposit, py_ecc",
    )
    def test_ethereum_validator(self):
        self.check(
            btcrseed.WalletEthereumValidator, self.BIP39_MNEMONICS,
            wallet_generators.ethereum_validator_key, ("en", "ja"), opencl=False,
        )


class TestRawPrivateKeys(unittest.TestCase):
    """Here the "password" is a private key, so only a few lengths are valid."""

    def test_formats(self):
        key = wallet_generators.PRIVATE_KEY
        wrong = [password_of_length(length) for length in range(131)]
        for compressed in (True, False):
            address = wallet_generators.bitcoin_address(key, compressed)
            wif = wallet_generators.base58check(b"\x80" + key + b"\1" * compressed)
            for password in (key.hex(), wif):
                with self.subTest(password=password, address=address):
                    wallet = btcrpass.WalletRawPrivateKey(addresses=[address])
                    self.assertIsNone(GeneratedWalletTest.search(wallet, password, wrong))


class TestGenerators(unittest.TestCase):
    """Check that there are generators for everything, and that those are right."""

    def test_every_wallet_class_has_a_generator(self):
        wallet_classes = {
            value for name, value in vars(btcrpass.wallets).items()
            if name.startswith("Wallet") and isinstance(value, type)
        }
        self.assertGreater(len(wallet_classes), 30)
        wallet_classes -= {
            btcrpass.WalletElectrum,  # only a base class
            btcrpass.WalletNull,  # doesn't have a password
            btcrpass.WalletRawPrivateKey,  # see TestRawPrivateKeys
        }
        generated = {generator.wallet_class for generator in GENERATORS.values()}
        self.assertEqual(
            wallet_classes - generated, set(),
            "add generators for these to btcrecover/test/wallet_generators.py",
        )
        with_opencl = {
            generator.wallet_class for generator in GENERATORS.values() if generator.opencl
        }
        self.assertEqual({
            wallet_class for wallet_class in wallet_classes
            if "_return_verified_password_or_false_opencl" in vars(wallet_class)
        } - with_opencl, set(), "add the limit of OpenCL to the generators of these")

    def test_every_generator_names_its_source(self):
        for name, generator in GENERATORS.items():
            self.assertGreater(len(generator.source), 5, name)

    def test_every_length_option(self):
        every_length = wallet_generators.EVERY_LENGTH
        for lengths, expected in (
            (wallet_generators.BOUNDARIES, every_length),
            (wallet_generators.BIP38_LENGTHS, every_length[1:]),
        ):
            self.assertIs(wallet_generators.lengths_to_test(lengths, False), lengths)
            tested = wallet_generators.lengths_to_test(lengths, True)
            self.assertEqual(tested, expected)
            self.assertLessEqual(set(lengths), set(tested))

    def test_password_lengths(self):
        for style in STYLES:
            for length in range(258):
                password = password_of_length(length, style)
                self.assertEqual(len(password.encode()), length)
                self.assertNotIn(password, similar_passwords(password))

    def test_bip38_vectors(self):
        """From https://github.com/bitcoin/bips/blob/master/bip-0038.mediawiki"""
        key = "CBF4B9F70470856BB4F40F80B87EDB90865997FFEE6DF315AB166D713AF433A5"
        for compressed, expected in (
            (False, "6PRVWUbkzzsbcVac2qwfssoUJAN1Xhrg6bNk8J7Nzm5H7kxEbn2Nh2ZoGg"),
            (True, "6PYNKZ1EAgYgmQfmNVamxyXVWHzK5s6DGhwP4J5o44cvXdoY7sRzhtpUeo"),
        ):
            self.assertEqual(wallet_generators.bip38_encrypt(
                "TestingOneTwoThree", bytes.fromhex(key), compressed
            ), expected)

    def test_bip39_vector(self):
        """From https://github.com/trezor/python-mnemonic/blob/master/vectors.json"""
        seed = wallet_generators.bip39_seed("abandon " * 11 + "about", "TREZOR")
        self.assertEqual(
            seed.hex(),
            "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e5349553"
            "1f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04",
        )

    def test_bip44_address(self):
        """The first address of the usual test mnemonic, as in many wallets' own tests"""
        seed = wallet_generators.bip39_seed("abandon " * 11 + "about", "")
        self.assertEqual(
            wallet_generators.bip32_address(seed, -45, -1, -1, 0, 0),
            "1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA",
        )

    @unittest.skipUnless(has_module("staking_deposit"), "requires staking_deposit")
    def test_ethereum_validator_vector(self):
        """From https://eips.ethereum.org/EIPS/eip-2333#test-case-0"""
        from staking_deposit.key_handling.key_derivation.path import (
            mnemonic_and_path_to_key,
        )

        self.assertEqual(
            mnemonic_and_path_to_key(
                mnemonic="abandon " * 11 + "about", path="m/0", password="TREZOR"
            ),
            20397789859736650942317412262472558107875392172444076792671091975210932703118,
        )

    def test_warpwallet_vector(self):
        """From https://github.com/keybase/warpwallet/blob/master/test/spec.json"""
        with mock.patch.object(
            btcrpass, "WalletBrainwallet", side_effect=AssertionError("not used here")
        ):
            wallet = wallet_generators.warpwallet("ER8FT+HFjk0", salt="7DpniYifN6c")
        self.assertEqual(
            wallet.arguments(None)[-1], "1J32CmwScqhwnNQ77cKv9q41JGwoZe2JYQ"
        )

    def test_cardano_vectors(self):
        """From https://github.com/cardano-foundation/CIPs/tree/master/CIP-0003"""
        mnemonic = (
            "eight country switch draw meat scout mystery blade tip drift useless good "
            "keep usage title"
        )
        entropy = wallet_generators.cardano_entropy(mnemonic, with_checksum=False)
        for password, expected in (
            (b"", "c065afd2832cd8b087c4d9ab7011f481ee1e0721e78ea5dd609f3ab3f156d245"
                  "d176bd8fd4ec60b4731c3918a2a72a0226c0cd119ec35b47e4d55884667f552a"
                  "23f7fdcd4a10c6cd2c7393ac61d877873e248f417634aa3d812af327ffe9d620"),
            (b"foo", "70531039904019351e1afb361cd1b312a4d0565d4ff9f8062d38acf4b15cce41"
                     "d7b5738d9c893feea55512a3004acb0d222c35d3e3d5cde943a15a9824cbac59"
                     "443cf67e589614076ba01e354b1a432e0e6db3b59e37fc56b5fb0222970a010e"),
        ):
            key = wallet_generators.cardano_icarus_key(entropy, password)
            self.assertEqual(key.hex(), expected)

        for mnemonic, expected in (
            ("recall grace sport punch exhibit mad harbor stand obey short width stem "
             "awkward used stairs wool ugly trap season stove worth toward congress jaguar",
             "a08cf85b564ecf3b947d8d4321fb96d70ee7bb760877e371899b14e2ccf88658"
             "104b884682b57efd97decbb318a45c05a527b9cc5c2f64f7352935a049ceea60"
             "680d52308194ccef2a18e6812b452a5815fbd7f5babc083856919aaf668fe7e4"),
            ("correct cherry mammal bubble want mandate polar hazard crater better craft "
             "exotic choice fun tourist census gap lottery neglect address glow carry old "
             "business",  # this one needs several attempts to get a valid key
             "587c6774357ecbf840d4db6404ff7af016dace0400769751ad2abfc77b9a3844"
             "cc71702520ef1a4d1b68b91187787a9b8faab0a9bb6b160de541b6ee62469901"
             "fc0beda0975fe4763beabd83b7051a5fd5cbce5b88e82c4bbaca265014e524bd"),
        ):
            self.assertEqual(
                wallet_generators.cardano_ledger_key(mnemonic, "").hex(), expected
            )


if __name__ == "__main__":
    unittest.main()
