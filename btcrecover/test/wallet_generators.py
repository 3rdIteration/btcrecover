"""Make wallets with a chosen password, for every wallet type that BTCRecover supports.

Tests use these to check passwords of any length and style without needing a
sample wallet for each. Every wallet class must have a generator here;
test_generated_wallets.py fails if one is missing.

To add one, write a function that takes a password and returns a WalletFile, an
Extract, Options or a Mnemonic, and register it with @generates. The generator is
only worth something if it doesn't repeat BTCRecover's own mistakes, so:

* use the vendor's or spec author's own library if there is one for Python,
  otherwise port the vendor's code or follow the spec, and name it as the source
  (failing that, name the sample wallet that the vendor's program made);
* don't call any of BTCRecover's own code to encrypt or derive something;
* keep the number of iterations low where the format allows it.

Everything is derived from fixed salts, so the same password always gives the same
wallet (except where a vendor's library picks its own random salt).
"""

import base64
import contextlib
import copy
import functools
import hashlib
import hmac
import json
import os
import re
import sqlite3
import struct
import unicodedata
import unittest
import zlib

import btcrecover
from btcrecover import btcrpass

try:
    from Crypto.Cipher import AES, ChaCha20_Poly1305
    from Crypto.Hash import RIPEMD160
    from Crypto.PublicKey import ECC
except ImportError:
    class Missing:
        """Skip the tests of just those generators that use this."""

        def __getattr__(self, name):
            raise unittest.SkipTest("requires pycryptodome")

    AES = ChaCha20_Poly1305 = ECC = Missing()
    RIPEMD160 = None

IV = bytes(range(16))
SALT = bytes(range(100, 132))
PRIVATE_KEY = bytes(range(1, 33))
SHARED_KEY = "00010203-0405-4607-8809-0a0b0c0d0e0f"  # a UUID
MNEMONIC = "certain come keen collect slab gauge photo inside mechanic deny leader drop"
LONG_MNEMONIC = (  # longer than one SHA-512 block
    "hamster diagram private dutch cause delay private meat slide toddler razor book "
    "happy fancy gospel tennis maple dilemma loan word shrug inflict delay length"
)
ELECTRUM_MNEMONIC = "quote voice evidence aspect warfare hire system black rate wing ask rug"

# The longest passwords, in bytes, that the OpenCL kernels accept
PLAIN_HASH_LIMIT = 119
SALT_LIMIT = 256 - 8  # for passphrases that go into the salt, after a prefix
NO_LIMIT = 10000  # long passwords are hashed on the CPU first

# Hash functions work on blocks of 64 or 128 bytes. The last block also holds the
# length, and often a salt, so the interesting lengths are a bit below each multiple.
EVERY_LENGTH = tuple(range(258))
BOUNDARIES = (
    0, 1, 2, 15, 16, 17, 27, 28, 31, 32, 33, 47, 48, 51, 52, 54, 55, 56, 57, 62,
    63, 64, 65, 66, 103, 104, 107, 108, 111, 112, 113, 118, 119, 120, 121, 126,
    127, 128, 129, 130, 183, 184, 191, 192, 193, 238, 239, 240, 241, 247, 248,
    249, 254, 255, 256, 257,
)
FEW_BOUNDARIES = (0, 1, 27, 28, 31, 32, 33, 55, 56, 63, 64, 65, 119, 127, 128)

# Slow wallet types normally only use some of the lengths, but this tests them all, as
# does "run-all-tests.py --every-length"
TEST_EVERY_LENGTH = os.environ.get("BTCRECOVER_TEST_EVERY_LENGTH") == "1"


def lengths_to_test(lengths, every_length=TEST_EVERY_LENGTH):
    """Return these password lengths, or all of them if that was asked for."""
    if not every_length:
        return lengths
    # Some types of wallets can't have an empty password
    return EVERY_LENGTH if 0 in lengths else EVERY_LENGTH[1:]


class Generator:
    """How to make one type of wallet, and what to expect of it."""

    def __init__(self, make, wallet_class, source, lengths, opencl, needs, options,
                 ascii_only, wrong_count):
        self.make = make
        self.wallet_class = wallet_class
        self.source = source
        self.lengths = lengths_to_test(lengths)
        self.opencl = opencl
        self.needs = needs
        self.options = options
        self.ascii_only = ascii_only
        self.wrong_count = wrong_count
        # This becomes part of the name of a test, which must be valid in Python
        self.name = re.sub(r"\W", "_", "_".join(
            [make.__name__] + [
                name if value is True else "{}_{}".format(name, value)
                for name, value in options.items()
            ]
        ))
        self.first_version = True

    @functools.lru_cache(maxsize=None)
    def wallet(self, password):
        return self.make(password, **self.options)


GENERATORS = {}


def generates(wallet_class, source, lengths=EVERY_LENGTH, opencl=0, needs=(),
              ascii_only=False, wrong_count=3, **options):
    """Register a function that makes a wallet of this class.

    source: the spec or vendor code that the function follows
    lengths: the password lengths to test, fewer if checking a password is slow
        (see TEST_EVERY_LENGTH)
    opencl: the longest password, in bytes, that the OpenCL code accepts, if any
    needs: Python modules that are required, either here or by BTCRecover
    ascii_only: whether the vendor only allows ASCII passwords
    wrong_count: how many wrong passwords to try, fewer if that is slow
    options: passed on to the function; use one decorator per version of a format
    """

    def register(make):
        generator = Generator(make, wallet_class, source, lengths, opencl, needs,
                              options, ascii_only, wrong_count)
        assert generator.name not in GENERATORS, generator.name
        # Python applies the decorator that is closest to the function first
        for other in GENERATORS.values():
            if other.make is make:
                other.first_version = False
        GENERATORS[generator.name] = generator
        return make

    return register


class WalletFile:
    """A wallet file, for --wallet.

    load: how to load it, if that takes more than the name of the file
    file_password: what to type in when BTCRecover asks for the file's own password
    """

    def __init__(self, content, name="wallet", options=(), load=None, file_password=None):
        self.content = content if isinstance(content, bytes) else content.encode()
        self.name = name
        self.options = options
        self.file_password = file_password
        self._load = load

    def write(self, folder):
        path = os.path.join(folder, self.name)
        with open(path, "wb") as wallet_file:
            wallet_file.write(self.content)
        return path

    def load(self, folder, wallet_class):
        return (self._load or wallet_class.load_from_filename)(self.write(folder))

    def arguments(self, folder):
        return ["--wallet", self.write(folder), *self.options]


class Extract:
    """The output of one of the extract scripts, for --data-extract-string."""

    def __init__(self, wallet_class, data):
        self.wallet_class = wallet_class
        self.data = data

    def load(self, folder, wallet_class):
        return wallet_class.load_from_data_extract(self.data)

    def arguments(self, folder):
        data = self.wallet_class.data_extract_id().encode() + b":" + self.data
        data += struct.pack("< I", zlib.crc32(data))
        return ["--data-extract-string", base64.b64encode(data).decode()]


class Options:
    """An encrypted key, or an address to search for, given on the command line."""

    def __init__(self, load, arguments):
        self._load = load
        self._arguments = arguments

    def load(self, folder, wallet_class):
        return self._load()

    def arguments(self, folder):
        return self._arguments


@functools.lru_cache(maxsize=None)
def _mnemonic_wallet(wallet_class, address, **options):
    return wallet_class(addresses=[address], **options)


class Mnemonic:
    """A mnemonic with an unknown passphrase and one of its addresses, for --bip39."""

    def __init__(self, address, first_address, arguments=(), **options):
        self.address = address
        self.first_address = first_address
        self.options = options
        self._arguments = arguments

    def load(self, folder, wallet_class):
        # Loading the word lists is slow, so do that once and change the address
        wallet = copy.copy(
            _mnemonic_wallet(wallet_class, self.first_address, **self.options)
        )
        seed_wallet = wallet.btcrseed_wallet = copy.copy(wallet.btcrseed_wallet)
        seed_wallet._known_hash160s = seed_wallet._addresses_to_hash160s([self.address])
        return wallet

    def arguments(self, folder):
        arguments = ["--bip39", "--addrs", self.address, *self._arguments]
        for name, value in self.options.items():
            option = {"address_limit": "addr-limit"}.get(name, name.replace("_", "-"))
            arguments += ["--" + option, str(value)]
        return arguments


# ------------------------------------------------------------- building blocks


def sha256(data):
    return hashlib.sha256(data).digest()


def double_sha256(data):
    return sha256(sha256(data))


def hash160(data):
    if RIPEMD160:
        return RIPEMD160.new(sha256(data)).digest()
    try:
        return hashlib.new("ripemd160", sha256(data)).digest()
    except ValueError:
        raise unittest.SkipTest("requires pycryptodome") from None


def hmac_sha512(key, data):
    return hmac.new(key, data, hashlib.sha512).digest()


def pkcs7(data):
    padding = 16 - len(data) % 16
    return data + bytes([padding]) * padding


def aes_cbc(key, iv, data):
    return AES.new(key, AES.MODE_CBC, iv).encrypt(data)


def aes_gcm(key, nonce, data, header=b""):
    """Return the encrypted data and the authentication tag."""
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    cipher.update(header)
    return cipher.encrypt_and_digest(data)


def b64(data):
    return base64.b64encode(data).decode()


def java_characters(password):
    """Java's and JavaScript's characters are 16 bits long, each half of an emoji is one."""
    return password.encode("utf_16_be")


def openssl_bytes_to_key(hash_name, password, salt, rounds, size):
    """OpenSSL's EVP_BytesToKey(), which many wallets use or imitate."""
    result = block = b""
    while len(result) < size:
        block += password + salt
        for _ in range(rounds):
            block = hashlib.new(hash_name, block).digest()
        result += block
    return result[:size]


BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def base58(data):
    number = int.from_bytes(data, "big")
    text = ""
    while number:
        number, digit = divmod(number, 58)
        text = BASE58_ALPHABET[digit] + text
    return "1" * (len(data) - len(data.lstrip(b"\0"))) + text


def base58check(data):
    return base58(data + double_sha256(data)[:4])


def bech32(prefix, data):
    """BIP-173, without its limit of 90 characters, as Cardano uses it."""
    bits = "".join(format(byte, "08b") for byte in data)
    bits += "0" * (-len(bits) % 5)
    values = [int(bits[i:i + 5], 2) for i in range(0, len(bits), 5)]
    checksum = 1
    expanded = [ord(c) >> 5 for c in prefix] + [0] + [ord(c) & 31 for c in prefix]
    for value in expanded + values + [0] * 6:
        top = checksum >> 25
        checksum = (checksum & 0x1FFFFFF) << 5 ^ value
        for i, constant in enumerate(
            (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
        ):
            checksum ^= constant if top >> i & 1 else 0
    checksum ^= 1
    values += [checksum >> 5 * (5 - i) & 31 for i in range(6)]
    return prefix + "1" + "".join("qpzry9x8gf2tvdw0s3jn54khce6mua7l"[v] for v in values)


# secp256k1, from the formulas in SEC 1 and the parameters in SEC 2
FIELD = 2**256 - 2**32 - 977
ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GENERATOR_POINT = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def point_add(a, b):
    if a is None:
        return b
    if a == b:
        slope = 3 * a[0] * a[0] * pow(2 * a[1], -1, FIELD)
    else:
        slope = (b[1] - a[1]) * pow(b[0] - a[0], -1, FIELD)
    x = (slope * slope - a[0] - b[0]) % FIELD
    return x, (slope * (a[0] - x) - a[1]) % FIELD


@functools.lru_cache(maxsize=8)
def point_doublings(point):
    doublings = [point]
    for _ in range(255):
        doublings.append(point_add(doublings[-1], doublings[-1]))
    return doublings


def point_multiply(number, point=GENERATOR_POINT):
    result = None
    for i, doubling in enumerate(point_doublings(point)):
        if number >> i & 1:
            result = point_add(result, doubling)
    return result


def serialize_point(point, compressed=True):
    x, y = (coordinate.to_bytes(32, "big") for coordinate in point)
    return bytes([2 + point[1] % 2]) + x if compressed else b"\x04" + x + y


def public_key(private_key, compressed=True):
    return serialize_point(
        point_multiply(int.from_bytes(private_key, "big")), compressed
    )


def bitcoin_address(private_key, compressed=True):
    return base58check(b"\0" + hash160(public_key(private_key, compressed)))


def bip32_address(seed, *path):
    """Return the address at this path; negative numbers are hardened (-1 for 0')."""
    node = hmac_sha512(b"Bitcoin seed", seed)
    for index in path:
        if index < 0:
            data = b"\0" + node[:32] + struct.pack("> I", 2**31 - index - 1)
        else:
            data = public_key(node[:32]) + struct.pack("> I", index)
        child = hmac_sha512(node[32:], data)
        key = int.from_bytes(child[:32], "big") + int.from_bytes(node[:32], "big")
        node = (key % ORDER).to_bytes(32, "big") + child[32:]
    return bitcoin_address(node[:32])


@functools.lru_cache(maxsize=None)
def bip39_word_list(language="en"):
    path = os.path.join(
        os.path.dirname(btcrecover.__file__), "wordlists", "bip39-" + language + ".txt"
    )
    with open(path, encoding="utf-8") as word_file:
        text = unicodedata.normalize("NFKD", word_file.read())
    words = [line for line in text.split("\n") if line and line[0] != "#"]
    assert len(words) == 2048
    return words


def bip39_mnemonic(entropy, language="en"):
    bits = "".join(format(byte, "08b") for byte in entropy + sha256(entropy))
    bits = bits[:len(entropy) * 33 // 4]
    words = bip39_word_list(language)
    return " ".join(words[int(bits[i:i + 11], 2)] for i in range(0, len(bits), 11))


def bip39_seed(mnemonic, password, prefix="mnemonic"):
    return hashlib.pbkdf2_hmac(
        "sha512", mnemonic.encode(), (prefix + password).encode(), 2048
    )


def sqlite_file(*statements):
    with contextlib.closing(sqlite3.connect(":memory:")) as database:
        for statement, *values in statements:
            database.execute(statement, values)
        database.commit()
        return database.serialize()


# ---------------------------------------------------------------- Bitcoin Core


def bitcoin_core_master_key(password, rounds=3):
    """Return the encrypted master key and its salt."""
    salt = SALT[:8]
    key = openssl_bytes_to_key("sha512", password.encode(), salt, rounds, 48)
    return aes_cbc(key[:32], key[32:], pkcs7(PRIVATE_KEY)), salt


@generates(btcrpass.WalletBitcoinCore, "bitcoin/bitcoin src/wallet/crypter.cpp",
           BOUNDARIES, opencl=NO_LIMIT)
@generates(btcrpass.WalletBitcoinCore, "bitcoin/bitcoin src/wallet/crypter.cpp",
           opencl=NO_LIMIT, extract=True)
def bitcoin_core(password, extract=False):
    encrypted, salt = bitcoin_core_master_key(password)
    if extract:
        return Extract(
            btcrpass.WalletBitcoinCore, encrypted[-32:] + salt + struct.pack("< I", 3)
        )
    # CMasterKey: key, salt, derivation method, rounds and other parameters (none)
    value = b"\x30" + encrypted + b"\x08" + salt + struct.pack("< I I", 0, 3) + b"\0"
    return WalletFile(sqlite_file(
        ("CREATE TABLE main(key BLOB PRIMARY KEY, value BLOB)",),
        ("INSERT INTO main VALUES (?, ?)", b"\x04mkey" + struct.pack("< I", 1), value),
    ), "wallet.dat")


@generates(btcrpass.WalletPywallet, "jackjack-jj/pywallet pywallet.py", BOUNDARIES,
           opencl=NO_LIMIT)
def pywallet(password):
    encrypted, salt = bitcoin_core_master_key(password)
    return WalletFile(json.dumps({"mkey": {
        "encrypted_key": encrypted.hex(), "nDerivationIterations": 3,
        "nDerivationMethod": 0, "nID": 1, "otherParams": "", "salt": salt.hex(),
    }}, indent=4))


# --------------------------------------------------------- MultiBit and bitcoinj


def openssl_file(password, data):
    """What 'openssl enc -aes-256-cbc -md md5 -a' makes, as Java wallets do it."""
    password = java_characters(password)[1::2]  # Bouncy Castle drops the upper half
    key = openssl_bytes_to_key("md5", password, SALT[:8], 1, 48)
    data = b"Salted__" + SALT[:8] + aes_cbc(key[:32], key[32:], pkcs7(data))
    return base64.encodebytes(data)


BITCOINJ_START = b"\x0a\x16org.bitcoin.production"  # in protobuf format


@generates(btcrpass.WalletMultiBit, "OpenSSL EVP_BytesToKey", BOUNDARIES,
           opencl=PLAIN_HASH_LIMIT)
@generates(btcrpass.WalletMultiBit, "OpenSSL EVP_BytesToKey", opencl=PLAIN_HASH_LIMIT,
           extract=True)
@generates(btcrpass.WalletMultiBit, "OpenSSL EVP_BytesToKey", BOUNDARIES,
           opencl=PLAIN_HASH_LIMIT, contents="heading")
@generates(btcrpass.WalletMultiBit, "OpenSSL EVP_BytesToKey", BOUNDARIES,
           opencl=PLAIN_HASH_LIMIT, contents="bitcoinj")
def multibit(password, contents="keys", extract=False):
    data = {
        "keys": base58check(b"\x80" + PRIVATE_KEY + b"\1").encode() + b" 2013-06-01\n",
        "heading": b"# KEEP YOUR PRIVATE KEYS SAFE !\n# Anyone who can read this file",
        "bitcoinj": BITCOINJ_START + bytes(range(64)),
    }[contents]
    encrypted = openssl_file(password, data)
    if extract:
        return Extract(btcrpass.WalletMultiBit, base64.b64decode(encrypted)[8:32])
    return WalletFile(encrypted, "multibit.key")


def bitcoinj_encrypt(password, data, salt=SALT[:8], scrypt_n=16384, iv=IV):
    key = hashlib.scrypt(java_characters(password), salt=salt, n=scrypt_n, r=8, p=1,
                         dklen=32)
    return aes_cbc(key, iv, pkcs7(data))


def bitcoinj_wallet(password):
    from btcrecover import bitcoinj_pb2

    wallet = bitcoinj_pb2.Wallet(
        network_identifier="org.bitcoin.production",
        encryption_type=bitcoinj_pb2.Wallet.ENCRYPTED_SCRYPT_AES,
    )
    parameters = wallet.encryption_parameters
    parameters.salt, parameters.n, parameters.r, parameters.p = SALT[:8], 16, 8, 1
    key = wallet.key.add(
        type=bitcoinj_pb2.Key.ENCRYPTED_SCRYPT_AES, public_key=public_key(PRIVATE_KEY)
    )
    key.encrypted_data.initialisation_vector = IV
    key.encrypted_data.encrypted_private_key = bitcoinj_encrypt(
        password, PRIVATE_KEY, scrypt_n=16
    )
    return wallet.SerializeToString()


def bitcoinj_extract(wallet_class, password):
    encrypted = bitcoinj_encrypt(password, PRIVATE_KEY, scrypt_n=16)
    return Extract(
        wallet_class, encrypted[-32:] + SALT[:8] + struct.pack("< I H H", 16, 8, 1)
    )


@generates(btcrpass.WalletBitcoinj, "bitcoinj/bitcoinj KeyCrypterScrypt.java", BOUNDARIES,
           needs=("google.protobuf",))
@generates(btcrpass.WalletBitcoinj, "bitcoinj/bitcoinj KeyCrypterScrypt.java",
           extract=True)
def bitcoinj(password, extract=False):
    if extract:
        return bitcoinj_extract(btcrpass.WalletBitcoinj, password)
    return WalletFile(bitcoinj_wallet(password), "multibit.wallet")


@generates(btcrpass.WalletAndroidSpendingPIN, "bitcoinj/bitcoinj KeyCrypterScrypt.java",
           BOUNDARIES, needs=("google.protobuf",))
def android_spending_pin(password):
    return WalletFile(
        openssl_file("backup password", bitcoinj_wallet(password)),
        options=["--android-pin"],
        load=lambda path: btcrpass.WalletAndroidSpendingPIN.load_from_filename(
            path, "backup password"
        ),
        file_password="backup password",
    )


@generates(btcrpass.WalletCoinomi, "bitcoinj/bitcoinj KeyCrypterScrypt.java", BOUNDARIES,
           needs=("google.protobuf",))
@generates(btcrpass.WalletCoinomi, "bitcoinj/bitcoinj KeyCrypterScrypt.java", extract=True)
def coinomi(password, extract=False):
    if extract:
        return bitcoinj_extract(btcrpass.WalletCoinomi, password)
    from btcrecover import coinomi_pb2

    wallet = coinomi_pb2.Wallet(
        version=1, encryption_type=coinomi_pb2.Wallet.ENCRYPTED_SCRYPT_AES
    )
    parameters = wallet.encryption_parameters
    parameters.salt, parameters.n, parameters.r, parameters.p = SALT[:8], 16, 8, 1
    for key, data in (
        (wallet.seed, MNEMONIC.encode()), (wallet.master_key, PRIVATE_KEY),
    ):
        key.type = coinomi_pb2.Key.ENCRYPTED_SCRYPT_AES
        key.encrypted_data.initialisation_vector = IV
        key.encrypted_data.encrypted_private_key = bitcoinj_encrypt(
            password, data, scrypt_n=16
        )
    wallet.master_key.public_key = public_key(PRIVATE_KEY)
    return WalletFile(wallet.SerializeToString())


# MultiBit HD always uses this salt, and before version 0.5.0 also this IV
MULTIBIT_HD_SALT = bytes.fromhex("3551038075a3b0c5")
MULTIBIT_HD_IV = bytes.fromhex("a344391f538311b329548616c489723e")
MULTIBIT_HD_SOURCE = "Multibit-Legacy/multibit-hd, with bitcoinj's KeyCrypterScrypt.java"


@generates(btcrpass.WalletMultiBitHD, MULTIBIT_HD_SOURCE, FEW_BOUNDARIES, wrong_count=1)
@generates(btcrpass.WalletMultiBitHD, MULTIBIT_HD_SOURCE, (1, 32), wrong_count=1,
           before_0_5=True)
@generates(btcrpass.WalletMultiBitHD, MULTIBIT_HD_SOURCE, (1, 32), wrong_count=1,
           extract=True)
def multibit_hd(password, before_0_5=False, extract=False):
    iv = MULTIBIT_HD_IV if before_0_5 else IV
    data = BITCOINJ_START + bytes(8000)
    encrypted = bitcoinj_encrypt(password, data, MULTIBIT_HD_SALT, iv=iv)
    if not before_0_5:
        encrypted = iv + encrypted
    if extract:
        return Extract(btcrpass.WalletMultiBitHD, encrypted[:32])
    return WalletFile(encrypted, "mbhd.wallet.aes")


BITHER_SOURCE = "bither/bitherj EncryptedData.java and PasswordSeed.java"


@generates(btcrpass.WalletBither, BITHER_SOURCE, FEW_BOUNDARIES, wrong_count=1)
@generates(btcrpass.WalletBither, BITHER_SOURCE, (1, 32), wrong_count=1, compressed=True)
@generates(btcrpass.WalletBither, BITHER_SOURCE, (1, 32), wrong_count=1, compressed=False)
@generates(btcrpass.WalletBither, BITHER_SOURCE, (1, 32), wrong_count=1, loose_key=True)
@generates(btcrpass.WalletBither, BITHER_SOURCE, (1, 32), wrong_count=1, old_format=True)
@generates(btcrpass.WalletBither, BITHER_SOURCE, (1, 32), wrong_count=1, extract=True)
def bither(password, compressed=None, loose_key=False, old_format=False, extract=False):
    encrypted = bitcoinj_encrypt(password, PRIVATE_KEY)
    if extract:
        return Extract(btcrpass.WalletBither, encrypted[-32:] + SALT[:8])
    salt = SALT[:8]
    if compressed is not None:
        salt = bytes([compressed]) + salt  # SaltForQRCode.java puts the flags in front
    separator = ":" if old_format else "/"
    key = separator.join(part.hex().upper() for part in (encrypted, IV, salt))
    address = b"\0" + hash160(public_key(PRIVATE_KEY, compressed is not False))
    return WalletFile(sqlite_file(
        ("CREATE TABLE addresses(encrypt_private_key TEXT)",),
        ("CREATE TABLE password_seed(password_seed TEXT)",),
        ("INSERT INTO addresses VALUES (?)", key) if loose_key else
        ("INSERT INTO password_seed VALUES (?)", address.hex().upper() + separator + key),
    ), "bither.db")


@generates(btcrpass.WalletMsigna, "ciphrex/mSIGNA deps/CoinCore/src/aes.cpp", BOUNDARIES)
@generates(btcrpass.WalletMsigna, "ciphrex/mSIGNA deps/CoinCore/src/aes.cpp", extract=True)
def msigna(password, extract=False):
    key = openssl_bytes_to_key(
        "sha1", double_sha256(password.encode()), SALT[:8], 5, 48
    )
    encrypted = aes_cbc(key[:32], key[32:], pkcs7(PRIVATE_KEY))
    if extract:
        return Extract(btcrpass.WalletMsigna, encrypted[-32:] + SALT[:8])
    return WalletFile(sqlite_file(
        ("CREATE TABLE Keychain(name TEXT, privkey_ciphertext BLOB, privkey_salt INTEGER)",),
        ("INSERT INTO Keychain VALUES ('main', ?, ?)", encrypted,
         int.from_bytes(SALT[:8], "little")),
    ), "wallet.vault")


# -------------------------------------------------------------------- Electrum

ELECTRUM_SOURCE = "spesmilo/electrum electrum/crypto.py"


def electrum_encrypt(password, text):
    return IV + aes_cbc(double_sha256(password.encode()), IV, pkcs7(text.encode()))


@generates(btcrpass.WalletElectrum1, ELECTRUM_SOURCE, BOUNDARIES)
@generates(btcrpass.WalletElectrum1, ELECTRUM_SOURCE, extract=True)
def electrum1(password, extract=False):
    encrypted = electrum_encrypt(password, SALT[:16].hex())
    if extract:
        return Extract(btcrpass.WalletElectrum1, encrypted[:32])
    return WalletFile(repr(
        {"seed_version": 4, "use_encryption": True, "seed": b64(encrypted)}
    ))


@generates(btcrpass.WalletElectrum2, ELECTRUM_SOURCE, BOUNDARIES)
@generates(btcrpass.WalletElectrum2, ELECTRUM_SOURCE, BOUNDARIES, version="2.0")
@generates(btcrpass.WalletElectrum2, ELECTRUM_SOURCE, extract=True)
def electrum2(password, version="2.7", extract=False):
    xprv = base58check(bytes.fromhex("0488ade4") + bytes(9) + SALT + b"\0" + PRIVATE_KEY)
    encrypted = electrum_encrypt(password, xprv)
    if extract:
        return Extract(btcrpass.WalletElectrum2, encrypted[:32])
    wallet = {"use_encryption": True, "wallet_type": "standard", "seed_version": 11}
    if version == "2.0":
        wallet["master_private_keys"] = {"x/": b64(encrypted)}
    else:
        wallet["seed_version"] = 13
        wallet["keystore"] = {"type": "bip32", "xprv": b64(encrypted)}
    return WalletFile(json.dumps(wallet))


@generates(btcrpass.WalletElectrumLooseKey, ELECTRUM_SOURCE, BOUNDARIES)
@generates(btcrpass.WalletElectrumLooseKey, ELECTRUM_SOURCE, extract=True)
def electrum_loose_key(password, extract=False):
    encrypted = electrum_encrypt(password, base58check(b"\x80" + PRIVATE_KEY + b"\1"))
    if extract:
        return Extract(btcrpass.WalletElectrumLooseKey, encrypted[-32:])
    return WalletFile(json.dumps({
        "use_encryption": True, "wallet_type": "imported", "seed_version": 13,
        "keystore": {
            "type": "imported",
            "keypairs": {public_key(PRIVATE_KEY).hex(): b64(encrypted)},
        },
    }), load=btcrpass.WalletElectrum2.load_from_filename)


@generates(btcrpass.WalletElectrum28,
           "spesmilo/electrum electrum/storage.py and crypto.py", BOUNDARIES,
           opencl=NO_LIMIT)
def electrum28(password):
    secret = hashlib.pbkdf2_hmac("sha512", password.encode(), b"", 1024)
    secret = int.from_bytes(secret, "big") % ORDER
    ephemeral = int.from_bytes(SALT, "big")
    shared = point_multiply(ephemeral * secret % ORDER)
    key = hashlib.sha512(serialize_point(shared)).digest()
    contents = zlib.compress(json.dumps({"keystore": {"seed": MNEMONIC}}).encode())
    encrypted = b"BIE1" + serialize_point(point_multiply(ephemeral))
    encrypted += aes_cbc(key[16:32], key[:16], pkcs7(contents))
    mac = hmac.new(key[32:], encrypted, hashlib.sha256).digest()
    return WalletFile(base64.b64encode(encrypted + mac))


# -------------------------------------------------------------- Blockchain.com

BLOCKCHAIN_SOURCE = (
    "blockchain/blockchain-wallet-v4-frontend "
    "packages/blockchain-wallet-v4/src/walletCrypto/index.ts"
)


def blockchain_contents(second_password="second", iterations=5, old_scheme=None):
    hashed = ("" if old_scheme == "unsalted" else SHARED_KEY) + second_password
    hashed = hashed.encode()
    for _ in range({"10_hashes": 10, "1_hash": 1, "unsalted": 1}.get(old_scheme, iterations)):
        hashed = sha256(hashed)
    contents = {
        "guid": SHARED_KEY, "sharedKey": SHARED_KEY, "double_encryption": True,
        "dpasswordhash": hashed.hex(), "options": {"fee_per_kb": 10000},
        "keys": [{"addr": sha256(bytes([i])).hex(), "priv": sha256(bytes([i, i])).hex()}
                 for i in range(10)],
    }
    if not old_scheme:
        contents["options"]["pbkdf2_iterations"] = iterations
    return json.dumps(contents, separators=(",", ":")).encode()


def blockchain_encrypt(password, contents, version, algorithm="sha1", iterations=3,
                       mode="CBC"):
    key = hashlib.pbkdf2_hmac(algorithm, password.encode(), IV, iterations, 32)
    padding = 16 - len(contents) % 16
    if mode == "CBC":
        padded = contents + bytes(padding - 1) + bytes([padding])  # ISO 10126
        encrypted = aes_cbc(key, IV, padded)
    else:
        padded = contents + b"\x80" + bytes(padding - 1)  # ISO 7816-4
        encrypted = AES.new(key, AES.MODE_OFB, IV).encrypt(padded)
    if not version:
        return b64(IV + encrypted)
    wallet = {
        "pbkdf2_iterations": iterations, "version": version, "payload": b64(IV + encrypted),
    }
    if algorithm != "sha1":
        wallet["algorithm"] = algorithm
    return json.dumps(wallet)


@generates(btcrpass.WalletBlockchain, BLOCKCHAIN_SOURCE, BOUNDARIES, version=0,
           iterations=10)
@generates(btcrpass.WalletBlockchain, BLOCKCHAIN_SOURCE, BOUNDARIES, version=0,
           iterations=1)
@generates(btcrpass.WalletBlockchain, BLOCKCHAIN_SOURCE, BOUNDARIES, version=0,
           iterations=1, mode="OFB")
@generates(btcrpass.WalletBlockchain, BLOCKCHAIN_SOURCE, BOUNDARIES, opencl=NO_LIMIT,
           version=2)
@generates(btcrpass.WalletBlockchain, BLOCKCHAIN_SOURCE, BOUNDARIES, opencl=NO_LIMIT,
           version=4)
@generates(btcrpass.WalletBlockchain, BLOCKCHAIN_SOURCE, BOUNDARIES, opencl=NO_LIMIT,
           version=5, algorithm="sha256")
@generates(btcrpass.WalletBlockchain, BLOCKCHAIN_SOURCE, opencl=NO_LIMIT, version=3,
           extract=True)
@generates(btcrpass.WalletBlockchain, BLOCKCHAIN_SOURCE, opencl=NO_LIMIT, version=5,
           algorithm="sha256", extract=True)
def blockchain(password, version, algorithm="sha1", iterations=3, mode="CBC",
               extract=False):
    wallet = blockchain_encrypt(
        password, blockchain_contents(), version, algorithm, iterations, mode
    )
    if not extract:
        return WalletFile(wallet, "wallet.aes.json")
    encrypted = base64.b64decode(json.loads(wallet)["payload"])[16:32]
    flag = b"\1" if algorithm == "sha256" else b""
    return Extract(
        btcrpass.WalletBlockchain, encrypted + IV + struct.pack("< I", iterations) + flag
    )


@generates(btcrpass.WalletBlockchainSecondpass, BLOCKCHAIN_SOURCE, BOUNDARIES,
           opencl=NO_LIMIT)
@generates(btcrpass.WalletBlockchainSecondpass, BLOCKCHAIN_SOURCE, BOUNDARIES,
           old_scheme="10_hashes")
@generates(btcrpass.WalletBlockchainSecondpass, BLOCKCHAIN_SOURCE, BOUNDARIES,
           old_scheme="1_hash")
@generates(btcrpass.WalletBlockchainSecondpass, BLOCKCHAIN_SOURCE, BOUNDARIES,
           old_scheme="unsalted")
@generates(btcrpass.WalletBlockchainSecondpass, BLOCKCHAIN_SOURCE, BOUNDARIES,
           opencl=NO_LIMIT, main_password="main password")
@generates(btcrpass.WalletBlockchainSecondpass, BLOCKCHAIN_SOURCE, opencl=NO_LIMIT,
           extract=True)
def blockchain_second_password(password, old_scheme=None, main_password=None,
                               extract=False):
    contents = blockchain_contents(password, old_scheme=old_scheme)
    if extract:
        return Extract(btcrpass.WalletBlockchainSecondpass, struct.pack(
            "< 32s 16s I", bytes.fromhex(json.loads(contents)["dpasswordhash"]),
            bytes.fromhex(SHARED_KEY.replace("-", "")), 5,
        ))
    options = ["--blockchain-secondpass"]
    if main_password:
        contents = blockchain_encrypt(main_password, contents, 3)
        options += ["--blockchain-correct-mainpass", main_password]
    return WalletFile(
        contents, "wallet.aes.json", options,
        lambda path: btcrpass.WalletBlockchainSecondpass.load_from_filename(
            path, main_password
        ),
    )


# --------------------------------------------------- other wallets on the web

BLOCK_IO_SOURCE = "BlockIo/block_io-python block_io/__init__.py"


@generates(btcrpass.WalletBlockIO, BLOCK_IO_SOURCE, needs=("ecdsa",), cipher="GCM")
@generates(btcrpass.WalletBlockIO, BLOCK_IO_SOURCE, BOUNDARIES, needs=("ecdsa",),
           cipher="CBC")
@generates(btcrpass.WalletBlockIO, BLOCK_IO_SOURCE, BOUNDARIES, needs=("ecdsa",),
           cipher="ECB")
def block_io(password, cipher):
    salt, iterations = ("", 2048) if cipher == "ECB" else ("salt", 4)
    key = hashlib.pbkdf2_hmac(
        "sha256", password.encode(), salt.encode(), iterations // 2, 16
    )
    key = hashlib.pbkdf2_hmac(
        "sha256", key.hex().encode(), salt.encode(), iterations // 2, 32
    )
    secret = PRIVATE_KEY.hex().encode()
    iv, tag = IV.hex(), None
    if cipher == "GCM":
        iv = IV[:12].hex()
        encrypted, tag = aes_gcm(key, IV[:12], secret)
    elif cipher == "CBC":
        encrypted = aes_cbc(key, IV, pkcs7(secret))
    else:
        encrypted = AES.new(key, AES.MODE_ECB).encrypt(pkcs7(secret))
    user_key = {
        "encrypted_passphrase": b64(encrypted),
        "public_key": public_key(sha256(PRIVATE_KEY)).hex(),
    }
    if cipher != "ECB":  # which older wallets use, without saying so
        user_key["algorithm"] = {
            "pbkdf2_salt": salt, "pbkdf2_iterations": iterations,
            "pbkdf2_hash_function": "SHA256", "pbkdf2_phase1_key_length": 16,
            "pbkdf2_phase2_key_length": 32, "aes_iv": iv,
            "aes_cipher": "AES-256-" + cipher, "aes_auth_tag": tag and tag.hex(),
            "aes_auth_data": None,
        }
    return WalletFile(json.dumps({"data": {"user_key": user_key}}))


@generates(btcrpass.WalletBitGo, "SJCL, through its Python version", BOUNDARIES,
           needs=("sjcl",))
def bitgo(password):
    from sjcl import SJCL

    # The original takes a string, and encodes it as UTF-8
    encrypted = SJCL().encrypt(PRIVATE_KEY.hex().encode(), password.encode(), count=10)
    return WalletFile(json.dumps({
        name: value.decode() if isinstance(value, bytes) else value
        for name, value in encrypted.items()
    }))


DOGECHAIN_SOURCE = "test-wallets/dogechain.wallet.aes.json.2024-*, made by dogechain.info"


@generates(btcrpass.WalletDogechain, DOGECHAIN_SOURCE, BOUNDARIES, opencl=NO_LIMIT,
           cipher="GCM")
@generates(btcrpass.WalletDogechain, DOGECHAIN_SOURCE, BOUNDARIES, opencl=NO_LIMIT,
           cipher="CBC")
@generates(btcrpass.WalletDogechain, DOGECHAIN_SOURCE, opencl=NO_LIMIT, cipher="CBC",
           extract=True)
def dogechain(password, cipher, extract=False):
    key = hashlib.pbkdf2_hmac(
        "sha256", b64(sha256(password.encode())).encode(), SALT[:16], 3, 32
    )
    wallet = {"salt": b64(SALT[:16]), "pbkdf2_iterations": 3}
    if cipher == "GCM":
        encrypted, tag = aes_gcm(key, IV[:12], blockchain_contents())
        encrypted = IV[:12] + tag + encrypted
        wallet["cipher"] = "AES-GCM"
    else:
        encrypted = IV + aes_cbc(key, IV, pkcs7(blockchain_contents()))
        wallet.update(email="", two_fa_method=0)
    if extract:
        return Extract(
            btcrpass.WalletDogechain, encrypted[:32] + SALT[:16] + struct.pack("< I", 3)
        )
    wallet["payload"] = b64(encrypted)
    return WalletFile(json.dumps(wallet))


HODLHODL_SOURCE = "test-wallets/hodlhodl-seed-real.txt, made by hodlhodl.com"


@generates(btcrpass.WalletHodlHodl, HODLHODL_SOURCE, BOUNDARIES, opencl=NO_LIMIT)
@generates(btcrpass.WalletHodlHodl, HODLHODL_SOURCE, opencl=NO_LIMIT, extract=True)
def hodlhodl(password, extract=False):
    key = hashlib.pbkdf2_hmac("sha256", password.encode(), SALT[:16], 3, 16)
    encrypted = IV[:12] + b"".join(aes_gcm(key, IV[:12], PRIVATE_KEY))
    text = "ES1:{}:{}:pbkdf2:3".format(encrypted.hex(), SALT[:16].hex())
    if extract:
        return Extract(btcrpass.WalletHodlHodl, text.encode())
    return WalletFile(text)


METAMASK_CONTENTS = json.dumps(
    [{"type": "HD Key Tree", "data": {"mnemonic": MNEMONIC, "numberOfAccounts": 1}}],
    separators=(",", ":"),
).encode()
METAMASK_SOURCE = "MetaMask/browser-passworder src/index.ts"
METAMASK_MOBILE_SOURCE = "MetaMask/metamask-mobile app/core/Encryptor"


@generates(btcrpass.WalletMetamask, METAMASK_SOURCE, BOUNDARIES, opencl=NO_LIMIT,
           iterations=3)
@generates(btcrpass.WalletMetamask, METAMASK_SOURCE, FEW_BOUNDARIES, opencl=NO_LIMIT)
@generates(btcrpass.WalletMetamask, METAMASK_SOURCE, opencl=NO_LIMIT, iterations=3,
           extract=True)
def metamask(password, iterations=None, extract=False):
    # Vaults that don't mention a number of iterations use 10,000
    key = hashlib.pbkdf2_hmac("sha256", password.encode(), SALT, iterations or 10000, 32)
    encrypted = b"".join(aes_gcm(key, IV, METAMASK_CONTENTS))
    if extract:
        return Extract(btcrpass.WalletMetamask, struct.pack(
            "< 16s 16s 32s I ?", encrypted[:16], IV, SALT, iterations, False
        ))
    vault = {"data": b64(encrypted), "iv": b64(IV), "salt": b64(SALT)}
    if iterations:
        vault["keyMetadata"] = {
            "algorithm": "PBKDF2", "params": {"iterations": iterations},
        }
    return WalletFile(json.dumps(vault, separators=(",", ":")))


@generates(btcrpass.WalletMetamask, METAMASK_MOBILE_SOURCE, FEW_BOUNDARIES,
           opencl=NO_LIMIT)
@generates(btcrpass.WalletMetamask, METAMASK_MOBILE_SOURCE, opencl=NO_LIMIT, iterations=3,
           extract=True)
def metamask_mobile(password, iterations=5000, extract=False):
    salt = base64.b64encode(SALT[:16])  # not decoded before use
    key = hashlib.pbkdf2_hmac("sha512", password.encode(), salt, iterations, 32)
    encrypted = aes_cbc(key, IV, pkcs7(METAMASK_CONTENTS))
    if extract:
        return Extract(btcrpass.WalletMetamask, struct.pack(
            "< 16s 16s 32s I ?", encrypted[:16], IV, salt, iterations, True
        ))
    return WalletFile(json.dumps({
        "cipher": b64(encrypted), "iv": IV.hex(), "salt": salt.decode(), "lib": "original",
    }, separators=(",", ":")))


@generates(btcrpass.Walletbtc_com, "blocktrail/blocktrail-sdk-nodejs lib/encryption.js "
           "and lib/encryption_mnemonic.js")
def btc_com(password):
    header = bytes([10]) + SALT[:10] + struct.pack("< I", 3)
    key = hashlib.pbkdf2_hmac("sha512", password.encode(), SALT[:10], 3, 32)
    encrypted = header + IV + b"".join(aes_gcm(key, IV, PRIVATE_KEY, header))
    encrypted = b"\x81" * (4 - len(encrypted) % 4) + encrypted
    return WalletFile(json.dumps({
        "passwordEncryptedSecretMnemonic": bip39_mnemonic(encrypted)
    }))


@generates(btcrpass.Wallettoastwallet, "test-wallets/toastwallet.txt, made by Toast Wallet",
           BOUNDARIES, needs=("nacl",))
def toastwallet(password):
    hashed = password.encode()
    salts = SALT, SALT[::-1]
    for salt in salts:
        hashed = hashlib.scrypt(hashed, salt=salt, n=1024, r=8, p=1, dklen=16)
    salt1, salt2, hashed = (bytes(4) + value for value in (*salts, hashed))
    return WalletFile("12345678" + json.dumps({
        "ppdata": {"salt1": salt1.hex(), "salt2": salt2.hex(), "hash": hashed.hex()},
        "rpdata": {}, "accounts": {},
    }))


KEYSTORE_SOURCE = "eth-keyfile, the Ethereum Foundation's library"


@generates(btcrpass.WalletEthKeystore, KEYSTORE_SOURCE, opencl=NO_LIMIT,
           needs=("eth_keyfile",), kdf="pbkdf2")
@generates(btcrpass.WalletEthKeystore, KEYSTORE_SOURCE, needs=("eth_keyfile",),
           kdf="scrypt")
def eth_keystore(password, kdf):
    import eth_keyfile

    return WalletFile(json.dumps(eth_keyfile.create_keyfile_json(
        PRIVATE_KEY, password.encode(), kdf=kdf, iterations=16 if kdf == "scrypt" else 3,
    )))


@generates(btcrpass.WalletImtokenKeystore, KEYSTORE_SOURCE, BOUNDARIES, opencl=NO_LIMIT,
           needs=("eth_keyfile",))
def imtoken_keystore(password):
    keystore = json.loads(eth_keystore(password, "pbkdf2").content)
    keystore.update(version=44, imTokenMeta={"source": "MNEMONIC"})
    return WalletFile(json.dumps(keystore), "identity.json")


# ------------------------------------------------------------- encrypted keys


@generates(btcrpass.WalletYoroi, "EMIP-003", BOUNDARIES, opencl=NO_LIMIT)
def yoroi(password):
    key = hashlib.pbkdf2_hmac("sha512", password.encode(), SALT, 19162, 32)
    cipher = ChaCha20_Poly1305.new(key=key, nonce=IV[:12])
    encrypted, tag = cipher.encrypt_and_digest(PRIVATE_KEY)
    master_password = (SALT + IV[:12] + tag + encrypted).hex()
    return Options(
        lambda: btcrpass.WalletYoroi(master_password),
        ["--yoroi-master-password", master_password],
    )


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def bip38_normalize(password):
    return unicodedata.normalize("NFC", password).encode()


def bip38_encrypt(password, private_key, compressed):
    address_hash = double_sha256(bitcoin_address(private_key, compressed).encode())[:4]
    key = hashlib.scrypt(
        bip38_normalize(password), salt=address_hash, n=16384, r=8, p=8, dklen=64
    )
    encrypted = AES.new(key[32:], AES.MODE_ECB).encrypt(xor(private_key, key))
    flags = b"\xe0" if compressed else b"\xc0"
    return base58check(b"\x01\x42" + flags + address_hash + encrypted)


def bip38_encrypt_multiplied(password, compressed, lot):
    if lot:  # a lot and a sequence number make half of the salt
        flags, owner_salt = 0x04, SALT[:4]
        owner_entropy = owner_salt + struct.pack("> I", 100000 * 4096 + 1)
    else:
        flags, owner_salt = 0x00, SALT[:8]
        owner_entropy = owner_salt
    factor = hashlib.scrypt(
        bip38_normalize(password), salt=owner_salt, n=16384, r=8, p=8, dklen=32
    )
    if lot:
        factor = double_sha256(factor + owner_entropy)
    pass_point = public_key(factor)
    seed = SALT[:24]
    private_key = int.from_bytes(factor, "big") * int.from_bytes(double_sha256(seed), "big")
    address = bitcoin_address((private_key % ORDER).to_bytes(32, "big"), compressed)
    address_hash = double_sha256(address.encode())[:4]
    key = hashlib.scrypt(
        pass_point, salt=address_hash + owner_entropy, n=1024, r=1, p=1, dklen=64
    )
    cipher = AES.new(key[32:], AES.MODE_ECB)
    part1 = cipher.encrypt(xor(seed[:16], key[:16]))
    part2 = cipher.encrypt(xor(part1[8:] + seed[16:], key[16:32]))
    flags |= 0x20 if compressed else 0
    return base58check(
        b"\x01\x43" + bytes([flags]) + address_hash + owner_entropy + part1[:8] + part2
    )


BIP38_LENGTHS = (1, 63, 64, 65, 128, 200)


@generates(btcrpass.WalletBIP38, "BIP-38", BIP38_LENGTHS, opencl=NO_LIMIT, wrong_count=1)
@generates(btcrpass.WalletBIP38, "BIP-38", (64, 65), opencl=NO_LIMIT, wrong_count=1,
           compressed=False)
def bip38(password, compressed=True):
    key = bip38_encrypt(password, PRIVATE_KEY, compressed)
    return Options(lambda: btcrpass.WalletBIP38(key), ["--bip38-enc-privkey", key])


@generates(btcrpass.WalletBIP38, "BIP-38", (1, 64, 65), opencl=NO_LIMIT, wrong_count=1)
@generates(btcrpass.WalletBIP38, "BIP-38", (64, 65), opencl=NO_LIMIT, wrong_count=1,
           compressed=False, lot=True)
def bip38_multiplied(password, compressed=True, lot=False):
    key = bip38_encrypt_multiplied(password, compressed, lot)
    return Options(lambda: btcrpass.WalletBIP38(key), ["--bip38-enc-privkey", key])


OTHER_ADDRESS = "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy"


@generates(btcrpass.WalletBrainwallet, "brainwallet.org: the key is SHA-256(passphrase)",
           opencl=PLAIN_HASH_LIMIT)
@generates(btcrpass.WalletBrainwallet, "brainwallet.org: the key is SHA-256(passphrase)",
           BOUNDARIES, opencl=PLAIN_HASH_LIMIT, compressed=False)
@generates(btcrpass.WalletBrainwallet, "brainwallet.org: the key is SHA-256(passphrase)",
           BOUNDARIES, opencl=PLAIN_HASH_LIMIT, two_addresses=True)
def brainwallet(password, compressed=True, two_addresses=False):
    addresses = [bitcoin_address(sha256(password.encode()), compressed)]
    if two_addresses:  # of different types, so that there are two hashes per password
        addresses.append(OTHER_ADDRESS)
    return Options(
        lambda: btcrpass.WalletBrainwallet(addresses=addresses),
        ["--brainwallet", "--addrs", *addresses],
    )


WARPWALLET_SOURCE = "keybase.io/warp: scrypt(passphrase 1, salt 1) XOR PBKDF2(passphrase 2, salt 2)"


# WarpWallet uses 2**18 for scrypt's n, which takes about a second. So the tests
# replace BTCRecover's scrypt function with one that uses the value given here.
# The salts are around the point where BTCRecover switches to another OpenCL kernel.
@generates(btcrpass.WalletBrainwallet, WARPWALLET_SOURCE, FEW_BOUNDARIES, opencl=NO_LIMIT,
           scrypt_n=16)
@generates(btcrpass.WalletBrainwallet, WARPWALLET_SOURCE, FEW_BOUNDARIES, opencl=NO_LIMIT,
           scrypt_n=16, salt_length=31)
@generates(btcrpass.WalletBrainwallet, WARPWALLET_SOURCE, FEW_BOUNDARIES, opencl=NO_LIMIT,
           scrypt_n=16, salt_length=32)
@generates(btcrpass.WalletBrainwallet, WARPWALLET_SOURCE, FEW_BOUNDARIES, opencl=NO_LIMIT,
           scrypt_n=16, salt_length=60)
def warpwallet(password, scrypt_n=2**18, salt_length=0, salt=None):
    salt = salt or ("me@example.com" * 5)[:salt_length]
    part1 = hashlib.scrypt(
        password.encode() + b"\1", salt=salt.encode() + b"\1", n=scrypt_n, r=8, p=1,
        maxmem=2**29, dklen=32,
    )
    part2 = hashlib.pbkdf2_hmac(
        "sha256", password.encode() + b"\2", salt.encode() + b"\2", 65536
    )
    address = bitcoin_address(xor(part1, part2), compressed=False)
    return Options(
        lambda: btcrpass.WalletBrainwallet(
            addresses=[address], isWarpwallet=True, salt=salt
        ),
        ["--warpwallet", "--warpwallet-salt", salt, "--addrs", address],
    )


# ------------------------------------------------- mnemonics with a passphrase


# Any address, but of the same type as the ones to look for
FIRST_ADDRESS = "1D6asa4hPt9uomZZgwjKsEmdkSYsCkX542"


def nfkd(password):
    return unicodedata.normalize("NFKD", password)


# In all of these, the OpenCL limit includes the prefix in front of the passphrase
@generates(btcrpass.WalletBIP39, "BIP-39, BIP-32 and BIP-44", opencl=SALT_LIMIT)
@generates(btcrpass.WalletBIP39, "BIP-39, BIP-32 and BIP-44", BOUNDARIES,
           opencl=SALT_LIMIT, words=24)
def bip39(password, words=12):
    mnemonic = MNEMONIC if words == 12 else LONG_MNEMONIC
    seed = bip39_seed(mnemonic, nfkd(password))
    return Mnemonic(
        bip32_address(seed, -45, -1, -1, 0, 0), FIRST_ADDRESS,
        mnemonic=mnemonic, address_limit=1,
    )


def electrum_normalize(text):
    text = nfkd(text).lower()
    text = "".join(c for c in text if not unicodedata.combining(c))
    text = " ".join(text.split())
    # Electrum checks for Chinese, Japanese and Korean; there are no others in the tests
    return "".join(
        c for i, c in enumerate(text)
        if not (c == " " and ord(text[i - 1]) > 0x1000 and ord(text[i + 1]) > 0x1000)
    )


def electrum_mnemonic(number=0, language="en"):
    """Try mnemonics until enough of them have the checksum of a standard wallet."""
    words = bip39_word_list(language)
    for first in words:
        mnemonic = " ".join([first] + words[100:2048:180])
        checksum = hmac_sha512(b"Seed version", electrum_normalize(mnemonic).encode())
        if checksum[0] == 1:
            if number == 0:
                return mnemonic
            number -= 1


@generates(btcrpass.WalletBIP39, "spesmilo/electrum electrum/mnemonic.py", BOUNDARIES,
           opencl=SALT_LIMIT)
def electrum_seed(password):
    seed = bip39_seed(ELECTRUM_MNEMONIC, electrum_normalize(password), "electrum")
    return Mnemonic(
        bip32_address(seed, 0, 0), FIRST_ADDRESS,
        mnemonic=ELECTRUM_MNEMONIC, address_limit=1, wallet_type="electrum2",
    )


SLIP39_SOURCE = "shamir-mnemonic, Trezor's reference implementation of SLIP-39"
SLIP39_MODULES = ("shamir_mnemonic", "click")


@generates(btcrpass.WalletSLIP39, SLIP39_SOURCE, BOUNDARIES, opencl=128,
           needs=SLIP39_MODULES, ascii_only=True, words=20)
@generates(btcrpass.WalletSLIP39, SLIP39_SOURCE, BOUNDARIES, opencl=128,
           needs=SLIP39_MODULES, ascii_only=True, words=33)
@generates(btcrpass.WalletSLIP39, SLIP39_SOURCE, BOUNDARIES, opencl=128,
           needs=SLIP39_MODULES, ascii_only=True, words=20, extendable=True)
@generates(btcrpass.WalletSLIP39, SLIP39_SOURCE, BOUNDARIES, opencl=128,
           needs=SLIP39_MODULES, ascii_only=True, words=33, extendable=True)
def slip39(password, words, extendable=False):
    from shamir_mnemonic import generate_mnemonics

    secret = PRIVATE_KEY[:16] if words == 20 else PRIVATE_KEY
    shares = generate_mnemonics(
        1, [(2, 3)], secret, password.encode(), extendable, iteration_exponent=0
    )[0][:2]
    address = bip32_address(secret, -45, -1, -1, 0, 0)
    return Options(
        lambda: btcrpass.WalletSLIP39(
            addresses=[address], address_limit=1, slip39_shares=list(shares)
        ),
        ["--bip39", "--slip39", "--slip39-shares", *shares, "--wallet-type", "bip39",
         "--addrs", address, "--addr-limit", "1"],
    )


# The ways to turn a mnemonic and passphrase into a Cardano wallet, from CIP-3


def cardano_entropy(mnemonic, with_checksum):
    words = bip39_word_list()
    bits = "".join(format(words.index(word), "011b") for word in mnemonic.split())
    if not with_checksum:
        bits = bits[:len(bits) // 33 * 32]
    return int(bits, 2).to_bytes(len(bits) // 8, "big")


def cardano_icarus_key(entropy, password):
    key = bytearray(hashlib.pbkdf2_hmac("sha512", password, entropy, 4096, 96))
    key[0] &= 0b11111000
    key[31] = key[31] & 0b00011111 | 0b01000000
    return bytes(key)


def cardano_ledger_key(mnemonic, password):
    data = bip39_seed(mnemonic, password)
    chain_code = hmac.new(b"ed25519 seed", b"\1" + data, hashlib.sha256).digest()
    while True:
        data = hmac_sha512(b"ed25519 seed", data)
        if not data[31] & 0b00100000:
            break
    key = bytearray(data)
    key[0] &= 0b11111000
    key[31] = key[31] & 0b01111111 | 0b01000000
    return bytes(key) + chain_code


def ed25519_public_key(scalar):
    base = ECC.EccPoint(
        15112221349535400772501151409588531511454012693041857206046113283949847762202,
        46316835694926478169428394003475163141307993866256225615783033603165251855960,
        "ed25519",
    )
    point = base * int.from_bytes(scalar, "little")
    return (int(point.y) | (int(point.x) & 1) << 255).to_bytes(32, "little")


def cardano_derive(key, *path):
    """BIP32-Ed25519, by Khovratovich and Law; negative numbers are hardened."""
    for index in path:
        left, right, chain_code = key[:32], key[32:64], key[64:]
        if index < 0:
            prefixes, data = (b"\0", b"\1"), left + right
            index = 2**31 - index - 1
        else:
            prefixes, data = (b"\2", b"\3"), ed25519_public_key(left)
        data += struct.pack("< I", index)
        child, chain_code = (hmac_sha512(chain_code, prefix + data) for prefix in prefixes)
        left = int.from_bytes(left, "little") + 8 * int.from_bytes(child[:28], "little")
        right = int.from_bytes(right, "little") + int.from_bytes(child[32:], "little")
        key = left.to_bytes(32, "little") + (right % 2**256).to_bytes(32, "little")
        key += chain_code[32:]
    return key


def cardano_address(root_key):
    account = cardano_derive(root_key, -1853, -1816, -1)  # CIP-1852
    data = b"\x01"  # a payment key and a stake key, on the main network
    for path in ((0, 0), (2, 0)):
        key = ed25519_public_key(cardano_derive(account, *path)[:32])
        data += hashlib.blake2b(key, digest_size=28).digest()
    return bech32("addr", data)


FIRST_CARDANO_ADDRESS = (
    "addr1qy0efqgj8vv85jlltlpjqe2sz4yuw27zqfczpcw8lavzq9flnqg3r29wezptgt8jzya9j5cya9jg4x"
    "gy3p7x9tcrqdmqfu7thk"
)


@generates(btcrpass.WalletCardano, "CIP-3 (Icarus) and CIP-1852", BOUNDARIES,
           opencl=SALT_LIMIT, kind="icarus")
@generates(btcrpass.WalletCardano, "CIP-3 (Ledger) and CIP-1852", BOUNDARIES,
           opencl=SALT_LIMIT, kind="ledger")
@generates(btcrpass.WalletCardano, "CIP-3 (Trezor) and CIP-1852", BOUNDARIES,
           opencl=SALT_LIMIT, kind="trezor")
def cardano(password, kind):
    # Only with 24 words does Trezor's key differ from the one that Icarus wallets use
    mnemonic = LONG_MNEMONIC if kind == "trezor" else MNEMONIC
    if kind == "ledger":
        key = cardano_ledger_key(mnemonic, nfkd(password))
    else:
        entropy = cardano_entropy(mnemonic, kind == "trezor")
        key = cardano_icarus_key(entropy, nfkd(password).encode())
    return Mnemonic(
        cardano_address(key), FIRST_CARDANO_ADDRESS,
        ["--wallet-type", "cardano"], mnemonic=mnemonic,
    )


@generates(btcrpass.WalletPyCryptoHDWallet, "SLIP-10 and BIP-44", BOUNDARIES,
           needs=("py_crypto_hd_wallet",))
def solana(password):
    node = hmac_sha512(b"ed25519 seed", bip39_seed(MNEMONIC, nfkd(password)))
    for index in (44, 501, 0, 0):
        node = hmac_sha512(node[32:], b"\0" + node[:32] + struct.pack("> I", index + 2**31))
    key = ECC.construct(curve="Ed25519", seed=node[:32]).public_key()
    return Mnemonic(
        base58(key.export_key(format="raw")),
        "11111111111111111111111111111112",
        mnemonic=MNEMONIC, address_limit=1, wallet_type="solana",
    )


def ethereum_validator_key(mnemonic, passphrase, number=0):
    """Return the public key of a validator, using the path of EIP-2334."""
    from py_ecc.bls import G2ProofOfPossession
    from staking_deposit.key_handling.key_derivation.path import mnemonic_and_path_to_key

    key = mnemonic_and_path_to_key(
        mnemonic=mnemonic, path="m/12381/3600/{}/0/0".format(number), password=passphrase
    )
    return G2ProofOfPossession.SkToPk(key).hex()


@generates(btcrpass.WalletEthereumValidator, "staking-deposit-cli, the Ethereum "
           "Foundation's tool", BOUNDARIES, needs=("staking_deposit", "py_ecc"),
           words=12)
@generates(btcrpass.WalletEthereumValidator, "staking-deposit-cli, the Ethereum "
           "Foundation's tool", FEW_BOUNDARIES, needs=("staking_deposit", "py_ecc"),
           words=24)
def ethereum_validator(password, words):
    # The tool itself makes mnemonics of 24 words. One wallet can have many validators,
    # so with those look for the second one.
    mnemonic = MNEMONIC if words == 12 else LONG_MNEMONIC
    number = 0 if words == 12 else 1
    return Mnemonic(
        ethereum_validator_key(mnemonic, password, number),
        ethereum_validator_key(mnemonic, "another passphrase"),
        mnemonic=mnemonic, address_limit=number + 1, wallet_type="ethereumvalidator",
    )
