"""Check the OpenCL hash kernels against hashlib at every input length.

Mistakes in a kernel's padding code only show up at particular password or salt
lengths, and they are silent: the right password is tried but never matches.
Inputs of every length are therefore hashed, on every OpenCL platform found.
"""

import functools
import hashlib
import os
import re
import sys
import unittest

from lib.opencl_brute import buffer_structs as buffer_structs_module
from lib.opencl_brute.buffer_structs import buffer_structs

MAX_HASH_LEN = 119  # the longest input the host code accepts for one hash


@functools.lru_cache
def opencl_platforms():
    """Return (index, name) for every OpenCL platform that has a working device."""
    if os.environ.get("BTCRECOVER_SKIP_GPU_TESTS") == "1":
        return []
    try:
        import pyopencl as cl

        platforms = cl.get_platforms()
    except Exception:
        return []
    working = []
    for index, platform in enumerate(platforms):
        try:
            cl.CommandQueue(cl.Context(platform.get_devices()[:1]))
        except Exception as e:
            print("warning: not testing", platform.name, "-", e, file=sys.stderr)
        else:
            working.append((index, platform.name))
    return working


def sample_bytes(length, seed=0):
    """Return *length* bytes of varied, printable, non-repeating text."""
    return bytes(33 + (i * 7 + i // 90 + length + seed) % 90 for i in range(length))


class TestKernelSource(unittest.TestCase):
    """Check the kernels' source code, which doesn't need OpenCL."""

    # Array sizes in words, e.g. "ceilDiv(0, wordSize)"
    EMPTY_BUFFER = re.compile(r"ceilDiv\(\s*0\s*,")

    def test_no_empty_buffers(self):
        # AMD's compiler rejects zero-length arrays, unlike NVIDIA's and PoCL's
        for name, specify in (
            ("md5", buffer_structs.specifyMD5),
            ("sha1", buffer_structs.specifySHA1),
            ("sha256", functools.partial(buffer_structs.specifySHA2, hashDigestSize_bits=256)),
            ("sha512", functools.partial(buffer_structs.specifySHA2, hashDigestSize_bits=512)),
        ):
            for salt_size in (0, 1, 32):
                with self.subTest(name=name, salt_size=salt_size):
                    structs = buffer_structs()
                    specify(self=structs, max_salt_bytes=salt_size)
                    self.assertNotRegex(structs.code, self.EMPTY_BUFFER)
                    self.assertGreaterEqual(structs.saltBufferSize_bytes, salt_size)
                    self.assertEqual(structs.saltBufferSize_bytes % structs.wordSize, 0)

    def test_no_empty_buffers_in_kernel_files(self):
        folder = os.path.join(os.path.dirname(buffer_structs_module.__file__), "worker", "generic")
        kernels = [name for name in os.listdir(folder) if name.endswith(".cl")]
        self.assertTrue(kernels)
        for name in kernels:
            with self.subTest(name=name), open(os.path.join(folder, name)) as kernel:
                self.assertNotRegex(kernel.read(), self.EMPTY_BUFFER)


@unittest.skipUnless(opencl_platforms(), "requires OpenCL and a compatible device")
class TestOpenCLHashLengths(unittest.TestCase):

    def check_on_all_platforms(self, check):
        from lib.opencl_brute import opencl

        for index, name in opencl_platforms():
            with self.subTest(platform=name):
                check(lambda: opencl.opencl_algos(index, 0, False, workgroupsize=512))

    def assert_hashes_equal(self, results, expected, lengths, what):
        self.assertEqual(len(results), len(expected))
        wrong = [
            length
            for length, result, correct in zip(lengths, results, expected)
            if bytes(result) != correct
        ]
        self.assertEqual(wrong, [], "wrong hashes for these " + what)

    def check_plain_hash(self, name):
        lengths = range(1, MAX_HASH_LEN + 1)
        passwords = [sample_bytes(length) for length in lengths]
        expected = [hashlib.new(name, password).digest() for password in passwords]

        def check(new_algo):
            algo = new_algo()
            context = getattr(algo, "cl_" + name + "_init")()
            results = getattr(algo, "cl_" + name)(context, passwords)
            self.assert_hashes_equal(results, expected, lengths, "password lengths")

        self.check_on_all_platforms(check)

    def check_pbkdf2_passwords(self, name, salt_len, max_password_len, dklen=32):
        lengths = range(1, max_password_len + 1)
        passwords = [sample_bytes(length) for length in lengths]
        salt = sample_bytes(salt_len, seed=5)
        expected = [
            hashlib.pbkdf2_hmac(name, password, salt, 3, dklen)
            for password in passwords
        ]

        def check(new_algo):
            algo = new_algo()
            context = algo.cl_pbkdf2_init(name, salt_len, dklen)
            results = algo.cl_pbkdf2(context, passwords, salt, 3, dklen)
            self.assert_hashes_equal(results, expected, lengths, "password lengths")

        self.check_on_all_platforms(check)

    def check_pbkdf2_salts(self, name, salt_lengths, dklen=32):
        password = sample_bytes(12)

        def check(new_algo):
            algo = new_algo()
            # Sizes the salt buffer for the longest salt, as a wallet would
            context = algo.cl_pbkdf2_init(name, max(salt_lengths), dklen)
            salts = [sample_bytes(length, seed=5) for length in salt_lengths]
            results = [
                algo.cl_pbkdf2(context, [password], salt, 3, dklen)[0]
                for salt in salts
            ]
            expected = [
                hashlib.pbkdf2_hmac(name, password, salt, 3, dklen) for salt in salts
            ]
            self.assert_hashes_equal(results, expected, salt_lengths, "salt lengths")

        self.check_on_all_platforms(check)

    def check_pbkdf2_salt_list(self, salt_lengths, dklen, fast):
        """One password (a mnemonic) with many salts (passphrases)."""
        salts = [sample_bytes(length, seed=5) for length in salt_lengths]

        def check(new_algo):
            for password_len in (47, 112, 129, 300):
                password = sample_bytes(password_len)
                algo = new_algo()
                context = algo.cl_pbkdf2_saltlist_init(
                    "sha512", password_len, dklen, fast=fast
                )
                results = algo.cl_pbkdf2_saltlist(context, password, salts, 3, dklen)
                expected = [
                    hashlib.pbkdf2_hmac("sha512", password, salt, 3, dklen)
                    for salt in salts
                ]
                self.assert_hashes_equal(
                    results, expected, salt_lengths,
                    "salt lengths, with a password of {} bytes".format(password_len),
                )

        self.check_on_all_platforms(check)

    def test_md5(self):
        self.check_plain_hash("md5")

    def test_sha1(self):
        self.check_plain_hash("sha1")

    def test_sha256(self):  # e.g. brainwallets
        self.check_plain_hash("sha256")

    def test_pbkdf2_md5_password_lengths(self):
        self.check_pbkdf2_passwords("md5", 16, 300)

    def test_pbkdf2_sha1_password_lengths(self):  # e.g. Blockchain.com v2 and v3
        self.check_pbkdf2_passwords("sha1", 16, 300)

    def test_pbkdf2_sha256_password_lengths(self):  # e.g. MetaMask
        self.check_pbkdf2_passwords("sha256", 32, 300)

    def test_pbkdf2_sha256_generic_password_lengths(self):
        self.check_pbkdf2_passwords("sha256", 80, 300)

    def test_pbkdf2_sha512_password_lengths(self):  # e.g. BIP39 seeds
        self.check_pbkdf2_passwords("sha512", 32, 300, dklen=64)

    def test_pbkdf2_sha512_96_byte_keys(self):  # e.g. Cardano
        self.check_pbkdf2_passwords("sha512", 16, 300, dklen=96)

    def test_pbkdf2_sha512_salt_list(self):  # e.g. BIP39 passphrases
        self.check_pbkdf2_salt_list(range(1, 257), dklen=64, fast=True)

    def test_pbkdf2_sha512_generic_salt_list(self):
        self.check_pbkdf2_salt_list(range(1, 129), dklen=64, fast=False)

    def test_hash_iterations(self):  # e.g. Bitcoin Core, which starts with a hash
        def check(new_algo):
            for name, word_size in (("sha256", 4), ("sha512", 8)):
                digests = [hashlib.new(name, bytes([i])).digest() for i in range(50)]
                expected = []
                for digest in digests:
                    for _ in range(7):
                        digest = hashlib.new(name, digest).digest()
                    expected.append(digest)
                algo = new_algo()
                context = algo.cl_hash_iterations_init(name)
                hash_size = len(digests[0]) // word_size
                results = algo.cl_hash_iterations(context, digests, 7, hash_size)
                self.assert_hashes_equal(results, expected, range(50), "digests")

        self.check_on_all_platforms(check)

    def test_pbkdf2_sha1_salt_lengths(self):
        self.check_pbkdf2_salts("sha1", range(1, 101))

    def test_pbkdf2_sha256_salt_lengths(self):
        self.check_pbkdf2_salts("sha256", range(1, 33))

    def test_pbkdf2_sha256_long_salt_lengths(self):  # e.g. WarpWallet emails
        self.check_pbkdf2_salts("sha256", range(1, 65))
        self.check_pbkdf2_salts("sha256", range(1, 101))


if __name__ == "__main__":
    unittest.main()
