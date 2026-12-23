"""Check the OpenCL hash kernels against hashlib at every input length.

Mistakes in a kernel's padding code only show up at particular password or salt
lengths, and they are silent: the right password is tried but never matches.
Inputs of every length are therefore hashed, on every OpenCL platform found.
"""

import hashlib
import unittest

MAX_HASH_LEN = 119  # the longest input the host code accepts for one hash


def opencl_platforms():
    """Return (index, name) for every OpenCL platform that has a device."""
    try:
        import pyopencl as cl

        return [
            (index, platform.name)
            for index, platform in enumerate(cl.get_platforms())
            if platform.get_devices()
        ]
    except Exception:
        return []


def sample_bytes(length, seed=0):
    """Return *length* bytes of varied, printable, non-repeating text."""
    return bytes(33 + (i * 7 + i // 90 + length + seed) % 90 for i in range(length))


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

    def test_sha1(self):
        self.check_plain_hash("sha1")

    def test_sha256(self):  # e.g. brainwallets
        self.check_plain_hash("sha256")

    def test_pbkdf2_sha1_password_lengths(self):  # e.g. Blockchain.com v2 and v3
        self.check_pbkdf2_passwords("sha1", 16, 128)

    def test_pbkdf2_sha256_password_lengths(self):  # e.g. MetaMask
        self.check_pbkdf2_passwords("sha256", 32, 128)

    def test_pbkdf2_sha256_generic_password_lengths(self):
        self.check_pbkdf2_passwords("sha256", 80, 128)

    def test_pbkdf2_sha512_password_lengths(self):  # e.g. BIP39 seeds
        self.check_pbkdf2_passwords("sha512", 32, 256, dklen=64)

    def test_pbkdf2_sha1_salt_lengths(self):
        self.check_pbkdf2_salts("sha1", range(1, 101))

    def test_pbkdf2_sha256_salt_lengths(self):
        self.check_pbkdf2_salts("sha256", range(1, 33))

    def test_pbkdf2_sha256_long_salt_lengths(self):  # e.g. WarpWallet emails
        self.check_pbkdf2_salts("sha256", range(1, 65))
        self.check_pbkdf2_salts("sha256", range(1, 101))


if __name__ == "__main__":
    unittest.main()
