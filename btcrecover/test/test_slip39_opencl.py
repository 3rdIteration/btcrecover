"""Check the OpenCL kernel for SLIP39 passphrases against Trezor's library.

A wrong passphrase also gives a valid master secret, so there is no way to notice
a mistake in the kernel other than comparing its results.
"""

import unittest
from unittest import mock

from btcrecover import btcrpass
from btcrecover.test.test_opencl_hashes import opencl_platforms, sample_bytes

try:
    from shamir_mnemonic import cipher, constants
except ImportError:
    cipher = None

IDENTIFIER = 0x35E8


@unittest.skipUnless(cipher, "requires shamir_mnemonic")
@unittest.skipUnless(opencl_platforms(), "requires OpenCL and a compatible device")
class TestSLIP39Kernel(unittest.TestCase):

    def check(self, passphrases, secret_len, exponent=0, extendable=False):
        from lib.opencl_brute import opencl

        encrypted = sample_bytes(secret_len)
        if extendable:
            salt = encrypted
        else:
            salt = constants.CUSTOMIZATION_STRING_ORIG + IDENTIFIER.to_bytes(2, "big")
            salt += encrypted
        iterations = (constants.BASE_ITERATION_COUNT << exponent) // constants.ROUND_COUNT
        expected = [
            cipher.decrypt(encrypted, passphrase, exponent, IDENTIFIER, extendable)
            for passphrase in passphrases
        ]
        for index, name in opencl_platforms():
            with self.subTest(platform=name):
                algo = opencl.opencl_algos(index, 0, False, workgroupsize=512)
                context = algo.cl_slip39_init(128, len(salt), secret_len)
                results = algo.cl_slip39(
                    context, passphrases, salt, iterations, secret_len // 2
                )
                self.assertEqual(len(results), len(expected))
                wrong = [
                    len(passphrase) for passphrase, result, correct
                    in zip(passphrases, results, expected) if bytes(result) != correct
                ]
                self.assertEqual(wrong, [], "wrong for these passphrase lengths")

    def test_every_length(self):
        passphrases = [sample_bytes(length) for length in range(129)]
        for secret_len in (16, 32):
            for extendable in (False, True):
                with self.subTest(secret_len=secret_len, extendable=extendable):
                    self.check(passphrases, secret_len, extendable=extendable)

    def test_iteration_exponent(self):
        self.check([sample_bytes(length) for length in range(8)], 16, exponent=2)

    def test_more_than_one_batch(self):
        self.check([b"passphrase %d" % i for i in range(600)], 16)


class TestSLIP39WithoutOpenCL(unittest.TestCase):

    def test_uses_the_cpu(self):
        wallet = btcrpass.WalletSLIP39.__new__(btcrpass.WalletSLIP39)
        wallet.opencl = True
        wallet.opencl_algo = -1  # as if there is no kernel for this wallet
        with mock.patch.object(
            wallet, "_return_verified_password_or_false_cpu", return_value=("x", 1)
        ) as cpu:
            self.assertEqual(
                wallet._return_verified_password_or_false_opencl(["x"]), ("x", 1)
            )
            cpu.assert_called_once_with(["x"])


if __name__ == "__main__":
    unittest.main()
