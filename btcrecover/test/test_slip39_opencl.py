"""Tests for the SLIP-39 OpenCL kernel (slip39.cl) and wallet dispatch.

The kernel runs the passphrase-dependent half of SLIP-39 recovery (the four
Feistel rounds of PBKDF2-SHA256 that decrypt the interpolated encrypted
master secret) and pre-filters candidates with the master-secret checksum.
"""

import hashlib
import unittest
from unittest import mock


def has_any_opencl_devices():
    try:
        import pyopencl as cl
        for platform in cl.get_platforms():
            if platform.get_devices():
                return True
    except Exception:
        pass
    return False


skipUnlessOpenCL = unittest.skipUnless(
    has_any_opencl_devices(), "requires OpenCL and a compatible device"
)

import shamir_mnemonic.shamir
from shamir_mnemonic.constants import (
    BASE_ITERATION_COUNT,
    CUSTOMIZATION_STRING_ORIG,
    ID_LENGTH_BITS,
    ROUND_COUNT,
)
from shamir_mnemonic.utils import bits_to_bytes


def make_ems(secret_len=16, e=0, passphrase=b"test-passphrase", identifier=0x35E8):
    """Build a spec-layout encrypted master secret:
    secret || sha256(secret)[:2] || e || uuid(3)."""
    secret = hashlib.sha256(b"slip39-kernel-test-" + bytes([secret_len])).digest()[
        :secret_len
    ]
    master_secret = (
        secret
        + hashlib.sha256(secret).digest()[:2]
        + bytes([e])
        + b"\x01\x02\x03"
    )
    ems = shamir_mnemonic.shamir.EncryptedMasterSecret.from_master_secret(
        master_secret, passphrase, identifier, False, e
    )
    salt0 = CUSTOMIZATION_STRING_ORIG + identifier.to_bytes(
        bits_to_bytes(ID_LENGTH_BITS), "big"
    )
    salt = salt0 + ems.ciphertext
    iters = (BASE_ITERATION_COUNT << e) // ROUND_COUNT
    half = len(ems.ciphertext) // 2
    return ems, salt, iters, half


@skipUnlessOpenCL
class TestSLIP39Kernel(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from lib.opencl_brute import opencl

        cls.algo = opencl.opencl_algos(
            0, 0, False, inv_memory_density=1, openclDevice=0, workgroupsize=1024
        )

    def _run(self, ems, salt, iters, half, candidates):
        ctx = self.algo.cl_slip39_init(128, len(salt))
        return self.algo.cl_slip39(ctx, candidates, salt, iters, half)

    def test_finds_passphrase(self):
        ems, salt, iters, half = make_ems()
        cands = [f"wrong-{i}".encode() for i in range(60)]
        cands[42] = b"test-passphrase"
        self.assertEqual(self._run(ems, salt, iters, half, cands), [42])

    def test_no_false_positives(self):
        ems, salt, iters, half = make_ems()
        cands = [f"none-{i}".encode() for i in range(200)]
        self.assertEqual(self._run(ems, salt, iters, half, cands), [])

    def test_32_byte_secret(self):
        ems, salt, iters, half = make_ems(secret_len=32)
        cands = [f"pw-{i}".encode() for i in range(40)]
        cands[7] = b"test-passphrase"
        self.assertEqual(self._run(ems, salt, iters, half, cands), [7])

    def test_long_passphrase(self):
        # >63-byte passphrases take the SHA-256(key) long-key path
        ems, salt, iters, half = make_ems(passphrase=b"L" * 70)
        cands = [f"pw-{i}".encode() for i in range(20)]
        cands[3] = b"L" * 70
        self.assertEqual(self._run(ems, salt, iters, half, cands), [3])

    def test_multi_chunk_batch(self):
        # batch larger than the work-group size exercises the chunked run
        ems, salt, iters, half = make_ems()
        cands = [f"pw/{i}".encode() for i in range(2500)]
        cands[2499] = b"test-passphrase"
        self.assertEqual(self._run(ems, salt, iters, half, cands), [2499])


class TestSLIP39WalletFallback(unittest.TestCase):
    """The wallet's OpenCL entry point must fall back to CPU when the
    kernel was rejected (opencl_algo still an int), e.g. for non-spec or
    extendable share sets."""

    def test_opencl_algo_int_falls_back_to_cpu(self):
        import btcrecover.btcrpass.wallets as wallets

        ems, _salt, _iters, _half = make_ems()
        wallet = wallets.WalletSLIP39.__new__(wallets.WalletSLIP39)
        wallet._ems = ems
        wallet.opencl = True
        wallet.opencl_algo = -1  # rejected by opencl_helpers
        with mock.patch.object(
            wallet,
            "_return_verified_password_or_false_cpu",
            return_value=("x", 1),
        ) as cpu:
            self.assertEqual(
                wallet._return_verified_password_or_false_opencl(["x"]),
                ("x", 1),
            )
            cpu.assert_called_once_with(["x"])


if __name__ == "__main__":
    unittest.main()
