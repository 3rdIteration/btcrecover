# test_cli_usage.py -- end-to-end command-line usage tests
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

"""End-to-end command-line usage tests.

These invoke seedrecover.py, btcrecover.py and walletfinder.py as real
subprocesses -- real argv, real files on disk, real exit codes -- which
catches user-facing plumbing bugs (argument handling, prompts/GUI reach,
friendly-error paths, autosave files) that the in-process test suites
miss. Fixtures are the same known-good ones used by test_seeds.py and
test_passwords.py.
"""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
WALLET_DIR = os.path.join(REPO, "btcrecover", "test", "test-wallets")
PY = sys.executable


def can_load_coincurve():
    try:
        import coincurve  # noqa: F401
        return True
    except ImportError:
        return False


def can_load_protobuf():
    # Loading a bitcoinj wallet requires the generated protobuf module, which in
    # turn requires the (optional) protobuf runtime.
    try:
        from btcrecover import bitcoinj_pb2  # noqa: F401
        return True
    except ImportError:
        return False


def can_load_py_crypto_hd_wallet():
    # solana (and several other HD wallet types) require the optional
    # py_crypto_hd_wallet module.
    try:
        import py_crypto_hd_wallet  # noqa: F401
        return True
    except ImportError:
        return False


# ---- known-good fixtures (mirroring test_seeds.py / test_passwords.py) ----
BIP39_MNEMONIC = ("certain come keen collect slab gauge photo inside "
                  "mechanic deny leader drop")
BIP39_ADDR = "1AiAYaVJ7SCkDeNqgFz7UDecycgzb6LoT3"
ETH_MNEMONIC = "cable top mango offer mule air lounge refuse stove text cattle opera"
ETH_ADDR = "0x9544a5BD7D9AACDc0A12c360C1ec6182C84bab11"
SOLANA_MNEMONIC = ("legal winner thank year wave sausage worth useful "
                   "legal winner thank yellow")
SOLANA_ADDR = "BLeUXTx9thHGT7VJUtF9vHEmfMDgW1nnKZ9UVer2CoLX"
BITCOINJ_MNEMONIC = ("skin join dog sponsor camera puppy ritual diagram "
                     "arrow poverty boy elbow")
BITCOINJ_ADDR = "17Czu38CcLwWr8jFZrDJBHWiEDd2QWhPSU"
XRP_ADDR = "rJGNUmwiYDwXEsLzUFV9njhP3syrDvA6hs"
PASS_XPUB = ("xpub6D3uXJmdUg4xVnCUkNXJPCkk18gZAB8exGdQeb2rDwC5UJtraHHARSCc"
             "2Nz7rQ14godicjXiKxhUn39gbAw6Xb5eWb5srcbkhqPgAqoTMEY")
PASSPHRASE = "btcr-test-password"
BJ_DATA_EXTRACT = "bWI6oikebfNQTLk75CfI5X3svX6AC7NFeGsgTNXZfA=="


class CliTestBase(unittest.TestCase):
    timeout = 300

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="btcr-cli-")
        cls.tokenlist_good = os.path.join(cls.tmp, "tokens_good.txt")
        cls.tokenlist_wrong = os.path.join(cls.tmp, "tokens_wrong.txt")
        cls.passlist = os.path.join(cls.tmp, "passlist.txt")
        with open(cls.tokenlist_good, "w") as f:
            f.write("wrongpass1\nwrongpass2\n" + PASSPHRASE + "\n")
        with open(cls.tokenlist_wrong, "w") as f:
            f.write("wrongpass1\nwrongpass2\n")
        with open(cls.passlist, "w") as f:
            f.write("wrongpass\n" + PASSPHRASE + "\n")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def run_cli(self, script, args, must_contain=(), allow_rc=(0,),
                forbid_traceback=True):
        cmd = [PY, os.path.join(REPO, script)] + args
        try:
            p = subprocess.run(cmd, cwd=REPO, capture_output=True, text=True,
                               timeout=self.timeout, encoding="utf-8",
                               errors="replace")
        except subprocess.TimeoutExpired:
            self.fail("timed out after %ds: %s" % (self.timeout, " ".join(cmd)))
        out = (p.stdout or "") + (p.stderr or "")
        self.assertIn(p.returncode, allow_rc,
                      "exit code %d, output tail:\n%s"
                      % (p.returncode, "\n".join(out.splitlines()[-20:])))
        outl = out.lower()
        for s in must_contain:
            self.assertIn(s.lower(), outl, "output tail:\n"
                          + "\n".join(out.splitlines()[-20:]))
        if forbid_traceback:
            self.assertNotIn("traceback (most recent call last)", outl,
                             "raw traceback in output:\n"
                             + "\n".join(out.splitlines()[-20:]))
        return out

    @staticmethod
    def wallet(name):
        return os.path.join(WALLET_DIR, name)


class Test01SeedrecoverCli(CliTestBase):
    # seedrecover runs headless with --no-gui (which requires explicit
    # --wallet-type / --addr-limit) and --no-pause, and --skip-pre-start
    # to keep the tests fast.
    base = ["--skip-pre-start", "--dsw", "--no-gui", "--no-pause"]

    def test_bip39_found(self):
        self.run_cli("seedrecover.py", self.base + [
            "--wallet-type", "bip39", "--addrs", BIP39_ADDR,
            "--addr-limit", "3", "--mnemonic", BIP39_MNEMONIC],
            must_contain=["found"])

    def test_ethereum_found(self):
        self.run_cli("seedrecover.py", self.base + [
            "--wallet-type", "ethereum", "--addrs", ETH_ADDR,
            "--addr-limit", "4", "--mnemonic", ETH_MNEMONIC],
            must_contain=["found"])

    @unittest.skipUnless(can_load_coincurve(), "requires coincurve")
    @unittest.skipUnless(can_load_py_crypto_hd_wallet(), "requires py_crypto_hd_wallet")
    def test_solana_found(self):
        self.run_cli("seedrecover.py", self.base + [
            "--wallet-type", "solana", "--addrs", SOLANA_ADDR,
            "--addr-limit", "2", "--mnemonic", SOLANA_MNEMONIC],
            must_contain=["found"])

    def test_bitcoinj_type_found(self):
        self.run_cli("seedrecover.py", self.base + [
            "--wallet-type", "bitcoinj", "--addrs", BITCOINJ_ADDR,
            "--addr-limit", "5", "--mnemonic", BITCOINJ_MNEMONIC],
            must_contain=["found"])

    def test_ripple_type_found(self):
        self.run_cli("seedrecover.py", self.base + [
            "--wallet-type", "ripple", "--addrs", XRP_ADDR,
            "--addr-limit", "3", "--mnemonic", BIP39_MNEMONIC],
            must_contain=["found"])

    def test_passphrase_list_found(self):
        self.run_cli("seedrecover.py", self.base + [
            "--wallet-type", "bip39", "--mpk", PASS_XPUB,
            "--addr-limit", "3",
            "--mnemonic", BIP39_MNEMONIC,
            "--passphrase-list", self.passlist], must_contain=["found"])

    def test_not_found(self):
        # a valid address (checksum OK) belonging to a different wallet;
        # --typos 0 limits the search to the exact guess (otherwise a
        # not-found run continues into the full multi-phase typo search)
        self.run_cli("seedrecover.py", self.base + [
            "--wallet-type", "bip39",
            "--addrs", "1FB1Zr39YefYVEQ8s3V9SWsaN8pxpLkboD",
            "--addr-limit", "3", "--typos", "0",
            "--mnemonic", BIP39_MNEMONIC],
            must_contain=["not found"], allow_rc=(0, 1))

    def test_unrecognizable_mnemonic_friendly_error(self):
        # words that don't clearly match any wordlist produce a friendly
        # "can't guess wordlist language" error (not a traceback)
        self.run_cli("seedrecover.py", self.base + [
            "--wallet-type", "bip39", "--addrs", BIP39_ADDR,
            "--addr-limit", "3",
            "--mnemonic", "clearly wrong words not bip39 at all nope "
                          "nope nope nope nope nope nope"],
            must_contain=["wordlist"], allow_rc=(1, 3))

    def test_invalid_wallet_type_friendly_error(self):
        self.run_cli("seedrecover.py", self.base + [
            "--wallet-type", "nosuchcoin", "--addrs", BIP39_ADDR,
            "--mnemonic", BIP39_MNEMONIC],
            must_contain=["wallet"], allow_rc=(1, 2, 3))

    def test_help(self):
        self.run_cli("seedrecover.py", ["--help"], must_contain=["usage"])


class Test02BtcrecoverCli(CliTestBase):
    base = ["--dsw", "--no-progress"]

    def test_electrum2_wallet_found(self):
        self.run_cli("btcrecover.py", self.base + [
            "--wallet", self.wallet("electrum2-wallet"),
            "--tokenlist", self.tokenlist_good], must_contain=["found"])

    def test_blockchain_wallet_found(self):
        self.run_cli("btcrecover.py", self.base + [
            "--wallet", self.wallet("blockchain-v2.0-wallet.aes.json"),
            "--tokenlist", self.tokenlist_good], must_contain=["found"])

    @unittest.skipUnless(can_load_protobuf(), "requires protobuf")
    def test_bitcoinj_wallet_found(self):
        self.run_cli("btcrecover.py", self.base + [
            "--wallet", self.wallet("bitcoinj-wallet.wallet"),
            "--tokenlist", self.tokenlist_good], must_contain=["found"])

    def test_data_extract_found(self):
        self.run_cli("btcrecover.py", self.base + [
            "--data-extract-string", BJ_DATA_EXTRACT,
            "--tokenlist", self.tokenlist_good], must_contain=["found"])

    def test_not_found(self):
        self.run_cli("btcrecover.py", self.base + [
            "--wallet", self.wallet("electrum2-wallet"),
            "--tokenlist", self.tokenlist_wrong],
            must_contain=["none are correct"], allow_rc=(0, 1))

    def test_listpass(self):
        self.run_cli("btcrecover.py", [
            "--listpass", "--tokenlist", self.tokenlist_good],
            must_contain=[PASSPHRASE])

    def test_listpass_typos(self):
        self.run_cli("btcrecover.py", [
            "--listpass", "--tokenlist", self.tokenlist_good, "--typos", "1"],
            must_contain=[PASSPHRASE])

    def test_autosave_and_restore(self):
        autosave = os.path.join(self.tmp, "bc.autosave")
        self.run_cli("btcrecover.py", self.base + [
            "--autosave", autosave,
            "--wallet", self.wallet("electrum2-wallet"),
            "--tokenlist", self.tokenlist_wrong],
            must_contain=["none are correct"], allow_rc=(0, 1))
        self.assertTrue(os.path.exists(autosave), "autosave file not created")
        # --restore must be the only option; the saved argv supplies the rest
        self.run_cli("btcrecover.py", ["--restore", autosave],
                     must_contain=["skipped all"], allow_rc=(0, 1))

    def test_missing_wallet_file_friendly_error(self):
        # Regression: used to raise a raw FileNotFoundError traceback
        self.run_cli("btcrecover.py", self.base + [
            "--wallet", os.path.join(self.tmp, "no-such-wallet"),
            "--tokenlist", self.tokenlist_good],
            must_contain=["could not be found"], allow_rc=(1, 3))

    def test_help(self):
        self.run_cli("btcrecover.py", ["--help"], must_contain=["usage"])


class Test03WalletfinderCli(CliTestBase):
    def test_help(self):
        self.run_cli("walletfinder.py", ["--help"], must_contain=["usage"])

    def test_folder_scan_finds_wallets(self):
        scan_dir = os.path.join(self.tmp, "scan")
        os.makedirs(scan_dir, exist_ok=True)
        shutil.copy(self.wallet("electrum2-wallet"), scan_dir)
        shutil.copy(self.wallet("blockchain-v2.0-wallet.aes.json"), scan_dir)
        self.run_cli("walletfinder.py",
                     ["--folder", scan_dir, "--skip-wallet-mode"],
                     must_contain=["electrum2-wallet"], allow_rc=(0, 1))


if __name__ == "__main__":
    unittest.main()
