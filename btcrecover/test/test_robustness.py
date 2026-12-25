# test_robustness.py -- a search must survive problems, and never lose a result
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

"""Cause the problems which can happen during a search that takes days.

A search must not end, hang or lose a password it has found because of something
that can be handled, and it must never claim to have checked passwords which it
hasn't. Many of these tests run the real programs, with output that is redirected
like Windows does it by default (code page 1252).
"""

import contextlib
import io
import os
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest import mock

from btcrecover import btcrpass, safe_output
from btcrecover.btcrpass import _engine, wallet_dump
from btcrecover.test import wallet_generators
from btcrecover.test.test_cli_usage import REPO, can_load_protobuf
from lib import progressbar

UNUSUAL_PASSWORD = "пароль-密码"  # not in code page 1252
JAPANESE_MNEMONIC = wallet_generators.bip39_mnemonic(bytes(range(16)), "ja")


class RobustnessTest(unittest.TestCase):
    timeout = 120

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = folder.name

    def path(self, name):
        return os.path.join(self.folder, name)

    def write(self, name, content, encoding="utf_8"):
        with open(self.path(name), "w", encoding=encoding, newline="\n") as file:
            file.write(content)
        return self.path(name)

    def read(self, name):
        with open(self.path(name), encoding="utf_8") as file:
            return file.read()

    def program(self, script, *arguments, current_folder=None, **environment):
        """Return a function which runs one of the programs, to be passed to run()"""
        env = dict(os.environ, BTCRECOVER_AUTO_BACKEND="0", PYTHONIOENCODING="cp1252", **environment)
        env.pop("PYTHONUTF8", None)

        def run():
            process = subprocess.run(
                [sys.executable, os.path.join(REPO, script), "--dsw", *arguments],
                cwd=current_folder or self.folder, env=env, capture_output=True, stdin=subprocess.DEVNULL,
                timeout=self.timeout, encoding="cp1252", errors="replace")
            process.output = process.stdout + process.stderr
            return process
        return run

    def btcrecover(self, *arguments, **environment):
        return self.program("btcrecover.py", "--skip-pre-start", "--no-progress", *arguments, **environment)

    def run_all(self, *programs, traceback=False):
        """Run several programs at the same time, because each of them takes a while to start"""
        with ThreadPoolExecutor(8) as executor:
            processes = list(executor.map(lambda program: program(), programs))
        for process in processes:
            if not traceback:
                self.assertNotIn("Traceback", process.output)
        return processes

    @contextlib.contextmanager
    def captured(self):
        """Capture the output of this process, and return it as a list with one item"""
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            yield output

    def search(self, arguments, passwords, wallet=None, **files):
        """Search in this process; returns (the result of main(), the output)"""
        with self.captured() as output:
            btcrpass.parse_arguments(
                ["--passwordlist", "__funccall", "--threads", "1", "--skip-pre-start", "--no-progress",
                 "--backend", "cpu", "--disable-save-possible-passwords", *arguments],
                wallet=wallet, passwordlist=io.StringIO("\n".join(passwords) + "\n"),
                disable_security_warning_param=True, **files)
            result = btcrpass.main()
        return result, output.getvalue()


class BrokenStream(io.StringIO):
    encoding = "ascii"

    def write(self, text):
        raise OSError("disk full")


class AsciiStream(io.StringIO):
    encoding = "ascii"

    def write(self, text):
        text.encode("ascii")
        return super().write(text)


class TestFoundResults(RobustnessTest):
    """Once the password has been found, nothing is allowed to discard it"""

    def test_password_which_cannot_be_printed(self):
        passwords = self.write("passwords.txt", "wrong\n" + UNUSUAL_PASSWORD + "\n")
        wallet = wallet_generators.blockchain(UNUSUAL_PASSWORD, 3).arguments(self.folder)
        process, listed = self.run_all(
            self.btcrecover("--threads", "1", *wallet, "--passwordlist", passwords),
            self.program("btcrecover.py", "--listpass", "--passwordlist", passwords))
        self.assertIn("Password found: '" + ascii(UNUSUAL_PASSWORD)[1:-1] + "'", process.stdout)
        self.assertIn("'" + UNUSUAL_PASSWORD.encode("ascii", "xmlcharrefreplace").decode() + "'", process.stdout)
        self.assertEqual(process.returncode, 0)

        # A list of passwords must not be changed without a warning
        self.assertIn("PYTHONUTF8", listed.stderr)
        self.assertIn("2 password combinations", listed.stderr)

    def test_seed_which_cannot_be_printed(self):
        address = wallet_generators.bip32_address(
            wallet_generators.bip39_seed(JAPANESE_MNEMONIC, ""), -45, -1, -1, 0, 0)
        seeds = self.write("seeds.txt", JAPANESE_MNEMONIC + "\n")
        arguments = ("--no-gui", "--no-pause", "--wallet-type", "bip39", "--addrs", address, "--addr-limit", "1",
                     "--mnemonic-length", "12", "--language", "ja", "--skip-pre-start", "--threads", "1")
        process, batch = self.run_all(
            self.program("seedrecover.py", "--seedlist", seeds, *arguments, current_folder=REPO),
            self.program("seedrecover_batch.py", "--batch-file", seeds, *arguments, current_folder=REPO))
        html = "HTML Encoded Seed: " + JAPANESE_MNEMONIC.encode("ascii", "xmlcharrefreplace").decode()
        for process in process, batch:
            self.assertIn("Seed found: " + ascii(JAPANESE_MNEMONIC)[1:-1], process.stdout)
            self.assertIn(html, process.stdout)
            self.assertEqual(process.returncode, 0)

    def test_log_of_possible_passwords(self):
        passwords = self.write("passwords.txt", "wrong\n" + UNUSUAL_PASSWORD + "\n")
        wallets = {
            "metamask": wallet_generators.metamask(UNUSUAL_PASSWORD, iterations=3),
            "metamask_mobile": wallet_generators.metamask_mobile(UNUSUAL_PASSWORD),
            "dogechain": wallet_generators.dogechain(UNUSUAL_PASSWORD, "CBC"),
        }
        programs = []
        for name, wallet in wallets.items():
            os.mkdir(self.path(name))
            programs.append(self.btcrecover(
                "--threads", "2", *wallet.arguments(self.path(name)), "--passwordlist", passwords,
                "--possible-passwords-file", self.path(name + ".log")))
        for name, process in zip(wallets, self.run_all(*programs)):
            with self.subTest(name):
                self.assertIn("Password found: ", process.stdout)
                self.assertIn("Found Password ==>" + UNUSUAL_PASSWORD, self.read(name + ".log"))
        self.assertNotIn("possible_passwords.log", os.listdir(self.folder))  # it's the default

    def test_unwritable_log_of_possible_passwords(self):
        """If the log can't be written any longer, it must not affect which passwords are correct"""
        for generator in wallet_generators.metamask, wallet_generators.dogechain:
            options = {"iterations": 3} if generator is wallet_generators.metamask else {"cipher": "CBC"}
            wallet = generator("correct", **options).load(self.folder, {
                "metamask": btcrpass.WalletMetamask, "dogechain": btcrpass.WalletDogechain}[generator.__name__])
            wallet._possible_passwords_file = self.path("missing/folder.log")
            with self.captured() as output:
                self.assertEqual(wallet.return_verified_password_or_false(["wrong", "correct"]), ("correct", 2))
            self.assertLessEqual(output.getvalue().count("Warning"), 1)

    def test_empty_password(self):
        """It must also be found if other passwords follow it"""
        wallet = wallet_generators.metamask("", iterations=3).load(self.folder, btcrpass.WalletMetamask)
        with mock.patch.object(wallet, "passwords_per_seconds", lambda seconds: 1):  # one password per batch
            (found, message), _ = self.search([], ["wrong", "", "another"], wallet)
        self.assertEqual(found, "")
        self.assertIsNone(message)

    def test_safe_print(self):
        for stdout, stderr, expected in (
            (io.StringIO(), io.StringIO(), "a é \n"),
            (AsciiStream(), io.StringIO(), "a \\xe9 \n"),
            (BrokenStream(), AsciiStream(), "a \\xe9 \n"),
            (None, io.StringIO(), "a é \n"),
        ):
            with mock.patch.object(sys, "stdout", stdout), mock.patch.object(sys, "stderr", stderr):
                self.assertTrue(safe_output.safe_print("a", "é", ""))
            working = stdout if stdout and not isinstance(stdout, BrokenStream) else stderr
            self.assertEqual(working.getvalue(), expected)
        with mock.patch.object(sys, "stdout", BrokenStream()), mock.patch.object(sys, "stderr", BrokenStream()):
            self.assertFalse(safe_output.safe_print("a"))

    def test_broken_output(self):
        """The password is also found if there's nothing left to display the progress, or anything else, on"""
        wallet = wallet_generators.metamask("correct", iterations=3).load(self.folder, btcrpass.WalletMetamask)
        real_update = progressbar.ProgressBar.update

        def broken_update(progress, value=None):
            if value:  # it still works at the start
                raise OSError("terminal is gone")
            real_update(progress, value)

        parse_arguments = btcrpass.parse_arguments

        def parse_arguments_with_progress(*args, **kwds):
            parse_arguments(*args, **kwds)
            _engine.have_progress = True  # by default, that's only the case in a terminal
            _engine.progressbar = progressbar

        with mock.patch.object(wallet, "passwords_per_seconds", lambda seconds: 1), \
                mock.patch.object(_engine, "parse_arguments", parse_arguments_with_progress), \
                mock.patch.object(progressbar.ProgressBar, "update", broken_update):
            (found, _), output = self.search([], ["wrong", "correct"], wallet)
            self.assertEqual(found, "correct")
            self.assertIn("can't display the progress any longer (terminal is gone)", output)


class TestDumps(RobustnessTest):
    """An error of --dump-wallet or --dump-privkeys must not discard the password"""

    @staticmethod
    def dumping_wallets():
        yield wallet_generators.dogechain("correct", "GCM"), btcrpass.WalletDogechain
        yield wallet_generators.dogechain("correct", "CBC"), btcrpass.WalletDogechain
        yield wallet_generators.metamask("correct", iterations=3), btcrpass.WalletMetamask
        yield wallet_generators.blockchain("correct", 3), btcrpass.WalletBlockchain
        yield wallet_generators.multibit("correct"), btcrpass.WalletMultiBit
        if can_load_protobuf():
            yield wallet_generators.bitcoinj("correct"), btcrpass.WalletBitcoinj
            yield wallet_generators.coinomi("correct"), btcrpass.WalletCoinomi
        yield wallet_generators.multibit_hd("correct"), btcrpass.WalletMultiBitHD

    def test_error_while_dumping(self):
        for generated, wallet_class in self.dumping_wallets():
            with self.subTest(wallet_class.__name__):
                wallet = generated.load(self.folder, wallet_class)
                wallet._savepossiblematches = False
                # (this can happen if e.g. a USB drive has been removed since the start)
                wallet._dump_privkeys_file = self.path("missing/folder.txt")
                (found, _), _ = self.search([], ["wrong", "correct"], wallet)
                self.assertEqual(found, "correct")
                self.assertEqual(len(btcrpass.result_notices), 1, btcrpass.result_notices)
                self.assertIn("No such file or directory", btcrpass.result_notices[0])
                wallet_dump.take_errors()

    def test_error_in_a_worker(self):
        """The reason must be displayed after the password, even though it's another process"""
        wallet = wallet_generators.metamask("correct", iterations=3)
        passwords = self.write("passwords.txt", "wrong\ncorrect\n")
        dump = self.path("keys.txt")
        # The folder is there at the start, but not when the password is found
        self.write("sitecustomize.py", (
            "import os, builtins\n"
            "real_open = open\n"
            "def broken_open(name, mode='r', *args, **options):\n"
            "    if name == {!r} and options:\n"
            "        raise OSError('disk full')\n"
            "    return real_open(name, mode, *args, **options)\n"
            "builtins.open = broken_open\n").format(dump))
        arguments = (*wallet.arguments(self.folder), "--passwordlist", passwords, "--dump-privkeys", dump)
        process, json_process = self.run_all(
            self.btcrecover("--threads", "2", *arguments, PYTHONPATH=self.folder),
            self.btcrecover("--threads", "2", "--json", *arguments, PYTHONPATH=self.folder))
        self.assertRegex(process.stdout, r"(?s)Password found: 'correct'.*couldn't be dumped to .*disk full")
        self.assertRegex(json_process.stdout, r'"password": "correct", "message": "[^"]*disk full"')

    def test_file_is_checked_at_the_start(self):
        wallet = wallet_generators.metamask("correct", iterations=3).arguments(self.folder)
        passwords = self.write("passwords.txt", "wrong\ncorrect\n")
        existing = self.write("existing.txt", "content")
        for option in "--dump-privkeys", "--dump-wallet":
            with self.subTest(option), self.captured(), self.assertRaises(SystemExit) as raised:
                btcrpass.parse_arguments(
                    [*wallet, "--passwordlist", passwords, option, self.path("missing/folder.txt")])
            self.assertIn("can't write to the " + option + " file", str(raised.exception))
        # Checking it must not change anything
        self.assertIsNone(wallet_dump.why_not_writable(existing))
        self.assertIsNone(wallet_dump.why_not_writable(self.path("new.txt")))
        self.assertEqual(self.read("existing.txt"), "content")
        self.assertNotIn("new.txt", os.listdir(self.folder))

    def test_data_extracts(self):
        """These have nothing to dump"""
        extracts = [wallet_generators.multibit("correct", extract=True),
                    wallet_generators.multibit_hd("correct", extract=True),
                    wallet_generators.bitcoinj("correct", extract=True)]
        for extract in extracts:
            with self.subTest(extract.wallet_class.__name__):
                arguments = extract.arguments(self.folder) + ["--dump-privkeys", self.path("keys.txt")]
                (found, _), output = self.search(arguments, ["wrong", "correct"])
                self.assertEqual(found, "correct")
                self.assertIn("nothing to dump", output)
                # If it isn't a search, that's an error
                with self.captured(), self.assertRaises(SystemExit) as raised:
                    btcrpass.parse_arguments(arguments + ["--correct-wallet-password", "correct"])
                self.assertIn("nothing to dump", str(raised.exception))

    def test_only_dumping(self):
        """It must not claim to be successful if there was an error"""
        wallet = wallet_generators.metamask("correct", iterations=3).arguments(self.folder)
        arguments = [*wallet, "--dump-privkeys", self.path("keys.txt"), "--correct-wallet-password", "correct"]
        with self.captured() as output, self.assertRaises(SystemExit) as raised:
            btcrpass.parse_arguments(arguments)
        self.assertIn("successfully dumped", output.getvalue())
        self.assertIn(wallet_generators.MNEMONIC, self.read("keys.txt"))
        with self.captured() as output, self.assertRaises(SystemExit) as raised, \
                mock.patch("json.dumps", side_effect=OSError("disk full")):
            btcrpass.parse_arguments(arguments)
        self.assertNotIn("successfully dumped", output.getvalue())
        self.assertIn("The password is correct, but", str(raised.exception))


class AutosaveFile(io.BytesIO):
    """An autosave file on a disk which can become full"""

    is_full = False

    def write(self, data):
        if self.is_full:
            raise OSError(28, "No space left on device")
        return super().write(data)

    def close(self):
        pass


class TestAutosaveErrors(RobustnessTest):
    """If the progress can't be saved, the search continues, and tries it again later"""

    def start(self, autosave_file, tokens="wrong\ncorrect", **files):
        extract = wallet_generators.metamask("correct", iterations=3, extract=True).arguments(self.folder)
        btcrpass.parse_arguments(
            ["--autosave", "__funccall" if autosave_file else self.path("search.autosave"),
             "--tokenlist", "__funccall", "--threads", "1", "--skip-pre-start", "--no-progress", "--backend", "cpu",
             "--disable-save-possible-passwords", *extract],
            autosave=autosave_file, tokenlist=io.StringIO(tokens), disable_security_warning_param=True)

    def saved_progress(self, autosave_file):
        with self.captured():
            _engine.load_savestate(autosave_file)
        return _engine.savestate["skip"]

    def test_password_is_found_while_the_disk_is_full(self):
        autosave_file = AutosaveFile()
        with self.captured() as output:
            self.start(autosave_file)
            autosave_file.is_full = True
            result = btcrpass.main()
        self.assertEqual(result, ("correct", None))
        self.assertIn("No space left on device", output.getvalue())
        self.assertRegex(output.getvalue(), r"couldn't be saved.*no progress.*--skip 1")

    def test_trying_again(self):
        autosave_file = AutosaveFile()
        with self.captured() as output:
            self.start(autosave_file)
            self.assertTrue(btcrpass.do_autosave(10))
            autosave_file.is_full = True
            self.assertFalse(btcrpass.do_autosave(20))
            self.assertFalse(btcrpass.do_autosave(30))
            self.assertEqual(output.getvalue().count("Warning: can't write to the autosave file"), 1)
            # A failed autosave must not have damaged the previous one
            self.assertEqual(self.saved_progress(AutosaveFile(autosave_file.getvalue())), 10)
            autosave_file.is_full = False
        with self.captured() as output:
            self.start(AutosaveFile())
            btcrpass.autosave_file = autosave_file
            btcrpass.autosave_error = "No space left on device"
            self.assertTrue(btcrpass.do_autosave(40))
            self.assertIn("can be written to again", output.getvalue())
        self.assertEqual(self.saved_progress(autosave_file), 40)

    @unittest.skipUnless(sys.platform == "win32", "only Windows prevents writing to locked files")
    def test_locked_file(self):
        """This is what a virus scanner or a sync client does"""
        import msvcrt
        name = self.path("search.autosave")
        with self.captured() as output:
            self.start(None)
            self.assertTrue(btcrpass.do_autosave(0))
            with open(name, "r+b") as other_program:
                msvcrt.locking(other_program.fileno(), msvcrt.LK_NBLCK, 100000)
                self.assertFalse(btcrpass.do_autosave(1))
                other_program.seek(0)
                msvcrt.locking(other_program.fileno(), msvcrt.LK_UNLCK, 100000)
            self.assertTrue(btcrpass.do_autosave(2))
            with open(name, "r+b") as other_program:
                msvcrt.locking(other_program.fileno(), msvcrt.LK_NBLCK, 100000)
                self.assertEqual(btcrpass.main()[0], "correct")
        self.assertRegex(output.getvalue(), r"couldn't be saved.*progress up to password #2")
        with open(name, "r+b") as autosave_file:
            self.assertEqual(self.saved_progress(autosave_file), 2)


if __name__ == "__main__":
    unittest.main()
