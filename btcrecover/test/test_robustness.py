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
import json
import multiprocessing
import os
import pickle
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest import mock

from btcrecover import btcrpass, btcrseed, safe_output, text_files, worker_pool
from btcrecover.btcrpass import _engine, batch_check, password_count, wallet_dump
from btcrecover.test import wallet_generators
from btcrecover.test.test_cli_usage import REPO, can_load_protobuf

UNUSUAL_PASSWORD = "пароль-密码"  # not in code page 1252
JAPANESE_MNEMONIC = wallet_generators.bip39_mnemonic(bytes(range(16)), "ja")


def opencl_platforms():
    # (importing this module checks all of the GPUs, which only a few of the tests need)
    from btcrecover.test.test_opencl_hashes import opencl_platforms
    return opencl_platforms()


class RobustnessTest(unittest.TestCase):
    timeout = 120

    def setUp(self):
        # (a passwordlist stays open after a search in this process, so Windows can't delete it)
        folder = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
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
        if "--restore" not in arguments:  # (this must be the only option)
            arguments = ("--dsw", *arguments)

        def run():
            process = subprocess.run(
                [sys.executable, os.path.join(REPO, script), *arguments],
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
        # (not at the start of this file, because this module saves the current stderr when it's imported first)
        from lib import progressbar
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


class FakeWallet:
    """A wallet with the password "correct", which can't check those passwords with a "!" in them"""

    correct = "correct"
    opencl_algo = -1
    batch_size = 5

    def __init__(self):
        self.calls = []  # (uses the GPU, number of passwords)

    def passwords_per_seconds(self, seconds):
        return self.batch_size * 100 * seconds  # a batch takes 0.01 seconds

    def return_verified_password_or_false(self, passwords):
        uses_gpu = not isinstance(self.opencl_algo, int)
        self.calls.append((uses_gpu, len(passwords)))
        for count, password in enumerate(passwords, 1):
            self.verify(password, uses_gpu, len(passwords))
            if password == self.correct:
                return password, count
        return False, len(passwords)

    def verify(self, password, uses_gpu, batch_size):
        if "!" in password:
            raise ValueError("bad character in " + password)


class FakeGpuWallet(FakeWallet):
    """The GPU can check batches of up to 100 passwords, and none with a "#" in them"""

    opencl_algo = object()
    largest_batch = 100

    def verify(self, password, uses_gpu, batch_size):
        if uses_gpu and (batch_size > self.largest_batch or "#" in password):
            raise RuntimeError("clEnqueueNDRangeKernel failed: OUT_OF_RESOURCES")
        super().verify(password, uses_gpu, batch_size)


class TestBadPasswords(RobustnessTest):
    """If a password can't be checked, only this password is skipped, and the user gets to know about it"""

    def setUp(self):
        super().setUp()
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(self.folder)
        batch_check._gpu_failed_batches = 0
        batch_check._warned_about.clear()

    def test_correct_password_in_the_same_batch(self):
        (found, _), output = self.search([], ["a", "b!", "correct", "c"], FakeWallet())
        self.assertEqual(found, "correct")

    def test_skipped_passwords_are_reported(self):
        passwords = ["p%d%s" % (i, "!" if i in (3, 17, 18) else "") for i in range(1, 31)]
        # (because of this option, there usually isn't a file)
        with mock.patch.object(btcrpass.UncheckedPasswords, "__init__", autospec=True,
                               side_effect=lambda self, are_seeds, use_file, saved_state:
                               real_init(self, are_seeds, True, saved_state)):
            (found, message), output = self.search([], passwords, FakeWallet())
        self.assertIs(found, False)
        self.assertNotIn(btcrpass.searchfailedtext.strip(), message)
        self.assertIn("3 password(s) couldn't be checked because of an error (e.g. ValueError: bad character in p3!)",
                      message)
        self.assertIn("password #17 can't be checked", output)
        self.assertEqual(self.read("unchecked_passwords.txt"), "p3!\np17!\np18!\n")
        self.assertIn(self.path("unchecked_passwords.txt"), message)

        (found, message), output = self.search([], passwords[4:9], FakeWallet())
        self.assertEqual(message, btcrpass.searchfailedtext)  # they have all been checked
        os.remove("unchecked_passwords.txt")
        self.search([], passwords, FakeWallet())
        self.assertEqual(os.listdir(self.folder), [])  # with --disable-save-possible-passwords

    def test_all_fail(self):
        """If nothing works at all, it's pointless to continue for days"""
        (found, message), output = self.search([], ["%d!" % i for i in range(5000)], FakeWallet())
        self.assertIsNone(found)
        self.assertIsNone(message)
        self.assertRegex(output, "Interrupted after finishing password # 0")
        self.assertIn("The last 1,000 passwords all couldn't be checked", output)
        self.assertIn("The last error was ValueError: bad character", btcrpass.result_notices[0])

        # If this starts later, all of those have to be tried again
        with mock.patch.object(batch_check, "MAX_FAILURES", 2000):
            (found, _), output = self.search(
                [], ["%d%s" % (i, "!" if i >= 1000 else "") for i in range(5000)], FakeWallet())
        self.assertIsNone(found)
        self.assertRegex(output, "Interrupted after finishing password # 1000")

        # But a few passwords are not enough to tell
        (found, message), output = self.search([], ["1!", "2!"], FakeWallet())
        self.assertIs(found, False)
        self.assertIn("2 password(s) couldn't be checked", message)

    def test_skipped_passwords_are_remembered_in_autosave(self):
        autosave_file = AutosaveFile()
        arguments = ["--autosave", "__funccall", "--tokenlist", "__funccall", "--threads", "1", "--skip-pre-start",
                     "--no-progress", "--disable-save-possible-passwords", "--backend", "cpu", "--data-extract"]
        extract = wallet_generators.metamask("correct", iterations=3, extract=True).arguments(self.folder)[1]

        def start():
            btcrpass.parse_arguments(
                arguments, autosave=autosave_file, tokenlist=io.StringIO("one\ntwo!\nthree"), data_extract=extract,
                disable_security_warning_param=True)
            btcrpass.loaded_wallet = FakeWallet()
        with self.captured():
            start()
            found, message = btcrpass.main()
            self.assertRegex(message, r"password\(s\) couldn't be checked")
            failed = btcrpass.unchecked_passwords.failed
            self.assertGreater(failed, 0)
            start()
            btcrpass.savestate["skip"] = btcrpass.args.skip = 1  # as if it had been interrupted
            found, message = btcrpass.main()
        self.assertGreater(btcrpass.unchecked_passwords.failed, failed)

    def test_low_memory(self):
        """There might be more memory a few seconds later"""
        class Wallet(FakeWallet):
            errors = 3

            def verify(self, password, uses_gpu, batch_size):
                if password == "b" and self.errors:
                    self.errors -= 1
                    raise MemoryError

        with mock.patch("time.sleep") as sleep:
            result = batch_check.check(Wallet(), ["a", "b", "c"])
        self.assertEqual(result[:3], (False, 3, ()))
        self.assertEqual(sleep.call_count, 2)

    def test_wallet_which_exits(self):
        class Wallet(FakeWallet):
            def verify(self, password, uses_gpu, batch_size):
                sys.exit("this isn't supported")

        with self.assertRaisesRegex(batch_check.CheckingError, "this isn't supported"):
            batch_check.check(Wallet(), ["a"])

    def test_gpu_with_too_little_memory(self):
        wallet = FakeGpuWallet()
        with self.captured() as output:
            result = batch_check.check(wallet, ["p%d" % i for i in range(1000)] + ["correct"])
        self.assertEqual(result[:3], ("correct", 1001, ()))
        self.assertTrue(all(uses_gpu for uses_gpu, _ in wallet.calls))
        self.assertIn("OUT_OF_RESOURCES", output.getvalue())
        self.assertFalse(isinstance(wallet.opencl_algo, int))

    def test_password_which_the_gpu_cannot_check(self):
        for bad in 0, 5000, 32767:
            wallet = FakeGpuWallet()
            wallet.largest_batch = 32768
            passwords = ["p%d" % i for i in range(32768)]
            passwords[bad] = "p#"
            with self.captured():
                result = batch_check.check(wallet, passwords)
                self.assertEqual(result[:3], (False, 32768, ()))
                by_cpu = sum(count for uses_gpu, count in wallet.calls if not uses_gpu)
                self.assertLessEqual(by_cpu, 16)
                passwords[bad] = "p!"  # even the CPU can't do this one
                result = batch_check.check(wallet, passwords)
            self.assertEqual([item.position for item in result.unchecked], [bad])

    def test_gpu_which_stops_working(self):
        wallet = FakeGpuWallet()
        wallet.largest_batch = 0
        with self.captured() as output, \
                mock.patch("btcrecover.opencl_helpers.init_opencl_contexts") as restart:
            for batch in range(4):
                result = batch_check.check(wallet, ["p%d" % i for i in range(1000)] + ["correct"])
                self.assertEqual(result[:3], ("correct", 1001, ()))
            self.assertEqual(restart.call_count, 0)  # (it stopped before the end of the batch)
            for batch in range(4):
                result = batch_check.check(wallet, ["p%d" % i for i in range(1000)])
                self.assertEqual(result[:3], (False, 1000, ()))
        self.assertEqual(restart.call_count, 2)
        self.assertEqual(wallet.opencl_algo, -1)
        self.assertIn("doesn't work any longer", output.getvalue())
        self.assertEqual(wallet.calls[-1], (False, 1000))

    def test_real_gpu(self):
        """A line of a passwordlist which is too long for the OpenCL code"""
        platforms = opencl_platforms()
        if not platforms:
            self.skipTest("requires OpenCL")
        passwords = self.write("passwords.txt", "wrong\n" + "x" * 300 + "\ncorrect\n")
        wallet = wallet_generators.multibit("correct").arguments(self.folder)
        for platform, name in platforms:
            with self.subTest(name):
                process, = self.run_all(self.btcrecover(
                    *wallet, "--passwordlist", passwords, "--enable-opencl", "--opencl-platform", str(platform),
                    "--threads", "1", current_folder=REPO))
                self.assertIn("Password found: 'correct'", process.stdout)

    def test_unknown_words_in_electrum1_seeds(self):
        seed = "straight subject wild ask clean possible age hurt squeeze cost stuck softly"
        wrong = seed.replace("softly", "stuck")
        unknown = seed.replace("softly", "blockchain")
        arguments = ["--no-gui", "--no-pause", "--wallet-type", "electrum1", "--addr-limit", "1", "--mnemonic-length",
                     "12", "--skip-pre-start", "--threads", "1", "--no-progress"]
        good = self.write("good.txt", "\n".join((unknown, wrong, seed)))
        bad = self.write("bad.txt", "\n".join((unknown, wrong, unknown.replace("wild", "clean"))))
        address = "1FB1Zr39YefYVEQ8s3V9SWsaN8pxpLkboD"  # of another wallet
        found, not_found, json_result = self.run_all(
            self.program("seedrecover.py", *arguments, "--seedlist", good, "--addrs",
                         "12zAz6pAB6LhzGSZFCc6g9uBSWzwESEsPT", "--addr-limit", "3", current_folder=REPO),
            self.program("seedrecover.py", *arguments, "--seedlist", bad, "--addrs", address, current_folder=REPO),
            self.program("seedrecover.py", *arguments, "--seedlist", bad, "--addrs", address, "--json",
                         current_folder=REPO))
        self.assertIn("Seed found: " + seed, found.stdout)
        self.assertIn("the word 'blockchain' isn't in the word list", found.output)
        self.assertIn("2 seed(s) were skipped because they are invalid: the word 'blockchain'", not_found.output)
        self.assertRegex(json_result.stdout, r'"not_found".*2 seed\(s\) were skipped.*"unchecked": 0')

    def test_api_and_batch_script(self):
        """Seeds which couldn't be checked must not count as completed"""
        self.write("sitecustomize.py", (
            "import hmac, hashlib\n"
            "from btcrecover.btcrseed import bip39\n"
            "def broken(self, words): raise ValueError('broken')\n"
            "bip39.WalletBIP39._derive_seed = broken\n"))
        arguments = ["--no-gui", "--no-pause", "--wallet-type", "bip39",
                     "--addrs", "1FB1Zr39YefYVEQ8s3V9SWsaN8pxpLkboD", "--addr-limit", "1", "--typos", "0",
                     "--skip-pre-start", "--threads", "1"]
        seeds = self.write("seeds.txt", wallet_generators.MNEMONIC + "\n")
        environment = {"PYTHONPATH": os.pathsep.join((self.folder, REPO)), "current_folder": REPO}
        batch, json_result = self.run_all(
            self.program("seedrecover_batch.py", "--batch-file", seeds, *arguments, **environment),
            self.program("seedrecover.py", "--json", "--mnemonic", wallet_generators.MNEMONIC, *arguments,
                         **environment))
        self.assertIn("INCOMPLETE\t" + wallet_generators.MNEMONIC, self.read("seeds.txt.progress"))
        self.assertIn("1 seed(s) couldn't be checked", batch.output)
        self.assertIn('"unchecked": 1', json_result.stdout)


def press_ctrl_c():
    if sys.platform == "win32":
        signal.raise_signal(signal.SIGINT)
    else:
        signal.pthread_kill(threading.main_thread().ident, signal.SIGINT)


class CrashingWallet(FakeWallet):
    """A wallet which can make its process crash. This is copied to the worker processes, so it uses files to
    remember things, and to log which passwords have been checked."""

    batch_size = 10

    def __init__(self, folder, crash_at_start=0):
        super().__init__()
        self.folder = folder
        self.crash_at_start = crash_at_start
        self.main_process = os.getpid()

    def __setstate__(self, state):
        self.__dict__ = state
        for i in range(self.crash_at_start):
            if self.is_first_time("start%d" % i):
                os._exit(77)

    def is_first_time(self, name):
        try:
            os.close(os.open(os.path.join(self.folder, name), os.O_CREAT | os.O_EXCL))
            return True
        except FileExistsError:
            return False

    def return_verified_password_or_false(self, passwords):
        result = super().return_verified_password_or_false(passwords)
        with open(os.path.join(self.folder, "checked%d.txt" % os.getpid()), "a") as log:
            log.write("\n".join(passwords[:result[1]]) + "\n")
        return result

    def verify(self, password, uses_gpu, batch_size):
        kind = password.split("-")[0]
        if kind == "crash" or kind == "once" and self.is_first_time(password):
            assert os.getpid() != self.main_process
            os._exit(78)
        elif kind == "hang":
            time.sleep(1000)
        elif kind == "slow":
            time.sleep(0.02)
        super().verify(password, uses_gpu, batch_size)


class BlockedAtStartWallet(CrashingWallet):
    """The first of the new processes never finish reading their arguments"""

    def __init__(self, folder, blocked_count):
        super().__init__(folder)
        self.blocked_count = blocked_count
        self.unread = b"x" * 1000000  # more than what fits into the pipe for the arguments

    def __reduce__(self):
        # (the last item is only read after the function has returned)
        return load_blocked_wallet, (self.folder, self.blocked_count), self.__dict__


def load_blocked_wallet(folder, blocked_count):
    wallet = CrashingWallet(folder)
    for i in range(blocked_count):
        if wallet.is_first_time("blocked%d_%d" % (blocked_count, i)):
            time.sleep(30)
            os._exit(0)
    return wallet


# A search which has ended while all but one of its workers are still starting
SLOW_START_PROGRAM = """
import os, time
if __name__ != "__main__":
    try:
        os.close(os.open("first", os.O_CREAT | os.O_EXCL))
    except FileExistsError:
        time.sleep(8)
from btcrecover import worker_pool

def initialize(*_):
    pass

if __name__ == "__main__":
    import multiprocessing
    multiprocessing.set_start_method("spawn")
    worker_pool.EXIT_TIMEOUT = 3
    pool = worker_pool.WorkerPool(6, len, None, initialize, (b"x" * 1000000,))
    print([result.value for result in pool.imap(["a", "ab"])])
    start = time.monotonic()
    pool.close()
    print("closed" if time.monotonic() - start < 2.5 else "closed too slowly")
"""


class TestWorkers(RobustnessTest):
    """If a worker process dies, the search must not hang, and no passwords may be missed"""

    def setUp(self):
        super().setUp()
        # (walletfinder.py replaces this when it's imported, which run-all-tests.py does)
        previous_handler = signal.signal(signal.SIGINT, signal.default_int_handler)
        self.addCleanup(signal.signal, signal.SIGINT, previous_handler)
        if sys.platform != "win32" and "start" in self.id():
            # Wallets which crash at the start only work if they are copied to the new processes
            context = multiprocessing.get_context("spawn")
            patch = mock.patch.object(multiprocessing, "get_context", lambda method=None: context)
            patch.start()
            self.addCleanup(patch.stop)

    def search(self, passwords, wallet=None, threads=3, extra=()):
        self.wallet = wallet or CrashingWallet(self.folder)
        with self.captured() as output:
            btcrpass.parse_arguments(
                ["--passwordlist", "__funccall", "--threads", str(threads), "--skip-pre-start", "--no-progress",
                 "--backend", "cpu", "--disable-save-possible-passwords", *extra],
                wallet=self.wallet, passwordlist=io.StringIO("\n".join(passwords) + "\n"),
                disable_security_warning_param=True)
            self.start_time = time.monotonic()
            result = btcrpass.main()
        self.assertEqual(multiprocessing.active_children(), [])
        return result, output.getvalue()

    def checked(self):
        """Return the passwords which have been checked"""
        return {password for name in os.listdir(self.folder) if name.startswith("checked")
                for password in self.read(name).splitlines()}

    @staticmethod
    def passwords(count, **replaced):
        """Return a list of passwords, with some of them replaced: name_position=..."""
        passwords = ["p%d" % i for i in range(count)]
        for name, position in replaced.items():
            passwords[position] = name.replace("_", "-")
        return passwords

    def test_without_crashes(self):
        passwords = self.passwords(1000)
        (found, message), output = self.search(passwords)
        self.assertEqual((found, message), (False, btcrpass.searchfailedtext))
        self.assertEqual(self.checked(), set(passwords))
        (found, _), output = self.search(self.passwords(1000, correct=777))
        self.assertEqual(found, "correct")

    def test_crash(self):
        """This happens if e.g. a GPU driver crashes"""
        passwords = self.passwords(500, once_1=55, once_2=256, once_3=499)
        (found, message), output = self.search(passwords)
        self.assertEqual((found, message), (False, btcrpass.searchfailedtext))
        self.assertEqual(self.checked(), set(passwords))
        self.assertIn("a worker process has crashed (exit code 78)", output)

        (found, _), output = self.search(self.passwords(500, once_4=0, once_5=480, correct=481))
        self.assertEqual(found, "correct")

    def test_password_which_always_crashes(self):
        passwords = self.passwords(500, crash_1=55, crash_2=57, correct=350)
        (found, _), output = self.search(passwords)
        self.assertEqual(found, "correct")

        passwords = self.passwords(500, crash_1=55, crash_2=57)
        (found, message), output = self.search(passwords)
        self.assertIs(found, False)
        self.assertIn("2 password(s) couldn't be checked because of an error (e.g. it crashes the worker process",
                      message)
        self.assertIn("password #56 can't be checked", output)
        self.assertIn("password #58 can't be checked", output)
        self.assertEqual(set(passwords) - self.checked(), {"crash-1", "crash-2"})

    def test_everything_crashes(self):
        with mock.patch.object(worker_pool, "MAX_USELESS_RESTARTS", 3):
            (found, message), output = self.search(self.passwords(100)[:50] + ["crash-%d" % i for i in range(100)])
        self.assertIsNone(found)
        self.assertIsNone(message)
        self.assertRegex(output, "Interrupted after finishing password # 50")
        self.assertIn("The worker processes keep crashing (exit code 78)", output)
        self.assertLessEqual({"p%d" % i for i in range(50)}, self.checked())

    def test_killed_at_random(self):
        """Linux does this to free some memory. The process could be waiting or using a pipe at this moment."""
        passwords = ["slow-%d" % i for i in range(1500)]
        kills = []

        def kill():
            while len(kills) < 3 and not finished.wait(1.7):
                # (not one which is still starting, because that's not a crash: see test_some_workers_cannot_start)
                children = [child for child in multiprocessing.active_children()
                            if os.path.exists(self.path("checked%d.txt" % child.pid))]
                if children:
                    children[len(kills) % len(children)].kill()
                    kills.append(1)
        finished = threading.Event()
        killer = threading.Thread(target=kill)
        killer.start()
        (found, message), output = self.search(passwords, threads=4)
        finished.set()
        killer.join()
        self.assertEqual((found, message), (False, btcrpass.searchfailedtext))
        self.assertEqual(self.checked(), set(passwords))
        self.assertGreaterEqual(len(kills), 2)
        self.assertIn("a worker process has crashed", output)
        self.assertIn("done again by 3 new workers", output)  # after the second one, because this was soon after it

    def test_some_workers_cannot_start(self):
        """This happens if there isn't enough memory for all of them"""
        passwords = self.passwords(500)
        (found, message), output = self.search(passwords, CrashingWallet(self.folder, crash_at_start=2), threads=4)
        self.assertEqual((found, message), (False, btcrpass.searchfailedtext))
        self.assertEqual(self.checked(), set(passwords))
        self.assertIn("2 of 4 worker processes couldn't be started (exit code 77)", output)

    def test_no_worker_can_start(self):
        for wallet, start in (
            (CrashingWallet(self.folder, crash_at_start=100), multiprocessing.get_context().Process.start),
            (CrashingWallet(self.folder), mock.Mock(side_effect=OSError("not enough memory"))),
        ):
            with mock.patch.object(multiprocessing.get_context().Process, "start", start):
                (found, _), output = self.search(self.passwords(300, correct=299), wallet, threads=8)
            self.assertEqual(found, "correct")
            self.assertLessEqual(set(self.passwords(299)), self.checked())
            self.assertIn("The search continues in just one process", output)
            self.assertLess(len(os.listdir(self.folder)), 40)  # it didn't try it endlessly

    def test_process_which_is_blocked_while_it_starts(self):
        """With little memory, this can happen on Windows. The other workers must not wait for it."""
        passwords = self.passwords(300)
        with mock.patch.object(worker_pool, "EXIT_TIMEOUT", 1):
            (found, message), output = self.search(passwords, BlockedAtStartWallet(self.folder, 1), threads=3)
            self.assertEqual((found, message), (False, btcrpass.searchfailedtext))
            self.assertEqual(self.checked(), set(passwords))

            # If all of them are blocked, the search continues without them after a while
            with mock.patch.object(worker_pool, "START_TIMEOUT", 6):
                (found, _), output = self.search(self.passwords(300, correct=299),
                                                 BlockedAtStartWallet(self.folder, 100), threads=2)
        self.assertEqual(found, "correct")
        self.assertIn("can't be started (they are blocked)", output)

    def test_end_while_others_are_starting(self):
        """If a password is found this early, the other workers must not delay the end, or write a traceback"""
        script = self.write("slow_start.py", SLOW_START_PROGRAM)
        process, = self.run_all(self.program(script, PYTHONPATH=REPO))
        self.assertIn("[1, 2]", process.stdout)
        self.assertIn("closed", process.stdout.splitlines())
        self.assertEqual(process.stderr, "")

    def test_blocked_worker(self):
        """A password which has been found must be reported even if a worker is blocked"""
        passwords = self.passwords(500, hang=5, correct=200)
        with mock.patch.object(worker_pool, "MATCH_TIMEOUT", 2):
            (found, _), output = self.search(passwords)
        self.assertEqual(found, "correct")
        # The user can also end it
        timer = threading.Timer(5, press_ctrl_c)
        timer.start()
        (found, _), output = self.search(passwords)
        timer.cancel()
        self.assertEqual(found, "correct")
        self.assertLess(time.monotonic() - self.start_time, 30)

    def test_interruption(self):
        """Ctrl-C must also work while all of the workers are busy"""
        timer = threading.Timer(5, press_ctrl_c)
        timer.start()
        (found, message), output = self.search(self.passwords(500, hang_1=105, hang_2=205, hang_3=305))
        self.assertLess(time.monotonic() - self.start_time, 30)
        self.assertEqual((found, message), (None, None))
        self.assertIn("Interrupted after finishing password # 100", output)

    def test_interruption_which_is_ignored(self):
        """Another program which uses btcrecover can have its own handler for Ctrl-C"""
        passwords = ["slow-%d" % i for i in range(400)]
        pressed = []
        previous_handler = signal.signal(signal.SIGINT, lambda *_: pressed.append(1))
        self.addCleanup(signal.signal, signal.SIGINT, previous_handler)
        timer = threading.Timer(3, press_ctrl_c)
        timer.start()
        (found, message), output = self.search(passwords, threads=2)
        self.assertEqual(pressed, [1])
        self.assertEqual((found, message), (False, btcrpass.searchfailedtext))
        self.assertEqual(self.checked(), set(passwords))
        self.assertNotIn("worker process", output)

    def test_interruption_which_was_lost(self):
        """Python can raise the KeyboardInterrupt in a place where exceptions are ignored"""
        pool = worker_pool.WorkerPool(2, len, None, print, ())
        self.addCleanup(pool.close)
        with mock.patch("multiprocessing.connection.wait", side_effect=InterruptedError), \
                mock.patch.object(pool._generation.result_reader, "poll", return_value=False):
            with self.assertRaises(KeyboardInterrupt):
                pool._generation.receive()

    def test_connection_which_fails(self):
        passwords = self.passwords(500)
        receive = worker_pool._Generation.receive
        calls = []

        def broken_receive(generation, timeout=None):
            calls.append(1)
            if len(calls) == 20:
                generation.connection_error = OSError("invalid handle")
                return None
            return receive(generation, timeout)
        with mock.patch.object(worker_pool._Generation, "receive", broken_receive):
            (found, message), output = self.search(passwords)
        self.assertEqual((found, message), (False, btcrpass.searchfailedtext))
        self.assertEqual(self.checked(), set(passwords))
        self.assertIn("the connection to it has failed: invalid handle", output)

    def test_errors_of_the_generator(self):
        """These are raised after everything before them has been checked"""
        for error in ValueError("bad"), MemoryError(), SystemExit("exiting"):
            def tasks():
                for i in range(50):
                    yield ["p%d" % i]
                raise error
            pool = worker_pool.WorkerPool(2, len, None, print, ())
            results = []
            with self.assertRaises(type(error)):
                results.extend(pool.imap(tasks()))
            pool.close()
            results = []
            pool = worker_pool.WorkerPool(2, len, None, print, ())
            with self.assertRaises(type(error)):
                for result in pool.imap(tasks()):
                    results.append(result.value)
            pool.close()
            self.assertEqual(results, [1] * 50)

    def test_task_which_cannot_be_pickled(self):
        pool = worker_pool.WorkerPool(2, len, None, print, ())
        results = pool.imap([["a", "b"], [lambda: 0], ["c"]])
        self.assertEqual(next(results).value, 2)
        with self.assertRaisesRegex(Exception, "pickle"):
            next(results)
        pool.close()

    def test_gpu_after_a_crash(self):
        """If the GPU can't be used after a crash, the CPU continues"""
        self.addCleanup(setattr, _engine, "loaded_wallet", None)
        for is_replacement in False, True:
            wallet = FakeWallet()
            wallet.opencl_algo = 0
            wallet.opencl_devices = [0]
            _engine.loaded_wallet = None
            process = types.SimpleNamespace(name="SpawnProcess-1")
            with mock.patch("btcrecover.opencl_helpers.init_opencl_contexts", side_effect=RuntimeError("no memory")), \
                    mock.patch("multiprocessing.current_process", return_value=process), \
                    mock.patch.object(_engine, "set_process_priority_idle"), mock.patch("signal.signal"), \
                    mock.patch.object(safe_output, "ignore_output_errors"), self.captured() as output:
                if is_replacement:
                    btcrpass.start_worker(wallet, str, True)
                    self.assertEqual(btcrpass.check_batch(["a"])[:2], (False, 1))
                    self.assertIn("the GPU can't be used any longer", output.getvalue())
                else:
                    with self.assertRaisesRegex(btcrpass.WorkerInitializationError, "no memory"):
                        btcrpass.start_worker(wallet, str, False)
            _engine._worker_initialization_error = None

    def test_dynamic_count(self):
        """This hidden option made two processes read the same file, so passwords were missed. Now it's ignored."""
        passwords = self.write("passwords.txt", "".join("p%d\n" % i for i in range(20000)) + "correct\n")
        wallet = wallet_generators.metamask("correct", iterations=3).arguments(self.folder)
        for process in self.run_all(*(self.btcrecover(
                *wallet, "--passwordlist", passwords, "--dynamic-passwords-count", "--threads", threads)
                for threads in ("1", "2"))):
            self.assertIn("--dynamic-passwords-count is ignored", process.stdout)
            self.assertIn("Password found: 'correct'", process.stdout)


class TestOpenCLStart(RobustnessTest):
    """If OpenCL can't be started, there's an explanation instead of a traceback"""

    # This is executed at the start of every process, also of the workers
    SITECUSTOMIZE = """
import sys
def fail(*args, **kwds):
    raise error
if "{problem}" == "not installed":
    sys.modules["pyopencl"] = None
else:
    import pyopencl
    if "{problem}" == "no driver":
        error = pyopencl.LogicError("clGetPlatformIDs failed: PLATFORM_NOT_FOUND_KHR")
        pyopencl.get_platforms = fail
    elif "{problem}" == "no platforms":
        pyopencl.get_platforms = lambda: []
    elif "{problem}" == "broken driver":
        error = pyopencl.RuntimeError("CommandQueue failed: OUT_OF_HOST_MEMORY")
        pyopencl.CommandQueue = fail
    elif "{problem}" == "nothing works":
        error = pyopencl.RuntimeError("clEnqueueNDRangeKernel failed: OUT_OF_RESOURCES")
        pyopencl.enqueue_nd_range_kernel = fail
"""

    def setUp(self):
        super().setUp()
        self.platform = None
        if "installed" not in self.id():
            try:
                import pyopencl  # noqa: F401
            except ImportError:
                self.skipTest("requires PyOpenCL")
        if "driver_is_broken" in self.id() or "wrong_platform" in self.id():
            platforms = opencl_platforms()
            if not platforms:
                self.skipTest("requires OpenCL")
            self.platform = str(platforms[0][0])
        passwords = self.write("passwords.txt", "wrong\ncorrect\n")
        self.password_arguments = (
            "--dsw", "--no-progress", *wallet_generators.multibit("correct").arguments(self.folder),
            "--passwordlist", passwords)
        self.seed_arguments = (
            "--dsw", "--wallet-type", "bip39", "--addrs", "1AiAYaVJ7SCkDeNqgFz7UDecycgzb6LoT3", "--addr-limit", "1",
            "--typos", "1", "--no-progress", "--language", "en")
        self.seed = "certain come keen collect slab gauge photo inside mechanic deny leader drop"

    def start(self, problem, script, *arguments):
        """Return a function which runs a program on a computer with this problem, to be passed to run_all()"""
        folder = self.path(problem)
        os.makedirs(folder, exist_ok=True)
        self.write(os.path.join(folder, "sitecustomize.py"), self.SITECUSTOMIZE.replace("{problem}", problem))
        if self.platform and "--opencl-platform" not in arguments:
            arguments += "--opencl-platform", self.platform
        return self.program(script, *arguments, PYTHONPATH=folder)

    def check(self, message, *programs):
        for process in self.run_all(*programs):
            self.assertIn("Error: " + message, process.stderr)
            self.assertEqual(process.returncode, 1)
            self.assertNotIn("found:", process.stdout)

    def check_missing(self, problem, message):
        self.check(
            message,
            self.start(problem, "btcrecover.py", *self.password_arguments, "--enable-opencl"),
            self.start(problem, "btcrecover.py", *self.password_arguments, "--enable-opencl", "--opencl-platform", "0"),
            self.start(problem, "btcrecover.py", "--opencl-info"),
            self.start(problem, "seedrecover.py", *self.seed_arguments, "--mnemonic", self.seed, "--enable-opencl"),
            self.start(problem, "seedrecover.py", "--opencl-info"))
        process, = self.run_all(self.start(problem, "btcrecover.py", *self.password_arguments))
        self.assertIn("Password found: 'correct'", process.stdout)

    def test_not_installed(self):
        self.check_missing("not installed", "PyOpenCL can't be loaded")

    def test_no_driver(self):
        self.check_missing("no driver", "no OpenCL devices were found (clGetPlatformIDs failed")
        self.check("no supported GPUs found", self.start("no driver", "btcrecover.py", "--list-gpus"))

    def test_no_platforms(self):
        self.check_missing("no platforms", "no OpenCL devices were found.")

    def test_wrong_platform(self):
        self.check(
            "there is no OpenCL platform 99, only: 0 (",
            self.start("", "btcrecover.py", *self.password_arguments, "--enable-opencl", "--opencl-platform", "99"),
            self.start("", "seedrecover.py", *self.seed_arguments, "--mnemonic", self.seed, "--enable-opencl",
                       "--opencl-platform", "99"))

    def test_driver_is_broken(self):
        seeds = self.write("seeds.txt", self.seed + "\n" + self.seed + "\n")
        password_search = "btcrecover.py", *self.password_arguments, "--enable-opencl"
        seed_search = "seedrecover.py", *self.seed_arguments, "--mnemonic", self.seed, "--enable-opencl"
        self.check(
            "the search can't be started.",
            self.start("broken driver", *password_search, "--threads", "1"),  # (this fails in the benchmark)
            self.start("broken driver", *password_search, "--threads", "1", "--skip-pre-start"),
            self.start("broken driver", *password_search, "--threads", "2", "--skip-pre-start"),
            self.start("broken driver", *seed_search, "--threads", "1", "--skip-pre-start"),
            self.start("broken driver", *seed_search, "--threads", "2", "--skip-pre-start"),
            self.start("broken driver", "seedrecover_batch.py", *self.seed_arguments, "--batch-file", seeds,
                       "--enable-opencl", "--threads", "1"))
        for process in self.run_all(
                self.start("broken driver", *password_search, "--threads", "1", "--json"),
                self.start("broken driver", *seed_search, "--threads", "1", "--json")):
            result = json.loads(process.stdout)
            self.assertEqual(result["status"], "error")
            self.assertIn("OUT_OF_HOST_MEMORY", result["message"])

    def test_driver_is_broken_during_the_benchmark(self):
        """The search itself can do without the GPU"""
        process, = self.run_all(self.start(
            "nothing works", "btcrecover.py", *self.password_arguments, "--enable-opencl", "--threads", "1"))
        self.assertIn("the pre-start benchmark has failed", process.stderr)
        self.assertIn("Password found: 'correct'", process.stdout)


class TestValidSeeds(RobustnessTest):
    """--savevalidseeds waited forever if there were fewer than 10 seeds, and it didn't work with one thread"""

    def test_program(self):
        seeds = [wallet_generators.bip39_mnemonic(bytes([i] * 16)) for i in range(7)]
        wrong = [seed.rsplit(" ", 1)[0] + " zoo" for seed in seeds]
        seedlist = self.write("list.txt", "\n".join(sum(map(list, zip(seeds, wrong)), [])))
        japanese = [wallet_generators.bip39_mnemonic(bytes([i] * 16), "ja") for i in range(3)]
        japanese_list = self.write("japanese.txt", "\n".join(japanese))
        arguments = ["--no-gui", "--no-pause", "--wallet-type", "bip39", "--mnemonic-length", "12", "--skip-pre-start",
                     "--savevalidseeds-filesize", "3"]
        programs = [
            self.program("seedrecover.py", *arguments, "--language", language, "--seedlist", name, "--threads", threads,
                         "--savevalidseeds", self.path(prefix), current_folder=REPO)
            for language, name, threads, prefix in (
                ("en", seedlist, "1", "saved1"), ("en", seedlist, "2", "saved2"),
                ("ja", japanese_list, "1", "japanese"))]
        for process in self.run_all(*programs):
            self.assertIn("seeds with a valid checksum", process.output)
            self.assertEqual(process.returncode, 0)
        valid = seeds + list(filter(self.is_valid, wrong))
        for name in "saved1", "saved2":
            saved = [self.read("{}_000{}.txt".format(name, i)).splitlines() for i in range((len(valid) + 2) // 3)]
            self.assertEqual({len(lines) for lines in saved[:-1]}, {3})
            self.assertEqual(sorted(sum(saved, [])), sorted(valid))
        self.assertEqual(self.read("japanese_0000.txt").split("\n"), japanese + [""])

    @staticmethod
    def is_valid(seed):
        words = wallet_generators.bip39_word_list("en")
        bits = "".join("{:011b}".format(words.index(word)) for word in seed.split())
        entropy = int(bits[:128], 2).to_bytes(16, "big")
        return "{:08b}".format(wallet_generators.sha256(entropy)[0])[:4] == bits[128:]

    def test_errors(self):
        """The seeds which couldn't be saved must be tried again if the search is continued"""
        seeds = [tuple(wallet_generators.bip39_mnemonic(bytes([i] * 16)).split()) for i in range(6)]

        class Wallet(FakeWallet):
            _savevalidseeds = self.path("saved")
            _seedfilecount = 100
            batch_size = 2

            def return_verified_password_or_false(self, passwords):
                for seed in passwords:
                    btcrpass.save_valid_seed(seed)
                return False, len(passwords)

        write = btcrpass.ValidSeedsWriter.write
        calls = []

        def broken_write(writer, items):
            calls.append(1)
            if len(calls) == 3:
                raise OSError("disk full")
            write(writer, items)
        with mock.patch.object(btcrpass.ValidSeedsWriter, "write", broken_write):
            (found, _), output = self.search([], [" ".join(seed) for seed in seeds], Wallet())
        self.assertIsNone(found)
        self.assertIn("disk full", output)
        self.assertIn("Interrupted after finishing password # 4", output)


class TestWildcards(RobustnessTest):
    def test_backreference_at_the_start(self):
        """There's nothing which it could copy"""
        map_file = self.write("map.txt", "a 1\n")
        with self.captured():
            btcrpass.parse_arguments(["--listpass", "--tokenlist", "__funccall"], tokenlist=io.StringIO("a"),
                                     disable_security_warning_param=True)
        for text, expected in (
            ("%1,3b", [""]),
            ("%0,2b", [""]),
            ("%2bx", ["x"]),
            ("%1,3;2bab", ["ab"]),
            ("%0,2b%1,2[xy]", ["x", "y", "xx", "xy", "yx", "yy"]),
            ("%0,2ba%0,2b", ["a", "aa", "aaa"]),  # only the first one has nothing to copy
            ("%0,1[x]%0,2b", ["", "x", "xx", "xxx"]),
            ("a%1,3;2b", ["a", "aa", "aaa"]),  # this has always been like that
            ("%1,2;" + map_file + ";ba", ["a"]),
        ):
            with self.subTest(text):
                _engine.load_backreference_maps_from_token(text)
                passwords = list(btcrpass.expand_wildcards_generator(text))
                self.assertEqual(passwords, expected)
                if text != "%0,1[x]%0,2b" and map_file not in text:
                    self.assertEqual(password_count.count_expansions(text), len(expected))
        with self.captured():
            btcrpass.parse_arguments(["--listpass", "--tokenlist", "__funccall"],
                                     tokenlist=io.StringIO("%1,3b\n%0,2bword"), disable_security_warning_param=True)
        generated = [password for batch in btcrpass.password_generator(100) for password in batch]
        self.assertEqual(set(generated), {"", "word", "wordd", "worddd", "wordddd"})


class TestTextFiles(RobustnessTest):
    """Files which can't be read must be noticed, because otherwise their passwords wouldn't be tried"""

    def setUp(self):
        super().setUp()
        self.wallet = wallet_generators.metamask("correct é", iterations=3).arguments(self.folder)

    def parse(self, *arguments, **files):
        with self.captured() as output:
            btcrpass.parse_arguments([*self.wallet, "--disable-save-possible-passwords", *arguments],
                                     disable_security_warning_param=True, **files)
        return output.getvalue()

    def assert_exits(self, message, *arguments):
        with self.assertRaises(SystemExit) as raised:
            self.parse(*arguments)
        self.assertRegex(str(raised.exception), message)

    def test_encodings(self):
        """Windows PowerShell 5 creates UTF-16 files with ">", and Notepad can do this too"""
        encodings = {"utf_8": "", "utf_8_sig": "", "utf_16": "", "utf_16_le": "\ufeff", "utf_16_be": "\ufeff",
                     "utf_32": "", "utf_16_le_without_mark": "", "utf_16_be_without_mark": ""}
        programs = []
        for encoding, mark in encodings.items():
            name = self.write(encoding + ".txt", mark + "wrong\ncorrect é\nanother\n",
                              encoding.replace("_without_mark", ""))
            for option in "--passwordlist", "--tokenlist":
                if option == "--tokenlist":
                    name = self.write(encoding + "_tokens.txt", mark + "+ wrong correct\n+ %s\n+ é^\n".replace(
                        "é^", "é$"), encoding.replace("_without_mark", ""))
                with self.subTest(encoding=encoding, option=option):
                    self.parse(option, name, "--threads", "1", "--skip-pre-start", "--no-progress")
                    with self.captured():
                        self.assertEqual(btcrpass.main()[0], "correct é")

        self.assertEqual(text_files.detect_encoding(b""), "utf_8_sig")
        self.assertEqual(text_files.detect_encoding(b"a\0"), "utf_8_sig")
        self.assertEqual(text_files.detect_encoding(b"abc\0def\0" * 10), "utf_8_sig")

        # What PowerShell 5 really does
        if shutil.which("powershell"):
            subprocess.run(["powershell", "-NoProfile", "-Command", "'wrong', ('correct ' + [char]0xe9) > list.txt"],
                           cwd=self.folder, check=True, capture_output=True)
            process, = self.run_all(self.btcrecover(*self.wallet, "--passwordlist", "list.txt", "--threads", "1"))
            self.assertIn("Password found: 'correct é'", process.stdout)

    def test_other_encodings(self):
        """These can't be detected"""
        latin = self.write("latin.txt", "wrong\ncorrect é\nanother\n", "latin_1")
        good = self.write("good.txt", "one\ntwo\n")
        message = r"latin.txt' isn't a text file encoded in UTF-8 \(the problem is here: '.*correct \\xe9"
        self.assert_exits(message, "--tokenlist", latin)
        self.assert_exits(message, "--passwordlist", good, "--exclude-passwordlist", latin)
        self.assert_exits(message, "--passwordlist", good, "--typos-map", latin, "--typos", "1")
        self.assert_exits(message, "--passwordlist", good, "--wildcard-custom-list-j", latin)
        self.assert_exits(message, "--tokenlist", self.write("map_tokens.txt", "a%;" + latin + ";b"))

        # A single bad line of a passwordlist is ignored, but it must be mentioned at the end
        _, message = self.search_file(latin)
        self.assertNotIn(btcrpass.searchfailedtext.strip(), message)
        self.assertIn("1 line(s) of the passwordlist were ignored", message)
        _, message = self.search_file(good)
        self.assertEqual(message, btcrpass.searchfailedtext)

    def search_file(self, name):
        self.parse("--passwordlist", name, "--threads", "1", "--skip-pre-start", "--no-progress")
        with self.captured():
            return btcrpass.main()

    def test_every_line_is_ignored(self):
        """It used to claim that all passwords had been checked"""
        name = self.write("bad.txt", "é1\né2\né3\n", "latin_1")
        empty = self.write("empty.txt", "")
        with self.assertRaisesRegex(SystemExit, "every line of the passwordlist has been ignored"):
            self.search_file(name)
        process, empty_process = self.run_all(
            self.btcrecover(*self.wallet, "--passwordlist", name, "--threads", "2"),
            self.btcrecover(*self.wallet, "--passwordlist", empty, "--threads", "1"))
        self.assertIn("every line of the passwordlist has been ignored", process.stderr)
        self.assertNotIn("have been checked", process.output)
        self.assertEqual(process.returncode, 1)
        self.assertEqual(empty_process.returncode, 0)

    def test_files_which_do_not_exist(self):
        missing = self.path("missing.txt")
        good = self.write("good.txt", "one\ntwo\n")
        for arguments in (
            ["--passwordlist", missing],
            ["--tokenlist", missing],
            ["--passwordlist", good, "--exclude-passwordlist", missing],
            ["--passwordlist", good, "--typos-map", missing, "--typos", "1"],
            ["--passwordlist", good, "--wildcard-custom-list-e", missing],
            ["--tokenlist", self.write("map_tokens.txt", "a%;" + missing + ";b")],
            ["--tokenlist", good, "--autosave", self.path("missing/folder.txt")],
        ):
            with self.subTest(arguments):
                self.assert_exits("(No such file|does not exist|can't find)", *arguments)

        seed = ["--no-gui", "--no-pause", "--wallet-type", "bip39", "--addrs", "1FB1Zr39YefYVEQ8s3V9SWsaN8pxpLkboD",
                "--addr-limit", "1", "--skip-pre-start", "--language", "en", "--mnemonic-length", "12"]
        mnemonic = ["--mnemonic", wallet_generators.MNEMONIC]
        processes = self.run_all(
            self.program("btcrecover.py", "--restore", missing),
            self.program("btcrecover.py", *self.wallet, "--passwordlist", missing),
            self.program("btcrecover.py", "--bip39", *mnemonic, "--addressdb", missing, "--passwordlist", good),
            self.program("seedrecover.py", *seed, "--seedlist", missing),
            self.program("seedrecover.py", *seed, *mnemonic, "--pathlist", missing),
            self.program("seedrecover.py", *seed, *mnemonic, "--passphrase-list", missing))
        for process in processes:
            self.assertEqual(process.returncode, 1)
            self.assertRegex(process.stderr, "Error: .*No such file")

    def test_log_cannot_be_written(self):
        """The log of possible passwords is just an extra"""
        passwords = self.write("passwords.txt", "wrong\ncorrect é\n")
        process, = self.run_all(self.btcrecover(
            *self.wallet, "--passwordlist", passwords, "--threads", "1",
            "--possible-passwords-file", self.path("missing/folder.log")))
        self.assertIn("Password found: 'correct é'", process.stdout)
        self.assertIn("Warning: can't write possible matches", process.stderr)


class TestOtherFolder(RobustnessTest):
    """The programs must also work if they aren't started from the folder of the repository"""

    def test_seed_wallets(self):
        seed = wallet_generators.bip39_seed(wallet_generators.MNEMONIC, "")
        address = wallet_generators.bip32_address(seed, -45, -1, -1, 0, 0)
        arguments = ("--no-gui", "--no-pause", "--addr-limit", "1", "--typos", "0", "--skip-pre-start",
                     "--threads", "1", "--mnemonic", wallet_generators.MNEMONIC)
        found, pathlist = self.run_all(
            self.program("seedrecover.py", *arguments, "--wallet-type", "bip39", "--addrs", address),
            self.program("seedrecover.py", *arguments, "--wallet-type", "bip39", "--addrs", address,
                         "--pathlist", "derivationpath-lists/BTC.txt"))
        for process in found, pathlist:
            self.assertIn("Seed found: " + wallet_generators.MNEMONIC, process.stdout)
        # All of the other lists are loaded in the same way
        previous_folder = os.getcwd()
        self.addCleanup(os.chdir, previous_folder)
        os.chdir(self.folder)
        for name in os.listdir(os.path.join(REPO, "derivationpath-lists")):
            self.assertTrue(btcrseed.load_pathlist("./derivationpath-lists/" + name))
        # A file in the current folder takes precedence
        self.write("BTC.txt", "m/1\n")
        self.assertEqual(btcrseed.load_pathlist("BTC.txt"), ["m/1"])

    def test_passphrase_and_opencl(self):
        passwords = self.write("passwords.txt", "wrong\ncorrect\n")
        wallet = wallet_generators.bip39("correct").arguments(self.folder)
        programs = [self.btcrecover(*wallet, "--passwordlist", passwords, "--threads", "1")]
        platforms = opencl_platforms()
        if platforms:
            programs.append(self.btcrecover(
                *wallet_generators.metamask("correct", iterations=3).arguments(self.folder),
                "--passwordlist", passwords, "--threads", "1",
                "--enable-opencl", "--opencl-platform", str(platforms[0][0])))
        for process in self.run_all(*programs):
            self.assertIn("Password found: 'correct'", process.stdout)


class TestLongCommands(RobustnessTest):
    """The state in an autosave file contains the whole command, which can be very long"""

    def test_many_addresses(self):
        addresses = [wallet_generators.bitcoin_address(bytes(31) + bytes([i])) for i in range(1, 131)]
        tokens = self.write("tokens.txt", "one\ntwo\nthree\n")
        autosave = self.path("search.autosave")
        process, = self.run_all(self.btcrecover(
            "--brainwallet", "--autosave", autosave, "--tokenlist", tokens, "--threads", "1", "--addrs", *addresses))
        self.assertIn("none are correct", process.stdout)
        restored, = self.run_all(self.program("btcrecover.py", "--restore", autosave))
        self.assertIn("Skipped all 15 passwords", restored.stdout)

    def start(self, argv_length=100):
        """Return a new autosave file"""
        autosave_file = AutosaveFile()
        _engine.savestate = {"argv": ["x" * argv_length], "ordering_version": b""}
        _engine.autosave_file = autosave_file
        _engine.autosave_nextslot = 0
        _engine.autosave_error = None
        return autosave_file

    def load(self, content):
        autosave_file = AutosaveFile(content)
        with self.captured() as output:
            _engine.load_savestate(autosave_file)
        return _engine.savestate["skip"], _engine.savestate["argv"][0], output.getvalue()

    def test_slots(self):
        """There must always be a complete slot, even if writing the other one is interrupted"""
        for length in 100, 4000, 5000, 100000:
            with self.subTest(length):
                autosave_file = self.start(length)
                with self.captured():
                    for skip in range(5):
                        before = autosave_file.getvalue()
                        self.assertTrue(btcrpass.do_autosave(skip))
                        after = autosave_file.getvalue()
                        self.assertEqual(self.load(after)[:2], (skip, "x" * length))
                        _engine.autosave_file = autosave_file  # (load() doesn't change this)
                        if skip:
                            # The slot which has been written last is damaged
                            changed = [i for i in range(min(len(before), len(after)), len(after))] or [
                                i for i in range(len(after)) if before[i:i + 1] != after[i:i + 1]]
                            damaged = after[:changed[0]] + b"\0" * (len(after) - changed[0])
                            state = _engine.savestate, _engine.autosave_nextslot
                            if len(after) > len(before):
                                self.assertEqual(self.load(damaged)[0], skip - 1)
                            _engine.savestate, _engine.autosave_nextslot = state
                size = _engine.get_saveslot_size(_engine.savestate)
                self.assertEqual(size == 4096, length <= 4000)
                self.assertLessEqual(len(autosave_file.getvalue()), 2 * size)

    def test_state_which_grows(self):
        """If the slots have to become larger during a search, the old ones must be valid until that's done"""
        for autosaves in 1, 2, 3:
            autosave_file = self.start(3900)
            with self.captured():
                for skip in range(autosaves):
                    btcrpass.do_autosave(skip)
                _engine.savestate["more"] = "y" * 500
                before = autosave_file.getvalue()
                self.assertTrue(btcrpass.do_autosave(10))
            after = autosave_file.getvalue()
            self.assertEqual(after[:len(before)], before)
            state = _engine.savestate, _engine.autosave_nextslot
            self.assertEqual(self.load(after)[:2], (10, "x" * 3900))
            self.assertEqual(self.load(after[:-100])[0], autosaves - 1)
            _engine.savestate, _engine.autosave_nextslot = state
            with self.captured():
                for skip in 20, 30, 40:
                    self.assertTrue(btcrpass.do_autosave(skip))
                    state = _engine.savestate, _engine.autosave_nextslot
                    self.assertEqual(self.load(autosave_file.getvalue())[0], skip)
                    _engine.savestate, _engine.autosave_nextslot = state

    def test_old_files(self):
        """Files from before there were larger slots must still work"""
        def slot(skip):
            return pickle.dumps({"argv": ["old"], "skip": skip}).ljust(4096, b"\0")
        for content, expected in (
            (slot(5) + slot(6), 6),
            (slot(7) + slot(6), 7),
            (slot(5).rstrip(b"\0") + b"\0", 5),
            (bytes(4096) + slot(6), 6),
            (slot(5) + bytes(4096), 5),
        ):
            self.assertEqual(self.load(content)[0], expected)
        # New files with a normal length still have the old format, so that an old version can also read them
        autosave_file = self.start()
        with self.captured():
            btcrpass.do_autosave(1)
            btcrpass.do_autosave(2)
        self.assertEqual(pickle.loads(autosave_file.getvalue()),
                         {"argv": ["x" * 100], "ordering_version": b"", "skip": 1})
        self.assertEqual(pickle.loads(autosave_file.getvalue()[4096:])["skip"], 2)


real_init = btcrpass.UncheckedPasswords.__init__

if __name__ == "__main__":
    unittest.main()
