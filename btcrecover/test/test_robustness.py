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
import pickle
import shutil
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest import mock

from btcrecover import btcrpass, btcrseed, safe_output, text_files
from btcrecover.btcrpass import _engine, batch_check, password_count, wallet_dump
from btcrecover.test import wallet_generators
from btcrecover.test.test_cli_usage import REPO, can_load_protobuf
from btcrecover.test.test_opencl_hashes import opencl_platforms
from lib import progressbar

UNUSUAL_PASSWORD = "пароль-密码"  # not in code page 1252
JAPANESE_MNEMONIC = wallet_generators.bip39_mnemonic(bytes(range(16)), "ja")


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
        self.assertEqual(result, (False, 3, (), ()))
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
        self.assertEqual(result, ("correct", 1001, (), ()))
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
                self.assertEqual(result, (False, 32768, (), ()))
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
