# test_password_count.py -- tests for the calculated password count and for low memory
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

"""Tests that btcrpass.password_count calculates what the password generator really generates,
that main() works with a calculated count, and that running low on memory is handled."""

import contextlib
import io
import math
import os
import pickle
import random
import sys
import tempfile
import types
import unittest
from unittest import mock

from btcrecover import btcrpass, btcrseed, system_memory
from btcrecover.btcrpass import _engine, password_count

GIB = 2 ** 30


class NonClosingStringIO(io.StringIO):
    def close(self):
        pass


class NonClosingBytesIO(io.BytesIO):
    def close(self):
        pass


class FakeWallet:
    """Accepts a single password, and remembers those which were tried."""
    opencl_algo = -1

    def __init__(self, correct = None):
        self.correct = correct
        self.tried   = []

    def passwords_per_seconds(self, seconds):
        return 100000 * seconds

    def return_verified_password_or_false(self, passwords):
        for count, password in enumerate(passwords, 1):
            self.tried.append(password)
            if password == self.correct:
                return password, count
        return False, len(passwords)


def parse(lines, options = "", wallet = None, passwordlist = False, seed_length = None, **kwds):
    list_type = "passwordlist" if passwordlist else "tokenlist"
    kwds.setdefault("arg_overrides", dict(seedgenerator = True, mnemonic_length = seed_length) if seed_length else None)
    btcrpass.parse_arguments(
        ["--" + list_type, "__funccall", "--no-progress", "--threads", "1", "--skip-pre-start"] + options.split(),
        wallet = wallet or FakeWallet(), disable_security_warning_param = True,
        **{list_type: NonClosingStringIO("\n".join(lines))}, **kwds)


def generate():
    return [password for chunk in btcrpass.password_generator(100000) for password in chunk]


class QuietTestCase(unittest.TestCase):

    def setUp(self):
        self.stdout, self.stderr = io.StringIO(), io.StringIO()
        for context in (contextlib.redirect_stdout(self.stdout), contextlib.redirect_stderr(self.stderr),
                        mock.patch.object(password_count, "MIN_PASSWORDS", 0)):
            self.enterContext(context)


class TestCalculatedCount(QuietTestCase):

    def check(self, lines, options = "", tolerance = None, **kwds):
        """Compare the calculated count with the generated passwords"""
        with self.subTest(lines = lines, options = options):
            parse(lines, options, **kwds)
            calculated = password_count.calculate()
            actual     = len(generate())
            if tolerance is None:
                self.assertEqual(calculated.total, actual)
            else:
                self.assertFalse(calculated.is_exact)
                self.assertAlmostEqual(calculated.total, actual, delta = actual * tolerance)
            return calculated

    def check_exact(self, *args, **kwds):
        self.assertTrue(self.check(*args, **kwds).is_exact)

    def assert_counting_required(self, reason, lines, options = "", **kwds):
        with self.subTest(lines = lines, options = options):
            parse(lines, options, **kwds)
            self.assertRaisesRegex(password_count.CountingRequired, reason, password_count.calculate)

    def test_tokens(self):
        self.check_exact(["one", "two three", "+ four five", "six"], "-d")
        self.check_exact(["one", "two three", "+ four five", "six"], "-d --min-tokens 0 --max-tokens 2")
        self.check_exact(["one", "two three", "+ four five", "six"], "-d --min-tokens 3")
        self.check_exact(["one", "two three", "+ four five", "six"], "-d --keep-tokens-order")
        self.check_exact([], "-d")
        self.assertFalse(self.check(["one", "two"]).is_exact)  # there could be duplicates

    def test_repeated_tokens(self):
        for level in "-d", "-dd", "-ddd":
            self.check_exact(["a b", "a b", "a b"], level)
            self.check_exact(["+ a b", "b c", "c a", "+ d", "d"], level)
            self.check_exact(["a a b", "a b b", "c"], level)
            self.check_exact(["%d %2d", "%d x", "x"], level)

    def test_many_identical_lines(self):
        # 10 lines with the same 10 words: any sequence of up to 10 words
        parse(["a b c d e f g h i j"] * 10, "-d")
        self.assertEqual(password_count.calculate().total, sum(10 ** n for n in range(1, 11)))

    def test_anchors(self):
        self.check_exact(["^begin", "end$ other", "one", "two"], "-d")
        self.check_exact(["^2^second ^3^third", "^begin", "end$ ^3^also_third", "one"], "-d")
        self.check_exact(["^r1^a", "^r2^b ^r1^c", "+ ^r2^d", "^r3^e x", "one"], "-d")
        self.check_exact(["^2,3^a", "^,^b", "^3,^c ^begin", "one", "end$ two"], "-d")
        self.check_exact(["^2,3^a ^r1^b", "^2,3^a ^r1^b", "^2^c ^r1^b", "one"], "-d")
        self.check_exact(["^begin", "end$ other", "one"], "-d --keep-tokens-order")

    def test_wildcards(self):
        self.check_exact(["a%d b%1,2[xyz]", "%ia%0,1N", "%%c"], "-d")
        self.check_exact(["%c%ic x"], "-d --custom-wild ab1")
        self.check_exact(["a%2b", "x"], "-d")

    def test_same_value_wildcards(self):
        with tempfile.TemporaryDirectory() as folder:
            filename = os.path.join(folder, "list.txt")
            with open(filename, "w") as custom_list:
                custom_list.write("1\n22\n333\n")
            options = "-d --wildcard-custom-list-e " + filename + " --wildcard-custom-list-f " + filename
            self.check_exact(["a%e b", "c%e d%f", "x"], options)
            self.check(["a%e%0,2- b%f", "c%e", "x"], options, 0.05)
            self.check(["a%e%0,2-b%f%e"], options + " --has-wildcards", 0, passwordlist = True)
            # An escaped percent before e or f isn't one of these wildcards (but it can be followed by one)
            self.check_exact(["50%%", "extra%%f", "a%%%e", "b%2%e%[%e]"], options)
            self.check(["50%%%0,1<", "extra", "f%e"], options, 0.05)
            self.check(["50%%extra%%f", "a%%%e%0,1-"], options + " --has-wildcards", 0, passwordlist = True)

    def test_contracting_wildcards(self):
        self.check(["one%0,2-two", "%0,3<three", "four%0,2>%d"], "-d", 0.05)
        self.check(["one%0,2-two", "%0,3<three%0,1-x"], "-d --has-wildcards", 0, passwordlist = True)

    def test_seeds(self):
        words = "one two,three four,five,six seven eight,nine ten eleven".split()
        self.check_exact(words, seed_length = 6)
        self.check_exact(["^" + words[0], "+ " + " ".join(words[1:3]), *words[3:]], seed_length = 5)
        self.check_exact(["a b", "a b c", "+ c,d", "a"], seed_length = 4)
        self.check_exact(words, "-d", seed_length = 5,
                         arg_overrides = dict(seedgenerator = True, mnemonic_length = 5, seed_transform_wordswaps = 2))

    def test_random_tokenlists(self):
        rng = random.Random(1)

        def random_token():
            token = rng.choice("abcx") + rng.choice(["", "", "y", "%d", "%0,1[12]"])
            return rng.choice([token] * 6 + ["^" + token, token + "$", "^2^" + token, "^r1^" + token,
                                             "^r2^" + token, "^2,3^" + token, "^3,^" + token])
        for _ in range(400):
            lines = [rng.choice(["", "", "+ "]) + " ".join(random_token() for _ in range(rng.randint(1, 3)))
                     for _ in range(rng.randint(1, 4))]
            self.check_exact(lines, "-" + "d" * rng.randint(1, 3) + rng.choice(["", " --max-tokens 3"]))

    def test_large_counts_are_instant(self):
        words = ["word" + str(i) for i in range(24)]
        parse(words, seed_length = 24)
        self.assertEqual(password_count.calculate().total, math.factorial(24))
        self.assertEqual(password_count.calculate().format(math.factorial(24)), "6.20e+23")
        parse(["+ ^{}^{}".format(i + 1, word) if i < 12 else word for i, word in enumerate(words)], seed_length = 24)
        self.assertEqual(password_count.calculate().total, math.factorial(12))
        parse(["%30p"], "-d")
        self.assertEqual(password_count.calculate().total, 94 ** 30)

    TYPOS = ("--typos-capslock", "--typos-swap", "--typos-repeat", "--typos-delete", "--typos-case",
             "--typos-closecase --max-typos-closecase 1", "--typos-insert %d", "--typos-replace %[ab]",
             "--typos-swap --max-typos-swap 1", "--typos-insert %0,1[12] --max-adjacent-inserts 2",
             "--typos-map __funccall --max-typos-map 1", "--password-repeats-pretypos", "--password-repeats-posttypos",
             "--min-typos 1", "--length-max 6", "--length-min 5")

    def test_typos_of_one_password(self):
        rng = random.Random(1)
        for i in range(150):
            options = " ".join(["-d --typos", str(rng.randint(1, 3)), self.TYPOS[i % 9]] +
                               rng.sample(self.TYPOS[9:], rng.randint(0, 3)) + rng.sample(self.TYPOS[:6], rng.randint(0, 2)))
            if "closecase" in options:  # it's an approximation if other characters are swapped or changed too
                options = options.replace("--typos-swap", "").replace("--typos-capslock", "")
            self.check(["aAb1"], options, 0, passwordlist = True, typos_map = NonClosingStringIO("a 4@\nb 8"))

    def test_typos_and_filters(self):
        # These are averages of random samples
        lines = ["correct Horse", "battery", "%d staple$", "x"]
        self.check(lines, "-d --typos 2 --typos-swap --typos-case --typos-delete", 0.05)
        self.check(lines, "-d --typos 1 --typos-insert %a --length-min 9 --length-max 14", 0.1)
        self.check(lines, "-d --regex-only [0-9]", 0.1)
        self.check(lines, "-d --regex-never [0-9]x", 0.1)
        self.check(["a b", "a b", "a longer_token"], "-d --typos 1 --typos-delete", 0.05)

    def test_duplicates_are_an_overestimate(self):
        parse(["aa a", "a"], "--typos 2 --typos-delete --typos-repeat")
        calculated = password_count.calculate()
        self.assertFalse(calculated.is_exact)
        self.assertGreater(calculated.total, len(generate()))

    def test_worker(self):
        self.check_exact(["one", "two", "three"], "-d --worker 1/4")
        self.check_exact(["one", "two", "three"], "-d --worker 2,4/4")

    def test_seed_typos(self):
        # The same kinds of searches which seedrecover does, but with a much shorter list of words
        def verify_mnemonic_syntax(words):
            return len(words) % 3 == 0 and None not in words
        overrides = dict(typos = 2, typos_swap = True)
        guess     = ("a", "b", "c", "a", "d", "e")
        with mock.patch.object(btcrseed._engine, "loaded_wallet",
                               types.SimpleNamespace(word_ids = list("abcdefgh")), create = True), \
                mock.patch.object(btcrseed._engine, "close_mnemonic_ids",
                                  dict(a = (("b",),), b = (("a",), ("c",)), c = (), d = (), e = ()), create = True):
            for guess, inserts, typo_overrides in (
                    (guess, 0, dict(typos_replaceword = True, max_typos_replaceword = 1, typos_replacecloseword = True)),
                    (guess, 0, dict(typos_replaceword = True, typos = 3, min_typos = 2)),
                    (guess[:-1], 1, dict(typos_replaceword = True, min_typos = 1, max_typos_insert = 1)),
                    (guess[:-2], 2, dict(min_typos = 2, max_adjacent_inserts = 2)),
                    (guess + ("f",), 0, dict(typos_deleteword = True, max_typos_deleteword = 1, min_typos = 1)),
                    (guess[:-1] + (None,), 0, dict(typos_replacewrongword = True, typos_replaceword = True)),
                    (guess, 0, dict(typos = 1, seed_transform_wordswaps = 2))):
                with self.subTest(guess = guess, overrides = typo_overrides):
                    btcrpass.parse_arguments(
                        ["-d", "--threads", "1"], wallet = FakeWallet(), base_iterator = (guess,),
                        arg_overrides = {**overrides, **typo_overrides}, check_only = verify_mnemonic_syntax,
                        inserted_items = [(word,) for word in "abcdefgh"] if inserts else None,
                        disable_security_warning_param = True)
                    calculated = password_count.calculate()
                    self.assertTrue(calculated.is_exact)
                    self.assertEqual(calculated.total, len(generate()))

    def test_unique_word_swaps(self):
        words = tuple("abcdef")
        for swaps in 1, 2, 3:
            btcrpass.parse_arguments(["--threads", "1"], wallet = FakeWallet(), base_iterator = (words,),
                                     arg_overrides = dict(seed_transform_wordswaps = swaps),
                                     disable_security_warning_param = True)
            self.assertEqual(password_count.calculate().total, len(generate()))

    def test_passwordlists(self):
        self.check(["one", "two", "three", ""], "", 0, passwordlist = True)
        self.check(["one%d", "%2a", "%%", "invalid%", "a%0,2-b"], "-d --has-wildcards", 0, passwordlist = True)
        self.check(["one%d", "%2a", "x"], "-d --has-wildcards --typos 2 --typos-repeat --typos-case", 0.05,
                   passwordlist = True)
        self.check(["#--skip 1", "one", "two"], "--passwordlist-arguments", 0, passwordlist = True)

    def test_large_passwordlist_file(self):
        rng = random.Random(1)
        with tempfile.TemporaryDirectory() as folder:
            filename = os.path.join(folder, "list.txt")
            with open(filename, "w") as list_file:
                list_file.writelines("a" * rng.randint(4, 12) + "\n" for _ in range(20000))
                list_file.write("last")
            for max_file_in_ram in password_count.MAX_FILE_IN_RAM, 1000:
                for options in "", "--typos 1 --typos-repeat":
                    with self.subTest(max_file_in_ram = max_file_in_ram, options = options), \
                            mock.patch.object(password_count, "MAX_FILE_IN_RAM", max_file_in_ram):
                        btcrpass.parse_arguments(
                            ["-d", "--passwordlist", filename, "--threads", "1"] + options.split(),
                            wallet = FakeWallet(), disable_security_warning_param = True)
                        calculated = password_count.calculate().total
                        actual     = len(generate())
                        self.assertAlmostEqual(calculated, actual, delta = actual * 0.03 if options else 0)
                        btcrpass.passwordlist_file.close()

    def test_counting_required(self):
        lines = ["one", "two"]
        self.assert_counting_required("truncate-length",   lines, "--truncate-length 4")
        self.assert_counting_required("after typos",       lines, "--typos 1 --typos-swap --regex-only n")
        self.assert_counting_required("keep-tokens-order", ["^r1^one", "two"], "--keep-tokens-order")
        self.assert_counting_required("exclude-passwordlist", lines, "--exclude-passwordlist __funccall",
                                      exclude_passwordlist = io.StringIO("one\ntwo"))
        self.assert_counting_required("Trezor|trezor", lines, seed_length = 2, arg_overrides = dict(
            seedgenerator = True, mnemonic_length = 2, seed_transform_trezor_common_mistakes = 1))
        with mock.patch.object(password_count, "MAX_MERGE_STEPS", 10):
            self.assert_counting_required("too complex", ["one two", "three four", "five six"])
        btcrpass.parse_arguments(["--threads", "1"], wallet = FakeWallet(), base_iterator = lambda: iter(lines),
                                 disable_security_warning_param = True)
        self.assertRaises(password_count.CountingRequired, password_count.calculate)

    def test_few_passwords_are_counted(self):
        for options in "", "--typos 1 --typos-case":
            with mock.patch.object(password_count, "MIN_PASSWORDS", 1000000):
                self.assert_counting_required("^$", ["one", "two"], options)


class TestMain(QuietTestCase):

    LINES = ["one", "two", "three", "four%d"]

    def run_main(self, options = "", correct = None, lines = LINES, **kwds):
        wallet = FakeWallet(correct)
        parse(lines, options, wallet, **kwds)
        with mock.patch.object(_engine, "count_and_check_eta", wraps = _engine.count_and_check_eta) as count:
            result = btcrpass.main()
        return result, wallet.tried, count.called

    def test_not_counted(self):
        parse(self.LINES)
        passwords = generate()
        for options in "", "-d", "--skip 5", "-d --skip 5":
            (found, message), tried, counted = self.run_main(options)
            self.assertFalse(counted)
            self.assertEqual((found, message), (False, btcrpass.searchfailedtext))
            self.assertEqual(tried, passwords[5:] if "skip" in options else passwords)
        (found, _), _, counted = self.run_main(correct = passwords[-1])
        self.assertFalse(counted)
        self.assertEqual(found, passwords[-1])
        self.assertIn("Will try about {:,} passwords".format(len(passwords)), self.stdout.getvalue())

    def test_exact_count(self):
        _, _, counted = self.run_main("--exact-count")
        self.assertTrue(counted)
        self.assertNotIn("Calculated", self.stdout.getvalue())

    def test_counted_if_required(self):
        (found, _), tried, counted = self.run_main("--truncate-length 4")
        self.assertTrue(counted)
        self.assertIs(found, False)
        self.assertEqual(len(tried), len(set(tried)))

    def test_counted_after_unexpected_error(self):
        with mock.patch.object(password_count, "calculate", side_effect = ZeroDivisionError("test")):
            _, tried, counted = self.run_main()
        self.assertTrue(counted)
        self.assertTrue(tried)

    def test_skipped_all(self):
        for skip in 10 ** 5, 10 ** 9:
            (found, message), tried, counted = self.run_main("--skip " + str(skip))
            self.assertTrue(counted)
            self.assertIs(found, False)
            self.assertRegex(message, "Skipped all [0-9]+ passwords")
            self.assertEqual(tried, [])

    def test_max_eta(self):
        with self.assertRaises(SystemExit) as raised:
            self.run_main(lines = ["%30p"])
        self.assertRegex(raised.exception.code, r"about 1\.56e\+59 passwords to try, ETA > --max-eta option \(168 hours\)")

    def test_progress_bar(self):
        # The bar has to cope with a wrong estimate, and has to end at the actual number of passwords
        parse(self.LINES)
        actual = len(generate())
        for total in actual // 2, actual, actual * 2:
            for is_exact in (False, True) if total == actual else (False,):
                for correct in None, "one":
                    calculated = password_count.PasswordsCount(total, is_exact, total)
                    with self.subTest(calculated = calculated, correct = correct), \
                            mock.patch.object(password_count, "calculate", return_value = calculated):
                        parse(self.LINES, "", FakeWallet(correct), arg_overrides = dict(no_progress = False))
                        found, _ = btcrpass.main()
                        self.assertEqual(found, correct or False)
                        if not correct:
                            self.assertIn("{0} of {0} [".format(actual), self.stderr.getvalue().split("\r")[-2])

    def test_passwordlist_is_read_again(self):
        # These once were problems after counting the passwords
        for options in "--exact-count", "":
            _, tried, _ = self.run_main(
                options + " --passwordlist-arguments", lines = ["#--no-dupchecks", "one", "two"], passwordlist = True)
            self.assertEqual(tried, ["one", "two"])

            with tempfile.TemporaryDirectory() as folder:
                for i in range(3):
                    with open(os.path.join(folder, "list_{:04d}.txt".format(i)), "w") as list_file:
                        list_file.write("a{0}\nb{0}\n".format(i))
                wallet = FakeWallet()
                wallet.load_multi_file_seedlist = True
                btcrpass.parse_arguments(
                    ["--passwordlist", os.path.join(folder, "list_0000.txt"), "--threads", "1", "--no-progress",
                     "--skip-pre-start"] + options.split(), wallet = wallet, disable_security_warning_param = True)
                self.assertIs(btcrpass.main()[0], False)
                self.assertEqual(wallet.tried, ["a0", "b0", "a1", "b1", "a2", "b2"])
                btcrpass.passwordlist_file.close()


class TestLowMemory(QuietTestCase):

    # There are many duplicates, both of token combinations and of passwords
    LINES   = ["a aa b", "a ab b", "+ b ba a", "c"]
    OPTIONS = "--typos 1 --typos-delete"

    def setUp(self):
        super().setUp()
        self.enterContext(mock.patch.object(_engine.DuplicateChecker, "ITEMS_BETWEEN_MEMORY_CHECKS", 5))
        parse(self.LINES, self.OPTIONS)
        self.all_passwords = generate()
        self.assertEqual(len(self.all_passwords), len(set(self.all_passwords)))

    @staticmethod
    def low_memory_after(checks):
        """Memory is low from this check on"""
        results = iter([(16 * GIB, 32 * GIB)] * checks)
        return mock.patch.object(system_memory, "get_memory", lambda: next(results, (GIB, 32 * GIB)))

    def test_search_continues(self):
        for checks in 0, 1, 7, 20:
            with self.subTest(checks = checks), self.low_memory_after(checks):
                parse(self.LINES, self.OPTIONS)
                passwords = generate()
                self.assertGreater(len(passwords), len(self.all_passwords))
                self.assertEqual(set(passwords), set(self.all_passwords))
                self.assertIn("duplicate checking has been turned off", self.stderr.getvalue())
                self.assertEqual(generate(), passwords)  # the search after counting must do the same

    def test_enough_memory(self):
        with self.low_memory_after(10 ** 6):
            parse(self.LINES, self.OPTIONS)
            self.assertEqual(generate(), self.all_passwords)
        with mock.patch.object(system_memory, "get_memory", return_value = None):  # unknown
            parse(self.LINES, self.OPTIONS)
            self.assertEqual(generate(), self.all_passwords)
        self.assertEqual(self.stderr.getvalue(), "")

    def test_room_for_growing(self):
        checker = _engine.DuplicateChecker()
        checker._seen_once.update(dict.fromkeys(map(str, range(1000))))
        while sys.getsizeof(checker._seen_once) == (size := sys.getsizeof(checker._seen_once)) and \
                (len(checker._seen_once) + 10) * 22 <= size:
            checker._seen_once[str(len(checker._seen_once))] = 1
        available = 2 * GIB + size
        with mock.patch.object(system_memory, "get_memory", lambda: (available, 32 * GIB)):
            self.assertTrue(checker._is_memory_low())   # it will soon need twice its size
            checker._seen_once.clear()
            self.assertFalse(checker._is_memory_low())

    def test_memory_error(self):
        class FullDict(dict):
            def __setitem__(self, key, value):
                if len(self) >= 8:
                    raise MemoryError
                super().__setitem__(key, value)
        parse(self.LINES, self.OPTIONS)
        _engine.password_dups = _engine.DuplicateChecker()
        _engine.password_dups._seen_once = FullDict()
        self.assertEqual(set(generate()), set(self.all_passwords))
        self.assertIn("passwords", _engine.dupcheck_limits)

    def test_continue_with_skip(self):
        for checks in 1, 7, 20:
            with self.low_memory_after(checks):
                parse(self.LINES, self.OPTIONS)
                original = generate()
                notice   = _engine.get_skip_notice()
            options = notice.partition("must also add ")[2].partition(",")[0]
            self.assertIn("--no-dupchecks", options)
            for skip in 0, 3, 17, len(original) // 2, len(original) - 1:
                # Continue as the notice says: nothing which hasn't been tried may be missed
                parse(self.LINES, self.OPTIONS + " " + options)
                self.assertEqual(set(original[:skip]) | set(generate()[skip:]), set(self.all_passwords))

    def test_continue_with_autosave(self):
        for checks in 1, 7, 20:
            with self.low_memory_after(checks):
                parse(self.LINES, self.OPTIONS)
                original = generate()
                limits   = dict(_engine.dupcheck_limits)
            # A restored search stops at the same point, even if there's enough memory now
            with mock.patch.object(_engine, "savestate", dict(dupcheck_limits = limits)), \
                    self.low_memory_after(10 ** 6):
                _engine.init_password_generator()
                self.assertEqual(generate(), original)
                self.assertEqual(_engine.savestate["dupcheck_limits"], limits)
                self.assertEqual(_engine.get_skip_notice(), "")
            # If it has to stop earlier, some are tried twice, but none are missed
            with mock.patch.object(_engine, "savestate", dict(dupcheck_limits = limits)), self.low_memory_after(0):
                _engine.init_password_generator()
                restored = generate()
                self.assertLess(_engine.savestate["dupcheck_limits"]["passwords"], limits["passwords"] + 1)
                for skip in range(0, len(original), 7):
                    self.assertEqual(set(original[:skip]) | set(restored[skip:]), set(self.all_passwords))

    def test_worker(self):
        # The servers wouldn't agree on which password is whose, therefore this has to be an error
        with self.low_memory_after(3):
            parse(self.LINES, self.OPTIONS + " --worker 1/2")
            self.assertRaises(MemoryError, generate)
        self.assertEqual(
            self.stderr.getvalue().count("restart the search on all of the servers with --no-dupchecks"), 1)

    def test_main(self):
        for options in "", " --exact-count":
            with self.subTest(options = options), self.low_memory_after(7):
                wallet = FakeWallet()
                parse(self.LINES, self.OPTIONS + options, wallet)
                self.assertEqual(btcrpass.main(), (False, btcrpass.searchfailedtext))
                self.assertEqual(set(wallet.tried), set(self.all_passwords))

    def test_get_memory(self):
        memory = system_memory.get_memory()
        if sys.platform == "win32" or sys.platform.startswith("linux"):
            self.assertIsNotNone(memory)
        if memory:
            available, total = memory
            self.assertGreater(available, 0)
            self.assertGreaterEqual(total, available)

    def test_get_memory_in_container(self):
        files = {
            "/proc/meminfo":                 "MemTotal: 32000000 kB\nMemFree: 1 kB\nMemAvailable: 20000000 kB\n",
            "/sys/fs/cgroup/memory.max":     "4000000000\n",
            "/sys/fs/cgroup/memory.current": "3500000000\n",
            "/sys/fs/cgroup/memory.stat":    "anon 1\ninactive_file 1000000000\n"}

        def fake_open(filename):
            if filename not in files:
                raise FileNotFoundError(filename)
            return io.StringIO(files[filename])
        with mock.patch.object(system_memory, "open", fake_open, create = True):
            self.assertEqual(system_memory._get_memory_linux(), (1500000000, 4000000000))
            files["/sys/fs/cgroup/memory.max"] = "max\n"
            self.assertEqual(system_memory._get_memory_linux(), (20000000 * 1024, 32000000 * 1024))


class TestAutosave(QuietTestCase):
    """The search of Test09EndToEnd in test_passwords.py, but with a calculated count and with low memory"""

    ARGS = ("--tokenlist __funccall --exclude-passwordlist __funccall --data-extract --autosave __funccall "
            "--typos 3 --typos-case --typos-repeat --typos-swap --threads 1 --no-progress --skip-pre-start").split()

    def search(self, autosave_file, extra_args = ()):
        btcrpass.parse_arguments(
            [*self.ARGS, *extra_args], tokenlist = io.StringIO("+ ^%0,1[b-c]tcr-- \n+ ^,$%0,1<Test- \n^3$pas \n+ wrod$"),
            exclude_passwordlist = io.StringIO("tCr--Test-wrod\nbtcr-Tsett-paaswrod\nctcr--Test-pAssrwod"),
            data_extract = "bWI6oikebfNQTLk75CfI5X3svX6AC7NFeGsgTNXZfA==",
            autosave = autosave_file, disable_security_warning_param = True)
        with mock.patch.object(_engine, "count_and_check_eta", wraps = _engine.count_and_check_eta) as count:
            result = btcrpass.main()
        autosave_file.seek(_engine.SAVESLOT_SIZE)
        return result, pickle.load(autosave_file), count.called

    def test_restore(self):
        autosave_file = NonClosingBytesIO()
        for _ in range(2):  # the second one continues just before the password
            (found, _), savestate, counted = self.search(autosave_file)
            self.assertFalse(counted)
            self.assertEqual(found, "btcr-test-password")
            self.assertEqual(savestate["skip"], 103762)
            self.assertNotIn("total_passwords", savestate)  # it wasn't counted

    def test_restore_counted(self):
        # Continue a search which was started by a version that always counted
        autosave_file = NonClosingBytesIO()
        with mock.patch.object(password_count, "calculate", side_effect = password_count.CountingRequired):
            _, savestate, counted = self.search(autosave_file)
        self.assertTrue(counted)
        self.assertEqual(savestate["total_passwords"], 139652)
        (found, _), _, counted = self.search(autosave_file)
        self.assertFalse(counted)
        self.assertEqual(found, "btcr-test-password")

    def test_low_memory(self):
        autosave_file = NonClosingBytesIO()
        with mock.patch.object(_engine.DuplicateChecker, "ITEMS_BETWEEN_MEMORY_CHECKS", 1000), \
                TestLowMemory.low_memory_after(50):
            (found, _), savestate, _ = self.search(autosave_file)
        self.assertEqual(found, "btcr-test-password")
        self.assertEqual(list(savestate["dupcheck_limits"]), ["passwords"])
        skip = savestate["skip"]
        (found, _), savestate, _ = self.search(autosave_file)
        self.assertEqual(found, "btcr-test-password")
        self.assertEqual(savestate["skip"], skip)

    def test_restore_with_other_dupchecks(self):
        # Once --no-dupchecks has been used, "skip" includes duplicates, so it must continue to be used
        autosave_file = NonClosingBytesIO()
        for extra_args, no_dupchecks in ((), 0), (["--no-dupchecks"], 1), ((), 1):
            (found, _), savestate, _ = self.search(autosave_file, extra_args)
            self.assertEqual(found, "btcr-test-password")
            self.assertEqual(btcrpass.args.no_dupchecks, no_dupchecks)
            self.assertEqual(savestate["no_dupchecks"], no_dupchecks)


if __name__ == "__main__":
    unittest.main()
