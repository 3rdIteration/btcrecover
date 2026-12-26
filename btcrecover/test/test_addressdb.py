"""Tests for compact, compressed and multi-file address databases."""

import argparse
import bz2
import contextlib
import gzip
import io
import lzma
import mmap
import os
import pickle
import random
import tempfile
import unittest
import zipfile
from unittest import mock

from btcrecover import addressdb, btcrseed
from btcrecover.addressset import AddressSet, create_address_db

TEST_DBS = os.path.join(os.path.dirname(__file__), "test-addressdbs")


class AddressDBTestCase(unittest.TestCase):

    def setUp(self):
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        self.temp_dir = temp_dir.name
        self.random = random.Random(1)
        # Extracted databases go here so that tests can check for leftovers
        self.extract_dir = self.path("extracted")
        os.mkdir(self.extract_dir)
        patcher = mock.patch("tempfile.tempdir", self.extract_dir)
        patcher.start()
        self.addCleanup(patcher.stop)

    def path(self, name):
        return os.path.join(self.temp_dir, name)

    def random_addresses(self, count):
        return [self.random.getrandbits(160).to_bytes(20, "big") for _ in range(count)]

    def create_db(self, name, table_len, addresses):
        address_set = AddressSet(table_len)
        for address in addresses:
            address_set.add(address)
        with open(self.path(name), "wb") as dbfile:
            address_set.tofile(dbfile)
        return self.path(name)

    def open_db(self, filename):
        address_set = AddressSet.fromfile(open(filename, "rb"))
        self.addCleanup(address_set.close)
        return address_set

    def load(self, filenames):
        address_set = addressdb.load_address_dbs(filenames)
        self.addCleanup(address_set.close)
        return address_set

    def convert(self, source, name="compact.db", bytes_per_addr=None):
        address_set = addressdb.convert_to_compact(source, self.path(name), bytes_per_addr)
        address_set.close()
        return self.path(name)


class TestCompactAddressSet(AddressDBTestCase):

    def check_equivalent(self, table_len, addresses):
        source = self.create_db("standard.db", table_len, addresses)
        standard = self.open_db(source)
        for bytes_per_addr in (None, 5):
            with self.subTest(table_len=table_len, bytes_per_addr=bytes_per_addr):
                compact = self.open_db(self.convert(source, bytes_per_addr=bytes_per_addr))
                self.assertIsInstance(compact, addressdb.CompactAddressSet)
                self.assertEqual(len(compact), len(standard))
                for address in addresses:
                    self.assertIn(address, compact)
                for address in self.random_addresses(2000):
                    self.assertEqual(address in compact, address in standard)
                compact.close()
        standard.close()  # Windows can't replace files which are still open

    def test_equivalent(self):
        for table_len in (1, 2, 256, 512, 1024, 1 << 14):
            self.check_equivalent(table_len, self.random_addresses(int(table_len * 0.75)))

    def test_wraparound(self):
        # Every address hashes to the last few slots, so most entries wrap around to
        # the start of the table; the run of used slots also spans several blocks
        for table_len in (256, 4096):
            suffix = (table_len - 3).to_bytes(2, "big")
            addresses = [address[:-2] + suffix for address in self.random_addresses(table_len * 3 // 4)]
            self.check_equivalent(table_len, addresses)
            compact = self.open_db(self.path("compact.db"))
            for address in self.random_addresses(100):
                self.assertNotIn(address[:-2] + suffix, compact)
            compact.close()

    def test_misaligned_entry(self):
        # An entry must only match at an entry boundary, not across two of them
        prefix, suffix = b"\1" * 10, b"\0\5"
        stored = [prefix + b"ABCDEFGH" + suffix, prefix + b"IJKLMNOP" + suffix]
        compact = self.open_db(self.convert(self.create_db("standard.db", 256, stored)))
        self.assertIn(stored[1], compact)
        self.assertNotIn(prefix + b"EFGHIJKL" + suffix, compact)

    def test_without_numpy(self):
        source = self.create_db("standard.db", 4096, self.random_addresses(3000))
        for bytes_per_addr in (8, 6):
            expected = self.convert(source, "default.db", bytes_per_addr)
            with mock.patch.dict("sys.modules", numpy=None):
                actual = self.convert(source, "pure.db", bytes_per_addr)
            with open(expected, "rb") as file1, open(actual, "rb") as file2:
                self.assertEqual(file1.read(), file2.read())

    def test_pickle(self):
        addresses = self.random_addresses(100)
        compact = self.open_db(self.convert(self.create_db("standard.db", 256, addresses)))
        unpickled = pickle.loads(pickle.dumps(addressdb.MultiAddressSet([compact])))
        self.addCleanup(unpickled.close)
        self.assertEqual(len(unpickled), 100)
        self.assertIn(addresses[0], unpickled)

    def test_truncated(self):
        filename = self.convert(self.create_db("standard.db", 256, self.random_addresses(100)))
        with open(filename, "r+b") as dbfile:
            dbfile.truncate(os.path.getsize(filename) - 1)
        with self.assertRaisesRegex(ValueError, "damaged or incomplete"):
            self.load(filename)

    def test_failed_conversion(self):
        source = self.create_db("standard.db", 1024, self.random_addresses(100))
        with self.assertRaisesRegex(ValueError, "different files"):
            self.convert(source, "standard.db")
        with open(source, "r+b") as dbfile:
            dbfile.truncate(os.path.getsize(source) - 1)
        with self.assertRaisesRegex(ValueError, "incomplete"):
            self.convert(source)
        self.assertEqual(sorted(os.listdir(self.temp_dir)), ["extracted", "standard.db"])


class TestFilter(AddressDBTestCase):

    def setUp(self):
        super().setUp()
        self.addresses = self.random_addresses(3000)
        self.source = self.create_db("standard.db", 4096, self.addresses)

    def test_filter(self):
        for bytes_per_addr in (1, 2, 3, 4):
            with self.subTest(bytes_per_addr=bytes_per_addr):
                address_filter = addressdb.create_filter(self.source, bytes_per_addr)
                self.addCleanup(address_filter.close)
                address_set = self.load(self.source)
                self.assertIsInstance(address_set, addressdb.FilteredAddressSet)
                self.assertEqual(len(address_set), 3000)
                unpickled = pickle.loads(pickle.dumps(address_set))
                self.addCleanup(unpickled.close)
                for address in self.addresses:
                    self.assertIn(address, address_set)
                    self.assertIn(address, unpickled)
                others = self.random_addresses(5000)
                false_positives = sum(address in address_filter for address in others)
                if bytes_per_addr == 1:  # expected to be about 140
                    self.assertGreater(false_positives, 20)
                for address in others:
                    self.assertNotIn(address, address_set)
                unpickled.close()
                address_set.close()
                address_filter.close()

    def test_automatic(self):
        address_set = self.load(self.source)  # too small to have a filter created
        self.assertIsInstance(address_set, AddressSet)
        self.assertFalse(os.path.exists(self.source + ".filter"))
        with mock.patch.object(addressdb, "AUTO_FILTER_MIN_SIZE", 1):
            for _ in range(2):  # the filter is created by the first, and reused by the second
                address_set = self.load(self.source)
                self.assertIsInstance(address_set, addressdb.FilteredAddressSet)
                for address in self.addresses:
                    self.assertIn(address, address_set)
                address_set.close()
                with mock.patch.object(addressdb, "create_filter", side_effect=AssertionError):
                    self.load(self.source).close()

    def test_automatic_fails(self):
        with mock.patch.object(addressdb, "AUTO_FILTER_MIN_SIZE", 1), \
                mock.patch.object(addressdb, "create_filter", side_effect=PermissionError):
            address_set = self.load(self.source)
        self.assertIsInstance(address_set, AddressSet)
        self.assertIn(self.addresses[0], address_set)

    def test_supplied(self):
        others = self.random_addresses(100)
        other_source = self.create_db("other.db", 256, others)
        for source in (self.source, other_source):
            addressdb.create_filter(source, 3).close()
        os.rename(self.source + ".filter", self.path("moved1"))
        os.rename(other_source + ".filter", self.path("moved2"))
        address_set = self.load([self.path("moved2"), self.source, self.path("moved1"), other_source])
        for member in address_set._address_sets:
            self.assertIsInstance(member, addressdb.FilteredAddressSet)
        for address in self.addresses + others:
            self.assertIn(address, address_set)
        address_set.close()
        with self.assertRaisesRegex(SystemExit, "doesn't match any"):
            self.load([self.source, self.path("moved2")])

    def test_outdated(self):
        addressdb.create_filter(self.source, 3).close()
        address_set = AddressSet.fromfile(open(self.source, "r+b"), mmap_access=mmap.ACCESS_WRITE)
        new_address = self.random_addresses(1)[0]
        address_set.add(new_address)
        address_set.close()
        address_set = self.load(self.source)
        self.assertIsInstance(address_set, addressdb.FilteredAddressSet)
        self.assertIn(new_address, address_set)

    def test_replaced_by_same_size(self):
        addressdb.create_filter(self.source, 3).close()
        addresses = self.random_addresses(3000)
        self.create_db("standard.db", 4096, addresses)
        address_set = self.load(self.source)
        for address in addresses:
            self.assertIn(address, address_set)

    def test_removed_when_updating(self):
        addressdb.create_filter(self.source, 3).close()
        address = "1BQLm936mZ3VktjuuoN27dEYcUFWSqXfYh"
        with open(self.path("list.txt"), "w") as list_file:
            list_file.write(address + "\n")
        create_address_db(self.source, "", 12, update=True, progress_bar=False,
                          addresslistfile=self.path("list.txt"))
        self.assertFalse(os.path.exists(self.source + ".filter"))
        self.assertIn(btcrseed.WalletBase._addresses_to_hash160s([address]).pop(), self.load(self.source))

    def test_filter_used_as_database(self):
        addressdb.create_filter(self.source, 3).close()
        with self.assertRaisesRegex(SystemExit, "doesn't match any"):
            self.load(self.source + ".filter")


class TestLoadAddressDBs(AddressDBTestCase):

    def compress(self, filename):
        with open(filename, "rb") as dbfile:
            data = dbfile.read()
        for extension, compress in (("gz", gzip.compress), ("bz2", bz2.compress), ("xz", lzma.compress)):
            with open(filename + "." + extension, "wb") as archive:
                archive.write(compress(data))
            yield filename + "." + extension
        with zipfile.ZipFile(filename + ".zip", "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("readme.txt", "test")
            archive.writestr("folder/addresses.db", data)
        yield filename + ".zip"

    def test_compressed(self):
        addresses = self.random_addresses(3000)
        standard = self.create_db("standard.db", 4096, addresses)
        for source in (standard, self.convert(standard)):
            for filename in self.compress(source):
                with self.subTest(filename=os.path.basename(filename)):
                    address_set = addressdb.load_address_dbs(filename)
                    self.assertEqual(len(os.listdir(self.extract_dir)), 1)
                    self.assertEqual(len(address_set), 3000)
                    for address in addresses:
                        self.assertIn(address, address_set)
                    # Worker processes mustn't delete the file when they exit
                    pickle.loads(pickle.dumps(address_set)).close()
                    self.assertEqual(len(os.listdir(self.extract_dir)), 1)
                    address_set.close()
                    self.assertEqual(os.listdir(self.extract_dir), [])

    def test_compressed_damaged(self):
        filename = next(self.compress(self.create_db("standard.db", 4096, self.random_addresses(3000))))
        with open(filename, "r+b") as archive:
            archive.seek(-8, os.SEEK_END)  # the checksum
            archive.write(b"\0\0\0\0")
        with self.assertRaises(OSError):
            self.load(filename)
        self.assertEqual(os.listdir(self.extract_dir), [])

    def test_not_enough_space(self):
        filename = next(self.compress(self.create_db("standard.db", 256, self.random_addresses(10))))
        with mock.patch("shutil.disk_usage", return_value=mock.Mock(free=1000)):
            with self.assertRaisesRegex(SystemExit, "not enough free space"):
                self.load(filename)

    def test_ambiguous_zip(self):
        with zipfile.ZipFile(self.path("test.zip"), "w") as archive:
            archive.writestr("1.db", "")
            archive.writestr("2.db", "")
        with self.assertRaisesRegex(ValueError, "exactly one"):
            self.load(self.path("test.zip"))

    def test_multiple(self):
        addresses = self.random_addresses(300)
        filename1 = self.create_db("1.db", 256, addresses[:100])
        filename2 = self.convert(self.create_db("2.db", 256, addresses[100:200]))
        filename3 = next(self.compress(self.create_db("3.db", 256, addresses[200:])))
        address_set = self.load([filename1, filename2, filename3, filename1])
        self.assertEqual(len(address_set), 300)  # i.e. the duplicate file is ignored
        for address in addresses:
            self.assertIn(address, address_set)
        for address in self.random_addresses(1000):
            self.assertNotIn(address, address_set)

    def test_recovery(self):
        # The address is only in the LTC database, which isn't the first one
        compact = self.convert(os.path.join(TEST_DBS, "addresses-LTC-Test.db"))
        vtc = os.path.join(TEST_DBS, "addresses-VTC-Test.db")
        mnemonic = ("element entire sniff tired miracle solve shadow scatter hello never tank side "
                    "sight isolate sister uniform advice pen praise soap lizard festival connect baby")
        for filenames, expected in (((vtc, compact), True), ((vtc,), False)):
            wallet = btcrseed.WalletBIP39.create_from_params(
                hash160s=self.load(filenames), address_limit=2, path=["m/44'/2'/1'/0"])
            wallet.config_mnemonic(mnemonic)
            guess = btcrseed.mnemonic_ids_guess
            self.assertEqual(wallet.return_verified_password_or_false((guess,)),
                             (guess, 1) if expected else (False, 1))


class TestInvalidAddress(unittest.TestCase):
    def test_without_modified_bitcoinlib(self):
        # check-address-db.py tries Ethereum addresses as other types first, so this mustn't display anything
        output = io.StringIO()
        with mock.patch("btcrecover.btcrseed._base.bundled_bitcoinlib_mod_available", False), \
                contextlib.redirect_stdout(output):
            with self.assertRaisesRegex(ValueError, "invalid address.*bitcoinlib"):
                btcrseed.WalletBase._addresses_to_hash160s(["0x72343f2806428dbbc2C11a83A1844912184b4243"])
        self.assertEqual(output.getvalue(), "")


class TestAddressDBOption(unittest.TestCase):

    def test_option(self):
        parser = argparse.ArgumentParser()
        parser.add_argument("--addressdb", nargs="*", action=addressdb.AddressDBAction, const="default.db")
        for command_line, expected in (
                ("", None),
                ("--addressdb", ["default.db"]),
                ("--addressdb 1", ["1"]),
                ("--addressdb 1 2", ["1", "2"]),
                ("--addressdb 1 2 --addressdb 3", ["1", "2", "3"])):
            with self.subTest(command_line=command_line):
                self.assertEqual(parser.parse_args(command_line.split()).addressdb, expected)

    def test_missing_file(self):
        with contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(SystemExit, "'missing.db' does not exist"):
                btcrseed.main(["--addressdb", os.path.join(TEST_DBS, "addresses-VTC-Test.db"), "missing.db",
                               "--wallet-type", "bip39", "--addr-limit", "1", "--dsw"])


if __name__ == "__main__":
    unittest.main()
