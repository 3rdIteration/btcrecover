"""Tests for creating address databases from block files and address lists."""

import contextlib
import gzip
import hashlib
import io
import os
import random
import struct
import tempfile
import unittest
from unittest import mock
from datetime import datetime

from btcrecover import addressdb, addressdb_builder, block_parser, btcrpass, btcrseed
from btcrecover.addressset import AddressSet, AddressSetFullError, create_address_db, xor_at

ADDRESSES = ("1BQLm936mZ3VktjuuoN27dEYcUFWSqXfYh", "1MvHUYctH9NqsrKh2srxP1RU4UPuA3huZ7",
             "146ZsxzqNjkeEBS71rXH2q4yi7ztxsoemP")


def hash160(data):
    return btcrseed.ripemd160(hashlib.sha256(data).digest())


def address_to_hash160(address):
    return btcrseed.WalletBase._addresses_to_hash160s([address]).pop()


def p2pkh(address):
    return b"\x76\xa9\x14" + address + b"\x88\xac"


def create_transaction(scripts, segwit=False):
    outputs = b"".join(struct.pack("<q", 1) + bytes([len(script)]) + script for script in scripts)
    return (b"\2\0\0\0" + (b"\0\1" if segwit else b"") + b"\1" + b"\0" * 36 + b"\3abc" + b"\xff" * 4 +
            bytes([len(scripts)]) + outputs + (b"\2\1a\2bc" if segwit else b"") + b"\0" * 4)


def create_block(date, scripts):
    timestamp = int(datetime.strptime(date + " 12", "%Y-%m-%d %H").timestamp())
    block = b"".join((b"\0" * 68, struct.pack("<I", timestamp), b"\0" * 8, b"\2",
                      create_transaction(scripts, segwit=True), create_transaction(scripts[:1])))
    return b"\xf9\xbe\xb4\xd9" + struct.pack("<I", len(block)) + block


class CreationTestCase(unittest.TestCase):

    def setUp(self):
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        self.temp_dir = temp_dir.name
        self.block_dir = self.path("blocks")
        os.mkdir(self.block_dir)
        self.filename = self.path("test.db")
        self.random = random.Random(1)

    def path(self, name):
        return os.path.join(self.temp_dir, name)

    def random_addresses(self, count):
        return [self.random.getrandbits(160).to_bytes(20, "big") for _ in range(count)]

    def write_blocks(self, filenum, blocks, xor_key=None):
        data = b"".join(blocks)
        if xor_key:
            data = xor_at(data, xor_key, 0)
            with open(os.path.join(self.block_dir, "xor.dat"), "wb") as xor_file:
                xor_file.write(xor_key)
        # The last block file normally has some preallocated space, which isn't XORed
        with open(os.path.join(self.block_dir, "blk{:05}.dat".format(filenum)), "wb") as block_file:
            block_file.write(data + b"\0" * 1000)

    def write_list(self, name, addresses):
        with open(self.path(name), "w") as list_file:
            list_file.write("".join(address + "\n" for address in addresses))
        return self.path(name)

    def create(self, table_len=None, **kwds):
        with contextlib.redirect_stdout(io.StringIO()):
            create_address_db(self.filename, self.block_dir, table_len, startBlockDate=kwds.pop("start", "2009-01-01"),
                              endBlockDate=kwds.pop("end", "3000-12-31"), progress_bar=False, **kwds)
        address_set = AddressSet.fromfile(open(self.filename, "rb"))
        self.addCleanup(address_set.close)
        return address_set

    def check(self, address_set, present, missing=()):
        for address in present:
            self.assertIn(address, address_set)
        for address in missing:
            self.assertNotIn(address, address_set)
        self.assertEqual(len(address_set), len(present))


class TestCreateFromBlocks(CreationTestCase):

    def test_script_types(self):
        hashes = self.random_addresses(3)
        taproot = bytes(range(100, 132))
        uncompressed = b"\4" + bytes(range(64))
        compressed = b"\2" + bytes(range(32))
        self.write_blocks(0, [create_block("2020-01-01", [
            p2pkh(hashes[0]),
            b"\xa9\x14" + hashes[1] + b"\x87",
            b"\0\x14" + hashes[2],
            b"\x51\x20" + taproot,
            b"\x41" + uncompressed + b"\xac",
            b"\x21" + compressed + b"\xac",
            b"\x6a\x03abc",                       # OP_RETURN
            b"\x21\5" + bytes(32) + b"\xac",      # P2PK with an invalid public key
            b"\xa9\x14" + bytes(range(30)),       # merely starts like P2SH
        ])])
        self.check(self.create(), hashes + [taproot, hash160(uncompressed), hash160(compressed)])

    def test_p2pk_recovery(self):
        # Recover a private key given only an address database which includes the P2PK output that paid it
        correct = "1ADF94484E9C820D69BC9770542B678DB677E7C354DC4BD27D7E9AC351698CB7"
        wrong = "5db77aa7aea5ea7d6b4c64dab219972cf4763d4937d3e6e17f580436dcb10d36"
        for compressed in (False, True):
            with self.subTest(compressed=compressed):
                pubkey = btcrpass.privkey_to_pubkey(bytes.fromhex(correct), compressed=compressed)
                self.write_blocks(0, [create_block("2009-02-01", [bytes([len(pubkey)]) + pubkey + b"\xac"])])
                self.create().close()
                wallet = btcrpass.WalletRawPrivateKey(addressdb=self.filename)
                self.assertEqual(wallet.return_verified_password_or_false((wrong, correct)), (correct, 2))
                wallet.hash160s.close()

    def test_litecoin_mweb(self):
        # Since Litecoin activated MWEB (MimbleWimble), the last transaction in each block is one which has a flag
        # of 8 instead of 1. It has no witnesses, and is followed by MWEB data which isn't part of any transaction.
        addresses = self.random_addresses(3)
        inputs = b"\7" + (b"\0" * 36 + b"\0" + b"\xff" * 4) * 7
        outputs = b"\2" + struct.pack("<q", 1) + b"\x22\x59\x20" + bytes(32)  # the balance held by MWEB
        outputs += struct.pack("<q", 1) + b"\x19" + p2pkh(addresses[1])         # somebody withdrawing from MWEB
        mweb_transaction = b"\2\0\0\0" + b"\0\x08" + inputs + outputs + b"\0" + b"\0" * 4
        for mweb_data in (b"\1" + bytes(range(100)), b"\1\xfd", b"\1\1\xfe\1"):
            with self.subTest(mweb_data=mweb_data):
                block = create_block("2023-01-04", [p2pkh(addresses[0])])[8:]
                block = block[:80] + b"\3" + block[81:] + mweb_transaction + mweb_data
                block = b"\xfb\xc0\xb6\xdb" + struct.pack("<I", len(block)) + block
                next_block = create_block("2023-01-04", [p2pkh(addresses[2])])
                self.write_blocks(0, [block, next_block])
                address_set = self.create()
                self.check(address_set, addresses)
                address_set.close()

    def test_unsupported_blockchain(self):
        block = create_block("2020-01-01", [p2pkh(b"1" * 20)])
        for magic, expected in ((b"\xc0\xc0\xc0\xc0", "Dogecoin"), (b"abcd", "unknown magic 61626364")):
            self.write_blocks(0, [magic + block[4:]])
            with self.assertRaisesRegex(ValueError, expected):
                self.create()
        self.check(self.create(addressDB_yolo=True), [b"1" * 20])

    def test_damaged_block(self):
        block = create_block("2020-01-01", [p2pkh(b"1" * 20)])
        self.write_blocks(0, [block[:8 + 81] + b"\2\0\0\0\xfd\xff\xff" + block[8 + 88:]])
        with self.assertRaisesRegex(ValueError, "blk00000.dat.*damaged"):
            self.create()
        self.assertFalse(os.path.exists(self.filename))

    def test_xor(self):
        addresses = self.random_addresses(6)
        blocks = [create_block("2020-01-01", [p2pkh(address)]) for address in addresses]
        self.write_blocks(0, blocks[:4], xor_key=b"\1\2\3\4\5\6\7\x88")
        self.write_blocks(1, blocks[4:], xor_key=b"\1\2\3\4\5\6\7\x88")
        self.check(self.create(), addresses)

    def test_xor_at(self):
        key = b"\1\2\3\4\5\6\7\x88"
        for length in (0, 1, 7, 8, 9, 100):
            for offset in range(10):
                data = self.random.getrandbits(800).to_bytes(100, "big")[:length]
                expected = bytes(byte ^ key[(offset + i) % 8] for i, byte in enumerate(data))
                self.assertEqual(xor_at(data, key, offset), expected)

    def test_date_range(self):
        # Blocks aren't stored in order of their dates
        dates = ("2020-07-20", "2020-05-31", "2020-06-01", "2020-07-01", "2020-06-30", "2020-06-15")
        addresses = self.random_addresses(len(dates))
        blocks = [create_block(date, [p2pkh(address)]) for date, address in zip(dates, addresses)]
        self.write_blocks(0, [create_block("2020-05-01", [p2pkh(b"\1" * 20)])])
        self.write_blocks(1, blocks[:4])
        self.write_blocks(2, blocks[4:])
        in_range = [address for date, address in zip(dates, addresses) if date.startswith("2020-06")]
        address_set = self.create(start="2020-06-01", end="2020-06-30")
        self.check(address_set, in_range)
        # An update must start from the file which contains the first block that was too late
        self.assertEqual(address_set.last_filenum, 1)
        address_set.close()
        self.check(self.create(update=True), addresses)

    def test_update(self):
        addresses = self.random_addresses(3)
        for filenum, address in enumerate(addresses):
            self.write_blocks(filenum, [create_block("2020-01-01", [p2pkh(address)])])
        address_set = self.create(startBlockFile=1)
        self.check(address_set, addresses[1:], addresses[:1])
        address_set.close()
        # Adding earlier blocks which were skipped doesn't affect where later updates start
        address_set = self.create(update=True, startBlockFile=0, end="2020-01-01")
        self.check(address_set, addresses)
        self.assertEqual(address_set.last_filenum, 2)

    def test_update_from_other_source(self):
        address = self.random_addresses(1)[0]
        self.write_blocks(0, [create_block("2020-01-01", [p2pkh(address)])])
        self.create(addresslistfile=self.write_list("list.txt", ADDRESSES)).close()
        self.check(self.create(update=True), [address] + [address_to_hash160(address) for address in ADDRESSES])

    def test_no_room(self):
        old, new = self.random_addresses(5), self.random_addresses(1000)
        self.write_blocks(0, [create_block("2020-01-01", [p2pkh(address) for address in old])])
        self.create(table_len=8).close()
        self.write_blocks(1, [create_block("2020-01-01", [p2pkh(address)]) for address in new])
        with self.assertRaises(AddressSetFullError):
            self.create(update=True)
        address_set = AddressSet.fromfile(open(self.filename, "rb"))  # it's still usable
        self.addCleanup(address_set.close)
        self.assertEqual(len(address_set), 192)
        for address in old + new[:187]:
            self.assertIn(address, address_set)


class TestBlockParsers(unittest.TestCase):

    def parse(self, magic, block):
        return [address for address, _ in block_parser.PARSERS[magic].addresses(block)]

    def test_everything_accounted_for(self):
        block = create_block("2020-01-01", [p2pkh(b"1" * 20)])[8:]
        for magic in block_parser.PARSERS:
            with self.subTest(magic=magic):
                self.assertEqual(self.parse(magic, block), [b"1" * 20] * 2)
                for damaged in (block + b"\0", block[:-1], block[:85] + b"\2" + block[86:], block[:100]):
                    with self.assertRaises(block_parser.BlockFormatError):
                        self.parse(magic, damaged)

    def test_cash_tokens(self):
        # Each combination of what can be in front of the script: a commitment (of an NFT), and an amount
        category = b"\xef" + b"\xbb" * 32
        script = p2pkh(b"1" * 20)
        for name, prefix in (
                ("amount", category + b"\x10\x01"),
                ("large amount", category + b"\x10\xff" + b"\xff" * 7 + b"\x7f"),
                ("NFT", category + b"\x20"),
                ("minting NFT with an amount", category + b"\x32\xfd\xfd\0"),
                ("NFT with a commitment", category + b"\x60\x01\xcc"),
                ("everything", category + b"\x72\x28" + b"\xcc" * 40 + b"\xfe\0\0\1\0")):
            with self.subTest(name=name):
                block = create_block("2023-06-01", [prefix + script])[8:]
                self.assertEqual(self.parse(b"\xf9\xbe\xb4\xd9", block), [b"1" * 20] * 2)
        for invalid in (b"\xef", category, category + b"\x10", category + b"\x60\xfd"):
            self.assertEqual(self.parse(b"\xf9\xbe\xb4\xd9", create_block("2023-06-01", [invalid])[8:]), [])


class TestAddressSetBuilder(CreationTestCase):

    def check_build(self, addresses, buffer_len, min_table_len=1, numpy=True):
        """Compare the results to adding each address to an AddressSet"""
        patches = {} if numpy else {"numpy": None}
        with mock.patch.dict("sys.modules", patches), mock.patch.object(addressdb_builder, "BUFFER_RECORDS", buffer_len):
            builder = addressdb_builder.AddressSetBuilder(self.temp_dir)
            for address in addresses:
                builder.add(address)
            builder.last_filenum = 5
            count = builder.save(self.filename, min_table_len)
            builder.close()
        self.assertEqual(sorted(os.listdir(self.temp_dir)), ["blocks", "test.db"])  # i.e. no temporary files

        actual = AddressSet.fromfile(open(self.filename, "rb"))
        expected = AddressSet(actual._dbLength)
        for address in addresses:
            expected.add(address)
        self.assertEqual(count, len(expected))
        self.assertEqual(len(actual), len(expected))
        self.assertEqual(actual.last_filenum, 5)
        for address in addresses + self.random_addresses(500):
            self.assertEqual(address in actual, address in expected)
        # Regardless of the order they were added in, linear probing always uses the same slots
        null = b"\0" * 8
        actual_table, expected_table = bytes(actual._data), bytes(expected._data)
        actual.close()
        self.assertEqual([actual_table[i: i + 8] == null for i in range(0, len(actual_table), 8)],
                         [expected_table[i: i + 8] == null for i in range(0, len(expected_table), 8)])
        self.assertEqual(sorted(actual_table[i: i + 8] for i in range(0, len(actual_table), 8)),
                         sorted(expected_table[i: i + 8] for i in range(0, len(expected_table), 8)))

    def test_random(self):
        for count in (0, 1, 192, 193, 5000):
            for buffer_len in (700, 100000):
                for numpy in (True, False):
                    with self.subTest(count=count, buffer_len=buffer_len, numpy=numpy):
                        addresses = self.random_addresses(count)
                        self.check_build(addresses + addresses[::3], buffer_len, numpy=numpy)

    def test_multiple_regions(self):
        # Reduce the bucket and region sizes, so that these tables have up to 2^12 regions like a large one does
        with mock.patch.object(addressdb_builder, "REGION_BITS", 4):
            for count in (5000, 40000):
                with self.subTest(count=count):
                    self.check_build(self.random_addresses(count), 3000)

    def test_clusters(self):
        # Long runs of used slots which span regions, and which wrap around the end of the table
        with mock.patch.object(addressdb_builder, "REGION_BITS", 4):
            for home in (30, 1000, 1023):
                with self.subTest(home=home):
                    addresses = [address[:-2] + struct.pack(">H", home) for address in self.random_addresses(100)]
                    self.check_build(addresses + self.random_addresses(500), 90, min_table_len=1024)

    def test_similar_addresses(self):
        # Some invalid Ethereum addresses only differ in some of their bytes; duplicates must still be removed
        for start in (8, 12, 16):
            with self.subTest(start=start):
                addresses = [address[:start] + bytes(range(start, 20)) for address in self.random_addresses(200)]
                self.check_build(addresses * 5, 300)

    def test_null(self):
        addresses = self.random_addresses(10)
        self.check_build(addresses + [b"\0" * 20], 100)

    def test_table_len(self):
        for count, minimum, expected in ((0, 1, 256), (192, 1, 256), (193, 1, 512), (5, 4096, 4096),
                                         (1610612736, 1, 1 << 31), (1610612737, 1, 1 << 32)):
            self.assertEqual(addressdb_builder.choose_table_len(count, minimum), expected)
        with self.assertRaisesRegex(ValueError, "too many"):
            addressdb_builder.choose_table_len(1 << 32)

    def test_without_numpy(self):
        with mock.patch.dict("sys.modules", numpy=None):
            self.write_blocks(0, [create_block("2020-01-01", [p2pkh(b"1" * 20)])])
            with mock.patch("btcrecover.addressset.MAX_BLOCKS_LEN_WITHOUT_NUMPY", 100):
                with self.assertRaisesRegex(addressdb_builder.NumPyRequiredError, "pip3 install numpy"):
                    self.create()
            with mock.patch.object(addressdb_builder, "MAX_RECORDS_WITHOUT_NUMPY", 2):
                with self.assertRaisesRegex(addressdb_builder.NumPyRequiredError, "pip3 install numpy"):
                    self.create(addresslistfile=self.write_list("list.txt", ADDRESSES))

    def test_temp_dir(self):
        list_filename = self.write_list("list.txt", ADDRESSES)
        with self.assertRaisesRegex(ValueError, "can't save temporary files"):
            self.create(addresslistfile=list_filename, temp_dir=self.path("missing"))
        self.assertFalse(os.path.exists(self.filename))
        os.mkdir(self.path("temp"))
        with mock.patch("tempfile.mkdtemp", wraps=tempfile.mkdtemp) as mkdtemp, \
                mock.patch.object(addressdb_builder, "BUFFER_RECORDS", 2):
            self.check(self.create(addresslistfile=list_filename, temp_dir=self.path("temp")),
                       [address_to_hash160(address) for address in ADDRESSES])
        if addressdb_builder.import_numpy():  # no temporary files are used without it
            mkdtemp.assert_called_once_with(prefix="addressdb-temp-", dir=self.path("temp"))
        self.assertEqual(os.listdir(self.path("temp")), [])

    def test_compact_and_filter(self):
        list_filename = self.write_list("list.txt", ADDRESSES)
        hashes = [address_to_hash160(address) for address in ADDRESSES]
        address_set = self.create(addresslistfile=list_filename, compact=True)
        self.assertIsInstance(address_set, addressdb.CompactAddressSet)
        self.check(address_set, hashes)
        address_set.close()
        with mock.patch.object(addressdb, "AUTO_FILTER_MIN_SIZE", 1):
            self.check(self.create(addresslistfile=list_filename), hashes)
        self.assertTrue(os.path.exists(self.filename + ".filter"))


class TestCreateFromLists(CreationTestCase):

    def test_folder(self):
        os.mkdir(self.path("lists"))
        os.mkdir(self.path("lists/subfolder"))
        self.write_list("lists/1.txt", ADDRESSES[:1] + ("invalid",))
        with gzip.open(self.path("lists/2.gz"), "wt") as list_file:
            list_file.write("address\tbalance\n{}\t123\n{}\t45\n".format(*ADDRESSES[1:]))
        self.check(self.create(addresslistfile=self.path("lists")),
                   [address_to_hash160(address) for address in ADDRESSES])

    def test_public_keys(self):
        pubkey = ("0496b538e853519c726a2c91e61ec11600ae1390813a627c66fb8be7947be63c52"
                  "da7589379515d4e0a604f8141781e62294721166bf621e73a82cbf2342c858ee")
        address_set = self.create(addresslistfile=self.write_list("list.txt", (pubkey,)))
        self.check(address_set, [address_to_hash160("12c6DSiU4Rq3P4ZxziKxzrL5LmMBrzjrJX")])

    def test_failure(self):
        self.create(addresslistfile=self.write_list("list.txt", ADDRESSES)).close()
        with open(self.filename, "rb") as dbfile:
            original = dbfile.read()
        data = gzip.compress("\n".join(ADDRESSES).encode())
        with open(self.path("damaged.gz"), "wb") as list_file:
            list_file.write(data[:-10])
        with self.assertRaisesRegex(ValueError, "can't read address list"):
            self.create(addresslistfile=self.path("damaged.gz"))
        # The existing database hasn't been replaced, and there are no leftover files
        with open(self.filename, "rb") as dbfile:
            self.assertEqual(dbfile.read(), original)
        self.assertEqual(sorted(os.listdir(self.temp_dir)), ["blocks", "damaged.gz", "list.txt", "test.db"])


if __name__ == "__main__":
    unittest.main()
