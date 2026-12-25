"""Tests for creating address databases from snapshots of Ethereum-like nodes."""

import contextlib
import importlib.util
import io
import os
import pickle
import random
import struct
import tarfile
import tempfile
import unittest
from unittest import mock

from btcrecover import addressdb, btcrpass, ethereum_snapshot
from btcrecover.addressset import AddressSet, create_address_db
from lib.eth_hash.auto import keccak

HAS_COMPRESSION = all(importlib.util.find_spec(name) for name in ("lz4", "zstandard", "cramjam"))
SET, DELETE = 1, 0


def varint(number):
    result = b""
    while number >= 0x80:
        result += bytes([number & 0x7f | 0x80])
        number >>= 7
    return result + bytes([number])


class TableWriter(object):
    """Creates tables according to the LevelDB and RocksDB specifications"""

    def __init__(self, is_rocksdb, compression=0, entries_per_block=4, partition_len=None):
        self.is_rocksdb = is_rocksdb
        self.compression = compression
        self.entries_per_block = entries_per_block
        self.partition_len = partition_len
        self.data = b""

    def write_block(self, entries, compress=True):
        block, restarts, previous = b"", [], b""
        for i, (key, value) in enumerate(entries):
            shared = 0
            if i % 3:
                shared = len(os.path.commonprefix((key, previous)))
            else:
                restarts.append(len(block))
            block += varint(shared) + varint(len(key) - shared) + varint(len(value)) + key[shared:] + value
            previous = key
        block += b"".join(struct.pack("<I", restart) for restart in restarts or [0]) + struct.pack("<I", len(restarts) or 1)
        compression = self.compression if compress else 0
        if compression == 1:
            import cramjam
            block = bytes(cramjam.snappy.compress_raw(block))
        elif compression == 7:
            import zstandard
            block = varint(len(block)) + zstandard.ZstdCompressor().compress(block)
        handle = varint(len(self.data)) + varint(len(block))
        self.data += block + bytes([compression]) + b"\0" * 4
        return handle

    def write(self, entries):
        """
        :param entries: tuples of a key, its type and value
        :return: the contents of the table
        """
        entries = [(key + struct.pack("<Q", 1000 << 8 | kind), value) for key, kind, value in sorted(entries)]
        index = []
        for i in range(0, len(entries), self.entries_per_block):
            block = entries[i: i + self.entries_per_block]
            index.append((block[-1][0], self.write_block(block)))
        if self.partition_len:
            index = [(index[i: i + self.partition_len][-1][0], self.write_block(index[i: i + self.partition_len]))
                     for i in range(0, len(index), self.partition_len)]
        meta = []
        if self.is_rocksdb:
            index_type = struct.pack("<I", 2 if self.partition_len else 0)
            meta.append((b"rocksdb.properties", self.write_block(
                [(b"rocksdb.block.based.table.index.type", index_type)], compress=False)))
        handles = self.write_block(meta, compress=False) + self.write_block(index)
        if self.is_rocksdb:
            return self.data + b"\1" + handles.ljust(40, b"\0") + struct.pack("<I", 2) + ethereum_snapshot.ROCKSDB_MAGIC
        return self.data + handles.ljust(40, b"\0") + ethereum_snapshot.LEVELDB_MAGIC


class TestEthereumSnapshot(unittest.TestCase):
    # The same one that WalletRawPrivateKey uses for measuring performance
    PRIVKEY = "9cf68de3a8bec8f4649a5a1eb9340886a68a85c0c3ae722393ef3dd7a6c4da58"

    def setUp(self):
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        self.temp_dir = temp_dir.name
        self.filename = self.path("test.db")
        self.random = random.Random(1)
        self.addresses = [self.random.getrandbits(160).to_bytes(20, "big") for _ in range(300)]

    def path(self, name):
        return os.path.join(self.temp_dir, name)

    def other_entries(self):
        """Things in a node's database which aren't accounts, but which have similar keys"""
        for _ in range(20):
            some_hash = self.random.getrandbits(256).to_bytes(32, "big")
            for key in (b"A" + some_hash[:8], b"H" + some_hash, b"c" + some_hash, b"o" + some_hash * 2, b"a" + some_hash[:20],
                        b"a" + some_hash[1:], b"secure-key-" + some_hash, b"b" + some_hash[:8]):
                yield key, SET, b"value"

    def entries(self, addresses):
        return [(b"a" + keccak(address), SET, b"\xc4\1\x80\x80\x80") for address in addresses] + list(self.other_entries())

    def create(self, snapshot, **kwds):
        with contextlib.redirect_stdout(io.StringIO()):
            create_address_db(self.filename, "", snapshot=snapshot, **kwds)
        with contextlib.redirect_stdout(io.StringIO()):
            address_set = addressdb.load_address_dbs(self.filename)
        self.addCleanup(address_set.close)
        return address_set

    def check(self, address_set):
        self.assertEqual(len(address_set), len(self.addresses))
        for address in self.addresses:
            self.assertIn(address, address_set)
            self.assertNotIn(address[::-1], address_set)

    def write_archive(self, name, tables, compress=lambda data: data):
        contents = io.BytesIO()
        with tarfile.open(fileobj=contents, mode="w") as archive:
            for filename, data in tables:
                info = tarfile.TarInfo(filename)
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
        with open(self.path(name), "wb") as archive:
            archive.write(compress(contents.getvalue()))
        return self.path(name)

    def test_tables(self):
        compressions = (0, 1, 7) if HAS_COMPRESSION else (0,)
        for is_rocksdb in (False, True):
            for compression in compressions if is_rocksdb else compressions[:2]:
                for partition_len in (None, 1, 5) if is_rocksdb else (None,):
                    with self.subTest(is_rocksdb=is_rocksdb, compression=compression, partition_len=partition_len):
                        table = TableWriter(is_rocksdb, compression, partition_len=partition_len).write(
                            self.entries(self.addresses))
                        self.assertEqual(sorted(ethereum_snapshot.table_accounts(table)),
                                         sorted(keccak(address) for address in self.addresses))

    def test_no_accounts(self):
        for entries in (list(self.other_entries()), [(b"A", SET, b"")], [(b"z", SET, b"")]):
            self.assertEqual(list(ethereum_snapshot.table_accounts(TableWriter(True).write(entries))), [])

    def test_deleted(self):
        entries = self.entries(self.addresses[1:]) + [(b"a" + keccak(self.addresses[0]), DELETE, b"")]
        accounts = list(ethereum_snapshot.table_accounts(TableWriter(True).write(entries)))
        self.assertEqual(len(accounts), 299)
        self.assertNotIn(keccak(self.addresses[0]), accounts)

    def snapshot_files(self):
        # Accounts are in several tables, some of them in more than one
        return [("geth/LOCK", b""),
                ("geth/chaindata/1.sst", TableWriter(True).write(self.entries(self.addresses[:200]))),
                ("geth/chaindata/ancient/chain/bodies.0000.cdat", b"\0" * 100000),
                ("geth/chaindata/2.ldb", TableWriter(False).write(self.entries(self.addresses[150:]))),
                ("geth/nodes/3.ldb", TableWriter(False).write([(b"a" + b"x" * 32, SET, b"")]))]

    def test_create_from_archive(self):
        formats = {"test.tar": lambda data: data}
        if HAS_COMPRESSION:
            import lz4.frame
            import zstandard
            formats["test.tar.lz4"] = lz4.frame.compress
            formats["test.tar.zst"] = zstandard.ZstdCompressor().compress
        for name, compress in formats.items():
            with self.subTest(name=name):
                address_set = self.create(self.write_archive(name, self.snapshot_files(), compress))
                self.check(address_set)
                address_set.close()

    def test_create_from_folder(self):
        for name, data in self.snapshot_files():
            os.makedirs(os.path.dirname(self.path(name)), exist_ok=True)
            with open(self.path(name), "wb") as file:
                file.write(data)
        self.check(self.create(self.path("geth")))

    def test_create_with_list(self):
        # Such as those which only have tokens; some are in both
        archive = self.write_archive("test.tar", self.snapshot_files())
        self.addresses += [self.random.getrandbits(160).to_bytes(20, "big") for _ in range(100)]
        with open(self.path("list.txt"), "w") as list_file:
            list_file.write("".join("0x" + address.hex() + "\n" for address in self.addresses[250:]))
        self.check(self.create(archive, addresslistfile=self.path("list.txt")))

    def test_without_numpy(self):
        with mock.patch.dict("sys.modules", numpy=None):
            self.check(self.create(self.write_archive("test.tar", self.snapshot_files())))

    def test_incomplete_or_damaged(self):
        archive = self.write_archive("test.tar", self.snapshot_files())
        with open(archive, "r+b") as archive_file:
            archive_file.truncate(20000)
        with self.assertRaises((tarfile.TarError, OSError, ValueError)):
            self.create(archive)
        table = TableWriter(True).write(self.entries(self.addresses))
        for data, expected in ((table[:-4] + b"abcd", "unsupported table format"), (table[1000:], "can't read 'x/1.sst'"),
                               (table[:-12] + b"\6" + table[-11:], "unsupported table version 6"),
                               (TableWriter(True).write(self.other_entries()), "no accounts")):
            with self.subTest(expected=expected), self.assertRaisesRegex(ValueError, expected):
                self.create(self.write_archive("test.tar", [("x/1.sst", data)]))
        self.assertFalse(os.path.exists(self.filename))

    def test_other_formats_and_updating(self):
        self.create(self.write_archive("test.tar", self.snapshot_files())).close()
        # An older version would load this without ever finding anything if it had the usual version number
        with open(self.filename, "rb") as dbfile:
            self.assertIn(b"'version': 3", dbfile.read(1000))
        compact = addressdb.convert_to_compact(self.filename, self.path("compact.db"))
        self.check(compact)
        unpickled = pickle.loads(pickle.dumps(compact))
        self.check(unpickled)
        unpickled.close()
        compact.close()
        addressdb.create_filter(self.filename, 3).close()
        with contextlib.redirect_stdout(io.StringIO()):
            filtered = addressdb.load_address_dbs(self.filename)
        self.assertIsInstance(filtered, addressdb.FilteredAddressSet)
        self.check(filtered)
        filtered.close()
        # A list of other addresses (e.g. those with only tokens) can be added
        self.addresses.append(b"\x12" * 19 + b"\x34")
        with open(self.path("list.txt"), "w") as list_file:
            list_file.write("0x" + "12" * 19 + "34\n")
        with contextlib.redirect_stdout(io.StringIO()):
            create_address_db(self.filename, "", update=True, addresslistfile=self.path("list.txt"))
        with open(self.filename, "rb") as dbfile:
            address_set = AddressSet.fromfile(dbfile)
            self.check(address_set)
            address_set.close()

    def test_recovery(self):
        pubkey = btcrpass.privkey_to_pubkey(bytes.fromhex(self.PRIVKEY), compressed=False)
        self.addresses.append(keccak(pubkey[1:])[-20:])
        table = TableWriter(True).write(self.entries(self.addresses))
        self.create(self.write_archive("test.tar", [("geth/chaindata/1.sst", table)])).close()
        with contextlib.redirect_stdout(io.StringIO()):
            wallet = btcrpass.WalletRawPrivateKey(addressdb=self.filename, crypto="ethereum")
            self.assertEqual(wallet.return_verified_password_or_false(("1" * 64, self.PRIVKEY)), (self.PRIVKEY, 2))
        wallet.hash160s.close()


if __name__ == "__main__":
    unittest.main()
