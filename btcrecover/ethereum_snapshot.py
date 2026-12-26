# ethereum_snapshot.py -- finds the accounts in snapshots of Ethereum-like nodes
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

"""Finds every account in the database of a Geth node, or of one based on it such as BSC's.

These nodes keep the current state of the blockchain, which includes every account that has
a balance or has sent a transaction. Blocks aren't needed, so pruned nodes are sufficient.
Accounts are identified by the Keccak-256 hash of their address, instead of the address.

The database consists of many "table" files, each a sorted list of keys and values. Every
one of them can be read independently, in any order, so an archive can be read from start
to finish without having to extract it. Older versions of an account can be present in
other tables, which is harmless since only its key is used.
"""

import os
import struct
import tarfile

ACCOUNT_PREFIX = b"a"       # SnapshotAccountPrefix in Geth's core/rawdb/schema.go; it's followed by the hash
ACCOUNT_KEY_LEN = 1 + 32
KEY_TRAILER_LEN = 8         # each key is followed by its type (the first byte) and a sequence number
KEY_TYPES_DELETED = (0, 7, 15, 23)  # including those that delete a range, or are only used by Pebble

LEVELDB_MAGIC = bytes.fromhex("57fb808b247547db")
ROCKSDB_MAGIC = bytes.fromhex("f7cff485b741e288")   # also used by Pebble, Geth's current database
ROCKSDB_VERSIONS = (2,)
LEVELDB_FOOTER_LEN = 48
ROCKSDB_FOOTER_LEN = 53

COMPRESSION_NONE = 0
COMPRESSION_SNAPPY = 1
COMPRESSION_ZSTD = 7


class SnapshotFormatError(ValueError):
    """Raised if a snapshot isn't in a supported format"""


def _import_module(name):
    try:
        return __import__(name, fromlist=[""])
    except ImportError:
        raise ImportError("ERROR: Cannot import {} which is required for reading snapshots, install everything they need "
                          "via 'pip3 install lz4 zstandard cramjam'".format(name)) from None


def _varint(data, offset):
    result = shift = 0
    while True:
        byte = data[offset]
        offset += 1
        result |= (byte & 0x7f) << shift
        if byte < 0x80:
            return result, offset
        shift += 7


def _read_block(table, handle, offset=0):
    """Read and decompress the block that a handle (its position and length) refers to"""
    position, offset = _varint(handle, offset)
    length, _ = _varint(handle, offset)
    block = table[position: position + length]
    if len(block) != length:
        raise SnapshotFormatError("a block is past the end of its table")
    compression = table[position + length]
    if compression == COMPRESSION_NONE:
        return block
    if compression == COMPRESSION_SNAPPY:
        return bytes(_import_module("cramjam").snappy.decompress_raw(block))
    if compression == COMPRESSION_ZSTD:
        size, offset = _varint(block, 0)
        return _import_module("zstandard").ZstdDecompressor().decompress(block[offset:], max_output_size=size)
    raise SnapshotFormatError("unknown compression type {}".format(compression))


def _block_entries(block):
    """Iterate over the keys and values in a block"""
    restart_count, = struct.unpack_from("<I", block, len(block) - 4)
    end = len(block) - 4 - 4 * restart_count
    offset = 0
    key = b""
    while offset < end:
        shared, offset = _varint(block, offset)
        unshared, offset = _varint(block, offset)
        value_len, offset = _varint(block, offset)
        key = key[:shared] + block[offset: offset + unshared]
        offset += unshared
        yield key, block[offset: offset + value_len]
        offset += value_len


def _account_handles(index):
    """Iterate over the handles in an index of only those blocks which can include accounts

    Each key is somewhere after the last one in its block, and before the first one in the next.
    """
    previous = b""
    for key, handle in _block_entries(index):
        if key >= ACCOUNT_PREFIX and previous[:1] <= ACCOUNT_PREFIX:
            yield handle
        previous = key


def table_accounts(table):
    """Iterate over the hashes of the addresses of the accounts in one table

    :param table: the entire contents of a .ldb or .sst file
    """
    has_partitioned_index = False
    if table[-8:] == LEVELDB_MAGIC:
        footer = table[-LEVELDB_FOOTER_LEN:]
        offset = 0
    elif table[-8:] == ROCKSDB_MAGIC:
        footer = table[-ROCKSDB_FOOTER_LEN:]
        version, = struct.unpack_from("<I", footer, ROCKSDB_FOOTER_LEN - 12)
        if version not in ROCKSDB_VERSIONS:
            raise SnapshotFormatError("unsupported table version {}".format(version))
        offset = 1                                      # skips the type of checksum
    else:
        raise SnapshotFormatError("unsupported table format ({})".format(table[-8:].hex()))
    meta_index_offset = offset
    for _ in range(2):                                  # skips the handle of the meta index
        _, offset = _varint(footer, offset)

    if table[-8:] == ROCKSDB_MAGIC:
        for name, handle in _block_entries(_read_block(table, footer, meta_index_offset)):
            if name == b"rocksdb.properties":
                for key, value in _block_entries(_read_block(table, handle)):
                    if key == b"rocksdb.block.based.table.index.type":
                        has_partitioned_index = struct.unpack("<I", value)[0] == 2

    index = _read_block(table, footer, offset)
    if has_partitioned_index:                           # it's an index of indexes, used in larger tables
        handles = (handle for partition in _account_handles(index)
                   for handle in _account_handles(_read_block(table, partition)))
    else:
        handles = _account_handles(index)
    for handle in handles:
        for key, _ in _block_entries(_read_block(table, handle)):
            if (len(key) == ACCOUNT_KEY_LEN + KEY_TRAILER_LEN and key[:1] == ACCOUNT_PREFIX and
                    key[ACCOUNT_KEY_LEN] not in KEY_TYPES_DELETED):
                yield key[1: ACCOUNT_KEY_LEN]


def _open_archive(filename):
    with open(filename, "rb") as archive:
        start = archive.read(4)
    if start == b"\x04\x22\x4d\x18":
        return _import_module("lz4.frame").open(filename)
    if start == b"\x28\xb5\x2f\xfd":
        decompressor = _import_module("zstandard").ZstdDecompressor(max_window_size=2**31)
        return decompressor.stream_reader(open(filename, "rb"), closefd=True, read_across_frames=True)
    return open(filename, "rb")


def read_tables(filename):
    """Iterate over the tables in a snapshot

    :param filename: an archive (.tar.lz4, .tar.zst or .tar), or a folder which it was extracted to
    :return: yields the name and contents of each table, and None instead of contents for other files
    """
    if os.path.isdir(filename):
        for parent, _, names in os.walk(filename):
            for name in names:
                name = os.path.join(parent, name)
                if name.endswith((".ldb", ".sst")):
                    with open(name, "rb") as table:
                        yield name, table.read()
        return
    with _open_archive(filename) as stream:
        # Unlike the default mode, r| never needs to go backwards
        with tarfile.open(fileobj=stream, mode="r|", bufsize=1 << 20) as archive:
            for member in archive:
                is_table = member.isfile() and member.name.endswith((".ldb", ".sst"))
                yield member.name, archive.extractfile(member).read() if is_table else None


def add_accounts(address_set, filename, report_progress=None):
    """Add the hashes of the addresses of every account in a snapshot

    :param address_set: an AddressSetBuilder
    :param filename: see read_tables()
    :param report_progress: called after each file with its name
    """
    for name, table in read_tables(filename):
        # Geth's "nodes" folder is a separate database, of the peers it has connected to
        if table and os.path.basename(os.path.dirname(name)) != "nodes":
            try:
                for address_hash in table_accounts(table):
                    address_set.add(address_hash)
            except (IndexError, struct.error) as e:
                raise SnapshotFormatError("can't read '{}', it's damaged or in an unsupported format".format(name)) from e
            except SnapshotFormatError as e:
                raise SnapshotFormatError("can't read '{}': {}".format(name, e)) from e
        if report_progress:
            report_progress(name)
    if not len(address_set):
        raise SnapshotFormatError("no accounts were found in '{}'".format(filename))
