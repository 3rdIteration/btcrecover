# addressdb.py -- compact, compressed and multi-file address databases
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

"""Loading of address databases for seedrecover.py and btcrecover.py.

:func:`load_address_dbs` is the entry point. It accepts one or more files, each
of which may be a standard database (see :class:`.addressset.AddressSet`), a
compact database (:class:`CompactAddressSet`), or a compressed copy of either.

The standard format is a hash table which must be kept at most 75% full, and
whose size is a power of two, so typically 25% to 60% of it is empty 8-byte
slots. The compact format stores exactly the same table, except that each empty
slot takes up 1 bit instead of 8 bytes:

* a 64 KiB header (the same layout as the standard format, but version 2)
* one 72-byte index block for every 512 slots of the original table, each being
  a count of the used slots in all earlier blocks (8 bytes, little-endian),
  and a bitmap of the used slots in this block (64 bytes, least significant
  bit first)
* the contents of just the used slots, in their original order

A lookup finds its position using the index, and then compares against exactly
the same entries that a lookup in the standard table would have. Results are
therefore identical, including the (negligible) chance of a false positive.

A filter is a compact database which stores too little of each address to be
used by itself, but which needs much less RAM. It's saved alongside a full
database, which then stays on disk and is only read to confirm the filter's
occasional false positives (see :class:`FilteredAddressSet`).
"""

import argparse
import ast
import atexit
import bz2
import gzip
import hashlib
import lzma
import mmap
import os
import shutil
import sys
import tempfile
import zipfile

from lib.eth_hash.auto import keccak

COMPACT_VERSION = 2
BLOCK_SLOTS = 512       # slots of the original hash table covered by one index block
RANK_LEN = 8            # length in bytes of the count at the start of an index block
BLOCK_LEN = RANK_LEN + BLOCK_SLOTS // 8
CHUNK_SLOTS = BLOCK_SLOTS * 2048  # slots which are converted at a time

FILTER_SUFFIX = ".filter"  # appended to the full database's file name
DEFAULT_FILTER_BYTES = 3
AUTO_FILTER_MIN_SIZE = 1 << 30  # smaller databases are just loaded into RAM

if hasattr(int, "bit_count"):  # Python 3.10+
    _popcount = int.bit_count
else:
    def _popcount(num):
        return bin(num).count("1")


def _index_len(table_len):
    return -(-table_len // BLOCK_SLOTS) * BLOCK_LEN


class CompactAddressSet(object):
    """A read-only equivalent of AddressSet requiring less RAM and disk space"""

    def __init__(self, dbfile, preload=True, is_filter=False):
        """
        :param dbfile: an open file object positioned at the start of the file;
                       it is closed before returning
        :param preload: True to read the entire file into the OS's cache
        :param is_filter: whether the file must be a filter, or mustn't be one
        """
        with dbfile:
            config = _read_header(dbfile)
            if config["version"] != COMPACT_VERSION:
                raise ValueError("not a compact address database")
            self.filter_for = config.get("filter_for")
            if is_filter and not self.filter_for:
                raise ValueError("'{}' is not an address database filter".format(dbfile.name))
            if self.filter_for and not is_filter:
                raise ValueError("'{}' is only a filter, specify its full address database instead"
                                 .format(dbfile.name))
            self._is_keccak = config.get("is_keccak", False)
            self._table_len = config["table_len"]
            self._bytes_per_addr = config["bytes_per_addr"]
            self._hash_bytes = config["hash_bytes"]
            self._len = config["len"]
            self._index_start = _header_len()
            self._data_start = self._index_start + _index_len(self._table_len)
            expected_len = self._data_start + self._len * self._bytes_per_addr
            actual_len = os.fstat(dbfile.fileno()).st_size
            if actual_len != expected_len:
                raise ValueError("compact address database is damaged or incomplete (expected {:,} bytes, found {:,})"
                                 .format(expected_len, actual_len))
            self.filename = dbfile.name
            self._temp_owner_pid = None
            # The mapping remains valid after dbfile is closed. It's shared
            # between all the worker processes, i.e. it only uses RAM once.
            self._data = mmap.mmap(dbfile.fileno(), 0, access=mmap.ACCESS_READ)
        if preload:
            self._data[::mmap.PAGESIZE]

    # mmaps can't be pickled, instead the file is reopened when unpickled
    def __getstate__(self):
        return {"dbfilename": self.filename, "is_filter": bool(self.filter_for)}

    def __setstate__(self, state):
        self.__init__(open(state["dbfilename"], "rb"), preload=False, is_filter=state["is_filter"])

    def __len__(self):
        return self._len

    def __contains__(self, address):
        if type(address) is str:
            address = address.encode()
        if self._is_keccak:
            address = keccak(address)
        data = self._data
        bytes_per_addr = self._bytes_per_addr

        slot = int.from_bytes(address[-self._hash_bytes:], "big") & (self._table_len - 1)
        bit = slot % BLOCK_SLOTS
        block_pos = self._index_start + slot // BLOCK_SLOTS * BLOCK_LEN
        block = data[block_pos: block_pos + BLOCK_LEN]
        bitmap = int.from_bytes(block[RANK_LEN:], "little")
        if not bitmap >> bit & 1:
            return False

        entry = address[-(bytes_per_addr + self._hash_bytes): -self._hash_bytes]
        if len(entry) != bytes_per_addr:
            return False
        rank = int.from_bytes(block[:RANK_LEN], "little") + _popcount(bitmap & ((1 << bit) - 1))
        block_slots = min(BLOCK_SLOTS, self._table_len)

        # Compare to each of the used slots starting from this one up until the
        # next empty slot; these are contiguous unless wrapping around to slot 0
        for _ in range(self._table_len // BLOCK_SLOTS + 2):
            bitmap >>= bit
            run_len = (~bitmap & (bitmap + 1)).bit_length() - 1  # count of trailing 1 bits
            pos = self._data_start + rank * bytes_per_addr
            entries = data[pos: pos + run_len * bytes_per_addr]
            found = entries.find(entry)
            while found >= 0:
                if found % bytes_per_addr == 0:
                    return True
                found = entries.find(entry, found + 1)
            if bit + run_len < block_slots:
                return False
            # The used slots continue into the next block
            block_pos += BLOCK_LEN
            if block_pos >= self._data_start:
                block_pos = self._index_start
            block = data[block_pos: block_pos + BLOCK_LEN]
            rank = int.from_bytes(block[:RANK_LEN], "little")
            bitmap = int.from_bytes(block[RANK_LEN:], "little")
            bit = 0
        return False

    def false_positive_rate(self):
        """Estimate the chance that looking up one random address wrongly succeeds"""
        load = self._len / self._table_len
        # Mean count of entries which an unsuccessful lookup is compared to (linear probing)
        compares = (1 / (1 - load) ** 2 - 1) / 2
        return compares / 256 ** self._bytes_per_addr

    def _delete_file_on_close(self):
        # Only this process may delete the file, not any of its forked children
        self._temp_owner_pid = os.getpid()
        atexit.register(self.close)

    def close(self):
        if self._data is None:
            return
        self._data.close()
        self._data = None
        if self._temp_owner_pid == os.getpid():
            atexit.unregister(self.close)
            _remove_quietly(self.filename)


class FilteredAddressSet(object):
    """A full address set which is left on disk, plus a filter for it which is in RAM"""

    def __init__(self, address_filter, full_set):
        self._filter = address_filter
        self._full_set = full_set

    def __len__(self):
        return len(self._full_set)

    def __contains__(self, address):
        return address in self._filter and address in self._full_set

    def close(self):
        self._filter.close()
        self._full_set.close()


class MultiAddressSet(object):
    """The union of several address sets"""

    def __init__(self, address_sets):
        self._address_sets = tuple(address_sets)

    def __len__(self):
        """The total size of the sets; addresses in more than one are counted repeatedly"""
        return sum(len(address_set) for address_set in self._address_sets)

    def __contains__(self, address):
        for address_set in self._address_sets:
            if address in address_set:
                return True
        return False

    def close(self):
        for address_set in self._address_sets:
            address_set.close()


def _remove_quietly(filename):
    try:
        os.remove(filename)
    except OSError:
        pass


def _header_len():
    from .addressset import AddressSet
    return AddressSet.HEADER_LEN


def _read_exactly(stream, length):
    # Unlike regular files, decompressors may return less than what was requested
    parts = []
    while length:
        part = stream.read(length)
        if not part:
            raise ValueError("address database is incomplete (unexpected end of file)")
        parts.append(part)
        length -= len(part)
    return b"".join(parts)


def _read_header(stream):
    from .addressset import AddressSet
    magic = AddressSet.MAGIC
    header = stream.read(len(magic))
    if header != magic:
        raise ValueError("unrecognized file format (invalid magic)")
    header = _read_exactly(stream, AddressSet.HEADER_LEN - len(magic))
    config = ast.literal_eval(header[:header.index(b"\0")].decode())  # safe for untrusted data
    if config["version"] not in (AddressSet.VERSION, AddressSet.VERSION_KECCAK, COMPACT_VERSION):
        raise ValueError("can't load address database version {}".format(config["version"]))
    return config


def _pack_chunk_numpy(np, chunk, old_size, new_size, rank):
    slots = np.frombuffer(chunk, dtype=np.uint8).reshape(-1, old_size)
    used = slots.any(axis=1) if old_size != 8 else np.frombuffer(chunk, dtype=np.uint64) != 0
    entries = slots[used, old_size - new_size:]
    if len(used) % BLOCK_SLOTS:
        used = np.pad(used, (0, -len(used) % BLOCK_SLOTS))
    used = used.reshape(-1, BLOCK_SLOTS)
    ends = rank + np.cumsum(used.sum(axis=1), dtype=np.uint64)
    blocks = np.empty((len(used), BLOCK_LEN), dtype=np.uint8)
    ranks = np.concatenate((np.array([rank], dtype=np.uint64), ends[:-1])).astype("<u8")
    blocks[:, :RANK_LEN] = ranks.view(np.uint8).reshape(-1, RANK_LEN)
    blocks[:, RANK_LEN:] = np.packbits(used, axis=1, bitorder="little")
    return blocks.tobytes(), entries.tobytes(), int(ends[-1])


def _pack_chunk(chunk, old_size, new_size, rank):
    null_addr = b"\0" * old_size
    blocks = []
    entries = []
    for block_pos in range(0, len(chunk), BLOCK_SLOTS * old_size):
        blocks.append(rank.to_bytes(RANK_LEN, "little"))
        block = chunk[block_pos: block_pos + BLOCK_SLOTS * old_size]
        bitmap = 0
        for slot, pos in enumerate(range(0, len(block), old_size)):
            entry = block[pos: pos + old_size]
            if entry != null_addr:
                bitmap |= 1 << slot
                entries.append(entry[old_size - new_size:])
                rank += 1
        blocks.append(bitmap.to_bytes(BLOCK_SLOTS // 8, "little"))
    return b"".join(blocks), b"".join(entries), rank


def _write_compact(config, read_table, dbfile, bytes_per_addr=None, filter_for=None):
    """Write a compact database given a standard one

    :param config: the header of the standard database
    :param read_table: called with a length, returns the next that many bytes of the hash table
    :param dbfile: a seekable file open for writing in binary mode, which is overwritten
    :param bytes_per_addr: how much of each address to store (default: the same as the source)
    :param filter_for: if creating a filter, the fingerprint of the full database
    :return: the count of addresses written
    """
    from .addressset import AddressSet
    table_len = config["_dbLength"]
    old_size = config["_bytes_per_addr"]
    new_size = bytes_per_addr or old_size
    if new_size > old_size:
        raise ValueError("the source address database only stores {} bytes per address".format(old_size))
    try:
        import numpy as np
    except ImportError:
        np = None
        if table_len >= 1 << 24:
            print("Warning: Cannot import NumPy, so processing this address database will be much slower, "
                  "install it via 'pip3 install numpy'", file=sys.stderr)

    dbfile.seek(0)
    dbfile.truncate()
    index_pos = AddressSet.HEADER_LEN
    data_pos = index_pos + _index_len(table_len)
    address_count = 0
    progress_slots = max(table_len // 10, 1 << 26)  # i.e. small databases don't display progress
    for slot in range(0, table_len, CHUNK_SLOTS):
        if slot and slot // progress_slots != (slot - CHUNK_SLOTS) // progress_slots:
            print("  {}%".format(slot * 100 // table_len), flush=True)
        chunk = read_table(min(CHUNK_SLOTS, table_len - slot) * old_size)
        if np:
            blocks, entries, address_count = _pack_chunk_numpy(np, chunk, old_size, new_size, address_count)
        else:
            blocks, entries, address_count = _pack_chunk(chunk, old_size, new_size, address_count)
        dbfile.seek(index_pos)
        dbfile.write(blocks)
        index_pos += len(blocks)
        dbfile.seek(data_pos)
        dbfile.write(entries)
        data_pos += len(entries)

    if address_count != config["_len"]:
        print("warning: address database header specifies {:,} addresses, but {:,} were found"
              .format(config["_len"], address_count), file=sys.stderr)

    # The header is written last so that an interrupted conversion can't be loaded
    new_config = {
        "version": COMPACT_VERSION,
        "table_len": table_len,
        "bytes_per_addr": new_size,
        "hash_bytes": config["_hash_bytes"],
        "len": address_count,
        "last_filenum": config["last_filenum"],
    }
    if config["version"] == AddressSet.VERSION_KECCAK:
        new_config["is_keccak"] = True
    if filter_for:
        new_config["filter_for"] = filter_for
    header = AddressSet.MAGIC + repr(new_config).encode() + b"\r\n"
    dbfile.seek(0)
    dbfile.write(header.ljust(AddressSet.HEADER_LEN, b"\0"))
    dbfile.flush()
    return address_count


def _open_decompressed(filename):
    """Open a file for reading, decompressing it if necessary

    :return: a tuple of the open file, and whether or not it was compressed
    """
    with open(filename, "rb") as dbfile:
        start = dbfile.read(6)
    if start.startswith(b"\x1f\x8b"):
        return gzip.open(filename), True
    if start.startswith(b"BZh"):
        return bz2.open(filename), True
    if start.startswith(b"\xfd7zXZ\0"):
        return lzma.open(filename), True
    if start.startswith(b"7z\xbc\xaf\x27\x1c"):
        raise ValueError("7z files aren't supported, please extract '{}' first".format(filename))
    if start.startswith(b"PK\x03\x04"):
        with zipfile.ZipFile(filename) as archive:
            members = [info for info in archive.infolist() if info.filename.lower().endswith(".db")]
            if len(members) != 1:
                raise ValueError("'{}' must contain exactly one .db file (found {})".format(filename, len(members)))
            return archive.open(members[0]), True  # remains usable after the archive is closed
    return open(filename, "rb"), False


def _fingerprint(filename):
    # Hashing an entire database would take too long each time it's loaded. The header
    # includes the count of addresses, so it changes whenever any are added; the samples
    # tell apart databases which merely happen to have the same count.
    from .addressset import AddressSet
    sample_count, sample_len = 64, 4096
    size = os.path.getsize(filename)
    digest = hashlib.sha256(str(size).encode())
    with open(filename, "rb") as dbfile:
        digest.update(dbfile.read(AddressSet.HEADER_LEN))
        for i in range(sample_count):
            dbfile.seek(AddressSet.HEADER_LEN + (size - AddressSet.HEADER_LEN) * i // sample_count)
            digest.update(dbfile.read(sample_len))
    return digest.hexdigest()


def create_filter(filename, bytes_per_addr):
    """Create (or replace) the filter for a standard address database

    :return: the resulting CompactAddressSet
    """
    source, is_compressed = _open_decompressed(filename)
    source.close()
    if is_compressed:
        raise ValueError("'{}' must be decompressed first".format(filename))
    return convert_to_compact(filename, filename + FILTER_SUFFIX, bytes_per_addr, _fingerprint(filename))


def remove_filter(filename):
    """Delete the filter (if any) for an address database which is about to be modified"""
    if os.path.exists(filename + FILTER_SUFFIX):
        os.remove(filename + FILTER_SUFFIX)
        print("Removed the outdated filter '{}', a new one will be created when it's next needed"
              .format(filename + FILTER_SUFFIX))


def _load_standard(filename, supplied_filters, preload=True):
    """Load a standard address database, using a filter if there is one or if it's large

    :param supplied_filters: a dict of fingerprints to filters, from which any that's used is removed
    """
    from .addressset import AddressSet
    filter_filename = filename + FILTER_SUFFIX
    has_filter = os.path.exists(filter_filename)
    if not supplied_filters and not has_filter and os.path.getsize(filename) < AUTO_FILTER_MIN_SIZE:
        return AddressSet.fromfile(open(filename, "rb"), preload=preload)

    fingerprint = _fingerprint(filename)
    address_filter = supplied_filters.pop(fingerprint, None)
    if not address_filter and has_filter:
        address_filter = CompactAddressSet(open(filter_filename, "rb"), is_filter=True)
        if address_filter.filter_for != fingerprint:
            # Using it regardless could cause addresses to be silently missed
            print("The address database has changed since its filter was created")
            address_filter.close()
            address_filter = None
    if not address_filter:
        if not has_filter and os.path.getsize(filename) < AUTO_FILTER_MIN_SIZE:
            return AddressSet.fromfile(open(filename, "rb"), preload=preload)
        print("Creating filter '{}' to reduce RAM usage, this is only done once ...".format(filter_filename))
        try:
            address_filter = create_filter(filename, DEFAULT_FILTER_BYTES)
        except OSError as e:
            print("warning: can't create the filter, loading the entire address database into RAM instead ({})"
                  .format(e), file=sys.stderr)
            return AddressSet.fromfile(open(filename, "rb"), preload=preload)
    print("Using filter", address_filter.filename)
    return FilteredAddressSet(address_filter, AddressSet.fromfile(open(filename, "rb"), preload=False))


def create_filter_if_large(filename):
    """Create the filter for a standard address database now, if loading it would do so anyway"""
    _load_standard(filename, {}, preload=False).close()


def convert_to_compact(source_filename, dest_filename, bytes_per_addr=None, filter_for=None):
    """Convert a standard address database, which may be compressed, to the compact format

    :return: the resulting CompactAddressSet
    """
    if os.path.exists(dest_filename) and os.path.samefile(source_filename, dest_filename):
        raise ValueError("the source and destination address databases must be different files")
    temp_filename = "{}.{}.partial".format(dest_filename, os.getpid())
    try:
        source, _ = _open_decompressed(source_filename)
        with source:
            config = _read_header(source)
            if config["version"] == COMPACT_VERSION:
                raise ValueError("'{}' is already a compact address database".format(source_filename))
            with open(temp_filename, "wb") as dest:
                _write_compact(config, lambda length: _read_exactly(source, length), dest,
                               bytes_per_addr, filter_for)
            source.read(1)  # reaching the end makes a decompressor verify its checksum
        os.replace(temp_filename, dest_filename)
    except BaseException:
        _remove_quietly(temp_filename)
        raise
    return CompactAddressSet(open(dest_filename, "rb"), preload=False, is_filter=bool(filter_for))


def _load_compressed(source, filename):
    # A compressed file can't be searched, so it's converted to a temporary compact
    # database, which can then be shared between processes just like any other
    from .addressset import AddressSet
    config = _read_header(source)
    if config["version"] == COMPACT_VERSION:
        size = (AddressSet.HEADER_LEN + _index_len(config["table_len"]) +
                config["len"] * config["bytes_per_addr"])
    else:
        size = (AddressSet.HEADER_LEN + _index_len(config["_dbLength"]) +
                config["_len"] * config["_bytes_per_addr"])
    temp_dir = tempfile.gettempdir()
    if size >= AUTO_FILTER_MIN_SIZE:
        print("notice: this will need about {:,} MiB of RAM; extracting the address database yourself "
              "requires less, as a filter can then be used".format(size >> 20), file=sys.stderr)
    print("Decompressing '{}' to temporary folder {} ({:,} MiB) ...".format(filename, temp_dir, (size >> 20) + 1))
    if shutil.disk_usage(temp_dir).free < size:
        sys.exit("not enough free space in {}; free some up, or choose a different folder by setting the "
                 "TMPDIR environment variable".format(temp_dir))

    fd, temp_filename = tempfile.mkstemp(prefix="btcrecover-addressdb-", suffix=".db")
    try:
        with open(fd, "wb") as dest:
            if config["version"] == COMPACT_VERSION:
                dest.write((AddressSet.MAGIC + repr(config).encode()).ljust(AddressSet.HEADER_LEN, b"\0"))
                shutil.copyfileobj(source, dest, 1 << 20)
            else:
                _write_compact(config, lambda length: _read_exactly(source, length), dest)
                source.read(1)  # as above
        address_set = CompactAddressSet(open(temp_filename, "rb"))
    except BaseException:
        _remove_quietly(temp_filename)
        raise
    address_set._delete_file_on_close()
    return address_set


def load_address_dbs(filenames):
    """Load one or more address databases, each being standard, compact, or compressed

    Large standard databases are left on disk and have a filter loaded instead, which
    is created if necessary. Filters are found by their name, or can be included in
    filenames (in any order) if they're stored elsewhere.

    :param filenames: a file name, or a sequence of them
    :return: a set-like object which can be tested for membership of addresses
    """
    if isinstance(filenames, (str, os.PathLike)):
        filenames = [filenames]
    print("Loading address database ...")

    db_filenames = []
    supplied_filters = {}
    seen = set()
    for filename in map(os.fspath, filenames):
        real_filename = os.path.realpath(filename)
        if real_filename in seen:
            print("warning: ignoring duplicate address database '{}'".format(filename), file=sys.stderr)
            continue
        seen.add(real_filename)
        source, is_compressed = _open_decompressed(filename)
        with source:
            config = _read_header(source)
        if config.get("filter_for") and not is_compressed:
            supplied_filters[config["filter_for"]] = CompactAddressSet(open(filename, "rb"), is_filter=True)
        else:
            db_filenames.append((filename, is_compressed, config["version"]))

    address_sets = []
    for filename, is_compressed, version in db_filenames:
        if is_compressed:
            with _open_decompressed(filename)[0] as source:
                address_set = _load_compressed(source, filename)
        elif version == COMPACT_VERSION:
            address_set = CompactAddressSet(open(filename, "rb"))
        else:
            address_set = _load_standard(filename, supplied_filters)
        address_sets.append(address_set)
        if len(db_filenames) > 1:
            print("Loaded", len(address_set), "addresses from", filename)
    if supplied_filters:
        sys.exit("filter '{}' doesn't match any of the standard address databases specified; either it's "
                 "outdated, or its address database is missing"
                 .format(next(iter(supplied_filters.values())).filename))

    result = address_sets[0] if len(address_sets) == 1 else MultiAddressSet(address_sets)
    print("Loaded", len(result), "addresses from database ...")
    return result


class AddressDBAction(argparse.Action):
    """Collects the file names from one or more uses of an option which has nargs="*",
    using the option's const if it's specified without any file names"""

    def __call__(self, parser, namespace, values, option_string=None):
        previous = getattr(namespace, self.dest)
        if previous is self.default:
            previous = []
        setattr(namespace, self.dest, previous + (values or [self.const]))
