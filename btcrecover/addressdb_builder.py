# addressdb_builder.py -- creates address databases which are larger than RAM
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

"""Creation of address databases of any size using a limited amount of RAM.

The position of an address in an AddressSet's hash table is determined by its
least significant bits, so adding addresses one at a time writes to random
positions, which is only practical if the entire table is in RAM. Its size must
also be chosen before the count of addresses is known.

Instead, :class:`AddressSetBuilder` does an external sort:

1. Addresses are collected in a buffer. Each time it's full, it's sorted, and
   saved to a temporary file (a "run") without any duplicates.
2. The runs are merged, removing the remaining duplicates. Now that the count of
   addresses is known, the smallest suitable table size can be used.
3. The table is written from start to finish, by reading the addresses in order
   of their positions in it.

Only the last 12 bytes of each address are kept, since AddressSet doesn't use
the others. They're treated as two integers: "high" is the first 8 bytes, and
"low" is the last 4 bytes, which determine the position. The position is the
least significant bits of low, but how many isn't known until step 2, therefore
addresses are grouped into buckets using 12 bits in the middle of low which
allow for reading them in the order of their positions regardless.
"""

import os
import shutil
import tempfile

RECORD_LEN = 12
BUFFER_RECORDS = 1 << 25        # about 1.5 GiB of RAM is needed while sorting this many
MAX_RECORDS_WITHOUT_NUMPY = 1 << 24
MAX_TABLE_LEN = 1 << 32         # limited by the size of low

BUCKET_COUNT = 1 << 12
REGION_BITS = 20                # the table is written this many (as a power of 2) slots at a time
MERGE_BUCKETS = 16              # this many buckets are merged at a time


class NumPyRequiredError(ImportError):
    """Raised if NumPy isn't installed, and an address database is too large to create without it"""

    def __init__(self, reason):
        super().__init__(
            "ERROR: Cannot import NumPy which is required for creating large address databases, "
            "install it via 'pip3 install numpy' and then try again\n({})".format(reason))


def import_numpy():
    try:
        import numpy
        return numpy
    except ImportError:
        return None


def choose_table_len(address_count, min_table_len=1):
    """Return the smallest table size which has enough room for this many addresses"""
    table_len = max(min_table_len, 256)
    while address_count > int(table_len * 0.75):  # the same limit as AddressSet
        table_len *= 2
    if table_len > MAX_TABLE_LEN:
        raise ValueError("there are too many addresses ({:,}) for one address database".format(address_count))
    return table_len


class AddressSetBuilder(object):
    """Collects addresses, and then saves them as an AddressSet"""

    def __init__(self, temp_parent_dir):
        """
        :param temp_parent_dir: the folder in which a temporary folder is created if required
        """
        self._np = import_numpy()
        self._temp_parent_dir = temp_parent_dir
        self._temp_dir = None
        self._runs = []             # (file name, array of bucket starts, array of bucket ends) for each
        self._runs_len = 0          # total count of addresses in the above
        self._buffer = bytearray() if self._np else set()
        self.last_filenum = None
        self.is_keccak = False      # if True, what's added must already be the Keccak-256 hash of each address

    def __len__(self):
        """The count of addresses so far; duplicates may be counted more than once"""
        return self._runs_len + (len(self._buffer) // RECORD_LEN if self._np else len(self._buffer))

    def add(self, address, textAddresses=False, addressType=None):
        """Add an address; the parameters are the same as for AddressSet.add()"""
        if textAddresses:
            from .addressset import write_text_address
            write_text_address(address, addressType)
        if self._np:
            self._buffer += address[-RECORD_LEN:]
            if len(self._buffer) >= BUFFER_RECORDS * RECORD_LEN:
                self._save_run()
        else:
            self._buffer.add(bytes(address[-RECORD_LEN:]))
            if len(self._buffer) > MAX_RECORDS_WITHOUT_NUMPY:
                raise NumPyRequiredError("without it, the limit is {:,} addresses".format(MAX_RECORDS_WITHOUT_NUMPY))

    def close(self):
        """Delete all temporary files"""
        if self._temp_dir:
            shutil.rmtree(self._temp_dir, ignore_errors=True)
            self._temp_dir = None

    # Returns the unique addresses in data, sorted by bucket, plus the positions of each bucket's start
    # (followed by the total count, i.e. each bucket ends at the start of the next one)
    def _sort_unique(self, data):
        np = self._np
        records = np.frombuffer(data, dtype=[("high", ">u8"), ("low", ">u4")])
        high = records["high"].astype(np.uint64)
        low = records["low"].astype(np.uint64)
        # The order is: 12 bits for the bucket, the other bits of low, and then half of high
        bucket = (low >> np.uint64(REGION_BITS)) & np.uint64(BUCKET_COUNT - 1)
        key = (bucket << np.uint64(52)) | ((low & np.uint64((1 << REGION_BITS) - 1)) << np.uint64(32))
        del bucket, low
        key |= high & np.uint64(0xffffffff)
        order = np.argsort(key)
        key = key[order]
        # Addresses which only differ in the other half of high (mostly invalid ones) are still
        # in an arbitrary order, so sort these again to ensure that any duplicates are adjacent
        is_tied = np.zeros(len(key), dtype=bool)
        is_tied[1:] = key[1:] == key[:-1]
        is_tied[:-1] |= is_tied[1:]
        tied = order[is_tied]
        order[is_tied] = tied[np.lexsort((high[tied], key[is_tied]))]
        del is_tied, tied
        high = high[order]
        is_unique = np.ones(len(key), dtype=bool)
        is_unique[1:] = (key[1:] != key[:-1]) | (high[1:] != high[:-1])
        del high
        key = key[is_unique]
        order = order[is_unique]
        starts = np.searchsorted(key, np.arange(BUCKET_COUNT, dtype=np.uint64) << np.uint64(52))
        del key
        return records[order], np.append(starts, len(order))

    def _temp_filename(self, name):
        if not self._temp_dir:
            self._temp_dir = tempfile.mkdtemp(prefix="addressdb-temp-", dir=self._temp_parent_dir)
        return os.path.join(self._temp_dir, name)

    def _save_run(self):
        data = self._buffer
        self._buffer = bytearray()
        records, starts = self._sort_unique(data)
        filename = self._temp_filename(str(len(self._runs)))
        with open(filename, "wb") as run_file:
            run_file.write(memoryview(records).cast("B"))
        self._runs.append((filename, starts[:-1], starts[1:]))
        self._runs_len += len(records)

    # Merges the runs into one, deleting them
    def _merge_runs(self):
        np = self._np
        if self._buffer or not self._runs:
            self._save_run()
        if len(self._runs) == 1:
            return self._runs[0]
        merged_filename = self._temp_filename("merged")
        merged_starts = np.empty(BUCKET_COUNT, dtype=np.int64)
        merged_ends = np.empty(BUCKET_COUNT, dtype=np.int64)
        merged_len = 0
        run_files = [open(filename, "r+b") for filename, _, _ in self._runs]
        try:
            with open(merged_filename, "wb") as merged_file:
                # Going backwards allows each run to be truncated once its end has been read, so that
                # the total disk space used doesn't increase. This doesn't affect the
                # result, as each bucket's position in the merged file is recorded.
                for first in reversed(range(0, BUCKET_COUNT, MERGE_BUCKETS)):
                    data = bytearray()
                    last = first + MERGE_BUCKETS - 1
                    for run_file, (_, starts, ends) in zip(run_files, self._runs):
                        start, end = int(starts[first]), int(ends[last])
                        run_file.seek(start * RECORD_LEN)
                        data += run_file.read((end - start) * RECORD_LEN)
                        run_file.truncate(start * RECORD_LEN)
                    records, starts = self._sort_unique(data)
                    merged_file.write(memoryview(records).cast("B"))
                    merged_starts[first: last + 1] = merged_len + starts[first: last + 1]
                    merged_ends[first: last + 1] = merged_len + starts[first + 1: last + 2]
                    merged_len += len(records)
        finally:
            for run_file in run_files:
                run_file.close()
        for filename, _, _ in self._runs:
            os.remove(filename)
        self._runs = [(merged_filename, merged_starts, merged_ends)]
        self._runs_len = merged_len
        return self._runs[0]

    def save(self, filename, min_table_len=1):
        """Save everything which has been added as a standard address database

        :return: the count of addresses it contains
        """
        from .addressset import AddressSet
        if not self._np:
            address_set = AddressSet(choose_table_len(len(self._buffer), min_table_len))
            for address in self._buffer:
                address_set.add(address)
            address_set.last_filenum = self.last_filenum
            address_set.is_keccak = self.is_keccak
            with open(filename, "wb") as dbfile:
                address_set.tofile(dbfile)
            return len(address_set)

        records_filename, starts, ends = self._merge_runs()
        table_len = choose_table_len(len(self), min_table_len)
        with open(filename, "wb") as dbfile, open(records_filename, "rb") as records_file:
            dbfile.seek(AddressSet.HEADER_LEN)
            address_count, wrapped = self._write_table(dbfile, table_len, records_file, starts, ends)
        self._write_wrapped(filename, wrapped)

        # The header is written last so that an incomplete file can't be loaded
        address_set = AddressSet(table_len, data=b"")
        address_set._len = address_count
        address_set.last_filenum = self.last_filenum
        address_set.is_keccak = self.is_keccak
        with open(filename, "r+b") as dbfile:
            dbfile.write(address_set._header())
        return address_count

    # Produces the same table as if each address was added by AddressSet.add() in order of position
    def _write_table(self, dbfile, table_len, records_file, starts, ends):
        np = self._np
        hash_bits = ((table_len.bit_length() + 6) // 8) * 8
        region_len = min(table_len, 1 << REGION_BITS)
        region_count = table_len // region_len
        address_count = 0
        next_free = 0                                 # the first slot which is after all earlier addresses
        late_positions = np.empty(0, dtype=np.int64)  # addresses whose positions are past the end of their region
        late_entries = np.empty(0, dtype=np.uint64)
        for region in range(region_count):
            data = bytearray()
            for bucket in range(region, BUCKET_COUNT, region_count):
                records_file.seek(int(starts[bucket]) * RECORD_LEN)
                data += records_file.read(int(ends[bucket] - starts[bucket]) * RECORD_LEN)
            records = np.frombuffer(data, dtype=[("high", ">u8"), ("low", ">u4")])
            low = records["low"].astype(np.uint64)
            entries = records["high"].astype(np.uint64)
            if hash_bits < 32:
                entries = (entries << np.uint64(32 - hash_bits)) | (low >> np.uint64(hash_bits))
            is_valid = entries != 0                   # 0 is an empty slot, AddressSet.add() ignores these too
            entries = entries[is_valid]
            homes = (low[is_valid] & np.uint64(table_len - 1)).astype(np.int64)
            order = np.argsort(homes, kind="stable")
            homes = homes[order]
            entries = entries[order]
            address_count += len(entries)

            # Linear probing: each position is the greater of the address's
            # preferred one (its home), and the one following the previous address
            positions = homes
            if len(homes):
                indices = np.arange(len(homes))
                offsets = homes - indices
                offsets[0] = max(offsets[0], next_free)
                positions = np.maximum.accumulate(offsets) + indices
                next_free = int(positions[-1]) + 1

            positions = np.concatenate((late_positions, positions))
            entries = np.concatenate((late_entries, entries))
            region_start = region * region_len
            in_region = int(np.searchsorted(positions, region_start + region_len))
            table = np.zeros(region_len, dtype=np.dtype(">u8"))
            table[positions[:in_region] - region_start] = entries[:in_region]
            dbfile.write(memoryview(table).cast("B"))
            late_positions = positions[in_region:]
            late_entries = entries[in_region:]
        late_bytes = late_entries.astype(">u8").tobytes()
        return address_count, [late_bytes[i: i + 8] for i in range(0, len(late_bytes), 8)]

    # Those past the end of the table use the first empty slots at its start
    @staticmethod
    def _write_wrapped(filename, entries):
        from .addressset import AddressSet
        with open(filename, "r+b") as dbfile:
            position = AddressSet.HEADER_LEN
            for entry in entries:
                dbfile.seek(position)
                while dbfile.read(8) != b"\0" * 8:
                    position += 8
                dbfile.seek(position)
                dbfile.write(entry)
                position += 8
