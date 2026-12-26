# addressset.py -- btcrecover AddressSet library
# Copyright (C) 2017 Christopher Gurnee
#               2019-2021 Stephen Rothery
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


__version__ =  "1.13.0-CryptoGuide"

import binascii
import tempfile
import time
import zlib
import struct, base64, io, mmap, ast, itertools, sys, gc, glob, os
from typing import Optional
from os import path

from datetime import datetime

import lib.bitcoinlib as bitcoinlib
from lib.base58_tools import base58_tools
from lib.eth_hash.auto import keccak
from . import block_parser

def write_text_address(address, addressType):
    """Append the text representation of an address to addresses.txt"""
    if addressType == 'Bech32':
        text = bitcoinlib.encoding.pubkeyhash_to_addr_bech32(address)
    elif addressType == 'Bech32m':
        text = bitcoinlib.encoding.pubkeyhash_to_addr_bech32(address, witver = 1)
    elif addressType == 'P2SH':
        text = bitcoinlib.encoding.pubkeyhash_to_addr_base58(address, b'\x05')
    else:
        text = bitcoinlib.encoding.pubkeyhash_to_addr_base58(address)
    with open("addresses.txt", "a") as text_file:
        text_file.write(text + "\n")


class AddressSetFullError(Exception):
    """Raised when adding an address to an AddressSet which has no more room"""


def bytes_to_int(bytes_rep):
    """Convert a sequence of bytes (big-endian) to an integer.

    :param bytes_rep: the raw bytes
    :type bytes_rep: bytes
    :return: the unsigned integer
    :rtype: int
    """
    return int.from_bytes(bytes_rep, "big")


class AddressSet(object):
    """
    A set-like collection optimized for testing membership of Bitcoin addresses
    from their raw hash160 format with support for serializing to/from files
    """
    VERSION    = 1
    VERSION_KECCAK = 3  # the same, but addresses are hashed; versions which don't support this mustn't load it
    MAGIC      = b"seedrecover address database\r\n"  # file magic
    HEADER_LEN = 65536
    assert HEADER_LEN % mmap.ALLOCATIONGRANULARITY == 0

    def __init__(self, table_len, bytes_per_addr = 8, max_load = 0.75, data = None):
        """
        :param table_len: hash table size in count of addresses; must be a power of 2
        :type table_len: int
        :param bytes_per_addr: number of bytes of each address to store in the hash table
        :type bytes_per_addr: int
        :param max_load: max permissible load factor before an exception is raised
        :type max_load: float
        :param data: the hash table itself (default: a new empty one)
        """
        if table_len < 1 or 1 << (table_len.bit_length()-1) != table_len:
            raise ValueError("table_len must be a positive power of 2")
        if not 1 <= bytes_per_addr <= 19:
            raise ValueError("bytes_per_addr must be between 1 and 19 inclusive")
        if not 0.0 < max_load < 1.0:
            raise ValueError("max_load must be between 0.0 and 1.0 exclusive")
        self._dbLength       = table_len
        self._table_bytes    = table_len * bytes_per_addr         # len of hash table in bytes
        self._bytes_per_addr = bytes_per_addr                     # number of bytes per address to store
        self._null_addr      = b"\0" * bytes_per_addr             # all 0s is an empty hash table slot
        self._len            = 0                                  # count of addresses in the set
        self._max_len        = int(table_len * max_load)          # beyond this violates the load factor
        self._hash_bytes     = (table_len.bit_length() + 6) // 8  # number of bytes required for the mask
        self._hash_mask      = table_len - 1                      # mask used for the hash function
        self._data           = bytearray(self._table_bytes) if data is None else data  # the table itself
        self._dbfile         = None                               # file object, its .name is req'd for pickling
        self._mmap_access    = None                               # also required for pickling
        self.last_filenum    = None                               # will be serialized if set by the user
        self.is_keccak       = False                              # whether addresses are hashed before being stored
        if self._bytes_per_addr + self._hash_bytes > 20:
            raise ValueError("not enough bytes for both hashing and storage; "
                             "reduce either the bytes_per_addr or table_len")

    def __getstate__(self):
        # mmaps can't be pickled, so save only what's needed to recreate the object from scratch later
        if isinstance(self._data, mmap.mmap):
            return {"dbfilename": self._dbfile.name, "mmap_access": self._mmap_access}
        else:
            return self.__dict__

    def __setstate__(self, state):
        # If the object contained an mmap, recreate it from scratch
        if "dbfilename" in state:
            new = self.fromfile(open(state["dbfilename"], "r+b" if state["mmap_access"]==mmap.ACCESS_WRITE else "rb"),
                                mmap_access=state["mmap_access"], preload=False)
            self.__dict__ = new.__dict__.copy()
            new._dbfile = new._data = None  # ensure new's __del__() doesn't close() anything
        else:
            self.__dict__ = state

    def  __len__(self):
        return self._len

    def __contains__(self, address):
        if self.is_keccak:
            address = keccak(address)
        return self._find(address) is True

    def add(self, address, textAddresses = False, addressType = None, coin = 0):
        """Adds the address to the set or outputs it to a text file

        :param address: the address in hash160 (length 20) format to add
        :textAddresses address: whether to dump the address to text too
        :addressType: only used for formatting the text representation of the address
        :coin: only used for formatting the text representation of the address (currently unused)
        """

        #Check Address Type and convert to bytes if in str format. (Keeps unit tests working as-is in python 3)
        if type(address) is str :
            address = address.encode()

        if self.is_keccak:
            address = keccak(address)

        pos = self._find(address) #Check to see if the address is already in the addressDB
        if pos is not True: #If the address isn't in the DB, add it
            if textAddresses:
                write_text_address(address, addressType)

            bytes_to_add = address[ -(self._bytes_per_addr+self._hash_bytes) : -self._hash_bytes]
            if bytes_to_add.endswith(self._null_addr):
                return  # ignore these invalid addresses
            if self._len >= self._max_len:
                raise AddressSetFullError("the address database is full, it only has room for {:,} addresses"
                                          .format(self._max_len))

            self._data[pos : pos+self._bytes_per_addr] = bytes_to_add
            self._len += 1

    # Hash table with open addressing and linear probing:
    # The hash function is simply some of the address's least significant bits (since
    # most addresses are random hashes, this and linear probing should be sufficient).
    # To further save space, only the least significant _bytes_per_addr (typ. 8) bytes--
    # excluding those bytes already used for the "hash" above--are stored in the table,
    # causing different addresses to appear to be the same and false positives, however
    # (with high probability) only for invalid addresses (those w/o private keys).
    def _find(self, addr_to_find):

        #Check Address Type and convert to bytes if in str format (Keeps unit tests working as-is in python 3)
        if type(addr_to_find) is str :
            addr_to_find = addr_to_find.encode()

        pos = self._bytes_per_addr * (bytes_to_int(addr_to_find[ -self._hash_bytes :]) & self._hash_mask)
        while True:
            cur_addr = self._data[pos : pos+self._bytes_per_addr]
            if cur_addr == self._null_addr:
                return pos  # the position this element could be inserted at
            if len(addr_to_find) > self._bytes_per_addr:
                addr_to_find = addr_to_find[ -(self._bytes_per_addr+self._hash_bytes) : -self._hash_bytes]
            if cur_addr == addr_to_find:
                return True
            pos += self._bytes_per_addr  # linear probing
            if pos >= self._table_bytes:
                pos = 0

    def __iter__(self):
        """Iterates over the set returning the bytes_per_addr stored for each address
        """
        pos = 0
        while pos < self._table_bytes:
            cur_addr = self._data[pos : pos+self._bytes_per_addr]
            if cur_addr != self._null_addr:
                yield cur_addr
            pos += self._bytes_per_addr

    def __reversed__(self):
        pos = self._table_bytes - self._bytes_per_addr
        while pos >= 0:
            cur_addr = self._data[pos : pos+self._bytes_per_addr]
            if cur_addr != self._null_addr:
                yield cur_addr
            pos -= self._bytes_per_addr

    @staticmethod
    def _remove_nonheader_attribs(attrs):
        del attrs["_data"], attrs["_dbfile"], attrs["_mmap_access"]

    def _header(self):
        # Construct a 64K header with the file magic, this object's attributes, plus the version
        header_dict = self.__dict__.copy()
        self._remove_nonheader_attribs(header_dict)
        header_dict["version"] = self.VERSION_KECCAK if header_dict.pop("is_keccak") else self.VERSION
        header = repr(header_dict).encode() + b"\r\n"
        assert ast.literal_eval(header.decode()) == header_dict
        header = self.MAGIC + header
        header_len = len(header)
        assert header_len < self.HEADER_LEN
        return header + b"\0" * (self.HEADER_LEN - header_len)  # appends at least one nul

    def tofile(self, dbfile):
        """Save the address set to a file

        :param dbfile: an open file object where the set is saved (overwriting it)
        :type dbfile: io.FileIO or file
        """
        if dbfile.tell() % mmap.ALLOCATIONGRANULARITY != 0:
            print("AddressSet: warning: if header position in file isn't a multiple of {}, it probably can't be loaded with fromfile()"
                  .format(mmap.ALLOCATIONGRANULARITY), file=sys.stderr)
        if "b" not in dbfile.mode:
            raise ValueError("must open file in binary mode")
        # Windows Python 2 file objects can't handle writes >= 4GiB. Objects returned
        # by io.open() work around this issue, see https://bugs.python.org/issue9611
        if not isinstance(dbfile, io.BufferedIOBase) and self._table_bytes >= 1 << 32:
            raise ValueError("must open file with io.open if size >= 4GiB")
        dbfile.truncate(dbfile.tell() + self.HEADER_LEN + self._table_bytes)
        dbfile.write(self._header())
        dbfile.write(self._data)

    @classmethod
    def fromfile(cls, dbfile, mmap_access = mmap.ACCESS_READ, preload = True):
        """Load the address set from a file

        :param dbfile: an open file object from which the set is loaded;
                       it will be closed by AddressSet when no longer needed
        :type dbfile: io.FileIO or file
        :param mmap_access: mmap.ACCESS_READ, .ACCESS_WRITE, or .ACCESS_COPY
        :type mmap_access: int
        :param preload: True to preload the entire address set, False to load on demand
        :type preload: bool
        """
        if "b" not in dbfile.mode:
            raise ValueError("must open file in binary mode")
        header_pos = dbfile.tell()
        if header_pos % mmap.ALLOCATIONGRANULARITY != 0:
            raise ValueError("header position in file must be a multiple of {}".format(mmap.ALLOCATIONGRANULARITY))
        #
        # Read in the header safely (ast.literal_eval() is safe for untrusted data)
        header = dbfile.read(cls.HEADER_LEN)
        if not header.startswith(cls.MAGIC):
            raise ValueError("unrecognized file format (invalid magic)")
        magic_len  = len(cls.MAGIC)
        config_end = header.find(b"\0", magic_len, cls.HEADER_LEN)
        assert config_end > 0
        config = ast.literal_eval(header[magic_len:config_end].decode())
        if config["version"] == 2:
            from .addressdb import CompactAddressSet
            if mmap_access != mmap.ACCESS_READ:
                raise ValueError("compact address databases can't be updated; update the original "
                                 "(non-compact) address database and then convert it again")
            if header_pos != 0:
                raise ValueError("compact address databases must be at the start of their file")
            dbfile.seek(0)
            return CompactAddressSet(dbfile, preload)
        if config["version"] not in (cls.VERSION, cls.VERSION_KECCAK):
            raise ValueError("can't load address database version {} (only supports {})"
                             .format(config["version"], cls.VERSION))
        #
        # Create an AddressSet object and replace its attributes
        self = cls(1)  # (size is irrelevant since it's getting replaced)
        cls._remove_nonheader_attribs(self.__dict__)
        config["is_keccak"] = config["version"] == cls.VERSION_KECCAK
        for attr in self.__dict__.keys():  # only load expected attributes from untrusted data
            self.__dict__[attr] = config[attr]
        self._mmap_access = mmap_access

        #Try to create the AddressDB. If the addresset is sufficiently large (eg: BTC) then this requires 64 bit python and will crash if attempted with 32 bit Python...
        mmap_fileno = dbfile.fileno()
        dup_fileno = None
        close_original = mmap_access != mmap.ACCESS_WRITE
        if close_original:
            try:
                dup_fileno = os.dup(mmap_fileno)
                mmap_fileno = dup_fileno
            except OSError:
                dup_fileno = None
                close_original = False
        try:
            #
            # The hash table is memory-mapped directly from the file instead of being loaded
            self._data = mmap.mmap(mmap_fileno, self._table_bytes, access=mmap_access,
                                    offset= header_pos + cls.HEADER_LEN)
        except OverflowError:
            print()
            exit("AddressDB too large for use with 32 bit Python. You will need to install a 64 bit (x64) version of Python 3 from python.org and try again")
        except Exception:
            if dup_fileno is not None:
                os.close(dup_fileno)
            raise
        if dup_fileno is not None:
            os.close(dup_fileno)
        if mmap_access == mmap.ACCESS_WRITE:
            dbfile.seek(header_pos)  # prepare for writing an updated header in close()
            self._header_pos = header_pos
        self._dbfile = dbfile
        #
        # Most of the time it makes sense to load the file serially instead of letting
        # the OS load each page as it's touched in random order, especially with HDDs;
        # reading a byte from each page is sufficient (CPython doesn't optimize this away)
        if preload:
            for i in range(self._table_bytes // mmap.PAGESIZE):
                self._data[i * mmap.PAGESIZE]
        #
        return self

    def close(self, flush = True):
        if self._dbfile:                 # if present, self._data is an mmap
            if self._mmap_access == mmap.ACCESS_WRITE:
                header_data = self._header()
                header_pos  = getattr(self, '_header_pos', 0)
                dbfile_name = getattr(self._dbfile, 'name', None)
                if flush:
                    self._data.flush()
                self._data.close()
                # Write the updated header to disk after closing the mmap.
                # On some platforms (Windows + Python 3.14), the original
                # file handle is invalidated by mmap.close(), so fall back
                # to reopening the file by name.
                header_written = False
                try:
                    self._dbfile.seek(header_pos)
                    self._dbfile.write(header_data)
                    self._dbfile.flush()
                    header_written = True
                except (OSError, ValueError):
                    pass
                if not header_written and dbfile_name:
                    try:
                        with open(dbfile_name, "r+b") as f:
                            f.seek(header_pos)
                            f.write(header_data)
                    except (OSError, ValueError):
                        pass
            else:
                self._data.close()
            try:
                if not self._dbfile.closed:
                    self._dbfile.close()
            except OSError:
                pass
            self._dbfile = None
        elif isinstance(self._data, bytearray) and self._data:
            self._data = bytearray()
        if flush:
            gc.collect()

    def __del__(self):
        if hasattr(self, "_dbfile"):
            self.close(flush=False)


#De-XOR the bytes based on their position with a repeating 8-byte key
def xor_at(data: bytes, key: Optional[bytes], offset: int) -> bytes:
    if not key or not data:
        return data
    # XORing as a pair of large integers is much faster than one byte at a time
    offset %= len(key)
    key_stream = (key[offset:] + key[:offset]) * (len(data) // len(key) + 1)
    return (int.from_bytes(data, "little") ^ int.from_bytes(key_stream[:len(data)], "little")).to_bytes(len(data), "little")

MAX_BLOCKS_LEN_WITHOUT_NUMPY = 10 * 1000**3

def _add_from_lists(address_set, addresslistfile, forcegzip):
    """Add the addresses in a list file, or in all the files of a folder, to address_set"""
    import btcrecover.btcrseed
    import pathlib

    # Check whether we are looking at a file or a folder
    fileList = pathlib.Path(addresslistfile)
    if fileList.is_dir():
        fileList = sorted(filename for filename in fileList.iterdir() if filename.is_file())
        if not fileList:
            raise ValueError("no address lists exist in folder '{}'".format(addresslistfile))
    else:
        fileList = [fileList]

    # Iterate through the list files
    for addresslistfile in fileList:
        # Check whether we are parsing a compressed list or raw text
        import gzip
        if addresslistfile.suffix == ".gz" or forcegzip:
            flexibleOpen = gzip.open
        else:
            flexibleOpen = open

        try:
            # Open the file
            print("Loading: ", addresslistfile)
            with flexibleOpen(addresslistfile) as addressList_file:

                addresses_loaded = 0
                for address in addressList_file:
                    try:
                        # Check whether it's bytes or string (This will be different depending on whether we are looking at a .gz file or plain text)
                        try:
                            address = address.decode()
                        except (UnicodeDecodeError, AttributeError):
                            pass

                        # Strip any and handle  JSON data present for some cryptos in data exported from bigquery
                        if (address[2:11] == 'addresses'):
                            address = address[15:-4]

                        # Ignore nonce and balance in Eth tsv address lists exported from blockchair
                        addressparts = address.split("	")
                        if (len(addressparts) == 3 and len(addressparts[0]) == 40): #Looks like an Eth address
                            address = '0x' + addressparts[0]
                        elif (len(addressparts) == 2): #Probably a Bitcoin Address
                            address = addressparts[0]

                        # Infer the address type based on the address formatting (This isn't ideal but is good enough for now)
                        if(address[0:2] != '0x') and (len(address.rstrip()) != 40):
                            hash160 = btcrecover.btcrseed.WalletBase._addresses_to_hash160s([address.rstrip()]).pop()
                        else:
                            hash160 = btcrecover.btcrseed.WalletEthereum._addresses_to_hash160s([address.rstrip()]).pop()
                    except Exception as e:
                        print("Skipping Invalid Line: ", address.rstrip(), e)
                        continue

                    # (not in the try block above, so that errors such as running out of space aren't ignored)
                    address_set.add(hash160)
                    addresses_loaded += 1
                    if(addresses_loaded % 1000000 == 0):
                        print("Checked:", addresses_loaded, "addresses in current file,", len(address_set), "total (might include duplicates)")

                print(datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "   ", end="")
                print("Checked:", addresses_loaded, "addresses in current file,", len(address_set),
                      "total (might include duplicates)")

        except (OSError, EOFError, zlib.error) as e:
            # Continuing would create a database which is silently missing addresses
            raise ValueError("can't read address list '{}': {}".format(addresslistfile, e))

        print("Finished: ", addresslistfile)

    

class _KeccakAdder(object):
    """Hashes addresses before adding them to an AddressSetBuilder, for which is_keccak is True"""

    def __init__(self, address_set):
        self._address_set = address_set

    def __len__(self):
        return len(self._address_set)

    def add(self, address):
        self._address_set.add(keccak(address))


def _add_from_snapshot(address_set, snapshot):
    """Add the accounts in a snapshot of an Ethereum-like node to address_set"""
    from . import ethereum_snapshot
    print("Reading: ", snapshot)
    last_report = time.monotonic()

    def report_progress(filename):
        nonlocal last_report
        if time.monotonic() - last_report >= 60:
            last_report = time.monotonic()
            print(datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "  {:,} accounts (might include duplicates), at {}".format(
                len(address_set), filename), flush=True)

    ethereum_snapshot.add_accounts(address_set, snapshot, report_progress)


def _add_from_blocks(address_set, blockdir, first_filenum, previous_last_filenum, startBlockDate, endBlockDate,
                     addressDB_yolo, outputToText, progress_bar):
    """Add the addresses which are paid to in raw block files to address_set"""
    if progress_bar:
        try:
            import progressbar
        except ImportError:
            progress_bar = False

    xor_detected = False
    xor_filename = path.join(blockdir, "xor.dat")       # since Bitcoin Core v28
    xor_key = b"\0\0\0\0\0\0\0\0"
    if path.isfile(xor_filename):
        print("Xor.dat detected")
        with open(xor_filename, "rb") as xf:
            xor_key = xf.read(8)

        if len(xor_key) == 8 and xor_key != b"\0\0\0\0\0\0\0\0":
            xor_detected = True
            print("XOR-key: ", ''.join(f'\\x{byte:02x}' for byte in xor_key))
    
    if progress_bar:
        print("Parsing block files ...")
        for filenum in itertools.count(first_filenum):
            filename = path.join(blockdir, "blk{:05}.dat".format(filenum))
            if not path.isfile(filename):
                break
        progress_label = progressbar.FormatLabel(" {:11,} addrs. %(elapsed)s, ".format(len(address_set)))
        block_bar_widgets = [progressbar.SimpleProgress(), " ",
            progressbar.Bar(left="[", fill="-", right="]"),
            progress_label,
            progressbar.ETA()]
        progress_bar = progressbar.ProgressBar(maxval=filenum-first_filenum, widgets=block_bar_widgets)
        progress_bar.start()
    else:
        print("Started Timestamp     Block file       Address Count     Last Block DateTime")
        print("-------------------   ------------     -------------     -------------------")
        # e.g. blk00943.dat   255,212,706

    # Parse these only once, not for each block
    start_date = datetime.strptime(startBlockDate + " 00:00:00", '%Y-%m-%d %H:%M:%S')
    end_date = datetime.strptime(endBlockDate + " 23:59:59", '%Y-%m-%d %H:%M:%S')
    found_later_block = False
    blockDate = None
    for filenum in itertools.count(first_filenum):
        filename = path.join(blockdir, "blk{:05}.dat".format(filenum))
        if not path.isfile(filename):
            break
        # This is where a future update will start from, so it mustn't be
        # past any blocks which are skipped here due to being after the end date
        if not found_later_block:
            address_set.last_filenum = max(filenum, previous_last_filenum)

        def read_deobfuscated(length):
            position = blockfile.tell()
            data = blockfile.read(length)
            return xor_at(data, xor_key, position) if xor_detected else data

        def read_header():
            # Read in the magic and remaining (after these 8 bytes) block length
            position = blockfile.tell()
            data = blockfile.read(8)
            if not any(data):  # the end of the file, or its unused space (which is never obfuscated)
                return b""
            return xor_at(data, xor_key, position) if xor_detected else data

        with open(filename, "rb") as blockfile:
            if not progress_bar:
                # Print Timestamp that this step occured
                print(datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "   ", end="")
                print(path.basename(filename), end=" ")

            header = read_header()
            chain_magic = header[:4]
            #print("Found Magic:", chain_magic.encode("hex"))
            while len(header) == 8 and header[4:] != b"\0\0\0\0":
                parser = block_parser.PARSERS.get(chain_magic)
                if not parser:
                    if not addressDB_yolo:
                        raise ValueError("the blockchain in '{}' isn't supported ({}). You can try anyway by using --dbyolo, "
                                         "but it probably won't work".format(
                                             filename, block_parser.INCOMPATIBLE.get(chain_magic, "unknown magic " + chain_magic.hex())))
                    parser = block_parser.BlockParser()

                block_len = struct.unpack_from("<I", header, 4)[0]
                block = read_deobfuscated(80)  # read in the block's header

                #Extract Block Header info (Useful for debugging extra new chains)
                #print("Block Header: ", block[0:80].encode("hex"))
                #print()

                #Get Block Header Info (Useful for debugging and limiting date range)
                block_version = block[0:4]
                block_prevHash = block[4:36]
                block_merkleRoot = block[36:68]
                block_time = struct.unpack("<I",block[68:72])[0]
                block_bits = struct.unpack("<I",block[72:76])[0]
                block_nonce = struct.unpack("<I",block[76:80])[0]

                #print_debug = False
                #if block_prevHash.encode("hex") =='52aa3101be5119a77cce7a8f2e2a8fcdfcbcf6ca0f3e15000000000000000000':
                #    print_debug = True
                #print("Block Version: ", block_version.hex())
                #print("Block PrevHash: ", block_prevHash.hex())
                #print("Block MerkleRoot: ", block_merkleRoot.hex())
                #print("Block Bits: ", block_bits)
                #print("Block Nonce: ", block_nonce)
                #print("Block TIme: ", block_time, " " , datetime.fromtimestamp(float(block_time)))

                blockDate = datetime.fromtimestamp(float(block_time))

                #Only add addresses which occur in blocks that are within the time window we are looking at
                # Blocks aren't stored in date order, so those following this one must be checked regardless
                if blockDate > end_date:
                    found_later_block = True
                if not start_date <= blockDate <= end_date:
                    blockfile.seek(block_len - 80, os.SEEK_CUR)
                else:
                    block += read_deobfuscated(block_len - 80)                  # read in the rest of the block
                    try:
                        for address, address_type in parser.addresses(block):
                            address_set.add(address, outputToText, address_type)
                    except block_parser.BlockFormatError as e:
                        # Skipping what can't be parsed would create a database which is silently missing addresses
                        raise ValueError("can't parse a block in '{}', either this blockchain isn't supported or the file is "
                                         "damaged: {}".format(filename, e)) from e

                header = read_header()

        if progress_bar:
            block_bar_widgets[3] = progressbar.FormatLabel(" {:11,} addrs. %(elapsed)s, ".format(len(address_set))) # updates address count
            nextval = progress_bar.currval + 1
            if nextval > progress_bar.maxval:  # can happen if the bitcoin client is left running
                progress_bar.maxval = nextval
            progress_bar.update(nextval)
        else:
            print("   {:13,}".format(len(address_set)), end="")
            print("    ", blockDate)

    if progress_bar:
        progress_bar.widgets.pop()  # remove the ETA
        progress_bar.finish()


def create_address_db(dbfilename, blockdir, table_len = None, startBlockDate="2019-01-01", endBlockDate="3000-12-31", startBlockFile = None, addressDB_yolo = False, outputToText = False, update = False, progress_bar = True, addresslistfile = None, multiFile = False, forcegzip = False, compact = False, temp_dir = None, snapshot = None):
    """Creates an AddressSet database and saves it to a file

    :param dbfilename: the file name where the database is saved (overwriting it)
    :type dbfilename: str
    :param blockdir: the data directory where the Bitcoin block files reside
    :type blockdir: str
    :param table_len: the minimum size of the database, as a power of 2 (default: the smallest suitable size)
    :type table_len: int
    :param update: if True, the existing database file is updated from new txs
    :type update: bool
    :param progress_bar: True to enable the progress bar
    :type progress_bar: bool
    :param compact: True to save in the smaller compact format, see addressdb.py
    :type compact: bool
    :param temp_dir: where to save temporary files (default: the same folder as the database)
    :type temp_dir: str
    :param snapshot: an Ethereum-like node's snapshot to use instead of block files, see ethereum_snapshot.py; the
                     addresses in addresslistfile are included as well if both are specified
    :type snapshot: str
    """

    if multiFile:
        print("**********************************************")
        print("The --multiFile argument is now obselete")
        print()
        print("The new way to handle multiple address lists to place them all in a folder and then pass the path to this folder with the --inputlistfile argument")
        print("**********************************************")

        exit()

    if update:
        from .addressdb import remove_filter
        remove_filter(dbfilename)
        print("Loading address database ...")
        address_set   = AddressSet.fromfile(open(dbfilename, "r+b"), mmap_access=mmap.ACCESS_WRITE)
        # (last_filenum is None if the database was created from an address list)
        previous_last_filenum = address_set.last_filenum or 0
        first_filenum = previous_last_filenum if startBlockFile is None else startBlockFile
        print()
    else:
        previous_last_filenum = 0
        first_filenum = startBlockFile or 0

    if not addresslistfile and not snapshot:
        for filename in glob.iglob(path.join(blockdir, "blk*.dat")):
            if path.isfile(filename): break
        else:
            raise ValueError("no block files exist in blocks directory '{}'".format(blockdir))

        filename = "blk{:05}.dat".format(first_filenum)
        if not path.isfile(path.join(blockdir, filename)):
            raise ValueError("first block file '{}' doesn't exist in blocks directory '{}'".format(filename, blockdir))

    def add_addresses(address_set):
        if snapshot:
            address_set.is_keccak = True
            _add_from_snapshot(address_set, snapshot)
            if addresslistfile:
                _add_from_lists(_KeccakAdder(address_set), addresslistfile, forcegzip)
        elif addresslistfile:
            _add_from_lists(address_set, addresslistfile, forcegzip)
        else:
            _add_from_blocks(address_set, blockdir, first_filenum, previous_last_filenum, startBlockDate, endBlockDate,
                             addressDB_yolo, outputToText, progress_bar)

    if update:
        try:
            add_addresses(address_set)
        finally:
            # Even if it failed (e.g. there's no more room), whatever has been added so far remains usable
            print("\nSaving changes to address database ...")
            address_set.close()
    else:
        from . import addressdb, addressdb_builder
        if (addresslistfile or snapshot) and not addressdb_builder.import_numpy():
            print("Warning: Cannot import NumPy, so no more than {:,} addresses can be added. It's required for larger "
                  "address databases, install it via 'pip3 install numpy'"
                  .format(addressdb_builder.MAX_RECORDS_WITHOUT_NUMPY), file=sys.stderr)
        elif not addressdb_builder.import_numpy():
            # Check this now instead of failing after spending hours reading block files
            blocks_len = sum(path.getsize(filename) for filename in glob.iglob(path.join(blockdir, "blk*.dat")))
            if blocks_len > MAX_BLOCKS_LEN_WITHOUT_NUMPY:
                raise addressdb_builder.NumPyRequiredError("the block files total {:,} GB, without it the limit is {:,} GB".format(
                    blocks_len // 1000**3, MAX_BLOCKS_LEN_WITHOUT_NUMPY // 1000**3))

        # Temporary files aren't needed until many addresses have been
        # read, so check now that they can be created where requested
        if temp_dir:
            try:
                with tempfile.TemporaryFile(dir=temp_dir):
                    pass
            except OSError as e:
                raise ValueError("can't save temporary files in '{}': {}".format(temp_dir, e))

        # The new file only replaces any existing one after it's been completely
        # written. Open it early to make sure we can.
        partial_filename = dbfilename + ".partial"
        builder = addressdb_builder.AddressSetBuilder(temp_dir or path.dirname(path.abspath(dbfilename)))
        try:
            with open(partial_filename, "wb"):
                pass
            add_addresses(builder)
            print("\nSaving address database ...")
            address_count = builder.save(partial_filename, 1 << table_len if table_len else 1)
            builder.close()
            if compact:
                addressdb.convert_to_compact(partial_filename, dbfilename).close()
                os.remove(partial_filename)
            else:
                os.replace(partial_filename, dbfilename)
        except BaseException:
            if path.exists(partial_filename):
                os.remove(partial_filename)
            raise
        finally:
            builder.close()
        print("Saved {:,} addresses, {} is {:,} MiB".format(
            address_count, dbfilename, (path.getsize(dbfilename) >> 20) + 1))
        if not compact:
            addressdb.create_filter_if_large(dbfilename)

    # Print Timestamp that this step occured
    print(datetime.now().strftime("%Y-%m-%d %H:%M:%S"), ": ", end="")
    print("\nDone.")
