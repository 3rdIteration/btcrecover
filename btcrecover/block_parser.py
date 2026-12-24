# block_parser.py -- finds the addresses in raw block files of Bitcoin-like blockchains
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

"""Parsers for the blocks of each supported blockchain.

To add a blockchain, add its magic (the 4 bytes in front of each block in the blk*.dat
files) to PARSERS. If its format differs from Bitcoin's, also create a subclass of
:class:`BlockParser` which overrides the parts that differ.

Every byte of a block has to be accounted for, otherwise a :class:`BlockFormatError` is
raised. This is how a difference in the format gets noticed, instead of causing addresses
to be silently missed.
"""

import hashlib
import struct

from lib.embit.py_ripemd160 import ripemd160 as py_ripemd160


class BlockFormatError(ValueError):
    """Raised if a block isn't in the expected format"""


def varint(data, offset):
    """Decode a Bitcoin-style variable precision integer

    :return: a tuple containing its value and incremented offset
    """
    b = data[offset]
    if b <= 252:
        return b, offset + 1
    if b == 253:
        return struct.unpack_from("<H", data, offset + 1)[0], offset + 3
    if b == 254:
        return struct.unpack_from("<I", data, offset + 1)[0], offset + 5
    return struct.unpack_from("<Q", data, offset + 1)[0], offset + 9


def hash160(data):
    digest = hashlib.sha256(data).digest()
    try:
        return hashlib.new("ripemd160", digest).digest()
    except ValueError:  # some versions of OpenSSL don't support it
        return py_ripemd160(digest)


def script_to_address(script):
    """Find the address which an output script pays to

    :return: a tuple of the address (its raw hash, or the public key for P2TR) and its
             type, or None if it doesn't pay to an address
    """
    length = len(script)
    if length == 25:
        if script[:3] == b"\x76\xa9\x14" and script[23:] == b"\x88\xac":
            return script[3:23], "P2PKH"
    elif length == 23:
        if script[:2] == b"\xa9\x14" and script[22] == 0x87:
            return script[2:22], "P2SH"
    elif length == 22:
        if script[:2] == b"\0\x14":
            return script[2:], "Bech32"
    elif length == 34:
        if script[:2] == b"\x51\x20":
            return script[2:], "Bech32m"
    elif length == 35 or length == 67:
        # P2PK, common in 2009-2010. Wallets display (and so are searched for by) the equivalent P2PKH address.
        if script[-1] == 0xac and script[0] == length - 2 and script[1] in ((2, 3) if length == 35 else (4, 6, 7)):
            return hash160(script[1:-1]), "P2PKH"
    return None


class BlockParser(object):
    """Parses blocks in Bitcoin's format"""

    HEADER_LEN = 80
    FLAG_WITNESS = 1

    def addresses(self, block):
        """Iterate over the addresses which are paid to in a block

        :param block: an entire block, excluding the magic and length in front of it
        :return: yields the same as script_to_address()
        """
        try:
            tx_count, offset = varint(block, self.HEADER_LEN)
            flags = 0
            for _ in range(tx_count):
                offset += 4                                         # skips the version
                flags = 0
                if block[offset] == 0:                              # the marker of the extended format (BIP144)
                    flags = block[offset + 1]
                    offset += 2
                txin_count, offset = varint(block, offset)
                for _ in range(txin_count):
                    script_len, offset = varint(block, offset + 36)  # skips the outpoint
                    offset += script_len + 4                         # skips the script and sequence number
                txout_count, offset = varint(block, offset)
                for _ in range(txout_count):
                    script_len, offset = varint(block, offset + 8)   # skips the amount
                    address = self.script_to_address(block[offset: offset + script_len])
                    if address:
                        yield address
                    offset += script_len
                if flags:
                    offset = self.skip_extended_data(block, offset, flags, txin_count)
                offset += 4                                         # skips the locktime
        except (IndexError, struct.error) as e:
            raise BlockFormatError("unexpected end of the block") from e
        if offset != len(block) and not self.is_trailing_data_valid(len(block) - offset, flags):
            raise BlockFormatError("the block's length is {:,} bytes, but its transactions end at {:,}"
                                   .format(len(block), offset))

    def script_to_address(self, script):
        return script_to_address(script)

    def skip_extended_data(self, block, offset, flags, txin_count):
        """Return the offset following the data that's in a transaction due to its flags"""
        if flags != self.FLAG_WITNESS:
            raise BlockFormatError("a transaction has unknown flags ({})".format(flags))
        for _ in range(txin_count):
            item_count, offset = varint(block, offset)
            for _ in range(item_count):
                item_len, offset = varint(block, offset)
                offset += item_len
        return offset

    def is_trailing_data_valid(self, length, last_flags):
        """Return whether a block can have this much data after its transactions

        :param length: this is negative if the transactions are longer than the block
        :param last_flags: the flags of the last transaction
        """
        return False


class BitcoinCashParser(BlockParser):
    """Bitcoin Cash uses the same magic as Bitcoin in its files, so this has to support both"""

    TOKEN_PREFIX = 0xef  # this isn't used by any valid Bitcoin script
    TOKEN_HAS_COMMITMENT = 0x40
    TOKEN_HAS_AMOUNT = 0x10

    def script_to_address(self, script):
        # Since May 2023, outputs which include CashTokens have a description of them in front of the script
        if script[:1] == b"\xef":
            try:
                contents = script[33]                               # follows the 32-byte token category
                offset = 34
                if contents & self.TOKEN_HAS_COMMITMENT:
                    length, offset = varint(script, offset)
                    offset += length
                if contents & self.TOKEN_HAS_AMOUNT:
                    _, offset = varint(script, offset)
            except (IndexError, struct.error):
                return None                                         # (anybody can create an output with an invalid script)
            script = script[offset:]
        return script_to_address(script)


class LitecoinParser(BlockParser):
    """Litecoin has included MWEB (MimbleWimble Extension Blocks) since May 2022

    The last transaction of each block then has a flag of 8 instead of 1. It moves coins in
    and out of MWEB, so its outputs can include normal addresses. It's followed by the MWEB
    data, in which there aren't any addresses since these are confidential.
    """

    FLAG_MWEB = 8

    def skip_extended_data(self, block, offset, flags, txin_count):
        if flags & self.FLAG_MWEB:
            if block[offset] != 0:
                raise BlockFormatError("a transaction includes MWEB data")
            offset += 1
            flags &= ~self.FLAG_MWEB
        return super().skip_extended_data(block, offset, flags, txin_count) if flags else offset

    def is_trailing_data_valid(self, length, last_flags):
        return length > 0 and bool(last_flags & self.FLAG_MWEB)


# The magic at the start of each block in the block files. Some blockchains use the same one as another.
PARSERS = {
    b"\xf9\xbe\xb4\xd9": BitcoinCashParser(),   # Bitcoin, Bitcoin Cash, and other forks of these
    b"\xfb\xc0\xb6\xdb": LitecoinParser(),      # Litecoin, Monacoin
    b"\xfa\xbf\xb5\xda": BlockParser(),         # Vertcoin
    b"\xfa\xc3\xb6\xda": BlockParser(),         # DigiByte
    b"\xf9\xbe\xb4\xd4": BlockParser(),         # Groestlcoin
}

# These have a different format, which there isn't a parser for
INCOMPATIBLE = {
    b"\xbf\x0c\x6b\xbd": "Dash",
    b"\xf7\xa7\x7e\xff": "Verge",
    b"\xc0\xc0\xc0\xc0": "Dogecoin",
}
