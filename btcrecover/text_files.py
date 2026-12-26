# text_files.py -- opens text files which were made by the user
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

"""Opens text files which were made by the user, in the encoding they have.

Files should be encoded in UTF-8, but Windows PowerShell 5 creates UTF-16 files
with ">", and Notepad can do this too. Using the wrong encoding must not go
unnoticed, because then none of the passwords in the file would be tried.
"""

import codecs
import gzip
import itertools
import os
import sys

SAMPLE_SIZE = 4096
# (the first two bytes of the marks for UTF-32 LE and UTF-16 LE are the same)
BYTE_ORDER_MARKS = (
    (codecs.BOM_UTF32_LE, "utf_32"),
    (codecs.BOM_UTF32_BE, "utf_32"),
    (codecs.BOM_UTF16_LE, "utf_16"),
    (codecs.BOM_UTF16_BE, "utf_16"),
)
_handler_numbers = itertools.count()


def detect_encoding(sample):
    """Return the encoding of a file which starts with these bytes: UTF-8, unless it's clearly another Unicode one"""
    for mark, encoding in BYTE_ORDER_MARKS:
        if sample.startswith(mark):
            return encoding
    # In UTF-16, every other byte of most characters in Western languages is zero
    if len(sample) >= 4:
        for start, encoding in (1, "utf_16_le"), (0, "utf_16_be"):
            zeros = sample[start::2].count(0)
            if zeros >= 0.9 * len(sample[start::2]) and not sample[1 - start::2].count(0):
                return encoding
    return "utf_8_sig"


def exit_on_decoding_error(description, encoding):
    """Return the name of an error handler for codecs which ends the program with an understandable message"""
    encoding = encoding.upper().replace("_SIG", "").replace("_", "-")

    def handler(error):
        text = error.object[max(error.start - 20, 0):error.start + 10]
        sys.exit("Error: {} isn't a text file encoded in {} (the problem is here: {}). Please open it in a text "
                 "editor, and save it with the encoding UTF-8.".format(description, encoding, ascii(bytes(text))[1:]))

    name = "btcrecover_exit_{}".format(next(_handler_numbers))
    codecs.register_error(name, handler)
    return name


def _open_binary(filename):
    return gzip.open(filename, "rb") if filename.endswith(".gz") else open(filename, "rb")


def get_encoding(filename):
    """Return the encoding of a text file, which can be compressed (.gz)"""
    if os.path.exists(filename) and not os.path.isfile(filename):
        return "utf_8_sig"  # what's read from e.g. a named pipe can't be read again
    with _open_binary(filename) as file:
        return detect_encoding(file.read(SAMPLE_SIZE))


def open_text_file(filename, errors=None):
    """Open a text file (.gz is also possible) for reading; an OSError is raised if that's not possible

    errors -- what to do with characters which can't be decoded (default: end the program with a message)
    """
    filename = os.fspath(filename)
    encoding = get_encoding(filename)
    if errors is None:
        errors = exit_on_decoding_error("the file '" + filename + "'", encoding)
    if filename.endswith(".gz"):
        return gzip.open(filename, "rt", encoding=encoding, errors=errors)
    return open(filename, encoding=encoding, errors=errors)
