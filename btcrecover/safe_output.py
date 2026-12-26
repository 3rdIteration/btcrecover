# safe_output.py -- printing which never fails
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

"""Printing which never fails, so that a result can't be lost while it's displayed.

If stdout is a file or a pipe, Windows uses an old code page such as cp1252 for
it, and Python raises UnicodeEncodeError for every character which isn't in
there. Also, a disk can be full, or the program at the other end of a pipe (or
the terminal) can be gone.
"""

import codecs
import sys

ESCAPING = "btcrecover_escape"
escaped_characters = 0  # how many of them couldn't be written as they are


def _escape(error):
    """Handle characters which can't be encoded like "backslashreplace", but also count them"""
    global escaped_characters
    if isinstance(error, UnicodeEncodeError):
        escaped_characters += error.end - error.start
    return codecs.backslashreplace_errors(error)


codecs.register_error(ESCAPING, _escape)


def escape_unprintable_characters():
    """Write characters which stdout or stderr can't encode as e.g. \\u0430, instead of raising an error"""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors=ESCAPING)
        except Exception:  # it's not a normal text file, e.g. if a test captures the output
            pass


def safe_print(*args, sep=" ", end="\n", file=None):
    """Like print(), but it never raises an error.

    If it can't be written to the file (default: stdout), stderr or stdout is
    used instead. Returns whether it was written anywhere.
    """
    text = sep.join(map(str, args)) + end
    streams = []
    for stream in (file or sys.stdout, sys.stderr, sys.stdout):
        if stream is not None and stream not in streams:
            streams.append(stream)
    for stream in streams:
        try:
            try:
                stream.write(text)
            except UnicodeError:
                encoding = getattr(stream, "encoding", None) or "ascii"
                stream.write(text.encode(encoding, ESCAPING).decode(encoding))
            stream.flush()  # find out now if it doesn't work
            return True
        except Exception:
            pass
    return False


class ForgivingStream:
    """A wrapper for stdout or stderr which ignores errors.

    Worker processes use it, because a message which can't be displayed isn't a
    reason to lose the result of a whole batch of passwords.
    """

    def __init__(self, stream):
        self._stream = stream

    def write(self, text):
        try:
            return self._stream.write(text)
        except Exception:
            return len(text)

    def flush(self):
        try:
            self._stream.flush()
        except Exception:
            pass

    def __getattr__(self, name):
        if name == "_stream":  # (while it's being unpickled or copied)
            raise AttributeError(name)
        return getattr(self._stream, name)


def ignore_output_errors():
    """Never raise an error in this process if a message can't be written"""
    escape_unprintable_characters()
    for name in ("stdout", "stderr"):
        stream = getattr(sys, name)
        if stream is not None and not isinstance(stream, ForgivingStream):
            setattr(sys, name, ForgivingStream(stream))
