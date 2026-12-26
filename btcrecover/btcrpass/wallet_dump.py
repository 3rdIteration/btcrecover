# wallet_dump.py -- error handling for --dump-wallet and --dump-privkeys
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

"""Makes sure that a failed --dump-wallet or --dump-privkeys doesn't lose the password.

A wallet class dumps its contents at the moment it finds the correct password,
which often happens in a worker process, and before the password is returned.
An error which isn't handled there would therefore discard the password.
"""

import functools
import os


class DumpError(Exception):
    """The password is correct, but the wallet or its keys can't be dumped; the message is the reason why"""


errors = []  # explains the dumps which failed in this process, until take_errors() is called


def take_errors():
    """Return the explanations of the dumps which have failed since the last call"""
    taken = tuple(errors)
    errors.clear()
    return taken


def reports_errors(dump_method):
    """Decorate a wallet's method which dumps something, so that it never raises an error"""
    @functools.wraps(dump_method)
    def wrapper(self, *args, **kwargs):
        try:
            dump_method(self, *args, **kwargs)
        except Exception as e:
            reason = str(e) if isinstance(e, (DumpError, OSError)) else "{}: {}".format(type(e).__name__, e)
            filenames = (self._dump_privkeys_file, getattr(self, "_dump_wallet_file", None))
            errors.append("The password is correct, but the wallet couldn't be dumped to {}: {}".format(
                " and ".join("'{}'".format(filename) for filename in dict.fromkeys(filter(None, filenames))), reason))
    return wrapper


def why_not_writable(filename):
    """Return the error which occurs if this file is written to, or None if there isn't any"""
    existed = os.path.exists(filename)
    try:
        with open(filename, "a"):
            pass
    except OSError as e:
        return e
    if not existed:
        try:
            os.remove(filename)
        except OSError:
            pass
    return None
