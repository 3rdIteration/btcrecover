# possible_passwords.py -- logs passwords which might be correct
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

"""The --possible-passwords-file: a log of passwords which might be correct.

Some wallet types can only tell that a password is correct because the decrypted
data looks like what they expect. Whatever looks similar to it is logged, in
case that it's the correct password of an unusual wallet.

The log is just an extra: if it can't be written, the search and its result must
not be affected.
"""

import datetime
import sys

_warned_about = set()  # the files for which a warning has been displayed


def _write(wallet, text):
    filename = wallet._possible_passwords_file
    try:
        with open(filename, "a", encoding="utf_8", errors="backslashreplace") as log_file:
            log_file.write(text)
        return True
    except Exception as e:
        if filename not in _warned_about:
            _warned_about.add(filename)
            print("\nWarning: can't write possible matches to '{}' ({}). This doesn't affect the search."
                  .format(filename, e), file=sys.stderr)
        return False


def _timestamp():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def start_log(wallet, wallet_names, examples):
    """Write the introduction for a new search to the log, or turn it off if that's not possible

    wallet_names -- describes the kind of wallet
    examples     -- tuples of (password, decrypted block) which show what a match looks like
    """
    written = _write(wallet, (
        "\n\n" + _timestamp() + " New Recovery Started...\n"
        "This file contains passwords and blocks from passwords which `may` not exactly match those that "
        "BTCRecover searches for by default. \n\n"
        "Examples of successfully decrypted blocks will not just be random characters, "
        "some examples of what correctly decryped blocks logs look like are:\n\n" +
        "".join("Possible Password ==>{}<== in Decrypted Block ==>{}<==\n".format(*example) for example in examples) +
        "\nNote: The markers ==> and <== are not part of either your password or the decrypted block...\n\n"
        "If the password works and was not correctly found, or your wallet detects a false positive, please report "
        "the decrypted block data at https://github.com/3rdIteration/btcrecover/issues/\n\n"))
    if not written:
        wallet._savepossiblematches = False
        return

    print("* " * 37)
    print("*" + "Note for {} Wallets...".format(wallet_names).center(71) + "*")
    print("*" + " " * 71 + "*")
    print("*   Writing all `possibly matched` and fully matched Passwords &        *")
    print("*   Decrypted blocks to ", wallet._possible_passwords_file)
    print("*   This can be disabled with --disable-save-possible-passwords         *")
    print("* " * 37)
    print()


def log_match(wallet, kind, password, block):
    """Log a password (as UTF-8) and the start of the wallet which it decrypts, unless this is turned off

    kind -- how likely it is that the password is correct, e.g. "Possible Password"
    Returns whether it has been logged.
    """
    if not wallet._savepossiblematches:
        return False
    return _write(wallet, "{} {} ==>{}<== in Decrypted Block ==>{}<==\n".format(
        _timestamp(), kind, password.decode("utf_8", "replace"), block.decode("utf_8", "ignore")))
