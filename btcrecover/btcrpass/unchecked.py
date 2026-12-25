# unchecked.py -- keeps track of the passwords which a search has skipped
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

"""Keeps track of the passwords which couldn't be checked, so that the user gets to know about them."""

import os
import sys

from ..safe_output import safe_print

FILENAME = "unchecked_passwords.txt"
MAX_DISPLAYED = 10


class UncheckedPasswords:
    """The passwords (or seeds) which a search couldn't check, or which are invalid

    These are also saved to a file which can be used as a passwordlist.
    """

    def __init__(self, are_seeds=False, use_file=True, saved_state=None):
        self.noun = "seed" if are_seeds else "password"
        self.use_file = use_file
        # In a restored session, there can be some from before
        self.failed, self.invalid = saved_state or (0, 0)
        self.ignored_lines = 0  # of the passwordlist
        self.first_error = None
        self.invalid_reasons = []
        self.saved_to = None

    @property
    def state(self):
        """What has to be saved in an autosave file"""
        return self.failed, self.invalid

    def add(self, number, text, reason, is_invalid):
        """Add a password

        number -- its number in this search, starting at 1
        text   -- the password or the words of the seed
        """
        if is_invalid:
            self.invalid += 1
            if reason not in self.invalid_reasons and len(self.invalid_reasons) < MAX_DISPLAYED:
                self.invalid_reasons.append(reason)
                safe_print("\nWarning: skipping {} #{} and any others with the same problem: {}".format(
                    self.noun, number, reason), file=sys.stderr)
            return

        self.failed += 1
        self.first_error = self.first_error or reason
        # (a line of a passwordlist can't contain a line break)
        is_saved = self.use_file and not ("\r" in text or "\n" in text) and self._save(text)
        if self.failed <= MAX_DISPLAYED:
            safe_print("\nWarning: {} #{} can't be checked and is skipped: {}".format(self.noun, number, reason),
                       file=sys.stderr)
            if self.failed == MAX_DISPLAYED:
                safe_print("(this isn't displayed for any more of them)", file=sys.stderr)
        elif not is_saved and self.use_file:
            safe_print("\nWarning: {} #{} can't be checked and is skipped: {}".format(self.noun, number, ascii(text)),
                       file=sys.stderr)

    def _save(self, text):
        try:
            with open(FILENAME, "a", encoding="utf_8", errors="surrogatepass") as file:
                file.write(text + "\n")
            self.saved_to = os.path.abspath(FILENAME)
            return True
        except Exception:
            return False

    def get_notice(self):
        """Explain which passwords haven't been checked; returns "" if there are none"""
        notices = []
        if self.failed:
            notice = "{:,} {}(s) couldn't be checked because of an error".format(self.failed, self.noun)
            if self.first_error:
                notice += " (e.g. " + self.first_error + ")"
            notice += ", so the correct one could be among them."
            if self.saved_to:
                notice += " They are saved in the file {}, which you can use with {} to try them again.".format(
                    self.saved_to, "--seedlist" if self.noun == "seed" else "--passwordlist")
            notices.append(notice)
        if self.invalid:
            notice = "{:,} {}(s) were skipped because they are invalid".format(self.invalid, self.noun)
            if self.invalid_reasons:
                notice += ": " + "; ".join(self.invalid_reasons)
            notices.append(notice + ".")
        if self.ignored_lines:
            notices.append("{:,} line(s) of the {}list were ignored, see the warnings about them."
                           .format(self.ignored_lines, self.noun))
        return "\n".join(notices)
