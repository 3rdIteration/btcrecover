# valid_seeds.py -- writes the files of --savevalidseeds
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

"""Writes the files of --savevalidseeds."""


class ValidSeedsWriter:
    """Writes seeds to PREFIX_0000.txt, PREFIX_0001.txt, etc., with a limited number of them in each file"""

    def __init__(self, prefix, seeds_per_file):
        self.prefix = prefix
        self.seeds_per_file = seeds_per_file
        self.count = 0
        self._file = None

    def write(self, seeds):
        """Write some seeds. When this returns, they are in the file."""
        for seed in seeds:
            if self.count % self.seeds_per_file == 0:
                self.close()
                self._file = open("{}_{:04d}.txt".format(self.prefix, self.count // self.seeds_per_file), "a",
                                  encoding="utf_8", buffering=2 ** 20)
            self._file.write(" ".join(seed) + "\n")
            self.count += 1
        if seeds:
            self._file.flush()

    def close(self):
        if self._file:
            self._file.close()
            self._file = None
