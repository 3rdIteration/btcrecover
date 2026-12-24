"""Checks that the AddressDB documentation and AI agent skill match the actual scripts."""

import glob
import os
import re
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..", "..")
SCRIPTS = ("create-address-db.py", "check-address-db.py", "utilities/addrListsFromBigQuery.py")


def read(filename):
    with open(os.path.join(ROOT, filename), encoding="utf-8") as file:
        return file.read()


class TestAddressDBDocs(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.skill_files = [os.path.relpath(filename, ROOT) for filename in
                           glob.glob(os.path.join(ROOT, "skills", "build-addressdb", "**", "*.md"), recursive=True)]
        cls.files = cls.skill_files + ["docs/Creating_and_Using_AddressDB.md"]
        cls.options = {script: set(re.findall(r'add_argument\("(--[\w-]+)"', read(script))) for script in SCRIPTS}

    def test_options_exist(self):
        self.assertGreaterEqual(len(self.skill_files), 5)
        checked = 0
        for filename in self.files:
            for line in read(filename).splitlines():
                for script in SCRIPTS:
                    match = re.match(r"\s*python3? (?:-u )?" + re.escape(script) + " (.*)", line)
                    if match:
                        with self.subTest(filename=filename, line=line.strip()):
                            self.assertLessEqual(set(re.findall(r"(?<!\S)(--[\w-]+)", match[1])), self.options[script])
                        checked += 1
        self.assertGreater(checked, 15)

    def test_referenced_files_exist(self):
        for filename in self.skill_files + ["SKILL.md", "AGENTS.md"]:
            for reference in re.findall(r"`?((?:skills|docs|utilities|addressdb-checklists)/[\w/.-]+\.(?:md|py|txt))",
                                        read(filename)):
                if reference != "addressdb-checklists/COIN.txt":
                    with self.subTest(filename=filename, reference=reference):
                        self.assertTrue(os.path.isfile(os.path.join(ROOT, reference)))

    def test_checklists(self):
        from btcrecover import btcrseed
        for filename in glob.glob(os.path.join(ROOT, "addressdb-checklists", "*.txt")):
            addresses = [line.split("#")[0].strip() for line in read(filename).splitlines() if line.strip()]
            with self.subTest(filename=os.path.basename(filename)):
                self.assertEqual(len(addresses), len(set(addresses)))
                for address in addresses:
                    is_ethereum = address.startswith("0x")
                    wallet = btcrseed.WalletEthereum if is_ethereum else btcrseed.WalletBase
                    for hash160 in wallet._addresses_to_hash160s([address]):
                        self.assertIn(len(hash160), (20, 32))


if __name__ == "__main__":
    unittest.main()
