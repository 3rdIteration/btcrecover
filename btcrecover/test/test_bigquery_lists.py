"""Tests for utilities/addrListsFromBigQuery.py, using a fake BigQuery client."""

import contextlib
import datetime
import gzip
import importlib.util
import io
import os
import tempfile
import unittest
from unittest import mock

from btcrecover.addressset import AddressSet, create_address_db

FILENAME = os.path.join(os.path.dirname(__file__), "..", "..", "utilities", "addrListsFromBigQuery.py")
spec = importlib.util.spec_from_file_location("addrListsFromBigQuery", FILENAME)
bigquery_lists = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bigquery_lists)

LATEST = datetime.datetime(2026, 12, 1, 23, 30, tzinfo=datetime.timezone.utc)


class FakeNotFound(Exception):
    pass


class FakeBatch(object):
    def __init__(self, values):
        self.values = values

    def column(self, index):
        assert index == 0
        return self

    def to_pylist(self):
        return list(self.values)


class FakeClient(object):
    """Implements just what's used of bigquery.Client"""
    project = "test-project"

    def __init__(self, addresses, batch_len=3):
        self.addresses = addresses
        self.batch_len = batch_len
        self.tables = {}
        self.billed_queries = []
        self.fail_download = False

    def query(self, query, job_config=None, location=None):
        assert location == "US"
        if "MAX(timestamp)" in query:
            return mock.Mock(result=lambda: iter([mock.Mock(latest=LATEST)]))
        if job_config.dry_run:
            return mock.Mock(total_bytes_processed=2**40)
        self.billed_queries.append((query, job_config))
        self.tables[job_config.destination] = mock.Mock(num_rows=len(self.addresses))
        return mock.Mock()

    def create_dataset(self, dataset, exists_ok):
        assert exists_ok

    def get_table(self, table_id):
        if table_id not in self.tables:
            raise FakeNotFound()
        return self.tables[table_id]

    def update_table(self, table, fields):
        assert fields == ["expires"]
        return table

    def list_rows(self, table):
        def batches(bqstorage_client):
            assert bqstorage_client == "storage client"
            for i in range(0, len(self.addresses), self.batch_len):
                if self.fail_download and i:
                    raise OSError("connection lost")
                yield FakeBatch(self.addresses[i: i + self.batch_len])
        return mock.Mock(to_arrow_iterable=batches)

    def delete_table(self, table_id, not_found_ok):
        self.tables.pop(table_id, None)


class FakeBigQuery(object):
    class QueryJobConfig(object):
        def __init__(self, dry_run=False, **kwds):
            self.__dict__.update(kwds, dry_run=dry_run)

    Dataset = mock.Mock


class TestBigQueryLists(unittest.TestCase):

    def setUp(self):
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        self.folder = os.path.join(temp_dir.name, "lists")
        self.db_filename = os.path.join(temp_dir.name, "test.db")

    def download(self, client, *arguments, answer=True):
        args = bigquery_lists.create_parser().parse_args(arguments + ("--output", self.folder))
        output = io.StringIO()
        with contextlib.redirect_stdout(output), mock.patch.object(bigquery_lists, "confirm", return_value=answer):
            bigquery_lists.download(args, FakeBigQuery, client, "storage client", FakeNotFound)
        return output.getvalue()

    def check_address_db(self, hash160s):
        with contextlib.redirect_stdout(io.StringIO()):
            create_address_db(self.db_filename, "", addresslistfile=self.folder)
        address_set = AddressSet.fromfile(open(self.db_filename, "rb"))
        self.assertEqual(len(address_set), len(hash160s))
        for hash160 in hash160s:
            self.assertIn(hash160, address_set)
        address_set.close()

    def test_ethereum(self):
        addresses = [bytes([i]) * 20 for i in range(1, 11)]
        client = FakeClient(addresses)
        with mock.patch.object(bigquery_lists.write_address_lists, "__defaults__", (4,)):
            output = self.download(client, "eth")
        self.assertEqual(len(os.listdir(self.folder)), 3)
        with gzip.open(os.path.join(self.folder, "addresses-0000.txt.gz"), "rt") as list_file:
            self.assertEqual(list_file.readline(), "0x" + "01" * 20 + "\n")
        self.check_address_db(addresses)
        self.assertEqual(client.tables, {})  # it's deleted after downloading
        self.assertIn("addresses-ETH-20261201.db", output)
        self.assertIn("--since 2026-12-01", output)
        self.assertIn("$6.25", output)

    def test_bitcoin(self):
        self.download(FakeClient(["1BQLm936mZ3VktjuuoN27dEYcUFWSqXfYh", "3GZoy4haRCWH1t4k4FaRd7bip92RJrr7Z9",
                                  "bc1q2jhx8p4me4qfp2xcraengrky4gvr9t9lyxj8w3"]), "BTC")
        with contextlib.redirect_stdout(io.StringIO()):
            create_address_db(self.db_filename, "", addresslistfile=self.folder)
        address_set = AddressSet.fromfile(open(self.db_filename, "rb"))
        self.assertEqual(len(address_set), 3)
        address_set.close()

    def test_cost_controls(self):
        client = FakeClient([b"1" * 20])
        with self.assertRaisesRegex(SystemExit, "canceled"):
            self.download(client, "ETH", answer=False)
        self.assertIn("SELECT DISTINCT", self.download(client, "ETH", "--dry-run"))
        self.assertEqual(client.billed_queries, [])
        self.download(client, "ETH", "--yes", answer=False)
        self.assertEqual(len(client.billed_queries), 1)
        self.assertLess(client.billed_queries[0][1].maximum_bytes_billed, 1.1 * 2**40)

    def test_interrupted_download(self):
        client = FakeClient([bytes([i]) * 20 for i in range(1, 11)])
        client.fail_download = True
        with self.assertRaisesRegex(OSError, "connection lost"):
            self.download(client, "ETH")
        self.assertFalse(os.path.exists(self.folder))  # so that an incomplete one can't be used
        client.fail_download = False
        self.download(client, "ETH", answer=False)  # the query doesn't need to be run again
        self.assertEqual(len(client.billed_queries), 1)
        self.check_address_db(client.addresses)

    def test_different_query_isnt_reused(self):
        client = FakeClient([b"1" * 20])
        client.fail_download = True
        client.batch_len = 1
        client.addresses *= 2
        for arguments in (("ETH",), ("ETH", "--eth-complete"), ("ETH", "--since", "2026-11-01"), ("BTC",)):
            with self.assertRaises(OSError):
                self.download(client, *arguments)
        self.assertEqual(len(client.billed_queries), 4)

    def test_ethereum_queries(self):
        since = datetime.datetime(2026, 11, 5)
        default = bigquery_lists.create_query("ETH")
        self.assertIn(".accounts`", default)
        self.assertIn("traces` WHERE block_timestamp >= TIMESTAMP '2025-07-01'", default)
        self.assertIn("token_transfers`\n", default)  # i.e. all of it
        self.assertNotIn(".accounts`", bigquery_lists.create_query("ETH", eth_complete=True))
        # Updates only need what's new, and mustn't rely on the list of accounts being up to date
        for complete in (True, False):
            update = bigquery_lists.create_query("ETH", complete, since)
            self.assertNotIn(".accounts`", update)
            self.assertEqual(update.count("WHERE block_timestamp >= TIMESTAMP '2026-11-05'"), 2)

    def test_missing_addresses(self):
        with self.assertRaisesRegex(ValueError, "only 1 of 2"):
            with contextlib.redirect_stdout(io.StringIO()):
                bigquery_lists.write_address_lists([FakeBatch(["a"])], self.folder, 2)
        self.assertFalse(os.path.exists(self.folder))

    def test_choose_project(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(bigquery_lists.choose_project(["only-one"]), "only-one")
        with self.assertRaisesRegex(SystemExit, "--project first\n  --project second"):
            bigquery_lists.choose_project(["second", "first"])
        with self.assertRaisesRegex(SystemExit, "Create one for free"):
            bigquery_lists.choose_project([])

    def test_out_of_date(self):
        self.assertNotIn("OUT OF DATE", bigquery_lists.describe_age(LATEST, LATEST + datetime.timedelta(days=2)))
        self.assertIn("OUT OF DATE", bigquery_lists.describe_age(LATEST, LATEST + datetime.timedelta(days=30)))


if __name__ == "__main__":
    unittest.main()
