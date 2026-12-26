#!/usr/bin/env python

# addrListsFromBigQuery.py -- downloads address lists from Google BigQuery's public blockchain datasets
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

"""Creates address lists for create-address-db.py from Google BigQuery.

Everything is done from the console, other than signing in to Google. See
docs/Creating_and_Using_AddressDB.md for instructions.

The unique addresses are first saved by BigQuery to a table in your own Google
Cloud project, because the results of a query are otherwise limited in size.
It also means that if a download is interrupted, running the same command again
continues without paying for the query again. The table is deleted once it has
been downloaded, or after a day.
"""

import argparse
import datetime
import gzip
import hashlib
import os
import shutil
import sys

SCOPES = ["https://www.googleapis.com/auth/bigquery"]
LOCATION = "US"  # of the public datasets; the results have to be saved in the same one
TEMP_DATASET = "btcrecover_address_lists"
TEMP_TABLE_LIFETIME = datetime.timedelta(days=1)
ADDRESSES_PER_FILE = 10000000
STALE_DAYS = 7

# According to https://cloud.google.com/bigquery/pricing in December 2026, for the US
USD_PER_TIB = 6.25
FREE_TIB_PER_MONTH = 1

BITCOIN_LIKE_DATASETS = {
    "BTC": "bigquery-public-data.crypto_bitcoin",
    "BCH": "bigquery-public-data.crypto_bitcoin_cash",
    "LTC": "bigquery-public-data.crypto_litecoin",
    "DOGE": "bigquery-public-data.crypto_dogecoin",
}
ETHEREUM_DATASET = "bigquery-public-data.crypto_ethereum"
DATASETS = dict(BITCOIN_LIKE_DATASETS, ETH=ETHEREUM_DATASET)

# Google's list of Ethereum accounts, including those which are now empty
ETHEREUM_ACCOUNTS = "bigquery-public-data.goog_blockchain_ethereum_mainnet_us.accounts"
# This was checked in December 2026 against everyone who received ETH on some sample days. Excluding
# contracts, about 0.1% or less of them were missing from it until June 2025, but up to 7% in 2026. So from
# this date on, get the recipients directly. Doing so for the entire blockchain is a lot more expensive.
ETHEREUM_ACCOUNTS_INCOMPLETE_SINCE = datetime.datetime(2025, 7, 1)


def bitcoin_like_query(dataset, since=None):
    """Return a query for all the unique addresses which have been paid to"""
    where = "NOT STARTS_WITH(address, 'nonstandard')"  # these aren't addresses
    if since:
        # The tables are partitioned by month, so this is what reduces the amount of data which is read
        where += ("\n  AND block_timestamp_month >= DATE '{:%Y-%m-01}'"
                  "\n  AND block_timestamp >= TIMESTAMP '{:%Y-%m-%d}'").format(since, since)
    return ("SELECT DISTINCT address\n"
            "FROM `{}.transactions` AS tx, UNNEST(tx.outputs) AS output, UNNEST(output.addresses) AS address\n"
            "WHERE {}").format(dataset, where)


def ethereum_query(dataset, complete=False, since=None):
    """Return a query for all the unique addresses which have received ETH or a token

    This includes every address with a balance of either. Calculating the actual token
    balances is more expensive, and would exclude some addresses which do have one,
    because not all tokens record every change to a balance as a transfer.

    :param complete: whether to get all the recipients of ETH directly, instead of using ETHEREUM_ACCOUNTS
    """
    def recipients(table, start):
        select = "SELECT to_address AS address FROM `{}.{}`".format(dataset, table)
        if start:
            select += " WHERE block_timestamp >= TIMESTAMP '{:%Y-%m-%d}'".format(start)
        return select

    # traces includes ETH received from transactions as well as from contracts
    if complete or since:
        selects = [recipients("traces", since)]
    else:
        selects = ["SELECT DISTINCT address FROM `{}`".format(ETHEREUM_ACCOUNTS),
                   recipients("traces", ETHEREUM_ACCOUNTS_INCOMPLETE_SINCE)]
    selects.append(recipients("token_transfers", since))
    # Converting from hex halves the size of the results
    return ("SELECT DISTINCT FROM_HEX(SUBSTR(address, 3)) AS address\nFROM (\n  {}\n)\nWHERE LENGTH(address) = 42"
            .format("\n  UNION ALL ".join(selects)))


def create_query(coin, eth_complete=False, since=None):
    if coin == "ETH":
        return ethereum_query(ETHEREUM_DATASET, eth_complete, since)
    return bitcoin_like_query(BITCOIN_LIKE_DATASETS[coin], since)


def get_latest_block_time(client, coin):
    """Return the time of the latest block in a dataset"""
    rows = client.query("SELECT MAX(timestamp) AS latest FROM `{}.blocks`".format(DATASETS[coin]),
                        location=LOCATION).result()
    return next(iter(rows)).latest


def describe_age(block_time, now=None):
    age = (now or datetime.datetime.now(datetime.timezone.utc)) - block_time
    text = "{:%Y-%m-%d %H:%M} UTC ({} days ago)".format(block_time, age.days)
    if age.days > STALE_DAYS:
        text += "  <-- OUT OF DATE, more recent addresses are missing"
    return text


def estimate_query(bigquery, client, query):
    """Return the bytes which a query would read; this is free, and also checks that the query is valid"""
    config = bigquery.QueryJobConfig(dry_run=True, use_query_cache=False)
    return client.query(query, job_config=config, location=LOCATION).total_bytes_processed


def describe_cost(query_bytes):
    tib = query_bytes / 2**40
    return ("This query reads {:,.1f} GiB. BigQuery's price is ${:.2f}, but the first {} TiB which you use each month\n"
            "is free (if you haven't used it already).".format(query_bytes / 2**30, tib * USD_PER_TIB, FREE_TIB_PER_MONTH))


def run_query(bigquery, client, query, table_id, query_bytes):
    """Save the results of a query to a table, which is created if necessary"""
    dataset = bigquery.Dataset("{}.{}".format(client.project, TEMP_DATASET))
    dataset.location = LOCATION
    client.create_dataset(dataset, exists_ok=True)
    config = bigquery.QueryJobConfig(
        destination=table_id,
        write_disposition="WRITE_TRUNCATE",
        # BigQuery refuses to run the query (without charging for it) if it would cost more than was agreed to
        maximum_bytes_billed=max(query_bytes + query_bytes // 20, 100 * 2**20),
    )
    client.query(query, job_config=config, location=LOCATION).result()
    table = client.get_table(table_id)
    table.expires = datetime.datetime.now(datetime.timezone.utc) + TEMP_TABLE_LIFETIME
    return client.update_table(table, ["expires"])


def write_address_lists(batches, folder, expected_count, addresses_per_file=ADDRESSES_PER_FILE):
    """Write address list files to a folder

    :param batches: an iterable of Arrow record batches, whose first column is the addresses
    :param folder: it's only created once all the addresses have been written, so it can't be incomplete
    :return: the count of files
    """
    partial_folder = folder + ".partial"
    shutil.rmtree(partial_folder, ignore_errors=True)
    os.makedirs(partial_folder)
    list_file = None
    file_count = total = remaining = 0
    try:
        for batch in batches:
            addresses = batch.column(0).to_pylist()
            total += len(addresses)
            while addresses:
                if not remaining:
                    if list_file:
                        list_file.close()
                    filename = os.path.join(partial_folder, "addresses-{:04}.txt.gz".format(file_count))
                    list_file = gzip.open(filename, "wt", encoding="ascii", newline="\n", compresslevel=1)
                    file_count += 1
                    remaining = addresses_per_file
                    print("  {:,} of {:,} addresses".format(total - len(addresses), expected_count), flush=True)
                chunk, addresses = addresses[:remaining], addresses[remaining:]
                remaining -= len(chunk)
                if isinstance(chunk[0], bytes):  # Ethereum
                    chunk = ["0x" + address.hex() for address in chunk]
                list_file.write("\n".join(chunk) + "\n")
    finally:
        if list_file:
            list_file.close()
    if total != expected_count:
        raise ValueError("only {:,} of {:,} addresses were downloaded, please try again".format(total, expected_count))
    os.rename(partial_folder, folder)
    return file_count


def get_client(bigquery, project, login):
    """Sign in, using existing Google Cloud credentials if there are any"""
    import google.auth
    import google.auth.exceptions
    credentials = None
    if not login:
        try:
            credentials, default_project = google.auth.default(scopes=SCOPES)
            project = project or default_project
            print("Using this computer's existing Google Cloud credentials (use --login to sign in as someone else)")
        except google.auth.exceptions.DefaultCredentialsError:
            pass
    if not credentials:
        import pydata_google_auth
        import pydata_google_auth.cache
        cache = pydata_google_auth.cache.REAUTH if login else pydata_google_auth.cache.READ_WRITE
        print("Signing in to Google, please continue in your web browser if it opens (it won't if you're already signed in) ...")
        credentials = pydata_google_auth.get_user_credentials(SCOPES, credentials_cache=cache)
    if not project:
        # (this client's own project isn't used for listing them)
        projects = list(bigquery.Client(project="none", credentials=credentials).list_projects())
        project = choose_project([project.project_id for project in projects])
    return bigquery.Client(project=project, credentials=credentials, location=LOCATION), credentials


def choose_project(project_ids):
    """Return the user's only project, or exit with instructions if there isn't exactly one"""
    if len(project_ids) == 1:
        print("Using your Google Cloud project '{}'".format(project_ids[0]))
        return project_ids[0]
    if project_ids:
        sys.exit("Please specify which of your Google Cloud projects to use, by adding one of these:\n" +
                 "\n".join("  --project " + project_id for project_id in sorted(project_ids)))
    sys.exit("You need a Google Cloud project. Create one for free at https://console.cloud.google.com/projectcreate "
             "and then try again")


def confirm(question):
    try:
        return input(question + " [y/N] ").strip().lower() in ("y", "yes")
    except EOFError:
        return False


def create_parser():
    parser = argparse.ArgumentParser(
        description="Downloads lists of all the addresses which have been used on a blockchain from Google BigQuery")
    parser.add_argument("coin", nargs="?", type=str.upper, choices=sorted(DATASETS), help="which blockchain to download")
    parser.add_argument("--project", metavar="ID", help="your Google Cloud project, which any costs are billed to (not needed if you only have one)")
    parser.add_argument("--login", action="store_true", help="sign in again, e.g. to use a different Google account")
    parser.add_argument("--status", action="store_true", help="only display how up-to-date the data for each blockchain is")
    parser.add_argument("--dry-run", action="store_true", help="only display the query and its cost")
    parser.add_argument("--since", metavar="YYYY-MM-DD", type=lambda text: datetime.datetime.strptime(text, "%Y-%m-%d"),
                        help="only include addresses used since this date (UTC), for adding to an existing AddressDB")
    parser.add_argument("--eth-complete", action="store_true",
                        help="get everyone who ever received ETH from the blockchain itself, instead of mostly from Google's "
                             "list of accounts; this finds very few extra addresses, but costs about twice as much")
    parser.add_argument("--output", metavar="FOLDER", help="where to save the address lists (default: addresses-COIN-DATE)")
    parser.add_argument("--yes", action="store_true", help="don't ask for confirmation before running a query that can cost money")
    return parser


def main(arguments=None):
    parser = create_parser()
    args = parser.parse_args(arguments)
    if not args.coin and not args.status:
        parser.error("please specify a coin, or --status")

    try:
        from google.cloud import bigquery
        from google.cloud import bigquery_storage
        import pyarrow  # noqa: F401 -- used by to_arrow_iterable()
        import pydata_google_auth  # noqa: F401 -- used by get_client()
    except ImportError as e:
        sys.exit("ERROR: Cannot import {} which is required for downloading from BigQuery, install everything it needs via "
                 "'pip3 install -r requirements.txt google-cloud-bigquery google-cloud-bigquery-storage pyarrow pydata-google-auth'"
                 .format(e.name or e))
    from google.api_core.exceptions import GoogleAPIError, NotFound
    from google.auth.exceptions import GoogleAuthError

    try:
        client, credentials = get_client(bigquery, args.project, args.login)
        storage_client = bigquery_storage.BigQueryReadClient(credentials=credentials)
        download(args, bigquery, client, storage_client, NotFound)
    except (GoogleAPIError, GoogleAuthError) as e:
        sys.exit("\nERROR from Google: {}".format(e))
    except (OSError, ValueError) as e:
        sys.exit("\nERROR: {}".format(e))


def download(args, bigquery, client, storage_client, not_found_error):
    if args.status:
        for coin in sorted(DATASETS):
            print("{:5} {}".format(coin, describe_age(get_latest_block_time(client, coin))))
        return

    latest = get_latest_block_time(client, args.coin)
    print("The latest {} block is from {}".format(args.coin, describe_age(latest)))
    folder = args.output or "addresses-{}-{:%Y%m%d}".format(args.coin, latest)
    if os.path.exists(folder):
        sys.exit("'{}' already exists, please move it or specify a different folder with --output".format(folder))

    query = create_query(args.coin, args.eth_complete, args.since)
    query_bytes = estimate_query(bigquery, client, query)
    if args.dry_run:
        print("\n" + query + "\n")
    print(describe_cost(query_bytes))
    if args.dry_run:
        return

    # A different query must never reuse these results
    table_id = "{}.{}.{}_{:%Y%m%d}_{}".format(client.project, TEMP_DATASET, args.coin.lower(), latest,
                                             hashlib.sha256(query.encode()).hexdigest()[:12])
    try:
        table = client.get_table(table_id)
        print("Continuing with the existing results of this query, so there's no need to run it again")
    except not_found_error:
        if not args.yes and not confirm("Run it, and bill project '{}'?".format(client.project)):
            sys.exit("canceled")
        print("Running the query, this can take several minutes ...")
        table = run_query(bigquery, client, query, table_id, query_bytes)

    print("Downloading {:,} addresses to '{}' ...".format(table.num_rows, folder))
    # Without storage_client, a much slower method is used
    batches = client.list_rows(table).to_arrow_iterable(bqstorage_client=storage_client)
    write_address_lists(batches, folder, table.num_rows)
    client.delete_table(table_id, not_found_ok=True)

    print("\nDone. To create an AddressDB from these, run:")
    db_filename = "addresses-{}-{:%Y%m%d}.db".format(args.coin, latest)
    print('  python create-address-db.py --inputlistfile "{}" --dbfilename {}'.format(folder, db_filename))
    print("or to add them to an existing one, use its name with --dbfilename and also add --update")
    print("Next time, only download what's new by using: --since {:%Y-%m-%d}".format(latest))


if __name__ == "__main__":
    main()
