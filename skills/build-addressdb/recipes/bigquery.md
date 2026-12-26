# Recipe: address lists from Google BigQuery

For Ethereum including token-only wallets, and for BTC, BCH, LTC or DOGE without a full
node. Follow `skills/build-addressdb/SKILL.md` first, this is its Step 2.

## Cost

Google charges for the data that a query reads. The first 1 TiB each month is free.
**Never run a query, and never use `--yes`, before the user has seen its cost and agreed.**
`--status` and `--dry-run` are safe to run; they cost nothing, or next to nothing.

## 1. Set up

```
pip3 install -r requirements.txt google-cloud-bigquery google-cloud-bigquery-storage pyarrow pydata-google-auth
```

Keep `-r requirements.txt` in this command, otherwise the version of protobuf which
BTCRecover needs is replaced.

The user has to do these themselves:

* Create a project at <https://console.cloud.google.com/projectcreate>, if they don't
  have one.
* Sign in to Google in the web browser which opens when the script is first run. Never ask
  for their password, or for the contents of any credentials file.

## 2. Check that the data is current

```
python utilities/addrListsFromBigQuery.py --status
```

If this asks which project to use, add `--project ID` to every command.

Several datasets have stopped being updated. As of December 2026, only BTC and ETH were
current. If the user's wallet is newer than the latest data then this can't find it, so
tell them and choose another source.

## 3. See the cost, then download

```
python utilities/addrListsFromBigQuery.py ETH --dry-run
python utilities/addrListsFromBigQuery.py ETH --output /path/addresses-ETH-YYYYMMDD
```

* The second command asks for confirmation. If you can't answer it interactively, then
  get the user's agreement to the cost and add `--yes`.
* All of Ethereum reads about 650 GiB, so it can only be done once a month for free.
* If it's interrupted, run the same command again within a day. It continues without
  paying for the query again.

## 4. Build

Run the `create-address-db.py` command which is displayed at the end, but change
`--dbfilename` to somewhere outside of the repository. 500 million addresses takes about
half an hour.

It's normal for a few less addresses to be saved than were downloaded (about 1 in 5,000
for Ethereum). These are invalid addresses made up of zeros, or that end the same way as
another one.

Then continue with Step 4 (Check it) of the main skill. Only delete the folder of address
lists after that, since downloading it again might not be free.

## Updating

`--since` only downloads addresses used from that date on. Use the date that the previous
download displayed at the end. A month of Ethereum reads about 26 GiB.

```
python utilities/addrListsFromBigQuery.py ETH --since YYYY-MM-DD --output /path/new-addresses
python create-address-db.py --update --inputlistfile /path/new-addresses --dbfilename /path/addresses-ETH-YYYYMMDD.db
```
