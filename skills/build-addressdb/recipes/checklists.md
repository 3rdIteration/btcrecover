# Recipe: extend the checklists

`addressdb-checklists/COIN.txt` is used for checking that an AddressDB is complete up to
a specific date. When there's newer data than the last date in a checklist, extend it.

## Rules

* **The date must be when the address was really first used.** If it had been used
  earlier, then an older AddressDB would find it and wrongly appear to be up to date.
  Verify each one against blockchain data, never guess or invent an address or a date.
* Use random addresses of strangers from the blockchain, never the user's own.
* One address about every 6 months, plus one close to the end of the data. Use different
  types of addresses (e.g. for BTC: 1..., 3..., bc1q... and bc1p...).
* Add new ones at the top, in the same format: `ADDRESS #First seen YYYY-MM-DD`. ETH
  and BSC use dates like `Jun-15-2026`. Omit `bitcoincash:` from BCH addresses.

## Finding them with BigQuery (BTC, BCH, LTC, DOGE)

This finds new addresses on each date, by using the entire blockchain. Do a dry run and
ask the user first; it reads about 30 GiB for DOGE, 45 for LTC, 60 for BCH and 150 for BTC.

```sql
WITH first_seen AS (
  SELECT address, DATE(MIN(block_timestamp)) AS day
  FROM `bigquery-public-data.crypto_litecoin.transactions` AS tx,
    UNNEST(tx.outputs) AS output, UNNEST(output.addresses) AS address
  WHERE NOT STARTS_WITH(address, 'nonstandard')
  GROUP BY address)
SELECT day, ARRAY_AGG(address ORDER BY FARM_FINGERPRINT(address) LIMIT 10)
FROM first_seen WHERE day IN (DATE '2025-11-15', DATE '2026-06-15') GROUP BY day
```

If you have a complete AddressDB which ends on a known date, it's cheaper to add
`AND block_timestamp_month >= DATE 'YYYY-MM-01'` with the month in which it ends. Then
only use the addresses that `check-address-db.py` says are *not* in it.

## Ethereum

Choose addresses that received ETH on the date, from
`bigquery-public-data.crypto_ethereum.transactions`. Then get the earliest
`block_timestamp` of each from these tables, which are inexpensive to search for a specific
address: `transactions_by_to_address`, `transactions_by_from_address` and
`accounts_state_by_address` in `bigquery-public-data.goog_blockchain_ethereum_mainnet_us`.
Only use those for which all of these are on that date or later.

## Other blockchains

Ask the user to look up a few addresses using a block explorer, and give you the date of
each one's first transaction.

## Check the result

Run `check-address-db.py` using an AddressDB with newer data than the new addresses (they
must all be found), and one with older data (none of them must be found).
