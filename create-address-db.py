#!/usr/bin/env python

# create-address-db.py -- Bitcoin address database creator for seedrecover
# Copyright (C) 2017 Christopher Gurnee
#               2021 Stephen Rothery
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

# If you find this program helpful, please consider a small
# donation to the developer at the following Bitcoin address:
#
#           3Au8ZodNHPei7MQiSVAWb7NB2yqsb48GW4
#
#                      Thank You!

import compatibility_check

from btcrecover import addressdb, addressset
import sys,argparse, atexit
from os import path

__version__ =  "1.11.0-CryptoGuide"

if __name__ == "__main__":
    print("Starting CreateAddressDB", __version__)

    parser = argparse.ArgumentParser()
    parser.add_argument("--datadir",    metavar="DIRECTORY", help="the Bitcoin data directory (default: auto)")
    parser.add_argument("--update",     action="store_true", help="update an existing address database")
    parser.add_argument("--force",      action="store_true", help="overwrite any existing address database")
    parser.add_argument("--no-pause",   action="store_true", default=len(sys.argv)>1, help="never pause before exiting (default: auto)")
    parser.add_argument("--no-progress",action="store_true", default=not sys.stdout.isatty(), help="disable the progress bar (shows cur. blockfile instead)")
    parser.add_argument("--version", "-v", action="version", version="%(prog)s " + addressset.__version__)
    parser.add_argument("--dbyolo",     action="store_true", help="Disable checking whether input blockchain is compatible with this tool...")
    parser.add_argument("--addrs_to_text", action="store_true", help="Append all found addresses to addresses.txt in the working directory while creating addressDB (Useful for debugging, will slow down AddressDB creation and produce a really big file, about 4x the size of the required AddressDB, about 32GB as of Jan 2020)")
    parser.add_argument("--dblength", type=int, choices=range(8, 33), metavar="8-32", help="not normally needed, as the size is chosen automatically. Makes the AddressDB at least this size (as a power of 2) to leave more room for using --update later; 75%% of it can be used, e.g. 31 has room for 1.6 billion addresses")
    parser.add_argument("--temp-dir", metavar="DIRECTORY", help="where to save temporary files while creating a large AddressDB (default: the same folder as the AddressDB)")
    parser.add_argument("--first-block-file", metavar="NUMBER", help="Start from a specific block file (Useful to keep DB size down. default: 0, or with --update the last one that was already processed)", type=int)
    parser.add_argument("--blocks-startdate", default="2009-01-01", help="Ignore blocks earlier than the given date, format must be YYYY-MM-DD (Useful to keep DB size down)")
    parser.add_argument("--blocks-enddate", default="3000-12-31", help="Ignore blocks later than the given date, format must be YYYY-MM-DD (Useful to keep DB size down)")
    parser.add_argument("--dbfilename",   nargs="?", default="addresses.db", help="the name of the database file (default: addresses.db)")
    parser.add_argument("--inputlistfile", help="The file that contains a list of addresses that will be used to create the addressDB file, or a folder of such files")
    parser.add_argument("--snapshot", metavar="PATH", help="create the AddressDB from the snapshot of a node for Ethereum, or a blockchain based on it such as BSC. This is a .tar.lz4 or .tar.zst file, which doesn't need to be extracted, or an extracted folder. Use --inputlistfile as well to include a list of addresses, e.g. those which only have tokens")
    parser.add_argument("--multifileinputlist", action="store_true", help="obsolete, use --inputlistfile with a folder instead")
    parser.add_argument("--forcegzip", action="store_true", help="Treat input list files as gzip'd files regardless of their extension")
    parser.add_argument("--compact", action="store_true", help="save the new database in the compact format, which needs less disk space, but can't be updated later or use a filter to reduce the RAM it needs")
    parser.add_argument("--convert", metavar="FILE", help="instead of creating a new database, convert this existing one (which may be a .zip, .gz, .bz2 or .xz file) to the compact format, saving it to --dbfilename")
    parser.add_argument("--make-filter", metavar="FILE", help="instead of creating a new database, create a filter for this existing one now, rather than automatically when it's first used; it's saved alongside with .filter appended to its name")
    parser.add_argument("--filter-bytes", type=int, choices=range(1, 5), default=addressdb.DEFAULT_FILTER_BYTES, help="how much of each address to store in the filter; more needs more RAM, less causes more frequent reads of the database (default: %(default)s)")


    # Optional bash tab completion support
    try:
        import argcomplete
        argcomplete.autocomplete(parser)
    except ImportError:
        pass

    args = parser.parse_args()

    if args.update and (args.compact or args.convert):
        parser.error("compact databases can't be updated; instead --update a standard database, and then --convert it")
    if args.make_filter and (args.update or args.compact or args.convert):
        parser.error("--make-filter can't be combined with --update, --compact or --convert")

    if args.snapshot and (args.update or args.make_filter or args.convert):
        parser.error("--snapshot can only be used to create a new AddressDB")

    if not args.no_pause:
        atexit.register(lambda: input("\nPress Enter to exit ..."))

    if args.make_filter:
        print("Creating address database filter ...")
        try:
            address_filter = addressdb.create_filter(args.make_filter, args.filter_bytes)
        except (OSError, ValueError) as e:
            sys.exit("Creating the filter failed: {}".format(e))
        print("Created {}, which needs {:,} MiB of RAM".format(
            args.make_filter + addressdb.FILTER_SUFFIX,
            (path.getsize(args.make_filter + addressdb.FILTER_SUFFIX) >> 20) + 1))
        print("About 1 in {:,.0f} addresses checked will require reading the database from disk".format(
            1 / max(address_filter.false_positive_rate(), 1e-18)))
        sys.exit(0)

    if not args.update and not args.force and path.exists(args.dbfilename):
        sys.exit("Address database file already exists (use --update to update or --force to overwrite)")

    if args.convert:
        print("Converting address database ...")
        try:
            address_set = addressdb.convert_to_compact(args.convert, args.dbfilename)
        except (OSError, EOFError, ValueError) as e:
            sys.exit("Conversion failed: {}".format(e))
        print("Converted {:,} addresses, {} is now {:,} bytes".format(
            len(address_set), args.dbfilename, path.getsize(args.dbfilename)))
        sys.exit(0)

    if args.datadir:
        blockdir = args.datadir
    elif sys.platform == "win32":
        blockdir = path.expandvars(r"%APPDATA%\Bitcoin")
    elif sys.platform.startswith("linux"):
        blockdir = path.expanduser("~/.bitcoin")
    elif sys.platform == "darwin":
        blockdir = path.expanduser("~/Library/Application Support/Bitcoin")
    else:
        sys.exit("Can't automatically determine Bitcoin data directory (use --datadir)")
    blockdir = path.join(blockdir, "blocks")

    try:
        addressset.create_address_db(args.dbfilename, blockdir, args.dblength, args.blocks_startdate, args.blocks_enddate, args.first_block_file, args.dbyolo, args.addrs_to_text, args.update, progress_bar=not args.no_progress, addresslistfile = args.inputlistfile, multiFile = args.multifileinputlist, forcegzip = args.forcegzip, compact = args.compact, temp_dir = args.temp_dir, snapshot = args.snapshot)
    except addressset.AddressSetFullError as e:
        sys.exit("\nNot all addresses were added: {}. Create it again without --update to get a larger one.".format(e))
    except ImportError as e:
        sys.exit("\n{}".format(e))
    except (ValueError, OSError) as e:
        sys.exit("\nAddress database creation failed: {}".format(e))
