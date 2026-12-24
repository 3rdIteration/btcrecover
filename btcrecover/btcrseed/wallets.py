# wallets.py -- wallet classes for the btcrseed (seed/mnemonic recovery) engine
# Copyright (C) 2014-2017 Christopher Gurnee
#               2019-2021 Stephen Rothery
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

"""Wallet classes for the btcrseed engine -- re-export shim.

The wallet classes themselves now live in per-family modules in this package
(``_base``, ``bip32``, ``bip39``, ``electrum``, ``blockchain_legacy``,
``btc_clones``, ``eth``, ``hedera``, ``cardano``, ``pchd``, ``altcoins``);
this module re-exports them all so that every historical import path keeps
working: ``_engine`` still star-imports this module at the very end of its own
body, so every class is bound (as the *same* object) in ``_engine``'s
namespace and, via the package's transparent proxy, in
``btcrecover.btcrseed`` itself -- identity checks like
``type(w) is btcrseed.WalletElectrum2`` keep working, and pickles that
reference ``btcrecover.btcrseed.wallets.<ClassName>`` still resolve here.

The ``@register_selectable_wallet_class`` decorators run in import order of
the modules below. That order differs slightly from the original single-file
source order (e.g. Electrum1 now registers after the BIP39 family), which
only affects the iteration order of ``selectable_wallet_classes``: the
``--wallet-type`` list is sorted by description before display, and file
auto-detection only relies on the mutually-exclusive ``is_wallet_file``
checks, whose relative order (Electrum1 before Electrum2) is preserved.

Several module globals are *reassigned at runtime* by code that remains in
``_engine`` (the search engine, GUI and argument parsing) or are assigned in
the family modules for ``_engine``'s code to read back:
``mnemonic_ids_guess``, ``close_mnemonic_ids``, ``num_inserts``,
``num_deletes``, ``seedfoundpath``, ``disable_security_warnings``,
``tk_root``, ``tk`` and ``groestlcoin_hash``. A bare name in a family module
would see a stale snapshot, so those are accessed as ``_engine.NAME``.
Everything else (helper functions, constants, third-party module references)
is stable after import and pulled in by name via the star import below.
"""

from . import _engine
from ._engine import *  # noqa: F401,F403 -- stable helpers/constants/modules

# Imported in dependency order; each family module star-imports _engine
# itself (which is safe: this module is imported at the very end of
# _engine's body, so its namespace is fully populated by then).
from ._base import *           # noqa: F401,F403
from .bip32 import *           # noqa: F401,F403
from .bip39 import *           # noqa: F401,F403
from .electrum import *        # noqa: F401,F403
from .blockchain_legacy import *  # noqa: F401,F403
from .eth import *             # noqa: F401,F403
from .hedera import *          # noqa: F401,F403
from .cardano import *         # noqa: F401,F403
from .pchd import *            # noqa: F401,F403
from .btc_clones import *      # noqa: F401,F403
from .altcoins import *        # noqa: F401,F403
