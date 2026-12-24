# wallets.py -- btcrecover wallet classes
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

"""btcrecover wallet classes -- re-export shim.

The wallet classes themselves now live in per-family modules in this package
(``bitcoin_core``, ``bitcoinj``, ``electrum``, ``blockchain``, ``blockio``,
``dogechain``, ``metamask``, ``alt_files``, ``bip38``, ``bip39``,
``hd_derived``, ``brainwallet``, ``keystore``, ``web_misc``); this module
re-exports them all so that every historical import path keeps working.
``_engine`` imports these names from here at the very end of its own body, so
every class is bound (as the *same* object) in ``_engine``'s namespace and,
via the package's transparent proxy, in ``btcrecover.btcrpass`` itself --
identity checks like ``type(w) is btcrpass.WalletBitcoinCore`` keep working,
and pickles (autosave files) that reference
``btcrecover.btcrpass.wallets.<ClassName>`` still resolve here.

The modules below are imported in the original single-file source order, so
the ``@register_wallet_class`` decorators run in exactly the same order as
before (wallet_types ordering and file auto-detection order are unchanged).

Shared imports live in :mod:`btcrecover.btcrpass._wallet_common`; _engine
globals that are reassigned at runtime are read as ``_engine.<name>`` in the
family modules. A few cross-family class references use function-local
(deferred) imports to avoid import cycles while preserving registration
order: bitcoin_core/alt_files -> bitcoinj, brainwallet -> bip38, and
hd_derived -> bip39 (base class, top-level import, no cycle).
"""

from .bitcoin_core import (  # noqa: F401
    WalletBitcoinCore, WalletPywallet, WalletMultiBit)
from .bitcoinj import (  # noqa: F401
    EncryptionParams, WalletBitcoinj, WalletCoinomi, WalletMultiBitHD,
    WalletAndroidSpendingPIN, WalletMsigna)
from .electrum import (  # noqa: F401
    WalletElectrum, WalletElectrum1, WalletElectrum2, WalletElectrumLooseKey,
    WalletElectrum28)
from .blockchain import (  # noqa: F401
    WalletBlockchain, WalletBlockchainSecondpass)
from .blockio import WalletBlockIO, WalletBitGo  # noqa: F401
from .dogechain import WalletDogechain  # noqa: F401
from .metamask import WalletMetamask  # noqa: F401
from .alt_files import WalletHodlHodl, WalletBither  # noqa: F401
from .bip38 import (  # noqa: F401
    public_key_to_address, compress, private_key_to_public_key,
    bip38decrypt_ec, bip38decrypt_non_ec, prefactor_to_passpoint,
    WalletBIP38)
from .bip39 import WalletBIP39, WalletSLIP39  # noqa: F401
from .hd_derived import (  # noqa: F401
    WalletCardano, WalletPyCryptoHDWallet, WalletEthereumValidator,
    WalletYoroi)
from .brainwallet import WalletBrainwallet, WalletRawPrivateKey  # noqa: F401
from .keystore import WalletEthKeystore, WalletImtokenKeystore  # noqa: F401
from .web_misc import Walletbtc_com, Wallettoastwallet, WalletNull  # noqa: F401
