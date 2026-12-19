# btc_clones.py -- Bitcoin-fork BIP39/BIP44 wallets (BCH, Dash, Dogecoin, Vertcoin, Litecoin, Monacoin, DigiByte, Groestlcoin) for the btcrseed (seed/mnemonic recovery) engine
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

"""Bitcoin-fork BIP39/BIP44 wallets (BCH, Dash, Dogecoin, Vertcoin, Litecoin, Monacoin, DigiByte, Groestlcoin).

Wallet classes split out of :mod:`btcrecover.btcrseed.wallets` (now a
re-export shim); see that module's docstring for the proxy/identity and
runtime-reassigned-globals notes that apply to all of these modules.
"""

from . import _engine
from ._engine import *  # noqa: F401,F403 -- stable helpers/constants/modules
from ._engine import register_selectable_wallet_class
from .bip39 import WalletBIP39

############### BCH ###############

@register_selectable_wallet_class('BCH Standard BIP39/44')
class WalletBCH(WalletBIP39):

    def __init__(self, path = None, loading = False):
        if not path: path = load_pathlist("./derivationpath-lists/BCH.txt")
        super(WalletBCH, self).__init__(path, loading)


    def __setstate__(self, state):
        super(WalletBCH, self).__setstate__(state)
        # (re-)load the required libraries after being unpickled

############### Dash ###############

@register_selectable_wallet_class('Dash Standard BIP39/44')
class WalletDash(WalletBIP39):

    def __init__(self, path = None, loading = False):
        if not path: path = load_pathlist("./derivationpath-lists/DASH.txt")
        super(WalletDash, self).__init__(path, loading)


    def __setstate__(self, state):
        super(WalletDash, self).__setstate__(state)
        # (re-)load the required libraries after being unpickled

############### Dogecoin ###############

@register_selectable_wallet_class('Dogecoin Standard BIP39/44')
class WalletDogecoin(WalletBIP39):

    def __init__(self, path = None, loading = False):
        if not path: path = load_pathlist("./derivationpath-lists/DOGE.txt")
        super(WalletDogecoin, self).__init__(path, loading)


    def __setstate__(self, state):
        super(WalletDogecoin, self).__setstate__(state)
        # (re-)load the required libraries after being unpickled

############### Vertcoin ###############

@register_selectable_wallet_class('Vertcoin Standard BIP39/44')
class WalletVertcoin(WalletBIP39):

    def __init__(self, path = None, loading = False):
        if not path: path = load_pathlist("./derivationpath-lists/VTC.txt")
        super(WalletVertcoin, self).__init__(path, loading)


    def __setstate__(self, state):
        super(WalletVertcoin, self).__setstate__(state)
        # (re-)load the required libraries after being unpickled

############### Litecoin ###############

@register_selectable_wallet_class('Litecoin Standard BIP39/44')
class WalletLitecoin(WalletBIP39):

    def __init__(self, path = None, loading = False):
        if not path: path = load_pathlist("./derivationpath-lists/LTC.txt")
        super(WalletLitecoin, self).__init__(path, loading)


    def __setstate__(self, state):
        super(WalletLitecoin, self).__setstate__(state)
        # (re-)load the required libraries after being unpickled

############### Monacoin ###############

@register_selectable_wallet_class('Monacoin Standard BIP39/44')
class WalletMonacoin(WalletBIP39):

    def __init__(self, path = None, loading = False):
        if not path: path = load_pathlist("./derivationpath-lists/MONA.txt")
        super(WalletMonacoin, self).__init__(path, loading)


    def __setstate__(self, state):
        super(WalletMonacoin, self).__setstate__(state)
        # (re-)load the required libraries after being unpickled

############### DigiByte ###############

@register_selectable_wallet_class('DigiByte Standard BIP39/44')
class WalletDigiByte(WalletBIP39):

    def __init__(self, path = None, loading = False):
        if not path: path = load_pathlist("./derivationpath-lists/DGB.txt")
        super(WalletDigiByte, self).__init__(path, loading)


    def __setstate__(self, state):
        super(WalletDigiByte, self).__setstate__(state)
        # (re-)load the required libraries after being unpickled

############### Groestlcoin  ###############

@register_selectable_wallet_class('Groestlcoin Standard BIP39/44')
class WalletGroestlecoin(WalletBIP39):

    def __init__(self, path = None, loading = False):
        try:
            import groestlcoin_hash
            _engine.groestlcoin_hash = groestlcoin_hash
        except ModuleNotFoundError:
            print()
            print("ERROR: Cannot import groestlcoin_hash which is required for GRS wallets, install it via 'pip3 install groestlcoin_hash'")
            exit()

        if not path: path = load_pathlist("./derivationpath-lists/GRS.txt")
        super(WalletGroestlecoin, self).__init__(path, loading)


    def __setstate__(self, state):
        super(WalletGroestlecoin, self).__setstate__(state)
        # (re-)load the required libraries after being unpickled

