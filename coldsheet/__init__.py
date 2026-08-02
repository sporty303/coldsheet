"""coldsheet — offline recovery of legacy crypto-wallet backup sheets.

Currently supports the BTC.com / Blocktrail "Wallet Recovery Data Sheet"
version 3. Pure Python, no third-party dependencies, no network access except
the optional balance lookups in :mod:`coldsheet.balances`.

Typical use::

    from coldsheet.formats.blocktrail_v3 import Sheet
    sheet = Sheet.from_dict(data)          # data transcribed from your PDF
    wallet = sheet.unlock("your-password") # decrypt with your password
    print(wallet.master_xprv())
    for path, addr in wallet.addresses(chain=0, count=20):
        print(path, addr)
"""

__version__ = '1.0.0'

from .formats.blocktrail_v3 import Sheet, RecoveredWallet, SheetError

__all__ = ['Sheet', 'RecoveredWallet', 'SheetError', '__version__']
