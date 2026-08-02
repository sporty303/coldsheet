"""End-to-end tests against a synthetic wallet.

The vector in ``tests/vectors/synthetic_v3.json`` was generated with the
original ``blocktrail-sdk-nodejs`` and ``bitcoinjs-lib`` 3.3.2, so these tests
assert that coldsheet reproduces the reference implementation exactly. The
wallet is entirely made up (fixed 0x11/0x22/0x33/0x44 seeds) and holds nothing.
"""

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from coldsheet.formats.blocktrail_v3 import Sheet, SheetError
from coldsheet import passwords

VECTOR = json.load(open(os.path.join(os.path.dirname(__file__), 'vectors', 'synthetic_v3.json')))


def _sheet():
    return Sheet.from_dict(VECTOR['sheet'])


def test_unlock_matches_reference_xprv():
    wallet = _sheet().unlock(VECTOR['password'])
    assert wallet.master_xprv() == VECTOR['expected']['master_xprv']


def test_unlock_matches_reference_addresses():
    wallet = _sheet().unlock(VECTOR['password'])
    for exp in VECTOR['expected']['addresses']:
        _, _, chain, index = exp['path'].replace("'", '').split('/')
        assert wallet.address(int(chain), int(index)) == exp['address']


def test_recovered_secret_and_seed():
    sheet = _sheet()
    secret = sheet.try_password(VECTOR['password'])
    assert secret is not None
    assert secret.hex() == VECTOR['expected']['secret_hex']
    wallet = sheet.unlock(VECTOR['password'])
    assert wallet.primary_seed.hex() == VECTOR['expected']['primary_seed_hex']


def test_wrong_password_rejected():
    sheet = _sheet()
    assert sheet.try_password('definitely-not-it') is None
    try:
        sheet.unlock('definitely-not-it')
    except SheetError:
        pass
    else:
        raise AssertionError('unlock should raise on a wrong password')


def test_password_search_finds_demo_password():
    sheet = _sheet()
    # 'Coldsheet2017!' = base word + year + symbol, produced by depth-1 mangling.
    candidates = passwords.mangle(['coldsheet'], max_depth=1)
    found = passwords.search(sheet, candidates, workers=1)
    assert found == VECTOR['password']


def test_mangle_is_deterministic_and_unique():
    out = list(passwords.mangle(['alice', '2020'], max_depth=2))
    assert len(out) == len(set(out))
    assert 'Alice2020' in out or 'alice2020' in out


if __name__ == '__main__':
    for name, fn in sorted(globals().items()):
        if name.startswith('test_') and callable(fn):
            fn()
            print(f'ok  {name}')
    print('all blocktrail_v3 tests passed')
