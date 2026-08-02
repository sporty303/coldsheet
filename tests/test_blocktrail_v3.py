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


def _mutate(field, transform):
    data = dict(VECTOR['sheet'])
    data[field] = transform(data[field])
    return data


def test_typo_raises_sheeterror_not_valueerror():
    def swap_word(m):
        words = m.split()
        words[3] = 'zzzzzz'  # not a BIP39 word
        return ' '.join(words)
    data = _mutate('encrypted_primary_seed', swap_word)
    try:
        Sheet.from_dict(data)
    except SheetError as exc:
        assert 'encrypted_primary_seed' in str(exc)
    else:
        raise AssertionError('a non-BIP39 word should raise SheetError')


def test_bad_xpub_raises_sheeterror_at_construction():
    data = _mutate('blocktrail_xpub', lambda x: x[:-1] + ('X' if x[-1] != 'X' else 'Y'))
    try:
        Sheet.from_dict(data)
    except SheetError as exc:
        assert 'xpub' in str(exc).lower()
    else:
        raise AssertionError('a malformed xpub should raise SheetError up front')


def test_search_isolates_raising_candidate():
    sheet = _sheet()
    # A non-encodable object among candidates must not abort the search.
    class Bad:
        def encode(self, *a, **k):
            raise RuntimeError('boom')
    candidates = [Bad(), VECTOR['password']]
    assert passwords.search(sheet, candidates, workers=1) == VECTOR['password']


if __name__ == '__main__':
    for name, fn in sorted(globals().items()):
        if name.startswith('test_') and callable(fn):
            fn()
            print(f'ok  {name}')
    print('all blocktrail_v3 tests passed')
