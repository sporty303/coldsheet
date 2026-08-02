"""Optional online balance lookups for recovered addresses.

This is the only part of coldsheet that touches the network, and it sends
**only public addresses** to third-party block explorers — never a key, seed or
password. It is a convenience for "is there anything here?"; skip it if you
prefer to check addresses yourself.

Privacy note: querying every address of a wallet from one IP lets the explorer
(and any network observer) cluster those addresses together and tie them to your
IP. If that matters to you, check balances through your own Electrum/Fulcrum node
or over Tor rather than with ``--balance``.

Uses the standard library only. BTC via mempool.space (fallback
blockstream.info); BCH via the haskoin-store instance on blockchain.info
(fallback api.haskoin.com), addressing P2SH scripts through CashAddr.
"""

import json
import time
import urllib.error
import urllib.request

from .bip32 import b58decode

# Deliberately generic — no need to announce coldsheet to every explorer.
_USER_AGENT = 'Mozilla/5.0'


def _get(url, timeout=20):
    req = urllib.request.Request(url, headers={'User-Agent': _USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode())


# --------------------------------------------------------------------------
# CashAddr (for BCH P2SH lookups)
# --------------------------------------------------------------------------

_CASHADDR_CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'


def _cashaddr_polymod(values):
    chk = 1
    generators = ((1, 0x98f2bc8e61), (2, 0x79b76d99e2), (4, 0xf33e5fb3c4),
                  (8, 0xae2eabe2a8), (16, 0x1e4f43e470))
    for value in values:
        top = chk >> 35
        chk = ((chk & 0x07ffffffff) << 5) ^ value
        for bit, gen in generators:
            if top & bit:
                chk ^= gen
    return chk ^ 1


def _to_5bit(data):
    acc = bits = 0
    out = []
    for byte in data:
        acc = (acc << 8) | byte
        bits += 8
        while bits >= 5:
            bits -= 5
            out.append((acc >> bits) & 31)
    if bits:
        out.append((acc << (5 - bits)) & 31)
    return out


def legacy_p2sh_to_cashaddr(legacy_address, prefix='bitcoincash'):
    """Convert a legacy ``3...`` P2SH address to a CashAddr string."""
    h160 = b58decode(legacy_address)[1:21]
    version_byte = 0x08  # type=P2SH (1<<3), size=160-bit (0)
    payload = _to_5bit(bytes([version_byte]) + h160)
    prefix_expanded = [ord(c) & 0x1f for c in prefix] + [0]
    checksum = _cashaddr_polymod(prefix_expanded + payload + [0] * 8)
    payload += [(checksum >> (5 * (7 - i))) & 31 for i in range(8)]
    return prefix + ':' + ''.join(_CASHADDR_CHARSET[d] for d in payload)


# --------------------------------------------------------------------------
# Lookups
# --------------------------------------------------------------------------

def btc_stats(address, pause=0.15):
    for base in ('https://mempool.space/api/address/',
                 'https://blockstream.info/api/address/'):
        try:
            data = _get(base + address)
            chain, mem = data['chain_stats'], data['mempool_stats']
            return {
                'received': chain['funded_txo_sum'] + mem['funded_txo_sum'],
                'spent': chain['spent_txo_sum'] + mem['spent_txo_sum'],
                'balance': (chain['funded_txo_sum'] + mem['funded_txo_sum']
                            - chain['spent_txo_sum'] - mem['spent_txo_sum']),
                'txs': chain['tx_count'] + mem['tx_count'],
            }
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return {'received': 0, 'spent': 0, 'balance': 0, 'txs': 0}
            time.sleep(pause)
        except Exception:
            time.sleep(pause)
    return {'error': 'unreachable'}


def bch_stats(legacy_p2sh_address, pause=0.15):
    cashaddr = legacy_p2sh_to_cashaddr(legacy_p2sh_address)
    for base in ('https://api.blockchain.info/haskoin-store/bch/address/',
                 'https://api.haskoin.com/bch/address/'):
        try:
            data = _get(base + cashaddr + '/balance')
            return {
                'received': data.get('received', 0),
                'balance': data.get('confirmed', 0) + data.get('unconfirmed', 0),
                'txs': data.get('txs', 0),
            }
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return {'received': 0, 'balance': 0, 'txs': 0}
            time.sleep(pause)
        except Exception:
            time.sleep(pause)
    return {'error': 'unreachable'}
