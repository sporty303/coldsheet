"""secp256k1 + BIP32 hierarchical keys + Base58Check + script/address helpers.

Pure Python, no dependencies. Used to turn a recovered seed into extended keys
and multisig P2SH addresses. The elliptic-curve maths is textbook affine
arithmetic — fast enough because address derivation happens only a handful of
times (never inside a password-search loop).
"""

import hashlib
import hmac

from .crypto import sha256, hash160

# secp256k1 domain parameters
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
_G = (_GX, _GY)

_HARDENED = 0x80000000


def _inv(a, m=P):
    return pow(a, -1, m)


def _point_add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0] and (a[1] + b[1]) % P == 0:
        return None
    if a == b:
        lam = (3 * a[0] * a[0]) * _inv(2 * a[1]) % P
    else:
        lam = (b[1] - a[1]) * _inv(b[0] - a[0]) % P
    x = (lam * lam - a[0] - b[0]) % P
    y = (lam * (a[0] - x) - a[1]) % P
    return (x, y)


def _point_mul(k, point):
    result = None
    addend = point
    while k:
        if k & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return result


def _compress(point) -> bytes:
    return (b'\x03' if point[1] & 1 else b'\x02') + point[0].to_bytes(32, 'big')


def _decompress(pub: bytes):
    prefix = pub[0]
    x = int.from_bytes(pub[1:33], 'big')
    y_sq = (pow(x, 3, P) + 7) % P
    y = pow(y_sq, (P + 1) // 4, P)
    if (y & 1) != (prefix & 1):
        y = P - y
    return (x, y)


# --------------------------------------------------------------------------
# Base58Check
# --------------------------------------------------------------------------

_B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'


def b58encode(data: bytes) -> str:
    n = int.from_bytes(data, 'big')
    out = ''
    while n:
        n, r = divmod(n, 58)
        out = _B58[r] + out
    for byte in data:
        if byte == 0:
            out = '1' + out
        else:
            break
    return out


def b58decode(s: str) -> bytes:
    n = 0
    for ch in s:
        n = n * 58 + _B58.index(ch)
    body = n.to_bytes((n.bit_length() + 7) // 8, 'big')
    pad = len(s) - len(s.lstrip('1'))
    return b'\x00' * pad + body


def b58check_encode(payload: bytes) -> str:
    return b58encode(payload + sha256(sha256(payload))[:4])


def b58check_decode(s: str) -> bytes:
    raw = b58decode(s)
    payload, checksum = raw[:-4], raw[-4:]
    if sha256(sha256(payload))[:4] != checksum:
        raise ValueError('Base58Check checksum mismatch')
    return payload


# --------------------------------------------------------------------------
# BIP32 nodes
# --------------------------------------------------------------------------

_XPRV_MAINNET = bytes.fromhex('0488ade4')
_XPUB_MAINNET = bytes.fromhex('0488b21e')


class HDNode:
    """A BIP32 node holding either a private+public pair or a public key only."""

    __slots__ = ('priv', 'point', 'chaincode')

    def __init__(self, priv, point, chaincode):
        self.priv = priv
        self.point = point
        self.chaincode = chaincode

    @classmethod
    def from_seed(cls, seed: bytes) -> 'HDNode':
        i = hmac.new(b'Bitcoin seed', seed, hashlib.sha512).digest()
        priv = int.from_bytes(i[:32], 'big')
        if priv == 0 or priv >= N:
            raise ValueError('invalid seed (produced an out-of-range key)')
        return cls(priv, _point_mul(priv, _G), i[32:])

    @classmethod
    def from_xpub(cls, xpub: str) -> 'HDNode':
        raw = b58check_decode(xpub)
        if raw[:4] != _XPUB_MAINNET:
            raise ValueError('not a mainnet xpub')
        return cls(None, _decompress(raw[45:78]), raw[13:45])

    @classmethod
    def from_xprv(cls, xprv: str) -> 'HDNode':
        raw = b58check_decode(xprv)
        if raw[:4] != _XPRV_MAINNET:
            raise ValueError('not a mainnet xprv')
        priv = int.from_bytes(raw[46:78], 'big')
        return cls(priv, _point_mul(priv, _G), raw[13:45])

    def public_key(self) -> bytes:
        return _compress(self.point)

    def neutered(self) -> 'HDNode':
        return HDNode(None, self.point, self.chaincode)

    def derive(self, index: int) -> 'HDNode':
        if index & _HARDENED:
            if self.priv is None:
                raise ValueError('cannot derive a hardened child from a public key')
            data = b'\x00' + self.priv.to_bytes(32, 'big') + index.to_bytes(4, 'big')
        else:
            data = self.public_key() + index.to_bytes(4, 'big')
        i = hmac.new(self.chaincode, data, hashlib.sha512).digest()
        il = int.from_bytes(i[:32], 'big')
        if il >= N:
            raise ValueError('derived key out of range (astronomically rare)')
        if self.priv is not None:
            child = (il + self.priv) % N
            return HDNode(child, _point_mul(child, _G), i[32:])
        point = _point_add(_point_mul(il, _G), self.point)
        return HDNode(None, point, i[32:])

    def to_xprv(self) -> str:
        if self.priv is None:
            raise ValueError('no private key available')
        payload = (_XPRV_MAINNET + b'\x00' * 9 + self.chaincode
                   + b'\x00' + self.priv.to_bytes(32, 'big'))
        return b58check_encode(payload)


def derive_by_path(node: HDNode, path: str, key_path: str) -> HDNode:
    """Port of Blocktrail's ``Wallet.deriveByPath``.

    ``path`` and ``key_path`` are absolute (start with ``m``/``M``). Only the
    part of ``path`` below ``key_path`` is derived. When ``path`` is public but
    the node is private the derivation is done privately then neutered — which
    matters because it lets an account key derive *hardened* children before
    going public.
    """
    if path[0].lower() != 'm' or key_path[0].lower() != 'm':
        raise ValueError('paths must be absolute')
    if path[0] == 'm' and key_path[0] == 'M':
        raise ValueError('cannot derive a private path from a public parent')
    to_public = path[0] == 'M' and key_path[0] == 'm'
    if path.lower().find(key_path.lower()) != 0:
        raise ValueError(f'path {path!r} is not a child of key_path {key_path!r}')
    current = node
    for chunk in path[len(key_path):].lstrip('/').split('/'):
        if not chunk:
            continue
        if "'" in chunk or chunk.endswith('h'):
            index = int(chunk.rstrip("'h")) + _HARDENED
        else:
            index = int(chunk)
        current = current.derive(index)
    return current.neutered() if to_public else current


# --------------------------------------------------------------------------
# Scripts / addresses
# --------------------------------------------------------------------------

# Address version bytes (mainnet). BCH legacy shares BTC's P2SH version; the
# cashaddr form is produced separately in coldsheet.balances.
P2PKH_VERSION = 0x00
P2SH_VERSION = 0x05


def sort_pubkeys(pubkeys):
    """BIP67-style ordering used by Blocktrail (lexicographic on hex)."""
    return sorted(pubkeys, key=lambda k: k.hex())


def multisig_redeem_script(m: int, pubkeys) -> bytes:
    script = bytes([0x50 + m])
    for pk in pubkeys:
        script += bytes([len(pk)]) + pk
    script += bytes([0x50 + len(pubkeys), 0xAE])  # OP_n OP_CHECKMULTISIG
    return script


def p2sh_address(redeem_script: bytes, version: int = P2SH_VERSION) -> str:
    return b58check_encode(bytes([version]) + hash160(redeem_script))


def p2pkh_address(pubkey: bytes, version: int = P2PKH_VERSION) -> str:
    return b58check_encode(bytes([version]) + hash160(pubkey))
