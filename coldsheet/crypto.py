"""Self-contained cryptographic primitives — zero third-party dependencies.

Everything coldsheet needs to decrypt a legacy backup sheet is here:
AES-256, AES-GCM (with a NIST-conformant GHASH for arbitrary IV lengths),
PBKDF2-HMAC-SHA512, and BIP39 mnemonic <-> bytes conversion.

The implementations are validated against published test vectors in
``tests/test_crypto.py`` (FIPS-197 for AES, the NIST GCM test suite, and the
official BIP39 vectors). They favour clarity over speed; the only hot path
(PBKDF2) is delegated to the C-backed :func:`hashlib.pbkdf2_hmac`.
"""

import hashlib
import hmac
import os
import struct
import unicodedata

# --------------------------------------------------------------------------
# Hashes
# --------------------------------------------------------------------------

def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _ripemd160_pure(data: bytes) -> bytes:
    """Pure-Python RIPEMD-160, used only if OpenSSL was built without it."""
    h = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]
    rl = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
          7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
          3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
          1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
          4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13]
    rr = [5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
          6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
          15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
          8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
          12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11]
    sl = [11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
          7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
          11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
          11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
          9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6]
    sr = [8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
          9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
          9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
          15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
          8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11]
    kl = [0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E]
    kr = [0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000]
    fns = [lambda x, y, z: x ^ y ^ z,
           lambda x, y, z: (x & y) | (~x & z),
           lambda x, y, z: (x | ~y) ^ z,
           lambda x, y, z: (x & z) | (y & ~z),
           lambda x, y, z: x ^ (y | ~z)]

    def rol(x, n):
        return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF

    msg = bytearray(data)
    length = len(data) * 8
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0)
    msg += struct.pack('<Q', length)
    for off in range(0, len(msg), 64):
        x = struct.unpack('<16I', bytes(msg[off:off + 64]))
        al, bl, cl, dl, el = h
        ar, br, cr, dr, er = h
        for j in range(80):
            rnd = j // 16
            t = (rol((al + fns[rnd](bl, cl, dl) + x[rl[j]] + kl[rnd]) & 0xFFFFFFFF, sl[j]) + el) & 0xFFFFFFFF
            al, el, dl, cl, bl = el, dl, rol(cl, 10) & 0xFFFFFFFF, bl, t
            t = (rol((ar + fns[4 - rnd](br, cr, dr) + x[rr[j]] + kr[rnd]) & 0xFFFFFFFF, sr[j]) + er) & 0xFFFFFFFF
            ar, er, dr, cr, br = er, dr, rol(cr, 10) & 0xFFFFFFFF, br, t
        t = (h[1] + cl + dr) & 0xFFFFFFFF
        h[1] = (h[2] + dl + er) & 0xFFFFFFFF
        h[2] = (h[3] + el + ar) & 0xFFFFFFFF
        h[3] = (h[4] + al + br) & 0xFFFFFFFF
        h[4] = (h[0] + bl + cr) & 0xFFFFFFFF
        h[0] = t
    return struct.pack('<5I', *h)


def ripemd160(data: bytes) -> bytes:
    try:
        return hashlib.new('ripemd160', data).digest()
    except (ValueError, TypeError):
        return _ripemd160_pure(data)


def hash160(data: bytes) -> bytes:
    return ripemd160(sha256(data))


# --------------------------------------------------------------------------
# AES (FIPS-197)
# --------------------------------------------------------------------------

_SBOX = bytes.fromhex(
    '637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0'
    'b7fd9326363ff7cc34a5e5f171d8311504c723c31896059a071280e2eb27b275'
    '09832c1a1b6e5aa0523bd6b329e32f8453d100ed20fcb15b6acbbe394a4c58cf'
    'd0efaafb434d338545f9027f503c9fa851a3408f929d38f5bcb6da2110fff3d2'
    'cd0c13ec5f974417c4a77e3d645d197360814fdc222a908846eeb814de5e0bdb'
    'e0323a0a4906245cc2d3ac629195e479e7c8376d8dd54ea96c56f4ea657aae08'
    'ba78252e1ca6b4c6e8dd741f4bbd8b8a703eb5664803f60e613557b986c11d9e'
    'e1f8981169d98e949b1e87e9ce5528df8ca1890dbfe6426841992d0fb054bb16')
_RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36, 0x6C, 0xD8, 0xAB, 0x4D]


def _xtime(a):
    return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else a << 1


def _expand_key(key):
    nk = len(key) // 4
    nr = nk + 6
    words = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    for i in range(nk, 4 * (nr + 1)):
        t = list(words[i - 1])
        if i % nk == 0:
            t = [_SBOX[b] for b in (t[1:] + t[:1])]
            t[0] ^= _RCON[i // nk - 1]
        elif nk > 6 and i % nk == 4:
            t = [_SBOX[b] for b in t]
        words.append([words[i - nk][j] ^ t[j] for j in range(4)])
    return words, nr


class AES:
    """Single-block AES (128/192/256), encryption direction only.

    That is all GCM needs: the mode only ever encrypts counter blocks.
    """

    def __init__(self, key: bytes):
        if len(key) not in (16, 24, 32):
            raise ValueError('AES key must be 16, 24 or 32 bytes')
        self._w, self._nr = _expand_key(key)

    def encrypt_block(self, block: bytes) -> bytes:
        s = [list(block[i::4]) for i in range(4)]
        w, nr = self._w, self._nr

        def add_round_key(rnd):
            for c in range(4):
                for r in range(4):
                    s[r][c] ^= w[rnd * 4 + c][r]

        add_round_key(0)
        for rnd in range(1, nr + 1):
            for r in range(4):
                for c in range(4):
                    s[r][c] = _SBOX[s[r][c]]
            for r in range(1, 4):
                s[r] = s[r][r:] + s[r][:r]
            if rnd != nr:
                for c in range(4):
                    a = [s[r][c] for r in range(4)]
                    t = a[0] ^ a[1] ^ a[2] ^ a[3]
                    a0 = a[0]
                    s[0][c] = a[0] ^ t ^ _xtime(a[0] ^ a[1])
                    s[1][c] = a[1] ^ t ^ _xtime(a[1] ^ a[2])
                    s[2][c] = a[2] ^ t ^ _xtime(a[2] ^ a[3])
                    s[3][c] = a[3] ^ t ^ _xtime(a[3] ^ a0)
            add_round_key(rnd)
        return bytes(s[r][c] for c in range(4) for r in range(4))


# --------------------------------------------------------------------------
# AES-GCM (NIST SP 800-38D)
# --------------------------------------------------------------------------

def _gf_mul(x: int, y: int) -> int:
    z = 0
    v = y
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= v
        if v & 1:
            v = (v >> 1) ^ 0xE1000000000000000000000000000000
        else:
            v >>= 1
    return z


def _ghash(h_int: int, data: bytes) -> int:
    y = 0
    for i in range(0, len(data), 16):
        block = data[i:i + 16].ljust(16, b'\x00')
        y = _gf_mul(y ^ int.from_bytes(block, 'big'), h_int)
    return y


def _gctr(aes: AES, icb: bytes, data: bytes) -> bytes:
    if not data:
        return b''
    out = bytearray()
    counter = int.from_bytes(icb, 'big')
    for i in range(0, len(data), 16):
        keystream = aes.encrypt_block(counter.to_bytes(16, 'big'))
        chunk = data[i:i + 16]
        out += bytes(a ^ b for a, b in zip(chunk, keystream))
        counter = (counter & ~0xFFFFFFFF) | ((counter + 1) & 0xFFFFFFFF)
    return bytes(out)


def _gcm_j0(aes: AES, h_int: int, iv: bytes) -> bytes:
    if len(iv) == 12:
        return iv + b'\x00\x00\x00\x01'
    padded = iv + b'\x00' * ((-len(iv)) % 16) + b'\x00' * 8 + (len(iv) * 8).to_bytes(8, 'big')
    return _ghash(h_int, padded).to_bytes(16, 'big')


def _gcm_tag(aes: AES, h_int: int, j0: bytes, aad: bytes, ct: bytes) -> bytes:
    s = (aad + b'\x00' * ((-len(aad)) % 16)
         + ct + b'\x00' * ((-len(ct)) % 16)
         + (len(aad) * 8).to_bytes(8, 'big')
         + (len(ct) * 8).to_bytes(8, 'big'))
    return _gctr(aes, j0, _ghash(h_int, s).to_bytes(16, 'big'))


def gcm_encrypt(key: bytes, iv: bytes, plaintext: bytes, aad: bytes = b''):
    """Return ``(ciphertext, tag)``. IV may be any non-empty length."""
    aes = AES(key)
    h_int = int.from_bytes(aes.encrypt_block(b'\x00' * 16), 'big')
    j0 = _gcm_j0(aes, h_int, iv)
    j0_int = int.from_bytes(j0, 'big')
    icb = ((j0_int & ~0xFFFFFFFF) | ((j0_int + 1) & 0xFFFFFFFF)).to_bytes(16, 'big')
    ct = _gctr(aes, icb, plaintext)
    return ct, _gcm_tag(aes, h_int, j0, aad, ct)


def gcm_decrypt(key: bytes, iv: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b''):
    """Return the plaintext if ``tag`` authenticates, else ``None``.

    A ``None`` result means the key (hence the password) is wrong: this is the
    exact check the original ``gcm: tag doesn't match`` error reported.
    """
    aes = AES(key)
    h_int = int.from_bytes(aes.encrypt_block(b'\x00' * 16), 'big')
    j0 = _gcm_j0(aes, h_int, iv)
    j0_int = int.from_bytes(j0, 'big')
    icb = ((j0_int & ~0xFFFFFFFF) | ((j0_int + 1) & 0xFFFFFFFF)).to_bytes(16, 'big')
    plaintext = _gctr(aes, icb, ciphertext)
    expected = _gcm_tag(aes, h_int, j0, aad, ciphertext)
    if hmac.compare_digest(expected, tag):
        return plaintext
    return None


# --------------------------------------------------------------------------
# PBKDF2
# --------------------------------------------------------------------------

def pbkdf2(password, salt: bytes, iterations: int, dklen: int = 32,
           hashname: str = 'sha512') -> bytes:
    if isinstance(password, str):
        password = password.encode('utf-8')
    return hashlib.pbkdf2_hmac(hashname, password, salt, iterations, dklen)


# --------------------------------------------------------------------------
# BIP39
# --------------------------------------------------------------------------

_WORDLIST = None
_WORDLIST_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                              'wordlists', 'english.txt')


def load_wordlist():
    global _WORDLIST
    if _WORDLIST is None:
        with open(_WORDLIST_PATH, encoding='utf-8') as fh:
            words = [w.strip() for w in fh if w.strip()]
        if len(words) != 2048:
            raise ValueError('BIP39 wordlist must contain exactly 2048 words')
        _WORDLIST = words
    return _WORDLIST


def _normalize(mnemonic: str) -> str:
    return unicodedata.normalize('NFKD', ' '.join(mnemonic.split()))


def mnemonic_to_bytes(mnemonic: str, verify_checksum: bool = True,
                      wordlist=None) -> bytes:
    """Decode a BIP39 mnemonic into its raw entropy (checksum stripped).

    Unlike some BIP39 libraries, this accepts *any* multiple-of-32-bit length,
    which the Blocktrail v3 format relies on (its encrypted blobs are ~640-bit
    "mnemonics" of ~60 words).
    """
    wl = wordlist or load_wordlist()
    words = _normalize(mnemonic).lower().split()
    indices = []
    for word in words:
        try:
            indices.append(wl.index(word))
        except ValueError:
            raise ValueError(f'word not in BIP39 wordlist: {word}') from None
    bits = ''.join(format(i, '011b') for i in indices)
    if len(bits) % 33 != 0:
        raise ValueError(f'{len(words)} words is not a valid BIP39 length')
    entropy_len = len(bits) * 32 // 33
    entropy_bits, checksum_bits = bits[:entropy_len], bits[entropy_len:]
    entropy = int(entropy_bits, 2).to_bytes(entropy_len // 8, 'big')
    calc = ''.join(format(b, '08b') for b in sha256(entropy))[:len(checksum_bits)]
    if verify_checksum and calc != checksum_bits:
        raise ValueError('BIP39 checksum mismatch')
    return entropy


def bytes_to_mnemonic(entropy: bytes, wordlist=None) -> str:
    wl = wordlist or load_wordlist()
    if len(entropy) % 4 != 0:
        raise ValueError('entropy length must be a multiple of 4 bytes')
    bits = ''.join(format(b, '08b') for b in entropy)
    checksum = ''.join(format(b, '08b') for b in sha256(entropy))[:len(entropy) * 8 // 32]
    bits += checksum
    return ' '.join(wl[int(bits[i:i + 11], 2)] for i in range(0, len(bits), 11))
