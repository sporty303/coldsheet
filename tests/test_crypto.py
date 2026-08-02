"""Validate the crypto primitives against published test vectors."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from coldsheet.crypto import (AES, gcm_decrypt, gcm_encrypt, ripemd160,
                              mnemonic_to_bytes, bytes_to_mnemonic, pbkdf2)


def test_aes_fips197():
    # FIPS-197 appendix C.1 (AES-128) and C.3 (AES-256)
    pt = bytes.fromhex('00112233445566778899aabbccddeeff')
    assert AES(bytes(range(16))).encrypt_block(pt).hex() == '69c4e0d86a7b0430d8cdb78070b4c55a'
    assert AES(bytes(range(32))).encrypt_block(pt).hex() == '8ea2b7ca516745bfeafc49904b496089'


def test_ripemd160():
    assert ripemd160(b'').hex() == '9c1185a5c5e9fc54612808977ee8f548b2258d31'
    assert ripemd160(b'abc').hex() == '8eb208f7e05d987a9b044a8e98c6b087f15a0bfc'


def test_gcm_nist_case16():
    # NIST GCM test case 16 (AES-256 with AAD)
    key = bytes.fromhex('feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308')
    iv = bytes.fromhex('cafebabefacedbaddecaf888')
    pt = bytes.fromhex('d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72'
                       '1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39')
    aad = bytes.fromhex('feedfacedeadbeeffeedfacedeadbeefabaddad2')
    ct, tag = gcm_encrypt(key, iv, pt, aad)
    assert ct.hex() == ('522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa'
                        '8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662')
    assert tag.hex() == '76fc6ece0f4e1768cddf8853bb2d551b'
    assert gcm_decrypt(key, iv, ct, tag, aad) == pt


def test_gcm_rejects_wrong_tag():
    key = bytes(32)
    iv = bytes(12)
    ct, _ = gcm_encrypt(key, iv, b'hello world!!!!!')
    assert gcm_decrypt(key, iv, ct, bytes(16)) is None


def test_gcm_non96_bit_iv():
    key = bytes(range(32))
    iv = bytes(range(16))  # exercises the GHASH-based J0 path
    ct, tag = gcm_encrypt(key, iv, b'sixteen byte msg', b'aad')
    assert gcm_decrypt(key, iv, ct, tag, b'aad') == b'sixteen byte msg'


def test_bip39_vectors():
    # Official BIP39 test vector (all-0x7f entropy)
    m = 'legal winner thank year wave sausage worth useful legal winner thank yellow'
    assert mnemonic_to_bytes(m).hex() == '7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f'
    assert bytes_to_mnemonic(bytes.fromhex('7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f')) == m


def test_bip39_long_roundtrip():
    # The v3 format needs BIP39 over non-standard lengths (80-byte blobs).
    data = bytes(range(80))
    assert mnemonic_to_bytes(bytes_to_mnemonic(data)) == data


def test_pbkdf2_matches_hashlib():
    assert pbkdf2('pw', b'salt', 1000, 32).hex() == \
        __import__('hashlib').pbkdf2_hmac('sha512', b'pw', b'salt', 1000, 32).hex()


if __name__ == '__main__':
    for name, fn in sorted(globals().items()):
        if name.startswith('test_') and callable(fn):
            fn()
            print(f'ok  {name}')
    print('all crypto tests passed')
