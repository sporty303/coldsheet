"""BTC.com / Blocktrail "Wallet Recovery Data Sheet" — format version 3.

A v3 sheet (header ``Wallet Identifier (v3)``) carries, as blocks of BIP39
words plus one xpub:

* **Encrypted Primary Seed**  – the wallet seed, encrypted with a random secret
* **Backup Seed**             – 24 words, plaintext entropy of the backup key
* **Password Encrypted Secret** – that secret, encrypted with *your password*
* **Encrypted Recovery Secret** – the secret under a key Blocktrail held
  (unusable now that the service is gone — the password path is the only way in)
* an xpub QR labelled ``KeyIndex: 0 Path: M/0'`` – Blocktrail's co-signer key

Recovery, verified byte-for-byte against ``blocktrail-sdk-nodejs``:

1. ``secret       = decrypt(password_encrypted_secret, password)``
2. ``primary_seed = decrypt(encrypted_primary_seed, secret)``
3. ``master       = BIP32(primary_seed)`` — a raw seed, fed straight into
   ``HMAC-SHA512("Bitcoin seed", ...)`` (it is *not* a BIP39 mnemonic).

Each block is ``AES-256-GCM``; the key is ``PBKDF2-HMAC-SHA512`` of the
password/secret over a per-block salt and iteration count that are stored,
little-endian, in the block header. That header (``saltLen || salt ||
iterations``) is fed to GCM as additional authenticated data.

Addresses are 2-of-3 P2SH multisig over the primary, backup and Blocktrail
public keys (see :class:`BlocktrailWallet`).
"""

from ..bip32 import (HDNode, derive_by_path, multisig_redeem_script,
                     p2sh_address, sort_pubkeys)
from ..crypto import gcm_decrypt, mnemonic_to_bytes, pbkdf2

# EncryptionMnemonic packing: raw bytes are left-padded with 0x81 to a
# multiple of 4 bytes before BIP39 encoding. 0x81 can never be the first real
# byte (the first real byte is the salt length, always <= 0x80).
_PADDING_BYTE = 0x81
_CHUNK = 4

# KeyDerivation defaults (informational — the real values are read per block).
DEFAULT_ITERATIONS = 35000
SUBKEY_ITERATIONS = 1
KEY_SIZE = 32
IV_LEN = 16
TAG_LEN = 16

# Blocktrail chain indices inside the account (M/keyIndex'/chain/index).
CHAIN_BTC = 0          # legacy P2SH
CHAIN_BCH = 1          # Bitcoin Cash
CHAIN_BTC_SEGWIT = 2   # P2SH-P2WSH (not decoded to an address here)


class SheetError(ValueError):
    """Raised when a block cannot be parsed as a valid v3 encrypted blob."""


def _strip_mnemonic_padding(decoded: bytes) -> bytes:
    i = 0
    while i < len(decoded) and decoded[i] == _PADDING_BYTE:
        i += 1
    data = decoded[i:]
    if not data:
        raise SheetError('block decoded to padding only')
    expected_pad = _CHUNK - (len(data) % _CHUNK)
    if bytes([_PADDING_BYTE]) * expected_pad != decoded[:i]:
        raise SheetError('inconsistent mnemonic padding')
    if data[0] > 0x80:
        raise SheetError('first payload byte > 0x80 (not a v3 block)')
    return data


# A checksum-valid but mis-transcribed header could carry an absurd iteration
# count that would wedge PBKDF2 for hours; reject clearly out-of-range values.
_MAX_ITERATIONS = 5_000_000


def _decode_words(mnemonic: str, field: str) -> bytes:
    """BIP39-decode one block, turning any error into an actionable SheetError."""
    words = mnemonic.split()
    try:
        return mnemonic_to_bytes(mnemonic, verify_checksum=True)
    except ValueError as exc:
        message = str(exc)
        if 'not in BIP39 wordlist' in message:
            bad = message.rsplit(':', 1)[-1].strip()
            pos = next((i + 1 for i, w in enumerate(words) if w.lower() == bad.lower()), None)
            where = f'word {pos} ' if pos else ''
            raise SheetError(f'{field}: {where}{bad!r} is not a BIP39 word') from None
        if 'checksum' in message:
            raise SheetError(f'{field}: BIP39 checksum failed — recheck this block '
                             f'({len(words)} words)') from None
        raise SheetError(f'{field}: {message}') from None


def _parse_blob(mnemonic: str, field: str) -> dict:
    """Decode one encrypted block into the fields of its AES-GCM container."""
    decoded = _decode_words(mnemonic, field)
    try:
        blob = _strip_mnemonic_padding(decoded)
        salt_len = blob[0]
        salt = blob[1:1 + salt_len]
        offset = 1 + salt_len
        iterations = int.from_bytes(blob[offset:offset + 4], 'little')
        offset += 4
        header = blob[:offset]                   # additional authenticated data
        iv = blob[offset:offset + IV_LEN]
        offset += IV_LEN
        body = blob[offset:]
    except SheetError:
        raise
    except (IndexError, ValueError) as exc:
        raise SheetError(f'{field}: not a valid v3 encrypted block ({exc})') from None
    if len(iv) < IV_LEN or len(body) < TAG_LEN:
        raise SheetError(f'{field}: block too short (truncated during transcription?)')
    if not (0 < iterations <= _MAX_ITERATIONS):
        raise SheetError(f'{field}: implausible PBKDF2 iteration count ({iterations}) '
                         f'— this block looks corrupted')
    return {
        'salt': salt,
        'iterations': iterations,
        'iv': iv,
        'ciphertext': body[:-TAG_LEN],
        'tag': body[-TAG_LEN:],
        'aad': header,
    }


def _derive_key(secret, salt: bytes, iterations: int) -> bytes:
    return pbkdf2(secret, salt, iterations, KEY_SIZE, 'sha512')


def _decrypt_block(blob: dict, secret) -> 'bytes | None':
    key = _derive_key(secret, blob['salt'], blob['iterations'])
    return gcm_decrypt(key, blob['iv'], blob['ciphertext'], blob['tag'], blob['aad'])


class Sheet:
    """A parsed v3 recovery sheet, ready to be unlocked with a password."""

    def __init__(self, encrypted_primary_seed: str, password_encrypted_secret: str,
                 backup_seed: str, blocktrail_xpub: str, key_index: int = 0):
        self.blocktrail_xpub = blocktrail_xpub.strip()
        try:
            self.key_index = int(key_index)
        except (TypeError, ValueError):
            raise SheetError(f'key_index must be an integer, got {key_index!r}') from None
        # Validate every field up front so `decode` is honest and `recover`
        # fails fast with a clear message instead of crashing after the crypto.
        try:
            HDNode.from_xpub(self.blocktrail_xpub)
        except ValueError as exc:
            raise SheetError('blocktrail_xpub is not a valid mainnet xpub — recheck the '
                             f'page-2 QR (KeyIndex 0, Path M/0\'): {exc}') from None
        self.backup_entropy = _decode_words(backup_seed, 'backup_seed')
        self._password_blob = _parse_blob(password_encrypted_secret, 'password_encrypted_secret')
        self._primary_blob = _parse_blob(encrypted_primary_seed, 'encrypted_primary_seed')

    @classmethod
    def from_dict(cls, data: dict) -> 'Sheet':
        fmt = data.get('format', 'blocktrail_v3')
        if fmt != 'blocktrail_v3':
            raise SheetError(f'unsupported sheet format: {fmt!r}')
        required = ('encrypted_primary_seed', 'password_encrypted_secret',
                    'backup_seed', 'blocktrail_xpub')
        missing = [k for k in required if not data.get(k)]
        if missing:
            raise SheetError(f'sheet is missing fields: {", ".join(missing)}')
        return cls(
            encrypted_primary_seed=data['encrypted_primary_seed'],
            password_encrypted_secret=data['password_encrypted_secret'],
            backup_seed=data['backup_seed'],
            blocktrail_xpub=data['blocktrail_xpub'],
            key_index=data.get('key_index', 0),
        )

    def try_password(self, password: str) -> 'bytes | None':
        """Return the decrypted secret if *password* is correct, else ``None``.

        Cheap: one PBKDF2 + one GCM check. This is the primitive a password
        search calls.
        """
        return _decrypt_block(self._password_blob, password.encode('utf-8'))

    def unlock(self, password: str) -> 'RecoveredWallet':
        """Full unlock: password -> secret -> primary seed -> wallet."""
        secret = self.try_password(password)
        if secret is None:
            raise SheetError('wrong password (GCM tag did not authenticate)')
        primary_seed = _decrypt_block(self._primary_blob, secret)
        if primary_seed is None:
            raise SheetError('secret recovered but primary seed failed to decrypt')
        return RecoveredWallet(primary_seed, self.backup_entropy,
                               self.blocktrail_xpub, self.key_index)


class BlocktrailWallet:
    """Derives 2-of-3 multisig addresses from the three account keys.

    Reproduces ``WalletSweeper.createAddress``: the primary key index is
    hardened, the backup key index is *not* (it is a public key), and the
    Blocktrail xpub already sits at the account level ``M/keyIndex'``.
    """

    def __init__(self, primary_node: HDNode, backup_public: HDNode,
                 blocktrail_account: HDNode, key_index: int = 0):
        self.primary = primary_node
        self.backup_public = backup_public
        self.blocktrail_account = blocktrail_account
        self.key_index = key_index

    def redeem_script(self, chain: int, index: int) -> bytes:
        ki = self.key_index
        path = f"M/{ki}'/{chain}/{index}"
        primary = derive_by_path(self.primary, path, 'm').public_key()
        backup = derive_by_path(self.backup_public, path.replace("'", ''), 'M').public_key()
        blocktrail = derive_by_path(self.blocktrail_account, path, f"M/{ki}'").public_key()
        return multisig_redeem_script(2, sort_pubkeys([primary, backup, blocktrail]))

    def address(self, chain: int, index: int) -> str:
        """Legacy P2SH address (BTC mainnet / BCH legacy encoding)."""
        return p2sh_address(self.redeem_script(chain, index))


class RecoveredWallet(BlocktrailWallet):
    """A :class:`BlocktrailWallet` plus the recovered master private key."""

    def __init__(self, primary_seed: bytes, backup_entropy: bytes,
                 blocktrail_xpub: str, key_index: int = 0):
        self.primary_seed = primary_seed
        primary_node = HDNode.from_seed(primary_seed)
        super().__init__(
            primary_node=primary_node,
            backup_public=HDNode.from_seed(backup_entropy).neutered(),
            blocktrail_account=HDNode.from_xpub(blocktrail_xpub),
            key_index=key_index,
        )

    def master_xprv(self) -> str:
        return self.primary.to_xprv()

    def addresses(self, chain: int, count: int, start: int = 0):
        return [(f"M/{self.key_index}'/{chain}/{i}", self.address(chain, i))
                for i in range(start, start + count)]
