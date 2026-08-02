# coldsheet

**Offline recovery for legacy crypto-wallet backup sheets.**

`coldsheet` reconstructs a wallet from a **BTC.com / Blocktrail "Wallet Recovery
Data Sheet" (version 3)** — the PDF with an *Encrypted Primary Seed*, a *Backup
Seed*, a *Password Encrypted Secret* and a QR-coded xpub. It decrypts the sheet
with your password, prints the master `xprv` and the wallet's addresses, and can
optionally check their balances.

BTC.com's consumer wallet and Blocktrail shut down years ago. The official
recovery tool is an old, dependency-heavy Node bundle, and the hosted recovery
page can no longer be trusted with a sheet that contains a plaintext seed.
`coldsheet` is a small, auditable, **pure-Python, zero-dependency** re-implementation
you can run on an offline machine.

> It is verified byte-for-byte against the original `blocktrail-sdk-nodejs`
> (decryption) and `bitcoinjs-lib` 3.3.2 (address derivation) — see
> [Validation](#validation).

---

## Safety first

- **Recover only your own wallet.** This is a recovery tool, not an attack tool.
- **Run it offline.** Your sheet contains a plaintext backup seed. Ideally copy
  the code to an air-gapped machine, recover there, and move funds with a wallet
  you trust. The only command that uses the network is `recover --balance`, and
  it sends **only public addresses** — never a key, seed or password.
- **The master `xprv` is a live private key.** Anyone who sees it can spend your
  coins. `recover` hides it unless you pass `--show-xprv`.
- No telemetry, no analytics, no phone-home. Read the code — it is short.

## Requirements

Python 3.8+. Nothing else. (The BIP39 wordlist ships with the package.)

## Install

```bash
git clone https://github.com/<you>/coldsheet
cd coldsheet
pip install -e .          # optional; or just run `python -m coldsheet ...`
```

## Transcribe your sheet

Create a small JSON file from your printed sheet (see
[`examples/example_sheet.json`](examples/example_sheet.json), a fully synthetic
demo wallet):

```json
{
  "format": "blocktrail_v3",
  "encrypted_primary_seed":    "word word word ...  (~60 words)",
  "backup_seed":               "word word ...        (24 words)",
  "password_encrypted_secret": "word word word ...  (~60 words)",
  "blocktrail_xpub":           "xpub...  (decode the page-2 QR: KeyIndex 0, Path M/0')",
  "key_index": 0
}
```

Field mapping from the PDF:

| Sheet label                 | JSON field                    |
| --------------------------- | ----------------------------- |
| Encrypted Primary Seed      | `encrypted_primary_seed`      |
| Backup Seed                 | `backup_seed`                 |
| Password Encrypted Secret   | `password_encrypted_secret`   |
| QR on page 2 (KeyIndex/Path)| `blocktrail_xpub`             |

The *Encrypted Recovery Secret* block is **not** used: it was decryptable only
with a key Blocktrail held, so it is unusable now. Recovery goes through your
password.

## Use

```bash
# 1. Sanity-check the sheet parses (no password needed)
python -m coldsheet decode --sheet sheet.json

# 2. Unlock with your password -> addresses (+ master key with --show-xprv)
python -m coldsheet recover --sheet sheet.json --password 'your-password'
python -m coldsheet recover --sheet sheet.json --password 'your-password' --show-xprv
python -m coldsheet recover --sheet sheet.json --password 'your-password' --balance

# 3. Forgot the password? Search from your own likely words (offline, all cores)
python -m coldsheet crack --sheet sheet.json --base 'name,dog,city,2017'
python -m coldsheet crack --sheet sheet.json --words mywords.txt --max-depth 2
```

`crack` expands your base words into the usual variations (capitalisation, year
and symbol suffixes, leetspeak, two-word combinations). Use `--raw` to test a
wordlist verbatim.

Try it on the bundled demo (password `Coldsheet2017!`):

```bash
python -m coldsheet recover --sheet examples/example_sheet.json --password 'Coldsheet2017!'
python -m coldsheet crack   --sheet examples/example_sheet.json --base 'coldsheet' --max-depth 1
```

## How it works

A v3 block is `AES-256-GCM`; its key is `PBKDF2-HMAC-SHA512` of the
password/secret over a per-block salt and iteration count stored little-endian in
the block header (which is also fed to GCM as additional authenticated data).
The words are BIP39 over non-standard lengths, left-padded with `0x81`.

```
secret       = decrypt(password_encrypted_secret, your_password)   # 35000 iterations
primary_seed = decrypt(encrypted_primary_seed,    secret)          # 1 iteration
master       = BIP32(primary_seed)                                 # HMAC-SHA512("Bitcoin seed", ...)
```

Addresses are 2-of-3 P2SH multisig over the primary, backup and Blocktrail
public keys (primary key index hardened, backup index not, Blocktrail xpub at the
account level `M/keyIndex'`), sorted lexicographically. BTC uses chain 0, Bitcoin
Cash chain 1.

Modules: `crypto` (AES/GCM/PBKDF2/BIP39), `bip32` (secp256k1/BIP32/Base58),
`formats/blocktrail_v3` (sheet parsing + recovery + addresses), `passwords`
(mangling + parallel search), `balances` (optional explorer lookups).

## Validation

`tests/vectors/synthetic_v3.json` is a **synthetic** wallet generated with the
original `blocktrail-sdk-nodejs` and `bitcoinjs-lib` 3.3.2. The tests assert that
coldsheet reproduces the reference `xprv` and addresses exactly, and that the
crypto primitives match the FIPS-197 (AES), NIST (GCM) and BIP39 test vectors.

```bash
python tests/test_crypto.py
python tests/test_blocktrail_v3.py
# or: pytest
```

## Roadmap

The `formats/` layer is pluggable — other paper-backup formats (e.g. other
hardware-wallet sheets) can be added without touching the crypto or BIP32 code.

## Disclaimer

Provided as-is, with no warranty. Double-check recovered addresses against your
own records before relying on them, and treat every seed and private key as
radioactive. See [`LICENSE`](LICENSE).

## License

MIT.
