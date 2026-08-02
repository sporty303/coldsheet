"""Command-line interface for coldsheet.

    coldsheet decode   --sheet sheet.json
    coldsheet recover  --sheet sheet.json --password PW [--balance] [--show-xprv]
    coldsheet crack    --sheet sheet.json --words words.txt [--max-depth 2]

The sheet file is a small JSON document you transcribe from your paper backup;
see ``examples/example_sheet.json``. coldsheet runs fully offline except for
``--balance``, which sends only public addresses to block explorers.
"""

import argparse
import json
import sys
import time

from .formats.blocktrail_v3 import Sheet, SheetError, CHAIN_BTC, CHAIN_BCH
from . import passwords


def _load_sheet(path):
    with open(path, encoding='utf-8') as fh:
        data = json.load(fh)
    return Sheet.from_dict(data)


def _read_words(path):
    with open(path, encoding='utf-8') as fh:
        return [ln.strip() for ln in fh
                if ln.strip() and not ln.lstrip().startswith('#')]


def cmd_decode(args):
    sheet = _load_sheet(args.sheet)
    print('Format            : blocktrail_v3')
    print(f'Blocktrail xpub   : {sheet.blocktrail_xpub}')
    print(f'Key index         : {sheet.key_index}')
    print(f'Backup entropy    : {len(sheet.backup_entropy)} bytes (plaintext, from Backup Seed)')
    pb = sheet._password_blob
    print(f'Password block    : salt {len(pb["salt"])} B, {pb["iterations"]} PBKDF2 iterations')
    print(f'Primary-seed block: {sheet._primary_blob["iterations"]} PBKDF2 iterations')
    print('\nThe sheet parses correctly. Run `recover` with your password to unlock it.')
    return 0


def _print_wallet(wallet, args):
    print('\nPassword accepted — wallet unlocked.\n')
    if args.show_xprv:
        print('!!! PRIVATE KEY — anyone with this can spend your coins !!!')
        print(f'master xprv : {wallet.master_xprv()}\n')
    else:
        print('(re-run with --show-xprv to print the master private key)\n')

    chains = {'btc': CHAIN_BTC, 'bch': CHAIN_BCH}
    for name, chain in chains.items():
        print(f'--- {name.upper()} addresses (chain {chain}) ---')
        rows = wallet.addresses(chain=chain, count=args.count)
        for path, addr in rows:
            print(f'  {path:14} {addr}')

    if args.balance:
        from . import balances
        print('\nChecking balances (public addresses only)...')
        total = {'BTC': 0, 'BCH': 0}
        any_activity = False
        for coin, chain in (('BTC', CHAIN_BTC), ('BCH', CHAIN_BCH)):
            for path, addr in wallet.addresses(chain=chain, count=args.count):
                stats = balances.btc_stats(addr) if coin == 'BTC' else balances.bch_stats(addr)
                if 'error' in stats:
                    continue
                if stats.get('txs') or stats.get('received'):
                    any_activity = True
                    total[coin] += stats.get('balance', 0)
                    print(f'  [{coin}] {addr}  received={stats["received"]/1e8:.8f} '
                          f'balance={stats.get("balance", 0)/1e8:.8f} txs={stats["txs"]}')
                time.sleep(0.15)
        if not any_activity:
            print('  no on-chain activity found on the scanned addresses.')
        print(f'\nCurrent balance: BTC={total["BTC"]/1e8:.8f}  BCH={total["BCH"]/1e8:.8f}')
        print('(scan is shallow by default; increase --count if the wallet was heavily used)')


def cmd_recover(args):
    sheet = _load_sheet(args.sheet)
    password = args.password
    if password is not None:
        print('Warning: a password passed with --password is visible to other users '
              '(via `ps`) and saved in your shell history. Prefer --password-file or '
              'the interactive prompt.', file=sys.stderr)
    if password is None and args.password_file:
        with open(args.password_file, encoding='utf-8') as fh:
            password = fh.read().rstrip('\n')
    if password is None:
        import getpass
        try:
            password = getpass.getpass('Wallet password: ')
        except (EOFError, KeyboardInterrupt):
            print('\nNo password entered.', file=sys.stderr)
            return 1
    try:
        wallet = sheet.unlock(password)
    except SheetError as exc:
        print(f'Could not unlock: {exc}', file=sys.stderr)
        return 1
    _print_wallet(wallet, args)
    return 0


def cmd_crack(args):
    sheet = _load_sheet(args.sheet)
    if args.workers is not None and args.workers < 1:
        print('--workers must be a positive integer', file=sys.stderr)
        return 2
    if args.words:
        base = _read_words(args.words)
    elif args.base:
        base = [w.strip() for w in args.base.split(',') if w.strip()]
    else:
        print('Provide --words FILE or --base word1,word2,...', file=sys.stderr)
        return 2

    if args.raw:
        candidates = base
        print(f'Testing {len(base)} passwords verbatim...')
    else:
        candidates = list(passwords.mangle(base, max_depth=args.max_depth))
        print(f'Generated {len(candidates)} candidates from {len(base)} base words '
              f'(depth {args.max_depth}).')

    start = time.time()

    def progress(tested, found):
        if found is None:
            elapsed = time.time() - start
            rate = tested / elapsed if elapsed else 0
            print(f'  {tested} tested ({rate:.0f}/s), nothing yet', flush=True)

    found = passwords.search(sheet, candidates, workers=args.workers, progress=progress)
    if found is not None:
        print(f'\nPASSWORD FOUND: {found!r}')
        print(f'Now unlock the wallet (avoid putting the password on the command line):'
              f'\n    coldsheet recover --sheet {args.sheet}'
              f'\nand type the password when prompted.')
        return 0
    print(f'\nNo match among {len(candidates)} candidates.')
    return 1


def build_parser():
    parser = argparse.ArgumentParser(
        prog='coldsheet',
        description='Offline recovery of BTC.com / Blocktrail v3 wallet backup sheets.')
    sub = parser.add_subparsers(dest='command', required=True)

    p_decode = sub.add_parser('decode', help='parse a sheet and show its metadata (no password)')
    p_decode.add_argument('--sheet', required=True)
    p_decode.set_defaults(func=cmd_decode)

    p_recover = sub.add_parser('recover', help='unlock a sheet with a known password')
    p_recover.add_argument('--sheet', required=True)
    p_recover.add_argument('--password', help='wallet password (omit to be prompted)')
    p_recover.add_argument('--password-file', help='read the password from a file')
    p_recover.add_argument('--count', type=int, default=20, help='addresses per chain (default 20)')
    p_recover.add_argument('--balance', action='store_true', help='look up balances online')
    p_recover.add_argument('--show-xprv', action='store_true', help='print the master private key')
    p_recover.set_defaults(func=cmd_recover)

    p_crack = sub.add_parser('crack', help='search for a forgotten password (your own wallet)')
    p_crack.add_argument('--sheet', required=True)
    p_crack.add_argument('--words', help='file of base words (one per line, # comments ok)')
    p_crack.add_argument('--base', help='comma-separated base words')
    p_crack.add_argument('--max-depth', type=int, default=2, choices=(1, 2, 3),
                         help='mangling depth (default 2)')
    p_crack.add_argument('--raw', action='store_true',
                         help='test the words verbatim, without mangling')
    p_crack.add_argument('--workers', type=int, default=None, help='parallel workers')
    p_crack.set_defaults(func=cmd_crack)

    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except SheetError as exc:
        print(f'Error: {exc}', file=sys.stderr)
        return 1
    except FileNotFoundError as exc:
        print(f'Error: file not found: {exc.filename}', file=sys.stderr)
        return 1
    except json.JSONDecodeError as exc:
        print(f'Error: sheet is not valid JSON ({exc})', file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print('\nInterrupted.', file=sys.stderr)
        return 130


if __name__ == '__main__':
    sys.exit(main())
