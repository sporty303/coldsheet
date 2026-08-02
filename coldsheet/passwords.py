"""Password recovery for a sheet whose owner has forgotten their password.

Only meaningful for **your own** wallet: it tries candidate passwords against
the sheet you supply, entirely offline. The work is CPU-bound PBKDF2, so
:func:`search` fans out across cores.

Two ways to produce candidates:

* :func:`mangle` — from a handful of personal base words (names, dates, a
  password you reuse), generate the usual variations: capitalisation, year and
  symbol suffixes, leetspeak, and two-word combinations.
* any iterable of strings you build yourself (e.g. lines of a wordlist).
"""

import itertools
from multiprocessing import Pool, cpu_count

# --------------------------------------------------------------------------
# Candidate generation
# --------------------------------------------------------------------------

_DEFAULT_YEARS = [str(y) for y in range(2009, 2022)] + \
                 ['09', '10', '11', '12', '13', '14', '15', '16', '17', '18', '19']
_DEFAULT_NUMBERS = ['', '1', '2', '12', '123', '1234', '12345', '123456',
                    '01', '007', '69', '666', '111', '000']
_DEFAULT_SYMBOLS = ['', '!', '?', '.', '*', '#', '$', '@', '_', '-',
                    '!!', '..', '!!!', '123!']
_DEFAULT_SEPARATORS = ['', '.', '_', '-', ' ']

_LEET_LIGHT = str.maketrans({'a': '@', 'e': '3', 'o': '0', 'i': '1', 's': '$'})
_LEET_HEAVY = str.maketrans({'a': '4', 'e': '3', 'o': '0', 'i': '1',
                             's': '5', 't': '7', 'g': '9', 'l': '1'})


def _case_variants(word):
    out = {word, word.lower(), word.upper(), word.capitalize()}
    if len(word) > 1:
        out.add(word[0].lower() + word[1:].upper())
        out.add(word.swapcase())
    return out


def _leet_variants(word):
    return {word, word.translate(_LEET_LIGHT), word.translate(_LEET_HEAVY)}


def mangle(base_words, max_depth=2, years=None, numbers=None, symbols=None,
           separators=None, max_len=64):
    """Yield unique candidate passwords derived from *base_words*.

    ``max_depth`` 1 = single words with affixes; 2 = also two-word/number
    combinations (the useful default); 3 = also word+word pairs of mangled
    forms. Digit-only base words are treated as numbers, not mangled.
    """
    years = years or _DEFAULT_YEARS
    numbers = numbers or _DEFAULT_NUMBERS
    symbols = symbols or _DEFAULT_SYMBOLS
    separators = separators or _DEFAULT_SEPARATORS

    base_words = list(dict.fromkeys(w for w in base_words if w))
    user_numbers = [w for w in base_words if w.isdigit()]
    words = [w for w in base_words if not w.isdigit()]
    all_numbers = list(dict.fromkeys(numbers + user_numbers))

    seen = set()

    def emit(value):
        if value and 1 <= len(value) <= max_len and value not in seen:
            seen.add(value)
            return True
        return False

    word_forms = set()
    for w in words:
        for cased in _case_variants(w):
            word_forms |= _leet_variants(cased)
        word_forms.add(w[::-1])

    # depth 1: single words + affixes
    for w in word_forms:
        for suffix in set(all_numbers) | set(symbols) | set(years):
            if emit(w + suffix):
                yield w + suffix
        for prefix in set(symbols) | {'', '1', '2', '0'}:
            if emit(prefix + w):
                yield prefix + w
        for year in years:
            for sym in ('!', '?', '.', '*', '#', ''):
                cand = w + year + sym
                if emit(cand):
                    yield cand
        for num in user_numbers:
            for cand in (num + w, w + num):
                if emit(cand):
                    yield cand

    for num in user_numbers:
        for sym in symbols:
            for cand in (num + sym, sym + num):
                if emit(cand):
                    yield cand

    if max_depth >= 2:
        forms = list(dict.fromkeys([c for w in words for c in _case_variants(w)] + user_numbers))
        for a, b in itertools.permutations(forms, 2):
            for sep in separators:
                base = a + sep + b
                if emit(base):
                    yield base
                for suffix in ['', '!', '?', '.', '#', '1', '123'] + years[:6] + user_numbers[:3]:
                    cand = base + suffix
                    if emit(cand):
                        yield cand

    if max_depth >= 3:
        singles = list(word_forms)
        for a, b in itertools.permutations(singles, 2):
            for suffix in ('', '!', '123'):
                cand = a + b + suffix
                if emit(cand):
                    yield cand


# --------------------------------------------------------------------------
# Parallel search
# --------------------------------------------------------------------------

_SHEET = None


def _init_worker(sheet):
    global _SHEET
    _SHEET = sheet


def _check(password):
    # A single malformed candidate must never abort the whole search and hide a
    # correct password further down the list.
    try:
        return password if _SHEET.try_password(password) is not None else None
    except Exception:
        return None


def search(sheet, candidates, workers=None, progress=None, chunksize=32):
    """Try every candidate against *sheet*; return the first match or ``None``.

    ``sheet`` must expose ``try_password`` (a :class:`coldsheet.formats.
    blocktrail_v3.Sheet`). ``candidates`` is any iterable of strings.
    ``progress`` is an optional callback ``progress(tested, found_or_None)``.
    """
    candidates = list(candidates)
    workers = max(1, workers or (cpu_count() - 1))
    if workers == 1:
        for i, cand in enumerate(candidates, 1):
            try:
                match = sheet.try_password(cand) is not None
            except Exception:
                match = False
            if match:
                if progress:
                    progress(i, cand)
                return cand
            if progress and i % 2000 == 0:
                progress(i, None)
        return None

    with Pool(workers, initializer=_init_worker, initargs=(sheet,)) as pool:
        try:
            for i, result in enumerate(pool.imap_unordered(_check, candidates, chunksize), 1):
                if result is not None:
                    pool.terminate()
                    if progress:
                        progress(i, result)
                    return result
                if progress and i % 2000 == 0:
                    progress(i, None)
        finally:
            pool.close()
    return None
