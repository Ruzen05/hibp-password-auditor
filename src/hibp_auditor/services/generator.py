"""Cryptographically secure password and Diceware-style passphrase generator."""

from __future__ import annotations

import secrets
import string

from hibp_auditor.services.wordlist import WORDLIST

_AMBIGUOUS_CHARS = frozenset("Il1O0|`'\"")
_SYMBOLS = "!@#$%^&*()-_=+[]{}:;,.?/~"

# Deduplicate wordlist at import time while preserving order
_UNIQUE_WORDS: tuple[str, ...] = tuple(dict.fromkeys(WORDLIST))


def _secure_shuffle(items: list[str]) -> None:
    """In-place Fisher-Yates shuffle backed by `secrets.randbelow`."""
    for idx in range(len(items) - 1, 0, -1):
        swap_idx = secrets.randbelow(idx + 1)
        items[idx], items[swap_idx] = items[swap_idx], items[idx]


def generate_password(
    *,
    length: int = 16,
    include_upper: bool = True,
    include_lower: bool = True,
    include_digits: bool = True,
    include_symbols: bool = True,
    exclude_ambiguous: bool = False,
) -> str:
    """Generate a CSPRNG random password with guaranteed representation per enabled class."""
    if not (4 <= length <= 256):
        raise ValueError("Password length must be between 4 and 256 characters.")

    def _filter(chars: str) -> str:
        if not exclude_ambiguous:
            return chars
        return "".join(ch for ch in chars if ch not in _AMBIGUOUS_CHARS)

    pools: list[str] = []
    if include_lower:
        pools.append(_filter(string.ascii_lowercase))
    if include_upper:
        pools.append(_filter(string.ascii_uppercase))
    if include_digits:
        pools.append(_filter(string.digits))
    if include_symbols:
        pools.append(_filter(_SYMBOLS))

    pools = [pool for pool in pools if pool]
    if not pools:
        raise ValueError("At least one character class must be enabled.")
    if length < len(pools):
        raise ValueError(
            f"Password length ({length}) cannot be smaller than "
            f"enabled character classes ({len(pools)})."
        )

    chars = [secrets.choice(pool) for pool in pools]
    combined_pool = "".join(pools)
    chars.extend(secrets.choice(combined_pool) for _ in range(length - len(chars)))
    _secure_shuffle(chars)
    return "".join(chars)


def generate_passphrase(
    *,
    words: int = 5,
    separator: str = "-",
    capitalize: bool = False,
    include_number: bool = False,
) -> str:
    """Generate a CSPRNG Diceware-style memorable passphrase."""
    if not (1 <= words <= 24):
        raise ValueError("Passphrase word count must be between 1 and 24.")

    chosen = [secrets.choice(_UNIQUE_WORDS) for _ in range(words)]
    if capitalize:
        chosen = [word.capitalize() for word in chosen]

    phrase = separator.join(chosen)
    if include_number:
        suffix_num = secrets.randbelow(90) + 10  # 10..99
        phrase = f"{phrase}{separator}{suffix_num}"
    return phrase
