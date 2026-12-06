"""Local password strength, entropy, pattern detection, and crack-time estimation."""

from __future__ import annotations

import math
import re
from collections import Counter

from hibp_auditor.models import CrackTimeEstimates, StrengthReport

_SCORE_LABELS = {
    0: "Very Weak",
    1: "Weak",
    2: "Fair",
    3: "Strong",
    4: "Very Strong",
}

# Threat-model guess rates (guesses per second)
_ONLINE_THROTTLED_GPS = 100.0 / 3600.0  # 100 attempts/hour
_OFFLINE_SLOW_BCRYPT_GPS = 10_000.0  # 10k H/s (bcrypt GPU cluster)
_OFFLINE_FAST_GPU_GPS = 10_000_000_000.0  # 10B H/s (fast unsalted hash GPU rig)

_KEYBOARD_ROWS = (
    "1234567890-=",
    "!@#$%^&*()_+",
    "qwertyuiop[]\\",
    "asdfghjkl;'",
    "zxcvbnm,./",
    "1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik,9ol.0p;/",
    "qazwsxedcrfvtgbyhnujmikolp",
    "7894561230",
    "741852963",
)

_LEET_MAP = str.maketrans(
    {
        "0": "o",
        "1": "i",
        "!": "i",
        "|": "l",
        "3": "e",
        "4": "a",
        "@": "a",
        "5": "s",
        "$": "s",
        "7": "t",
        "+": "t",
        "8": "b",
        "9": "g",
    }
)

_COMMON_WORDS = frozenset(
    {
        "123456",
        "12345678",
        "123456789",
        "1234567890",
        "admin",
        "administrator",
        "access",
        "alpine",
        "andrew",
        "angel",
        "anthony",
        "apple",
        "ashley",
        "autumn",
        "banana",
        "baseball",
        "basketball",
        "batman",
        "buster",
        "butterfly",
        "change",
        "changeme",
        "charlie",
        "cheese",
        "chocolate",
        "cisco",
        "coffee",
        "computer",
        "cookie",
        "daniel",
        "database",
        "default",
        "dragon",
        "enable",
        "enterprise",
        "family",
        "flower",
        "football",
        "freedom",
        "ginger",
        "google",
        "guest",
        "hello",
        "hockey",
        "hunter",
        "iloveyou",
        "internet",
        "jennifer",
        "jessica",
        "jordan",
        "joshua",
        "killer",
        "letmein",
        "login",
        "master",
        "matrix",
        "matthew",
        "michael",
        "monkey",
        "mustang",
        "nothing",
        "oracle",
        "orange",
        "pass",
        "password",
        "passw0rd",
        "pepper",
        "pokemon",
        "princess",
        "purple",
        "qwerty",
        "qwertyuiop",
        "ranger",
        "robert",
        "root",
        "secret",
        "security",
        "shadow",
        "soccer",
        "spring",
        "starwars",
        "summer",
        "sunshine",
        "superman",
        "system",
        "test",
        "testing",
        "thomas",
        "trustno",
        "trustno1",
        "user",
        "welcome",
        "whatever",
        "william",
        "winter",
        "yellow",
    }
)

_REPEATED_CHAR_RE = re.compile(r"(.)\1{2,}")
_REPEATED_BLOCK_RE = re.compile(r"(.{2,})\1+")
_YEAR_RE = re.compile(r"(?:19\d{2}|20[0-3]\d)")
_DATE_RE = re.compile(r"(?:\b\d{1,2}[-/.]\d{1,2}[-/.]\d{2,4}\b|\b\d{4}[-/.]\d{1,2}[-/.]\d{1,2}\b)")
_PASSPHRASE_SPLIT_RE = re.compile(r"[-_.\s]+")


def _format_duration(seconds: float) -> str:
    if seconds <= 0:
        return "Instant"
    if seconds < 1.0:
        return "< 1 second"
    if seconds < 60:
        count = round(seconds)
        return f"{count} second{'s' if count != 1 else ''}"
    minutes = seconds / 60.0
    if minutes < 60:
        count = round(minutes)
        return f"{count} minute{'s' if count != 1 else ''}"
    hours = minutes / 60.0
    if hours < 24:
        count = round(hours)
        return f"{count} hour{'s' if count != 1 else ''}"
    days = hours / 24.0
    if days < 30:
        count = round(days)
        return f"{count} day{'s' if count != 1 else ''}"
    months = days / 30.4375
    if months < 12:
        count = round(months)
        return f"{count} month{'s' if count != 1 else ''}"
    years = days / 365.25
    if years < 1_000:
        count = round(years)
        return f"{count} year{'s' if count != 1 else ''}"
    if years < 1_000_000:
        return f"{years / 1_000:.1f} thousand years"
    if years < 1_000_000_000:
        return f"{years / 1_000_000:.1f} million years"
    if years < 1_000_000_000_000:
        return f"{years / 1_000_000_000:.1f} billion years"
    return "Centuries+ (> 1 trillion years)"


def _has_keyboard_walk(password: str, min_len: int = 4) -> bool:
    lower = password.lower()
    if len(lower) < min_len:
        return False
    for row in _KEYBOARD_ROWS:
        candidates = (row, row[::-1])
        for seq in candidates:
            for idx in range(len(seq) - min_len + 1):
                chunk = seq[idx : idx + min_len]
                if chunk in lower or chunk in password:
                    return True
    return False


def _has_sequential_run(password: str, min_len: int = 4) -> bool:
    if len(password) < min_len:
        return False
    lower = password.lower()
    run_asc = 1
    run_desc = 1
    for idx in range(1, len(lower)):
        prev_ord = ord(lower[idx - 1])
        curr_ord = ord(lower[idx])
        is_alnum_pair = lower[idx - 1].isalnum() and lower[idx].isalnum()
        if is_alnum_pair and curr_ord - prev_ord == 1:
            run_asc += 1
        else:
            run_asc = 1
        if is_alnum_pair and prev_ord - curr_ord == 1:
            run_desc += 1
        else:
            run_desc = 1
        if run_asc >= min_len or run_desc >= min_len:
            return True
    return False


def _is_multi_word_passphrase(password: str) -> bool:
    parts = [part for part in _PASSPHRASE_SPLIT_RE.split(password.strip()) if len(part) >= 3]
    return len(parts) >= 4 and len({part.lower() for part in parts}) >= 3


def _detect_dictionary_match(password: str) -> tuple[bool, bool]:
    """Return `(exact_or_affixed_match, substring_match)` against common leaked words."""
    if len(password) < 4 or _is_multi_word_passphrase(password):
        return False, False

    lower = password.lower()
    leet_norm = lower.translate(_LEET_MAP)
    stripped_lower = re.sub(r"^[^a-z]+|[^a-z0-9]+$", "", lower)
    stripped_alpha = re.sub(r"^[^a-z]+|[^a-z]+$", "", leet_norm)

    if lower in _COMMON_WORDS or leet_norm in _COMMON_WORDS:
        return True, False
    if stripped_lower in _COMMON_WORDS or stripped_alpha in _COMMON_WORDS:
        return True, False

    # Check if a common word makes up at least half the password
    for word in _COMMON_WORDS:
        if len(word) >= 5 and (word in lower or word in leet_norm):
            if len(word) >= len(password) * 0.5:
                return True, False
            return False, True

    return False, False


def _estimate_crack_times(effective_entropy_bits: float) -> CrackTimeEstimates:
    if effective_entropy_bits <= 0.0:
        return CrackTimeEstimates(
            online_throttled="Instant",
            offline_slow_bcrypt="Instant",
            offline_fast_gpu="Instant",
            online_throttled_seconds=0.0,
            offline_slow_bcrypt_seconds=0.0,
            offline_fast_gpu_seconds=0.0,
        )

    # Expected average guesses is half the keyspace: 2^(H - 1)
    exponent = max(0.0, effective_entropy_bits - 1.0)
    # Clamp exponent to avoid float overflow while preserving multi-trillion-year scale
    clamped_exponent = min(exponent, 200.0)
    avg_guesses = math.pow(2.0, clamped_exponent)

    online_sec = avg_guesses / _ONLINE_THROTTLED_GPS
    bcrypt_sec = avg_guesses / _OFFLINE_SLOW_BCRYPT_GPS
    fast_gpu_sec = avg_guesses / _OFFLINE_FAST_GPU_GPS

    return CrackTimeEstimates(
        online_throttled=_format_duration(online_sec),
        offline_slow_bcrypt=_format_duration(bcrypt_sec),
        offline_fast_gpu=_format_duration(fast_gpu_sec),
        online_throttled_seconds=round(online_sec, 4),
        offline_slow_bcrypt_seconds=round(bcrypt_sec, 4),
        offline_fast_gpu_seconds=round(fast_gpu_sec, 4),
    )


def _score_from_entropy(effective_entropy_bits: float) -> int:
    if effective_entropy_bits < 28.0:
        return 0
    if effective_entropy_bits < 45.0:
        return 1
    if effective_entropy_bits < 60.0:
        return 2
    if effective_entropy_bits < 80.0:
        return 3
    return 4


def analyze_password(password: str) -> StrengthReport:
    """Analyze password entropy, character diversity, patterns, crack times, and fixes."""
    length = len(password)
    has_lower = any(c.islower() for c in password)
    has_upper = any(c.isupper() for c in password)
    has_digits = any("0" <= c <= "9" for c in password)
    has_symbols = any(not c.isalnum() and not c.isspace() for c in password)
    has_spaces = any(c.isspace() for c in password)
    has_unicode = any(ord(c) > 127 for c in password)

    character_classes = {
        "lowercase": has_lower,
        "uppercase": has_upper,
        "digits": has_digits,
        "symbols": has_symbols,
        "spaces": has_spaces,
    }

    charset_size = (
        (26 if has_lower else 0)
        + (26 if has_upper else 0)
        + (10 if has_digits else 0)
        + (32 if has_symbols else 0)
        + (1 if has_spaces else 0)
        + (64 if has_unicode else 0)
    )

    if length == 0 or charset_size == 0:
        return StrengthReport(
            length=length,
            charset_size=charset_size,
            pool_entropy_bits=0.0,
            shannon_entropy_bits=0.0,
            effective_entropy_bits=0.0,
            score=0,
            label=_SCORE_LABELS[0],
            character_classes=character_classes,
            patterns_detected=["Empty password"],
            crack_times=_estimate_crack_times(0.0),
            suggestions=["Provide a password of at least 14 characters or a 5-word passphrase."],
        )

    pool_entropy = length * math.log2(charset_size) if charset_size > 1 else 0.0
    counts = Counter(password)
    shannon_per_char = -sum((cnt / length) * math.log2(cnt / length) for cnt in counts.values())
    shannon_entropy = shannon_per_char * length

    if length == 1:
        diversity_factor = 0.0
    else:
        max_sample_entropy = math.log2(length)
        diversity_factor = min(1.0, shannon_per_char / max_sample_entropy)

    effective_entropy = pool_entropy * (0.25 + 0.75 * diversity_factor)

    patterns: list[str] = []
    suggestions: list[str] = []
    penalty = 0.0

    is_passphrase = _is_multi_word_passphrase(password)

    if length < 8:
        patterns.append("Very short length (< 8 characters)")
        penalty += 18.0
        suggestions.append("Increase length to at least 14-16 characters (or 5+ Diceware words).")
    elif length < 12:
        patterns.append("Short length (< 12 characters)")
        penalty += 8.0
        suggestions.append("Use at least 12-16 characters to resist offline GPU cracking.")

    if _REPEATED_CHAR_RE.search(password) or _REPEATED_BLOCK_RE.search(password):
        patterns.append("Repeated characters or repeating pattern")
        penalty += 18.0
        suggestions.append(
            "Avoid repeating characters or recurring blocks (e.g., 'aaa', 'abcabc')."
        )

    if _has_keyboard_walk(password):
        patterns.append("Keyboard walk pattern (e.g., qwerty, 1qaz)")
        penalty += 22.0
        suggestions.append("Eliminate predictable keyboard walks and adjacent key sequences.")

    if _has_sequential_run(password):
        patterns.append("Sequential alphanumeric run (e.g., 1234, abcd)")
        penalty += 16.0
        suggestions.append("Avoid ascending or descending sequences like '1234' or 'abcd'.")

    exact_dict, partial_dict = _detect_dictionary_match(password)
    if exact_dict:
        patterns.append("Common dictionary or leaked word (including leetspeak/affixes)")
        penalty += 30.0
        suggestions.append(
            "Do not rely on single common words or simple leetspeak "
            "substitutions (e.g., '@' for 'a')."
        )
    elif partial_dict:
        patterns.append("Contains common dictionary word substring")
        penalty += 14.0
        suggestions.append("Replace predictable dictionary words with random words or characters.")

    if _DATE_RE.search(password) or _YEAR_RE.search(password):
        patterns.append("Contains year or calendar date pattern")
        penalty += 10.0
        suggestions.append("Avoid years, birthdays, or calendar dates.")

    if length >= 6 and len(counts) <= 2:
        patterns.append("Extremely low character variety")
        penalty += 20.0
        suggestions.append("Mix many distinct characters rather than reusing the same few symbols.")

    if not is_passphrase:
        enabled_classes = sum((has_lower, has_upper, has_digits, has_symbols))
        if enabled_classes <= 2 and length < 16:
            suggestions.append(
                "Mix uppercase, lowercase, digits, and symbols (or switch to a 5+ word passphrase)."
            )
        elif not has_symbols and length < 14:
            suggestions.append("Add special symbols or increase total length beyond 14 characters.")

    effective_entropy = max(0.0, effective_entropy - penalty)

    # Cap score if catastrophic single-dictionary or trivial repetition pattern was matched
    if exact_dict and length < 16:
        effective_entropy = min(effective_entropy, 32.0)
    if length < 8:
        effective_entropy = min(effective_entropy, 27.5)

    score = _score_from_entropy(effective_entropy)
    if not suggestions and score < 4:
        suggestions.append(
            "Add 2-4 more random characters or an extra passphrase word for maximum margin."
        )

    return StrengthReport(
        length=length,
        charset_size=charset_size,
        pool_entropy_bits=round(pool_entropy, 2),
        shannon_entropy_bits=round(shannon_entropy, 2),
        effective_entropy_bits=round(effective_entropy, 2),
        score=score,
        label=_SCORE_LABELS[score],
        character_classes=character_classes,
        patterns_detected=patterns,
        crack_times=_estimate_crack_times(effective_entropy),
        suggestions=suggestions,
    )
