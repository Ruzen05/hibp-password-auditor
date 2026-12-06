"""Tests for local password strength, entropy, pattern detection, and crack times."""

from __future__ import annotations

from hibp_auditor.services.strength import analyze_password


def test_empty_password() -> None:
    report = analyze_password("")
    assert report.length == 0
    assert report.score == 0
    assert report.label == "Very Weak"
    assert report.effective_entropy_bits == 0.0
    assert report.crack_times.offline_fast_gpu == "Instant"


def test_keyboard_walk_and_sequential_penalties() -> None:
    report = analyze_password("qwerty12345")
    assert report.score <= 1
    assert any("Keyboard walk" in p for p in report.patterns_detected)
    assert any("Sequential" in p for p in report.patterns_detected)
    assert len(report.suggestions) >= 1


def test_repeated_characters_do_not_inflate_score() -> None:
    report = analyze_password("aaaaaaaaaaaa")
    assert report.length == 12
    assert report.shannon_entropy_bits == 0.0
    assert report.score == 0
    assert report.label == "Very Weak"
    assert any("Repeated" in p for p in report.patterns_detected)


def test_dictionary_leetspeak_and_year_detection() -> None:
    report = analyze_password("P@ssw0rd!2024")
    assert report.score <= 1
    assert any("dictionary" in p.lower() for p in report.patterns_detected)
    assert any("year" in p.lower() or "date" in p.lower() for p in report.patterns_detected)


def test_strong_random_password_and_passphrase() -> None:
    strong_pw = analyze_password("k9#Tm!xQ2@vL8$pZ7&wR")
    assert strong_pw.score == 4
    assert strong_pw.label == "Very Strong"
    assert strong_pw.effective_entropy_bits >= 80.0
    assert strong_pw.pool_entropy_bits > strong_pw.shannon_entropy_bits
    assert strong_pw.crack_times.offline_fast_gpu_seconds > 0
    assert "year" in strong_pw.crack_times.online_throttled.lower()

    passphrase = analyze_password("correct-horse-battery-staple-aurora")
    assert passphrase.score >= 3
    assert passphrase.label in {"Strong", "Very Strong"}
    assert passphrase.effective_entropy_bits >= 60.0
    assert not any("dictionary" in p.lower() for p in passphrase.patterns_detected)
