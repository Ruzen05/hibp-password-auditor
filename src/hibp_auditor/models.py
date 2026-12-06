"""Typed domain models for password strength, HIBP breach checks, and combined audits."""

from __future__ import annotations

from pydantic import BaseModel, Field


class CrackTimeEstimates(BaseModel):
    """Human-readable crack-time estimates across standard attacker threat models."""

    online_throttled: str = Field(description="Rate-limited online guessing (100 attempts/hour).")
    offline_slow_bcrypt: str = Field(
        description="Offline GPU cluster against slow KDF such as bcrypt (10,000 guesses/sec)."
    )
    offline_fast_gpu: str = Field(
        description="Offline multi-GPU cracking against fast unsalted hashes (10B guesses/sec)."
    )
    online_throttled_seconds: float = Field(ge=0.0)
    offline_slow_bcrypt_seconds: float = Field(ge=0.0)
    offline_fast_gpu_seconds: float = Field(ge=0.0)


class StrengthReport(BaseModel):
    """Detailed local password strength, entropy, pattern, and remediation analysis."""

    length: int = Field(ge=0)
    charset_size: int = Field(ge=0)
    pool_entropy_bits: float = Field(ge=0.0)
    shannon_entropy_bits: float = Field(ge=0.0)
    effective_entropy_bits: float = Field(ge=0.0)
    score: int = Field(ge=0, le=4)
    label: str
    character_classes: dict[str, bool]
    patterns_detected: list[str] = Field(default_factory=list)
    crack_times: CrackTimeEstimates
    suggestions: list[str] = Field(default_factory=list)


class BreachReport(BaseModel):
    """Result of a k-Anonymity HaveIBeenPwned Pwned Passwords range lookup.

    Strictly omits raw passwords and full SHA-1 digests.
    """

    pwned: bool
    count: int = Field(ge=0)
    sha1_prefix: str = Field(min_length=5, max_length=5)
    padded: bool


class AuditResult(BaseModel):
    """Combined local strength analysis and optional HIBP k-Anonymity breach check."""

    strength: StrengthReport
    breach: BreachReport | None = None
    hibp_checked: bool = False
    hibp_error: str | None = None
    overall_verdict: str
