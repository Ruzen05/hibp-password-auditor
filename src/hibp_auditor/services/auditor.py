"""Combined strength + HIBP k-Anonymity auditing orchestration."""

from __future__ import annotations

import httpx

from hibp_auditor.config import AppConfig
from hibp_auditor.models import AuditResult, BreachReport, StrengthReport
from hibp_auditor.services.hibp import HIBPClient, HIBPError, SyncHIBPClient
from hibp_auditor.services.strength import analyze_password


def _build_verdict(
    strength: StrengthReport,
    breach: BreachReport | None,
    hibp_checked: bool,
    hibp_error: str | None,
) -> str:
    if breach is not None and breach.pwned:
        return (
            f"COMPROMISED — Seen {breach.count:,} time{'s' if breach.count != 1 else ''} "
            "in known data breaches. Do not use."
        )
    if hibp_checked and breach is not None and not breach.pwned:
        if strength.score >= 3:
            return f"{strength.label} — Not found in known HIBP breaches."
        return f"{strength.label} — Not found in HIBP breaches, but local strength can be improved."
    if hibp_error:
        return f"{strength.label} (Local only — HIBP check unavailable: {hibp_error})"
    return f"{strength.label} (Local strength check only)"


async def audit_password(
    password: str,
    *,
    check_hibp: bool = True,
    config: AppConfig | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> AuditResult:
    """Run local strength analysis and optional async HIBP k-Anonymity check."""
    strength = analyze_password(password)
    if not check_hibp or not password:
        return AuditResult(
            strength=strength,
            breach=None,
            hibp_checked=False,
            hibp_error=None,
            overall_verdict=_build_verdict(strength, None, False, None),
        )

    try:
        async with HIBPClient(config=config, transport=transport) as client:
            breach = await client.check_password(password)
        return AuditResult(
            strength=strength,
            breach=breach,
            hibp_checked=True,
            hibp_error=None,
            overall_verdict=_build_verdict(strength, breach, True, None),
        )
    except HIBPError as exc:
        err = str(exc)
        return AuditResult(
            strength=strength,
            breach=None,
            hibp_checked=False,
            hibp_error=err,
            overall_verdict=_build_verdict(strength, None, False, err),
        )


def audit_password_sync(
    password: str,
    *,
    check_hibp: bool = True,
    config: AppConfig | None = None,
    transport: httpx.BaseTransport | None = None,
) -> AuditResult:
    """Run local strength analysis and optional sync HIBP k-Anonymity check."""
    strength = analyze_password(password)
    if not check_hibp or not password:
        return AuditResult(
            strength=strength,
            breach=None,
            hibp_checked=False,
            hibp_error=None,
            overall_verdict=_build_verdict(strength, None, False, None),
        )

    try:
        with SyncHIBPClient(config=config, transport=transport) as client:
            breach = client.check_password(password)
        return AuditResult(
            strength=strength,
            breach=breach,
            hibp_checked=True,
            hibp_error=None,
            overall_verdict=_build_verdict(strength, breach, True, None),
        )
    except HIBPError as exc:
        err = str(exc)
        return AuditResult(
            strength=strength,
            breach=None,
            hibp_checked=False,
            hibp_error=err,
            overall_verdict=_build_verdict(strength, None, False, err),
        )
