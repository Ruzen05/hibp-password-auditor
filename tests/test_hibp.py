"""Tests for HaveIBeenPwned k-Anonymity client and privacy guarantees."""

from __future__ import annotations

import hashlib

import httpx
import pytest

from hibp_auditor.config import AppConfig
from hibp_auditor.services.hibp import (
    HIBPClient,
    HIBPError,
    SyncHIBPClient,
    hash_password_sha1,
    parse_range_response,
    split_sha1_hex,
)


def _sha1(password: str) -> str:
    return hashlib.sha1(password.encode("utf-8")).hexdigest().upper()


@pytest.mark.asyncio
async def test_hibp_k_anonymity_hit_and_privacy_contract() -> None:
    secret = "Tr0ub4dor&3!LeakTest"
    full_sha1 = _sha1(secret)
    prefix, suffix = full_sha1[:5], full_sha1[5:]
    captured_requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured_requests.append(request)
        body = (
            "00000000000000000000000000000000000:0\n"
            f"{suffix}:3861493\n"
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:2\n"
        )
        return httpx.Response(200, text=body)

    transport = httpx.MockTransport(handler)
    config = AppConfig(hibp_api_base="https://api.pwnedpasswords.com", hibp_add_padding=True)

    async with HIBPClient(config=config, transport=transport) as client:
        report = await client.check_password(secret)

    assert len(captured_requests) == 1
    req = captured_requests[0]
    assert req.method == "GET"
    assert req.url.path == f"/range/{prefix}"
    assert req.url.query == b""
    assert req.headers.get("Add-Padding") == "true"

    # Strict zero-knowledge guarantees: raw password and full SHA-1 never leave client
    raw_url = str(req.url)
    headers_blob = " ".join(f"{k}:{v}" for k, v in req.headers.items())
    body_text = req.content.decode("utf-8", errors="ignore")
    for sensitive in (secret, full_sha1, full_sha1.lower(), suffix, suffix.lower()):
        assert sensitive not in raw_url
        assert sensitive not in headers_blob
        assert sensitive not in body_text

    assert report.pwned is True
    assert report.count == 3861493
    assert report.sha1_prefix == prefix
    assert report.padded is True


@pytest.mark.asyncio
async def test_hibp_miss_and_padding_zero_count_not_treated_as_breach() -> None:
    secret = "V3ry!Un1que#Passphrase-2026-XYZ"
    full_sha1 = _sha1(secret)
    prefix, suffix = full_sha1[:5], full_sha1[5:]

    def handler(request: httpx.Request) -> httpx.Response:
        # HIBP Add-Padding injects synthetic entries with :0 counts.
        body = (
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:12\n"
            f"{suffix}:0\n"
            "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB:0\n"
        )
        return httpx.Response(200, text=body)

    transport = httpx.MockTransport(handler)
    async with HIBPClient(transport=transport) as client:
        report = await client.check_password(secret)

    assert report.pwned is False
    assert report.count == 0
    assert report.sha1_prefix == prefix
    assert report.padded is True


@pytest.mark.asyncio
async def test_hibp_check_sha1_hash_and_batch_deduplication() -> None:
    hash_a = _sha1("alpha-secret")
    # Construct a second hash sharing the exact same 5-char prefix as hash_a
    hash_b = f"{hash_a[:5]}{'1' * 35}"
    requested_paths: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requested_paths.append(request.url.path)
        return httpx.Response(200, text=f"{hash_a[5:]}:42\n")

    transport = httpx.MockTransport(handler)
    config = AppConfig(hibp_add_padding=False)

    async with HIBPClient(config=config, transport=transport) as client:
        single = await client.check_sha1_hash(hash_a.lower())
        batch = await client.check_sha1_batch([hash_a.lower(), hash_b])

    # Single + batch (deduplicated prefix) = 2 requests total
    assert len(requested_paths) == 2
    assert single.pwned is True
    assert single.count == 42
    assert single.padded is False
    assert batch[hash_a].pwned is True
    assert batch[hash_a].count == 42
    assert batch[hash_b].pwned is False
    assert batch[hash_b].count == 0


def test_sync_hibp_client_and_error_handling() -> None:
    def ok_handler(request: httpx.Request) -> httpx.Response:
        assert request.headers.get("Add-Padding") == "true"
        return httpx.Response(200, text="1E4C9B93F3F0682250B6CF8331B7EE68FD8:100\n")

    with SyncHIBPClient(transport=httpx.MockTransport(ok_handler)) as client:
        report = client.check_password("password")
        assert report.pwned is True
        assert report.count == 100

    def fail_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, text="Service Unavailable")

    with (
        SyncHIBPClient(transport=httpx.MockTransport(fail_handler)) as client,
        pytest.raises(HIBPError),
    ):
        client.check_password("password")


def test_sha1_helpers_validation() -> None:
    prefix, suffix = hash_password_sha1("password")
    assert prefix == "5BAA6"
    assert len(suffix) == 35

    p2, s2 = split_sha1_hex("5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8")
    assert p2 == prefix
    assert s2 == suffix

    with pytest.raises(ValueError):
        split_sha1_hex("not-a-valid-sha1")

    parsed = parse_range_response("INVALIDLINE\n", suffix, prefix=prefix, padded=True)
    assert parsed.pwned is False
    assert parsed.count == 0
