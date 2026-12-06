"""HaveIBeenPwned Pwned Passwords k-Anonymity client.

Privacy contract:
- Raw passwords and full SHA-1 hashes are NEVER logged, persisted, or transmitted.
- Only the first 5 hexadecimal characters of the uppercase SHA-1 digest are sent
  to `GET {HIBP_API_BASE}/range/{prefix}` with `Add-Padding: true`.
- Suffix matching happens strictly locally in memory.
"""

from __future__ import annotations

import asyncio
import hashlib
import re
from collections import defaultdict
from collections.abc import Iterable

import httpx

from hibp_auditor import __version__
from hibp_auditor.config import AppConfig
from hibp_auditor.models import BreachReport

_SHA1_HEX_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_PREFIX_HEX_RE = re.compile(r"^[0-9a-fA-F]{5}$")
_USER_AGENT = f"hibp-password-auditor/{__version__}"


class HIBPError(RuntimeError):
    """Raised when the HaveIBeenPwned range API request fails or returns unexpected output."""


def hash_password_sha1(password: str) -> tuple[str, str]:
    """Compute SHA-1 locally in memory and split into `(5-char prefix, 35-char suffix)`."""
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    return digest[:5], digest[5:]


def split_sha1_hex(full_sha1_hex: str) -> tuple[str, str]:
    """Validate a 40-char SHA-1 hex digest and split into `(prefix, suffix)`."""
    cleaned = full_sha1_hex.strip()
    if not _SHA1_HEX_RE.fullmatch(cleaned):
        raise ValueError("Invalid SHA-1 hash: expected exactly 40 hexadecimal characters.")
    upper = cleaned.upper()
    return upper[:5], upper[5:]


def parse_range_response(
    body: str,
    suffix: str,
    *,
    prefix: str,
    padded: bool,
) -> BreachReport:
    """Match a 35-char SHA-1 suffix locally against an HIBP `/range/{prefix}` response.

    Lines with `count == 0` (injected by `Add-Padding: true`) are never treated as breaches.
    """
    target_suffix = suffix.strip().upper()
    for raw_line in body.splitlines():
        line = raw_line.strip()
        if not line or ":" not in line:
            continue
        candidate_suffix, raw_count = line.split(":", 1)
        if candidate_suffix.strip().upper() != target_suffix:
            continue
        try:
            count = int(raw_count.strip())
        except ValueError:
            continue
        if count > 0:
            return BreachReport(
                pwned=True,
                count=count,
                sha1_prefix=prefix,
                padded=padded,
            )
        return BreachReport(
            pwned=False,
            count=0,
            sha1_prefix=prefix,
            padded=padded,
        )

    return BreachReport(
        pwned=False,
        count=0,
        sha1_prefix=prefix,
        padded=padded,
    )


def _build_headers(add_padding: bool) -> dict[str, str]:
    headers = {
        "User-Agent": _USER_AGENT,
        "Accept": "text/plain",
    }
    if add_padding:
        headers["Add-Padding"] = "true"
    return headers


def _validate_prefix(prefix: str) -> str:
    cleaned = prefix.strip().upper()
    if not _PREFIX_HEX_RE.fullmatch(cleaned):
        raise ValueError("SHA-1 prefix must be exactly 5 hexadecimal characters.")
    return cleaned


class HIBPClient:
    """Asynchronous HaveIBeenPwned k-Anonymity range client."""

    def __init__(
        self,
        config: AppConfig | None = None,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._config = config or AppConfig()
        self._transport = transport
        self._client: httpx.AsyncClient | None = None

    async def __aenter__(self) -> HIBPClient:
        self._client = httpx.AsyncClient(
            base_url=self._config.hibp_api_base,
            timeout=self._config.hibp_timeout_seconds,
            transport=self._transport,
            headers=_build_headers(self._config.hibp_add_padding),
        )
        return self

    async def __aexit__(self, exc_type: object, exc: object, tb: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        """Close the underlying async HTTP client if open."""
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    def _get_client(self) -> tuple[httpx.AsyncClient, bool]:
        if self._client is not None:
            return self._client, False
        client = httpx.AsyncClient(
            base_url=self._config.hibp_api_base,
            timeout=self._config.hibp_timeout_seconds,
            transport=self._transport,
            headers=_build_headers(self._config.hibp_add_padding),
        )
        return client, True

    async def fetch_range(self, prefix: str) -> str:
        """Fetch suffix counts for a 5-char uppercase SHA-1 prefix."""
        validated_prefix = _validate_prefix(prefix)
        client, should_close = self._get_client()
        try:
            response = await client.get(f"/range/{validated_prefix}")
            response.raise_for_status()
            return response.text
        except httpx.HTTPError as exc:
            raise HIBPError(
                f"HIBP range request failed for prefix {validated_prefix}: {exc.__class__.__name__}"
            ) from exc
        finally:
            if should_close:
                await client.aclose()

    async def check_password(self, password: str) -> BreachReport:
        """Check whether a password appears in known breaches using k-Anonymity."""
        prefix, suffix = hash_password_sha1(password)
        body = await self.fetch_range(prefix)
        return parse_range_response(
            body,
            suffix,
            prefix=prefix,
            padded=self._config.hibp_add_padding,
        )

    async def check_sha1_hash(self, full_sha1_hex: str) -> BreachReport:
        """Check a pre-computed 40-char SHA-1 hex hash without needing plaintext."""
        prefix, suffix = split_sha1_hex(full_sha1_hex)
        body = await self.fetch_range(prefix)
        return parse_range_response(
            body,
            suffix,
            prefix=prefix,
            padded=self._config.hibp_add_padding,
        )

    async def check_sha1_batch(
        self,
        hashes: Iterable[str],
        *,
        max_concurrency: int = 8,
    ) -> dict[str, BreachReport]:
        """Audit multiple SHA-1 hashes while deduplicating queries by 5-char prefix."""
        grouped: dict[str, list[tuple[str, str]]] = defaultdict(list)
        for raw_hash in hashes:
            normalized = raw_hash.strip().upper()
            prefix, suffix = split_sha1_hex(normalized)
            grouped[prefix].append((normalized, suffix))

        if not grouped:
            return {}

        semaphore = asyncio.Semaphore(max(1, max_concurrency))
        prefix_bodies: dict[str, str] = {}

        async def _fetch_one(prefix: str) -> None:
            async with semaphore:
                prefix_bodies[prefix] = await self.fetch_range(prefix)

        await asyncio.gather(*(_fetch_one(prefix) for prefix in grouped))

        results: dict[str, BreachReport] = {}
        for prefix, items in grouped.items():
            body = prefix_bodies[prefix]
            for full_hash, suffix in items:
                results[full_hash] = parse_range_response(
                    body,
                    suffix,
                    prefix=prefix,
                    padded=self._config.hibp_add_padding,
                )
        return results


class SyncHIBPClient:
    """Synchronous HaveIBeenPwned k-Anonymity range client for CLI and scripts."""

    def __init__(
        self,
        config: AppConfig | None = None,
        *,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._config = config or AppConfig()
        self._transport = transport
        self._client: httpx.Client | None = None

    def __enter__(self) -> SyncHIBPClient:
        self._client = httpx.Client(
            base_url=self._config.hibp_api_base,
            timeout=self._config.hibp_timeout_seconds,
            transport=self._transport,
            headers=_build_headers(self._config.hibp_add_padding),
        )
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    def close(self) -> None:
        """Close the underlying sync HTTP client if open."""
        if self._client is not None:
            self._client.close()
            self._client = None

    def _get_client(self) -> tuple[httpx.Client, bool]:
        if self._client is not None:
            return self._client, False
        client = httpx.Client(
            base_url=self._config.hibp_api_base,
            timeout=self._config.hibp_timeout_seconds,
            transport=self._transport,
            headers=_build_headers(self._config.hibp_add_padding),
        )
        return client, True

    def fetch_range(self, prefix: str) -> str:
        """Fetch suffix counts for a 5-char uppercase SHA-1 prefix."""
        validated_prefix = _validate_prefix(prefix)
        client, should_close = self._get_client()
        try:
            response = client.get(f"/range/{validated_prefix}")
            response.raise_for_status()
            return response.text
        except httpx.HTTPError as exc:
            raise HIBPError(
                f"HIBP range request failed for prefix {validated_prefix}: {exc.__class__.__name__}"
            ) from exc
        finally:
            if should_close:
                client.close()

    def check_password(self, password: str) -> BreachReport:
        """Check whether a password appears in known breaches using k-Anonymity."""
        prefix, suffix = hash_password_sha1(password)
        body = self.fetch_range(prefix)
        return parse_range_response(
            body,
            suffix,
            prefix=prefix,
            padded=self._config.hibp_add_padding,
        )

    def check_sha1_hash(self, full_sha1_hex: str) -> BreachReport:
        """Check a pre-computed 40-char SHA-1 hex hash without needing plaintext."""
        prefix, suffix = split_sha1_hex(full_sha1_hex)
        body = self.fetch_range(prefix)
        return parse_range_response(
            body,
            suffix,
            prefix=prefix,
            padded=self._config.hibp_add_padding,
        )

    def check_sha1_batch(self, hashes: Iterable[str]) -> dict[str, BreachReport]:
        """Audit multiple SHA-1 hashes while deduplicating queries by 5-char prefix."""
        grouped: dict[str, list[tuple[str, str]]] = defaultdict(list)
        for raw_hash in hashes:
            normalized = raw_hash.strip().upper()
            prefix, suffix = split_sha1_hex(normalized)
            grouped[prefix].append((normalized, suffix))

        results: dict[str, BreachReport] = {}
        for prefix, items in grouped.items():
            body = self.fetch_range(prefix)
            for full_hash, suffix in items:
                results[full_hash] = parse_range_response(
                    body,
                    suffix,
                    prefix=prefix,
                    padded=self._config.hibp_add_padding,
                )
        return results
