"""Core domain services for password auditing, HIBP k-Anonymity checks, and generation."""

from hibp_auditor.services.auditor import audit_password, audit_password_sync
from hibp_auditor.services.generator import generate_passphrase, generate_password
from hibp_auditor.services.hibp import (
    HIBPClient,
    HIBPError,
    SyncHIBPClient,
    hash_password_sha1,
    parse_range_response,
    split_sha1_hex,
)
from hibp_auditor.services.strength import analyze_password

__all__ = [
    "HIBPClient",
    "HIBPError",
    "SyncHIBPClient",
    "analyze_password",
    "audit_password",
    "audit_password_sync",
    "generate_passphrase",
    "generate_password",
    "hash_password_sha1",
    "parse_range_response",
    "split_sha1_hex",
]
