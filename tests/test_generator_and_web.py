"""Tests for CSPRNG generator, FastAPI Web UI/API, and Typer CLI."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from hibp_auditor.cli import app as cli_app
from hibp_auditor.config import AppConfig
from hibp_auditor.services.generator import generate_passphrase, generate_password
from hibp_auditor.web import create_app


def test_generate_password_bounds_and_guarantees() -> None:
    pw = generate_password(length=20, exclude_ambiguous=True)
    assert len(pw) == 20
    assert any(c.islower() for c in pw)
    assert any(c.isupper() for c in pw)
    assert any(c.isdigit() for c in pw)
    assert any(not c.isalnum() for c in pw)
    for ambig in "Il1O0|'\"":
        assert ambig not in pw

    # Distinct across invocations
    assert generate_password(length=16) != generate_password(length=16)

    with pytest.raises(ValueError):
        generate_password(length=3)
    with pytest.raises(ValueError):
        generate_password(length=257)
    with pytest.raises(ValueError):
        generate_password(
            length=12,
            include_upper=False,
            include_lower=False,
            include_digits=False,
            include_symbols=False,
        )


def test_generate_passphrase_options_and_bounds() -> None:
    phrase = generate_passphrase(words=6, separator=".", capitalize=True, include_number=True)
    parts = phrase.split(".")
    assert len(parts) == 7
    assert all(word[0].isupper() for word in parts[:-1])
    assert parts[-1].isdigit() and 10 <= int(parts[-1]) <= 99

    with pytest.raises(ValueError):
        generate_passphrase(words=0)
    with pytest.raises(ValueError):
        generate_passphrase(words=25)


def test_fastapi_web_ui_and_endpoints() -> None:
    pwned_pw = "password"
    pwned_sha1 = hashlib.sha1(pwned_pw.encode("utf-8")).hexdigest().upper()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == f"/range/{pwned_sha1[:5]}":
            return httpx.Response(200, text=f"{pwned_sha1[5:]}:12345\n")
        return httpx.Response(200, text="00000000000000000000000000000000000:0\n")

    app = create_app(
        config=AppConfig(hibp_add_padding=True),
        hibp_transport=httpx.MockTransport(handler),
    )
    client = TestClient(app)

    home = client.get("/")
    assert home.status_code == 200
    assert "HIBP Password Auditor" in home.text
    assert "no-store" in home.headers["cache-control"]
    assert home.headers["x-frame-options"] == "DENY"

    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    audit_resp = client.post("/api/audit", json={"password": pwned_pw, "check_hibp": True})
    assert audit_resp.status_code == 200
    audit_data = audit_resp.json()
    assert audit_data["hibp_checked"] is True
    assert audit_data["breach"]["pwned"] is True
    assert audit_data["breach"]["count"] == 12345
    assert audit_data["breach"]["sha1_prefix"] == pwned_sha1[:5]
    # Raw password and full SHA-1 must never appear in response payload
    raw_json = audit_resp.text
    assert pwned_sha1 not in raw_json

    gen_resp = client.post(
        "/api/generate",
        json={"mode": "passphrase", "words": 5, "check_hibp": True},
    )
    assert gen_resp.status_code == 200
    gen_data = gen_resp.json()
    assert gen_data["mode"] == "passphrase"
    assert len(gen_data["secret"].split("-")) == 5
    assert gen_data["hibp_checked"] is True
    assert gen_data["breach"]["pwned"] is False


def test_cli_commands_offline_and_audit_hashes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = CliRunner()

    help_res = runner.invoke(cli_app, ["--help"])
    assert help_res.exit_code == 0
    assert "audit-hashes" in help_res.stdout

    check_res = runner.invoke(
        cli_app,
        ["check", "--stdin", "--no-hibp", "--json"],
        input="k9#Tm!xQ2@vL8$pZ7&wR\n",
    )
    assert check_res.exit_code == 0
    parsed = json.loads(check_res.stdout)
    assert parsed["strength"]["score"] == 4
    assert parsed["hibp_checked"] is False

    gen_res = runner.invoke(cli_app, ["generate", "--words", "5", "--json"])
    assert gen_res.exit_code == 0
    gen_items = json.loads(gen_res.stdout)
    assert len(gen_items) == 1
    assert gen_items[0]["mode"] == "passphrase"

    # Mock SyncHIBPClient for audit-hashes command
    pwned_hash = hashlib.sha1(b"password").hexdigest().upper()
    clean_hash = hashlib.sha1(b"ultra-rare-test-secret-2026").hexdigest().upper()
    hash_file = tmp_path / "hashes.txt"
    hash_file.write_text(
        f"# sample hashes\n{pwned_hash}\n{clean_hash}\ninvalid_line\n",
        encoding="utf-8",
    )

    from hibp_auditor import cli as cli_module
    from hibp_auditor.services.hibp import SyncHIBPClient

    def mock_sync_client(config: AppConfig | None = None) -> SyncHIBPClient:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == f"/range/{pwned_hash[:5]}":
                return httpx.Response(200, text=f"{pwned_hash[5:]}:999\n")
            return httpx.Response(200, text="00000000000000000000000000000000000:0\n")

        return SyncHIBPClient(config=config, transport=httpx.MockTransport(handler))

    monkeypatch.setattr(cli_module, "SyncHIBPClient", mock_sync_client)

    audit_res = runner.invoke(
        cli_app,
        ["audit-hashes", str(hash_file), "--json", "--fail-on-breach"],
    )
    assert audit_res.exit_code == 2
    batch_data = json.loads(audit_res.stdout)
    assert batch_data["total_valid"] == 2
    assert batch_data["pwned_count"] == 1
    assert batch_data["clean_count"] == 1
    assert batch_data["invalid_lines"] == [4]
