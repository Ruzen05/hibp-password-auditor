# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-06

### Added
- Typed environment configuration (`AppConfig`) and Pydantic audit models (`StrengthReport`, `BreachReport`, `AuditResult`).
- Zero-knowledge HaveIBeenPwned k-Anonymity client (`HIBPClient` and `SyncHIBPClient`) with `Add-Padding: true` support and pre-hashed SHA-1 batch auditing.
- Local password strength analyzer with pool/Shannon/effective entropy, keyboard-walk, sequence, repetition, dictionary/leetspeak, and date detection, plus crack-time estimates and prioritized remediation advice.
- CSPRNG password and 512-word Diceware passphrase generator backed by `secrets`.
- Typer + Rich CLI (`pw-audit` / `python -m hibp_auditor`) with `check`, `generate`, `audit-hashes`, and `serve` commands.
- Dark-mode FastAPI Web UI and JSON API (`/`, `/api/audit`, `/api/generate`, `/health`) with strict `no-store` and security response headers.
- Comprehensive `pytest` suite (`httpx.MockTransport` privacy verification, strength heuristics, FastAPI `TestClient`, and CLI integration), `Dockerfile`, and GitHub Actions CI workflow.
