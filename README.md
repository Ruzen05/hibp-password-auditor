# HIBP Password Auditor

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-009688.svg)](https://fastapi.tiangolo.com/)
[![Typer](https://img.shields.io/badge/Typer-CLI-blueviolet.svg)](https://typer.tiangolo.com/)
[![Ruff](https://img.shields.io/badge/code%20style-ruff-261230.svg)](https://docs.astral.sh/ruff/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![CI](https://img.shields.io/badge/CI-GitHub%20Actions-2088FF.svg)](.github/workflows/ci.yml)

A privacy-first password strength analyzer, cryptographically secure (`secrets`) credential generator, and **HaveIBeenPwned (HIBP) Pwned Passwords k-Anonymity** breach auditor — available as both a **Rich Typer CLI (`pw-audit`)** and a **dark-mode FastAPI Web UI**.

> **Zero-Knowledge Privacy Guarantee:** Raw passwords and full SHA-1 digests **never** leave your machine, are **never** logged, and are **never** persisted to disk. Only the first **5 hexadecimal characters** of the uppercase SHA-1 hash are transmitted to the HIBP Range API, with `Add-Padding: true` enabled by default.

---

## How k-Anonymity Works

```mermaid
flowchart LR
    U["User Input (in memory only)"] --> S["Local SHA-1 Digest<br/>40 hex chars (e.g. 5BAA61E4C9...68FD8)"]
    S --> P["Prefix: first 5 chars<br/>(5BAA6)"]
    S --> X["Suffix: remaining 35 chars<br/>(kept strictly local)"]
    P -->|"GET /range/5BAA6<br/>Header: Add-Padding: true"| H["HIBP Pwned Passwords API"]
    H -->|"Hundreds of candidate suffixes + counts<br/>(plus synthetic :0 padding lines)"| M["Local In-Memory Suffix Match"]
    X --> M
    M --> R["BreachReport(pwned, count, sha1_prefix, padded)"]
```

1. Your password is hashed locally in memory using SHA-1 (`5BAA6...`).
2. Only the **5-character prefix** (`5BAA6`) is sent to `GET https://api.pwnedpasswords.com/range/5BAA6` with `Add-Padding: true` so even response lengths cannot leak information.
3. HIBP returns ~500–1,000 matching 35-char suffixes plus synthetic `:0` padding entries.
4. Your client compares the remaining 35-char suffix **locally in memory** — HIBP never sees your password or full hash.

---

## Features

- **Pure HIBP k-Anonymity Client (`services/hibp.py`)**
  - Both async (`HIBPClient`) and sync (`SyncHIBPClient`) clients powered by `httpx`.
  - `Add-Padding: true` enabled by default; `:0` padded responses are strictly treated as non-breached.
  - Supports auditing plaintext passwords **and** pre-computed 40-char SHA-1 hash lists (`check_sha1_hash` / `check_sha1_batch`) with automatic prefix deduplication.
- **Local Strength & Entropy Analyzer (`services/strength.py`)**
  - Character-set pool calculation, Shannon entropy, diversity-adjusted effective entropy, and `0–4` strength scoring (`Very Weak` → `Very Strong`).
  - Pattern & weakness detection: keyboard walks (`qwerty`, `1qaz`), sequential runs (`1234`, `abcd`), repeated characters/blocks (`aaaa`, `abcabc`), common leaked/dictionary words with leetspeak normalization (`P@ssw0rd`), and calendar years/dates.
  - Crack-time estimates across three threat models: `online_throttled` (100/hr), `offline_slow_bcrypt` (10k/s), and `offline_fast_gpu` (10B/s).
  - Actionable, prioritized remediation suggestions.
- **CSPRNG Credential Generator (`services/generator.py`)**
  - Backed by Python's `secrets` module and Fisher-Yates `secrets.randbelow` shuffling.
  - Generates random passwords with guaranteed class coverage and optional ambiguous-character exclusion, or Diceware-style passphrases from an embedded 512-word vocabulary.
- **CLI (`pw-audit`) & FastAPI Web UI (`web.py`)**
  - `pw-audit check` (hidden interactive prompt or `--stdin`), `generate`, `audit-hashes <file>`, and `serve`.
  - Self-contained dark-mode Web UI (`GET /`, `POST /api/audit`, `POST /api/generate`, `GET /health`) with `Cache-Control: no-store` and strict security headers.

---

## Quick Start

### Installation (with `uv`)

```bash
git clone https://github.com/Ruzen05/hibp-password-auditor.git
cd hibp-password-auditor
uv sync --python 3.12
```

Or install in editable/standard mode with `pip`:

```bash
pip install -e .
```

### CLI Usage (`pw-audit` / `python -m hibp_auditor`)

```bash
# 1. Interactive hidden prompt (never echoes password to terminal)
uv run pw-audit check

# 2. Pipe from stdin (e.g., in scripts) & emit machine-readable JSON
printf 'Tr0ub4dor&3' | uv run pw-audit check --stdin --json

# 3. Offline local strength check only (no network calls)
uv run pw-audit check --no-hibp

# 4. Generate a 20-character CSPRNG password and verify against HIBP
uv run pw-audit generate --length 20 --exclude-ambiguous --check-hibp

# 5. Generate a 6-word Diceware passphrase
uv run pw-audit generate --words 6 --capitalize --include-number

# 6. Audit a file of 40-char SHA-1 hex hashes (one per line, # comments supported)
uv run pw-audit audit-hashes sample_hashes.txt --fail-on-breach

# 7. Launch the dark-mode FastAPI Web UI
uv run pw-audit serve --host 127.0.0.1 --port 8000
```

---

## Web UI & API

Start the server with `pw-audit serve` and open `http://127.0.0.1:8000`:

| Endpoint | Method | Description |
| --- | --- | --- |
| `/` | `GET` | Dark-mode Password Auditor & CSPRNG Generator Web UI |
| `/api/audit` | `POST` | Runs local strength analysis + HIBP k-Anonymity check (`{"password": "...", "check_hibp": true}`) |
| `/api/generate` | `POST` | Generates CSPRNG password or Diceware passphrase with strength & optional HIBP check |
| `/health` | `GET` | Health status, package version, and active HIBP API base |

---

## Configuration

Copy `.env.example` to `.env` to customize defaults:

| Variable | Default | Description |
| --- | --- | --- |
| `HIBP_API_BASE` | `https://api.pwnedpasswords.com` | Base URL for the HIBP Pwned Passwords Range API |
| `HIBP_TIMEOUT_SECONDS` | `10.0` | HTTP request timeout in seconds |
| `HIBP_ADD_PADDING` | `true` | Send `Add-Padding: true` header for response-length privacy |
| `WEB_HOST` | `127.0.0.1` | Default bind host for `pw-audit serve` |
| `WEB_PORT` | `8000` | Default bind port for `pw-audit serve` |

---

## Docker

```bash
docker build -t hibp-password-auditor .
docker run --rm -p 8000:8000 hibp-password-auditor
```

Then visit `http://localhost:8000`.

---

## Development & CI

Continuous integration is configured in [`.github/workflows/ci.yml`](.github/workflows/ci.yml) and runs on Python 3.11 and 3.12:

```bash
uv run ruff check .
uv run ruff format --check .
uv run pytest -v
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

---

## License

MIT License — Copyright (c) 2026 Ruzen05. See [LICENSE](LICENSE).
