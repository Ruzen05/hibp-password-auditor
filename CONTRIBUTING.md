# Contributing to HIBP Password Auditor

Thank you for your interest in contributing! Please follow these guidelines to keep the codebase clean, fast, and strictly privacy-preserving.

## Security & Privacy Rules (Non-Negotiable)

1. **Never** log, print, cache, persist, or transmit raw passwords or full 40-character SHA-1 hashes.
2. All HIBP lookups **must** use the k-Anonymity `/range/{5-char-prefix}` endpoint with `Add-Padding: true` enabled by default.
3. All credential generation **must** use Python's `secrets` module (CSPRNG), never `random`.

## Local Development Setup

```bash
uv sync --python 3.12
```

Run linting, formatting checks, and the full test suite before opening a pull request:

```bash
uv run ruff check .
uv run ruff format --check .
uv run pytest -v
```

## Pull Request Checklist

- [ ] Added or updated unit tests covering new behavior and edge cases.
- [ ] Verified no raw secrets or full SHA-1 hashes leak into logs, responses, or HTTP requests.
- [ ] Passed `ruff check .`, `ruff format --check .`, and `pytest -v`.
- [ ] Updated documentation (`README.md` / `CHANGELOG.md`) where applicable.
