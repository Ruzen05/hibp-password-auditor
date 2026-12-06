"""FastAPI Web UI and JSON API for privacy-first password auditing and generation."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Literal

import httpx
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from hibp_auditor import __version__
from hibp_auditor.config import AppConfig, load_config
from hibp_auditor.models import AuditResult, BreachReport, StrengthReport
from hibp_auditor.services.auditor import audit_password
from hibp_auditor.services.generator import generate_passphrase, generate_password
from hibp_auditor.services.hibp import HIBPClient, HIBPError
from hibp_auditor.services.strength import analyze_password

_TEMPLATE_PATH = Path(__file__).parent / "templates" / "index.html"


class AuditRequest(BaseModel):
    """Input payload for `POST /api/audit`."""

    password: str = Field(max_length=1024)
    check_hibp: bool = True


class GenerateRequest(BaseModel):
    """Input payload for `POST /api/generate`."""

    mode: Literal["password", "passphrase"] = "password"
    length: int = Field(default=16, ge=4, le=256)
    words: int = Field(default=5, ge=1, le=24)
    separator: str = Field(default="-", max_length=4)
    include_upper: bool = True
    include_lower: bool = True
    include_digits: bool = True
    include_symbols: bool = True
    exclude_ambiguous: bool = False
    capitalize: bool = False
    include_number: bool = False
    check_hibp: bool = False


class GenerateResponse(BaseModel):
    """Output payload for `POST /api/generate`."""

    secret: str
    mode: Literal["password", "passphrase"]
    strength: StrengthReport
    breach: BreachReport | None = None
    hibp_checked: bool = False
    hibp_error: str | None = None


class HealthResponse(BaseModel):
    """Output payload for `GET /health`."""

    status: str
    version: str
    hibp_api_base: str
    hibp_add_padding: bool


def create_app(
    config: AppConfig | None = None,
    *,
    hibp_transport: httpx.AsyncBaseTransport | None = None,
) -> FastAPI:
    """Create and configure the FastAPI application instance."""
    resolved_config = config or load_config()
    app = FastAPI(
        title="HIBP Password Auditor",
        version=__version__,
        description=(
            "Zero-knowledge password strength analyzer, CSPRNG generator, "
            "and HaveIBeenPwned k-Anonymity breach auditor."
        ),
    )
    app.state.config = resolved_config
    app.state.hibp_transport = hibp_transport
    html_content = _TEMPLATE_PATH.read_text(encoding="utf-8")

    @app.middleware("http")
    async def add_security_headers(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
        response.headers["Pragma"] = "no-cache"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    async def index() -> HTMLResponse:
        return HTMLResponse(content=html_content)

    @app.get("/health", response_model=HealthResponse)
    async def health() -> HealthResponse:
        return HealthResponse(
            status="ok",
            version=__version__,
            hibp_api_base=resolved_config.hibp_api_base,
            hibp_add_padding=resolved_config.hibp_add_padding,
        )

    @app.post("/api/audit", response_model=AuditResult)
    async def api_audit(payload: AuditRequest) -> AuditResult:
        return await audit_password(
            payload.password,
            check_hibp=payload.check_hibp,
            config=resolved_config,
            transport=app.state.hibp_transport,
        )

    @app.post("/api/generate", response_model=GenerateResponse)
    async def api_generate(payload: GenerateRequest) -> GenerateResponse:
        try:
            if payload.mode == "passphrase":
                secret = generate_passphrase(
                    words=payload.words,
                    separator=payload.separator,
                    capitalize=payload.capitalize,
                    include_number=payload.include_number,
                )
            else:
                secret = generate_password(
                    length=payload.length,
                    include_upper=payload.include_upper,
                    include_lower=payload.include_lower,
                    include_digits=payload.include_digits,
                    include_symbols=payload.include_symbols,
                    exclude_ambiguous=payload.exclude_ambiguous,
                )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        strength = analyze_password(secret)
        breach: BreachReport | None = None
        hibp_checked = False
        hibp_error: str | None = None

        if payload.check_hibp:
            try:
                async with HIBPClient(
                    config=resolved_config,
                    transport=app.state.hibp_transport,
                ) as client:
                    breach = await client.check_password(secret)
                hibp_checked = True
            except HIBPError as exc:
                hibp_error = str(exc)

        return GenerateResponse(
            secret=secret,
            mode=payload.mode,
            strength=strength,
            breach=breach,
            hibp_checked=hibp_checked,
            hibp_error=hibp_error,
        )

    return app
