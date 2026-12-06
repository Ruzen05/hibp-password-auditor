"""Typer + Rich CLI for `pw-audit` and `python -m hibp_auditor`."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import typer
import uvicorn
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from hibp_auditor import __version__
from hibp_auditor.config import load_config
from hibp_auditor.models import AuditResult, BreachReport
from hibp_auditor.services.auditor import audit_password_sync
from hibp_auditor.services.generator import generate_passphrase, generate_password
from hibp_auditor.services.hibp import HIBPError, SyncHIBPClient, split_sha1_hex
from hibp_auditor.services.strength import analyze_password

app = typer.Typer(
    name="pw-audit",
    help=(
        "Privacy-first password strength analyzer, CSPRNG generator, "
        "and HaveIBeenPwned k-Anonymity breach auditor."
    ),
    no_args_is_help=True,
    add_completion=False,
)

console = Console()
err_console = Console(stderr=True)

_SCORE_STYLES = {
    0: "bold red",
    1: "red",
    2: "yellow",
    3: "green",
    4: "bold bright_green",
}


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"pw-audit v{__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: bool = typer.Option(
        False,
        "--version",
        "-V",
        callback=_version_callback,
        is_eager=True,
        help="Show version and exit.",
    ),
) -> None:
    """Privacy-first password strength and HIBP k-Anonymity auditor."""


def _render_audit_report(result: AuditResult) -> None:
    strength = result.strength
    score_style = _SCORE_STYLES.get(strength.score, "white")

    verdict_style = "bold red" if (result.breach and result.breach.pwned) else score_style
    console.print(
        Panel(
            Text(result.overall_verdict, style=verdict_style),
            title="Audit Verdict",
            border_style="red" if (result.breach and result.breach.pwned) else "cyan",
        )
    )

    metrics_table = Table(title="Local Strength & Entropy Analysis", show_header=True)
    metrics_table.add_column("Metric", style="bold cyan", no_wrap=True)
    metrics_table.add_column("Value", style="white")

    classes_enabled = ", ".join(
        name for name, present in strength.character_classes.items() if present
    )
    metrics_table.add_row(
        "Strength Score",
        f"[{score_style}]{strength.score} / 4 ({strength.label})[/{score_style}]",
    )
    metrics_table.add_row("Length", f"{strength.length} characters")
    metrics_table.add_row("Charset Pool Size", f"{strength.charset_size} characters")
    metrics_table.add_row("Pool Entropy", f"{strength.pool_entropy_bits:.2f} bits")
    metrics_table.add_row("Shannon Entropy", f"{strength.shannon_entropy_bits:.2f} bits")
    metrics_table.add_row("Effective Entropy", f"{strength.effective_entropy_bits:.2f} bits")
    metrics_table.add_row("Character Classes", classes_enabled or "none")
    console.print(metrics_table)

    crack_table = Table(title="Estimated Crack Times (Average Keyspace)", show_header=True)
    crack_table.add_column("Attack Scenario", style="bold magenta")
    crack_table.add_column("Estimated Time", style="white")
    crack_table.add_row("Online Throttled (100/hr)", strength.crack_times.online_throttled)
    crack_table.add_row(
        "Offline Slow Hash (bcrypt, 10k/s)", strength.crack_times.offline_slow_bcrypt
    )
    crack_table.add_row("Offline Fast GPU (SHA-1, 10B/s)", strength.crack_times.offline_fast_gpu)
    console.print(crack_table)

    if result.hibp_checked and result.breach is not None:
        breach = result.breach
        status_text = (
            f"[bold red]PWNED ({breach.count:,} occurrences)[/bold red]"
            if breach.pwned
            else "[bold green]NOT FOUND (0 occurrences)[/bold green]"
        )
        hibp_text = (
            f"Status: {status_text}\n"
            f"SHA-1 Prefix Sent: [cyan]{breach.sha1_prefix}[/cyan] (5 of 40 hex chars)\n"
            f"Response Padding (Add-Padding): [cyan]{str(breach.padded).lower()}[/cyan]"
        )
        console.print(
            Panel(
                hibp_text,
                title="HaveIBeenPwned k-Anonymity Lookup",
                border_style="red" if breach.pwned else "green",
            )
        )
    elif result.hibp_error:
        console.print(
            Panel(
                f"[yellow]HIBP lookup failed: {result.hibp_error}[/yellow]",
                title="HaveIBeenPwned k-Anonymity Lookup",
                border_style="yellow",
            )
        )

    if strength.patterns_detected:
        patterns_body = "\n".join(f"• {pattern}" for pattern in strength.patterns_detected)
        console.print(Panel(patterns_body, title="Detected Weaknesses", border_style="yellow"))

    if strength.suggestions:
        suggestions_body = "\n".join(
            f"{idx}. {tip}" for idx, tip in enumerate(strength.suggestions, 1)
        )
        console.print(Panel(suggestions_body, title="Remediation Suggestions", border_style="blue"))


@app.command()
def check(
    use_stdin: bool = typer.Option(
        False,
        "--stdin",
        help="Read the password from standard input instead of an interactive hidden prompt.",
    ),
    no_hibp: bool = typer.Option(
        False,
        "--no-hibp",
        help="Skip HaveIBeenPwned k-Anonymity API lookup and run local analysis only.",
    ),
    json_output: bool = typer.Option(
        False,
        "--json",
        help="Emit machine-readable JSON (never includes raw password or full SHA-1).",
    ),
    fail_on_breach: bool = typer.Option(
        False,
        "--fail-on-breach",
        help="Exit with code 2 if the password is found in HIBP breach data.",
    ),
) -> None:
    """Audit a single password locally and against HaveIBeenPwned k-Anonymity."""
    if use_stdin:
        password = sys.stdin.read().rstrip("\r\n")
    else:
        password = typer.prompt("Enter password to audit", hide_input=True)

    config = load_config()
    result = audit_password_sync(password, check_hibp=not no_hibp, config=config)

    if json_output:
        typer.echo(result.model_dump_json(indent=2))
    else:
        _render_audit_report(result)

    if fail_on_breach and result.breach is not None and result.breach.pwned:
        raise typer.Exit(code=2)


@app.command()
def generate(
    length: int = typer.Option(
        16,
        "--length",
        "-l",
        min=4,
        max=256,
        help="Length for generated random passwords.",
    ),
    words: int | None = typer.Option(
        None,
        "--words",
        "-w",
        min=1,
        max=24,
        help="Generate a Diceware-style passphrase with N words instead of random characters.",
    ),
    separator: str = typer.Option(
        "-",
        "--separator",
        help="Word separator used in passphrase mode.",
    ),
    upper: bool = typer.Option(True, "--upper/--no-upper", help="Include uppercase letters."),
    lower: bool = typer.Option(True, "--lower/--no-lower", help="Include lowercase letters."),
    digits: bool = typer.Option(True, "--digits/--no-digits", help="Include digits."),
    symbols: bool = typer.Option(True, "--symbols/--no-symbols", help="Include symbols."),
    exclude_ambiguous: bool = typer.Option(
        False,
        "--exclude-ambiguous",
        help="Exclude visually ambiguous characters (I, l, 1, O, 0, etc.).",
    ),
    capitalize: bool = typer.Option(
        False,
        "--capitalize",
        help="Capitalize each word in passphrase mode.",
    ),
    include_number: bool = typer.Option(
        False,
        "--include-number",
        help="Append a random 2-digit number in passphrase mode.",
    ),
    count: int = typer.Option(
        1,
        "--count",
        "-c",
        min=1,
        max=20,
        help="Number of credentials to generate.",
    ),
    check_hibp: bool = typer.Option(
        False,
        "--check-hibp",
        help="Verify generated credentials against HIBP k-Anonymity API.",
    ),
    json_output: bool = typer.Option(
        False,
        "--json",
        help="Emit generated credentials and strength metadata as JSON.",
    ),
) -> None:
    """Generate CSPRNG passwords or Diceware passphrases."""
    config = load_config()
    items: list[dict[str, object]] = []

    for _ in range(count):
        try:
            if words is not None:
                secret = generate_passphrase(
                    words=words,
                    separator=separator,
                    capitalize=capitalize,
                    include_number=include_number,
                )
            else:
                secret = generate_password(
                    length=length,
                    include_upper=upper,
                    include_lower=lower,
                    include_digits=digits,
                    include_symbols=symbols,
                    exclude_ambiguous=exclude_ambiguous,
                )
        except ValueError as exc:
            err_console.print(f"[bold red]Error:[/bold red] {exc}")
            raise typer.Exit(code=1) from exc

        strength = analyze_password(secret)
        breach: BreachReport | None = None
        hibp_error: str | None = None
        if check_hibp:
            try:
                with SyncHIBPClient(config=config) as client:
                    breach = client.check_password(secret)
            except HIBPError as exc:
                hibp_error = str(exc)

        items.append(
            {
                "secret": secret,
                "mode": "passphrase" if words is not None else "password",
                "strength": strength.model_dump(),
                "breach": breach.model_dump() if breach is not None else None,
                "hibp_error": hibp_error,
            }
        )

    if json_output:
        typer.echo(json.dumps(items, indent=2))
        return

    table = Table(
        title="CSPRNG Generated Credentials"
        + (" (Passphrase)" if words is not None else " (Random Password)"),
        show_header=True,
    )
    table.add_column("#", style="dim", width=3)
    table.add_column("Generated Value", style="bold green")
    table.add_column("Score", style="cyan")
    table.add_column("Effective Entropy", style="magenta")
    if check_hibp:
        table.add_column("HIBP Status", style="white")

    for idx, item in enumerate(items, 1):
        strength_data = item["strength"]
        assert isinstance(strength_data, dict)
        row = [
            str(idx),
            str(item["secret"]),
            f"{strength_data['score']}/4 ({strength_data['label']})",
            f"{strength_data['effective_entropy_bits']} bits",
        ]
        if check_hibp:
            breach_data = item["breach"]
            if isinstance(breach_data, dict):
                if breach_data["pwned"]:
                    row.append(f"[red]PWNED ({breach_data['count']:,})[/red]")
                else:
                    row.append(f"[green]CLEAN (prefix {breach_data['sha1_prefix']})[/green]")
            else:
                row.append(f"[yellow]ERROR: {item['hibp_error']}[/yellow]")
        table.add_row(*row)

    console.print(table)


@app.command("audit-hashes")
def audit_hashes(
    sha1_file: Path = typer.Argument(
        ...,
        exists=True,
        dir_okay=False,
        readable=True,
        help="File containing 40-char SHA-1 hex hashes (one per line; # comments allowed).",
    ),
    json_output: bool = typer.Option(
        False,
        "--json",
        help="Emit redacted audit results as JSON.",
    ),
    fail_on_breach: bool = typer.Option(
        False,
        "--fail-on-breach",
        help="Exit with code 2 if one or more hashes are found in HIBP breach data.",
    ),
) -> None:
    """Audit a file of pre-computed SHA-1 hex hashes via HIBP k-Anonymity."""
    raw_lines = sha1_file.read_text(encoding="utf-8").splitlines()

    valid_entries: list[tuple[int, str, str, str]] = []
    invalid_lines: list[int] = []
    for line_no, raw in enumerate(raw_lines, 1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        try:
            prefix, suffix = split_sha1_hex(stripped)
            normalized = f"{prefix}{suffix}"
            redacted = f"{prefix}...{suffix[-4:]}"
            valid_entries.append((line_no, normalized, prefix, redacted))
        except ValueError:
            invalid_lines.append(line_no)

    if not valid_entries:
        err_console.print("[yellow]No valid 40-character SHA-1 hashes found in file.[/yellow]")
        if invalid_lines:
            err_console.print(f"[red]Invalid lines skipped: {invalid_lines}[/red]")
        raise typer.Exit(code=1)

    config = load_config()
    try:
        with SyncHIBPClient(config=config) as client:
            reports = client.check_sha1_batch(entry[1] for entry in valid_entries)
    except HIBPError as exc:
        err_console.print(f"[bold red]HIBP request error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc

    rows: list[dict[str, object]] = []
    pwned_total = 0
    for line_no, full_hash, _prefix, redacted in valid_entries:
        report = reports[full_hash]
        if report.pwned:
            pwned_total += 1
        rows.append(
            {
                "line": line_no,
                "hash_preview": redacted,
                "sha1_prefix": report.sha1_prefix,
                "pwned": report.pwned,
                "count": report.count,
                "padded": report.padded,
            }
        )

    if json_output:
        payload = {
            "total_valid": len(valid_entries),
            "pwned_count": pwned_total,
            "clean_count": len(valid_entries) - pwned_total,
            "invalid_lines": invalid_lines,
            "results": rows,
        }
        typer.echo(json.dumps(payload, indent=2))
    else:
        table = Table(title=f"SHA-1 Batch Audit: {sha1_file.name}", show_header=True)
        table.add_column("Line", style="dim", justify="right")
        table.add_column("SHA-1 Preview (Redacted)", style="cyan")
        table.add_column("Status", style="white")
        table.add_column("Breach Count", justify="right")

        for item in rows:
            status = "[bold red]PWNED[/bold red]" if item["pwned"] else "[green]CLEAN[/green]"
            count_str = f"{int(item['count']):,}" if item["pwned"] else "0"
            table.add_row(str(item["line"]), str(item["hash_preview"]), status, count_str)

        console.print(table)
        console.print(
            f"Summary: [bold]{len(valid_entries)}[/bold] audited | "
            f"[bold red]{pwned_total}[/bold red] pwned | "
            f"[bold green]{len(valid_entries) - pwned_total}[/bold green] clean"
        )
        if invalid_lines:
            console.print(f"[yellow]Skipped invalid SHA-1 lines: {invalid_lines}[/yellow]")

    if fail_on_breach and pwned_total > 0:
        raise typer.Exit(code=2)


@app.command()
def serve(
    host: str | None = typer.Option(
        None,
        "--host",
        help="Bind host for the FastAPI Web UI (defaults to WEB_HOST or 127.0.0.1).",
    ),
    port: int | None = typer.Option(
        None,
        "--port",
        "-p",
        min=1,
        max=65535,
        help="Bind port for the FastAPI Web UI (defaults to WEB_PORT or 8000).",
    ),
    reload: bool = typer.Option(
        False,
        "--reload",
        help="Enable Uvicorn auto-reload for local development.",
    ),
) -> None:
    """Launch the dark-mode FastAPI Password Auditor Web UI."""
    config = load_config()
    bind_host = host or config.web_host
    bind_port = port or config.web_port
    console.print(
        Panel(
            f"Starting HIBP Password Auditor Web UI at "
            f"[bold cyan]http://{bind_host}:{bind_port}[/bold cyan]\n"
            "Privacy: Passwords are analyzed in memory and never stored or logged.",
            title="pw-audit serve",
            border_style="cyan",
        )
    )
    uvicorn.run(
        "hibp_auditor.web:create_app",
        factory=True,
        host=bind_host,
        port=bind_port,
        reload=reload,
        access_log=False,
    )
