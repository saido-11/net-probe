from __future__ import annotations

from typing import Any

import typer

from . import presenters, probes

app = typer.Typer(help="Quick DNS/TCP/HTTP network checks")


@app.callback()
def main(
    ctx: typer.Context,
    as_json: bool = typer.Option(False, "--json", help="Output JSON"),
    timeout_s: float = typer.Option(5.0, "--timeout", help="Timeout in seconds"),
) -> None:
    ctx.obj = {"json": as_json, "timeout_s": timeout_s}


def _opts(ctx: typer.Context) -> dict[str, Any]:
    return ctx.obj or {"json": False, "timeout_s": 5.0}


@app.command()
def dns(ctx: typer.Context, host: str) -> None:
    opts = _opts(ctx)
    data = probes.probe_dns(host, timeout_s=opts["timeout_s"])
    presenters.print_probe(data, as_json=opts["json"])
    if not data.get("ok", False):
        raise typer.Exit(code=1)


@app.command()
def tcp(ctx: typer.Context, host: str, port: int) -> None:
    opts = _opts(ctx)
    data = probes.probe_tcp(host, port, timeout_s=opts["timeout_s"])
    presenters.print_probe(data, as_json=opts["json"])
    if not data.get("ok", False):
        raise typer.Exit(code=1)


@app.command()
def http(ctx: typer.Context, url: str) -> None:
    opts = _opts(ctx)
    data = probes.probe_http(url, timeout_s=opts["timeout_s"])
    presenters.print_probe(data, as_json=opts["json"])
    if not data.get("ok", False):
        raise typer.Exit(code=1)


@app.command()
def check(ctx: typer.Context, target: str) -> None:
    opts = _opts(ctx)
    data = probes.probe_check(target, timeout_s=opts["timeout_s"])
    presenters.print_check(data, as_json=opts["json"])
    if not all(item.get("ok", False) for item in data.get("results", [])):
        raise typer.Exit(code=1)


def run() -> None:
    app()
