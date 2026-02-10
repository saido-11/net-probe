from __future__ import annotations

import json

from rich.console import Console
from rich.table import Table

console = Console()


def _ja_nein(ok: bool) -> str:
    return "yes" if ok else "no"


def _ms_for(probe_data: dict) -> str:
    probe = probe_data.get("probe")
    if probe == "dns":
        return f'{probe_data.get("resolve_ms", "-")}'
    if probe == "tcp":
        return f'{probe_data.get("connect_ms", "-")}'
    if probe == "http":
        return f'{probe_data.get("total_ms", "-")}'
    return "-"


def _details_for(probe_data: dict) -> str:
    probe = probe_data.get("probe")
    if probe == "dns":
        ips = probe_data.get("ips", [])
        return ", ".join(ips) if ips else probe_data.get("error", "-")
    if probe == "tcp":
        return probe_data.get("error", "connected")
    if probe == "http":
        code = probe_data.get("status_code")
        if code is not None:
            return f"status={code}"
        return probe_data.get("error", "-")
    return "-"


def print_probe(probe_data: dict, as_json: bool) -> None:
    if as_json:
        console.print(json.dumps(probe_data, indent=2))
        return

    table = Table(title="net-probe")
    table.add_column("Probe")
    table.add_column("Target")
    table.add_column("OK")
    table.add_column("Time (ms)")
    table.add_column("Details")
    table.add_row(
        str(probe_data.get("probe", "-")),
        str(probe_data.get("target", "-")),
        _ja_nein(bool(probe_data.get("ok"))),
        _ms_for(probe_data),
        _details_for(probe_data),
    )
    console.print(table)


def print_check(check_data: dict, as_json: bool) -> None:
    if as_json:
        console.print(json.dumps(check_data, indent=2))
        return

    table = Table(title=f'net-probe check: {check_data.get("target", "-")}')
    table.add_column("Probe")
    table.add_column("Target")
    table.add_column("OK")
    table.add_column("Time (ms)")
    table.add_column("Details")

    for item in check_data.get("results", []):
        table.add_row(
            str(item.get("probe", "-")),
            str(item.get("target", "-")),
            _ja_nein(bool(item.get("ok"))),
            _ms_for(item),
            _details_for(item),
        )

    console.print(table)
