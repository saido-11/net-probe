# net-probe

Small CLI for quick network checks:
- DNS resolve time
- TCP connect time
- HTTP GET total time

## Demo

![Demo](docs/demo.png)

dns / tcp / http probes.

Uses `typer`, `httpx`, `rich`, and stdlib `socket`.

## Install

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e .
```

## Quick examples

```bash
net-probe dns example.com
net-probe tcp example.com 443
net-probe http https://example.com
net-probe check https://example.com
```

JSON output + custom timeout:

```bash
net-probe --json --timeout 3 dns example.com
```

## Dev

```bash
pip install -e ".[dev]"
ruff check .
pytest -q
```

Tests are fully mocked for DNS/TCP/HTTP calls and do not hit the network.
