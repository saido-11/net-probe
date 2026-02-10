# net-probe

[![CI](https://github.com/said/net-probe/actions/workflows/ci.yml/badge.svg)](https://github.com/said/net-probe/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)

Small CLI for quick network checks:
- DNS resolve time
- TCP connect time
- HTTP GET total time

Uses `typer`, `httpx`, `rich`, and stdlib `socket`.

## Motivation

Sometimes the internet just *feels* slow — but it’s unclear whether the issue is DNS, the TCP handshake, or the HTTP request itself.
I wanted a quick “what’s broken?” check I can run in 5 seconds.

So I built **net-probe**: a tiny CLI that measures DNS resolve time, TCP connect time, and HTTP GET time — with a clean table output and optional JSON.

## Demo

![Demo](docs/demo.png)

## Quick start

```bash
net-probe dns google.com
net-probe tcp google.com 443
net-probe http https://example.com
```

## Install

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e .
```

## Roadmap

- [ ] ping/icmp probe (if permissions allow)
- [ ] JSON output mode
- [ ] export results (csv)

## Dev

```bash
pip install -e ".[dev]"
ruff check .
pytest -q
```
