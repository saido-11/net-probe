from __future__ import annotations

import json

from typer.testing import CliRunner

from net_probe import cli

runner = CliRunner()


def test_dns_command_calls_probe(monkeypatch):
    seen = {}

    def fake_probe_dns(host, timeout_s):
        seen["host"] = host
        seen["timeout_s"] = timeout_s
        return {
            "probe": "dns",
            "target": host,
            "ok": True,
            "resolve_ms": 1.1,
            "ips": ["1.1.1.1"],
        }

    monkeypatch.setattr(cli.probes, "probe_dns", fake_probe_dns)
    result = runner.invoke(cli.app, ["--timeout", "7", "dns", "example.com"])
    assert result.exit_code == 0
    assert seen == {"host": "example.com", "timeout_s": 7.0}


def test_tcp_command_calls_probe(monkeypatch):
    seen = {}

    def fake_probe_tcp(host, port, timeout_s):
        seen["host"] = host
        seen["port"] = port
        seen["timeout_s"] = timeout_s
        return {
            "probe": "tcp",
            "target": f"{host}:{port}",
            "host": host,
            "port": port,
            "ok": True,
            "connect_ms": 2.2,
        }

    monkeypatch.setattr(cli.probes, "probe_tcp", fake_probe_tcp)
    result = runner.invoke(cli.app, ["--timeout", "6", "tcp", "example.com", "443"])
    assert result.exit_code == 0
    assert seen == {"host": "example.com", "port": 443, "timeout_s": 6.0}


def test_http_command_calls_probe(monkeypatch):
    seen = {}

    def fake_probe_http(url, timeout_s):
        seen["url"] = url
        seen["timeout_s"] = timeout_s
        return {"probe": "http", "target": url, "ok": True, "status_code": 200, "total_ms": 3.3}

    monkeypatch.setattr(cli.probes, "probe_http", fake_probe_http)
    result = runner.invoke(cli.app, ["--timeout", "5", "http", "https://example.com"])
    assert result.exit_code == 0
    assert seen == {"url": "https://example.com", "timeout_s": 5.0}


def test_check_command_calls_probe(monkeypatch):
    seen = {}

    def fake_probe_check(target, timeout_s):
        seen["target"] = target
        seen["timeout_s"] = timeout_s
        return {
            "probe": "check",
            "target": target,
            "kind": "host",
            "results": [
                {
                    "probe": "dns",
                    "target": target,
                    "ok": True,
                    "resolve_ms": 1.0,
                    "ips": ["1.1.1.1"],
                },
                {
                    "probe": "tcp",
                    "target": f"{target}:443",
                    "host": target,
                    "port": 443,
                    "ok": True,
                    "connect_ms": 2.0,
                },
            ],
        }

    monkeypatch.setattr(cli.probes, "probe_check", fake_probe_check)
    result = runner.invoke(cli.app, ["--timeout", "4", "check", "example.com"])
    assert result.exit_code == 0
    assert seen == {"target": "example.com", "timeout_s": 4.0}


def test_json_output_dns(monkeypatch):
    def fake_probe_dns(host, timeout_s):
        return {
            "probe": "dns",
            "target": host,
            "ok": True,
            "resolve_ms": 1.23,
            "ips": ["1.1.1.1", "8.8.8.8"],
        }

    monkeypatch.setattr(cli.probes, "probe_dns", fake_probe_dns)
    result = runner.invoke(cli.app, ["--json", "dns", "example.com"])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["probe"] == "dns"
    assert payload["target"] == "example.com"
    assert payload["ips"] == ["1.1.1.1", "8.8.8.8"]


def test_json_output_check(monkeypatch):
    def fake_probe_check(target, timeout_s):
        return {
            "probe": "check",
            "target": target,
            "kind": "url",
            "results": [
                {
                    "probe": "dns",
                    "target": "example.com",
                    "ok": True,
                    "resolve_ms": 1.0,
                    "ips": ["1.1.1.1"],
                },
                {
                    "probe": "tcp",
                    "target": "example.com:443",
                    "host": "example.com",
                    "port": 443,
                    "ok": True,
                    "connect_ms": 2.0,
                },
                {
                    "probe": "http",
                    "target": "https://example.com",
                    "ok": True,
                    "status_code": 200,
                    "total_ms": 3.0,
                },
            ],
        }

    monkeypatch.setattr(cli.probes, "probe_check", fake_probe_check)
    result = runner.invoke(cli.app, ["--json", "check", "https://example.com"])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["probe"] == "check"
    assert payload["kind"] == "url"
    assert len(payload["results"]) == 3
