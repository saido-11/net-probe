from __future__ import annotations

import socket
from types import SimpleNamespace

from net_probe import probes


def test_probe_dns_ok(monkeypatch):
    fake_infos = [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0)),
        (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2606:2800:220:1:248:1893:25c8:1946", 0)),
    ]
    monkeypatch.setattr(probes.socket, "getaddrinfo", lambda *_args, **_kwargs: fake_infos)
    data = probes.probe_dns("example.com", timeout_s=2)
    assert data["ok"] is True
    assert data["probe"] == "dns"
    assert data["ips"] == ["2606:2800:220:1:248:1893:25c8:1946", "93.184.216.34"]


def test_probe_tcp_ok(monkeypatch):
    class DummyConn:
        def __enter__(self):
            return self

        def __exit__(self, *_exc):
            return False

    def fake_create_connection(addr, timeout):
        assert addr == ("example.com", 443)
        assert timeout == 3
        return DummyConn()

    monkeypatch.setattr(probes.socket, "create_connection", fake_create_connection)
    data = probes.probe_tcp("example.com", 443, timeout_s=3)
    assert data["ok"] is True
    assert data["port"] == 443


def test_probe_http_ok(monkeypatch):
    class DummyClient:
        def __init__(self, timeout, follow_redirects):
            assert timeout == 4
            assert follow_redirects is True

        def __enter__(self):
            return self

        def __exit__(self, *_exc):
            return False

        def get(self, url):
            assert url == "https://example.com"
            return SimpleNamespace(status_code=200)

    monkeypatch.setattr(probes.httpx, "Client", DummyClient)
    data = probes.probe_http("https://example.com", timeout_s=4)
    assert data["ok"] is True
    assert data["status_code"] == 200


def test_probe_check_url_calls_dns_tcp_http(monkeypatch):
    calls = []

    def fake_dns(host, timeout_s):
        calls.append(("dns", host, timeout_s))
        return {"probe": "dns", "target": host, "ok": True, "resolve_ms": 1.0, "ips": ["1.1.1.1"]}

    def fake_tcp(host, port, timeout_s):
        calls.append(("tcp", host, port, timeout_s))
        return {
            "probe": "tcp",
            "target": f"{host}:{port}",
            "host": host,
            "port": port,
            "ok": True,
            "connect_ms": 2.0,
        }

    def fake_http(url, timeout_s):
        calls.append(("http", url, timeout_s))
        return {
            "probe": "http",
            "target": url,
            "ok": True,
            "status_code": 200,
            "total_ms": 3.0,
        }

    monkeypatch.setattr(probes, "probe_dns", fake_dns)
    monkeypatch.setattr(probes, "probe_tcp", fake_tcp)
    monkeypatch.setattr(probes, "probe_http", fake_http)

    out = probes.probe_check("https://example.com/path", timeout_s=9)
    assert out["kind"] == "url"
    assert [x[0] for x in calls] == ["dns", "tcp", "http"]
    assert calls[1][2] == 443
    assert len(out["results"]) == 3


def test_probe_check_host_calls_dns_tcp(monkeypatch):
    calls = []

    def fake_dns(host, timeout_s):
        calls.append(("dns", host, timeout_s))
        return {"probe": "dns", "target": host, "ok": True, "resolve_ms": 1.0, "ips": ["1.1.1.1"]}

    def fake_tcp(host, port, timeout_s):
        calls.append(("tcp", host, port, timeout_s))
        return {
            "probe": "tcp",
            "target": f"{host}:{port}",
            "host": host,
            "port": port,
            "ok": True,
            "connect_ms": 2.0,
        }

    monkeypatch.setattr(probes, "probe_dns", fake_dns)
    monkeypatch.setattr(probes, "probe_tcp", fake_tcp)

    out = probes.probe_check("example.com", timeout_s=8)
    assert out["kind"] == "host"
    assert [x[0] for x in calls] == ["dns", "tcp"]
    assert calls[1][2] == 443
    assert len(out["results"]) == 2
