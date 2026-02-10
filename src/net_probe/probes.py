from __future__ import annotations

import socket
import time
from urllib.parse import urlparse

import httpx


def _now_ms() -> float:
    return time.perf_counter() * 1000


def _safe_error(exc: Exception) -> str:
    return str(exc) if str(exc) else exc.__class__.__name__


def probe_dns(ziel_host: str, timeout_s: float = 5.0) -> dict:
    start_ms = _now_ms()
    alt_timeout = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout_s)
    try:
        infos = socket.getaddrinfo(ziel_host, None)
        antwort_ms = _now_ms() - start_ms
        ips = sorted({item[4][0] for item in infos if item[4]})
        return {
            "probe": "dns",
            "target": ziel_host,
            "ok": True,
            "resolve_ms": round(antwort_ms, 2),
            "ips": ips,
        }
    except Exception as exc:  # noqa: BLE001
        antwort_ms = _now_ms() - start_ms
        return {
            "probe": "dns",
            "target": ziel_host,
            "ok": False,
            "resolve_ms": round(antwort_ms, 2),
            "ips": [],
            "error": _safe_error(exc),
        }
    finally:
        socket.setdefaulttimeout(alt_timeout)


def probe_tcp(ziel_host: str, ziel_port: int, timeout_s: float = 5.0) -> dict:
    start_ms = _now_ms()
    try:
        with socket.create_connection((ziel_host, ziel_port), timeout=timeout_s):
            pass
        antwort_ms = _now_ms() - start_ms
        return {
            "probe": "tcp",
            "target": f"{ziel_host}:{ziel_port}",
            "host": ziel_host,
            "port": ziel_port,
            "ok": True,
            "connect_ms": round(antwort_ms, 2),
        }
    except Exception as exc:  # noqa: BLE001
        antwort_ms = _now_ms() - start_ms
        return {
            "probe": "tcp",
            "target": f"{ziel_host}:{ziel_port}",
            "host": ziel_host,
            "port": ziel_port,
            "ok": False,
            "connect_ms": round(antwort_ms, 2),
            "error": _safe_error(exc),
        }


def probe_http(url: str, timeout_s: float = 5.0) -> dict:
    start_ms = _now_ms()
    try:
        with httpx.Client(timeout=timeout_s, follow_redirects=True) as client:
            resp = client.get(url)
        antwort_ms = _now_ms() - start_ms
        return {
            "probe": "http",
            "target": url,
            "ok": True,
            "status_code": resp.status_code,
            "total_ms": round(antwort_ms, 2),
        }
    except Exception as exc:  # noqa: BLE001
        antwort_ms = _now_ms() - start_ms
        return {
            "probe": "http",
            "target": url,
            "ok": False,
            "status_code": None,
            "total_ms": round(antwort_ms, 2),
            "error": _safe_error(exc),
        }


def probe_check(target: str, timeout_s: float = 5.0) -> dict:
    runs: list[dict] = []
    if target.startswith(("http://", "https://")):
        parsed = urlparse(target)
        ziel_host = parsed.hostname or target
        port = 443 if parsed.scheme == "https" else 80
        runs.append(probe_dns(ziel_host, timeout_s=timeout_s))
        runs.append(probe_tcp(ziel_host, port, timeout_s=timeout_s))
        runs.append(probe_http(target, timeout_s=timeout_s))
        return {"probe": "check", "target": target, "kind": "url", "results": runs}

    runs.append(probe_dns(target, timeout_s=timeout_s))
    runs.append(probe_tcp(target, 443, timeout_s=timeout_s))
    return {"probe": "check", "target": target, "kind": "host", "results": runs}
