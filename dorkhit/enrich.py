"""Sonuc dogrulama ve zenginlestirme: HTTP durumu, baslik, sunucu, Wayback anlik goruntusu."""

from __future__ import annotations

import re
import time
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote

import requests

from .utils import random_ua

UA = random_ua()
_TITLE_RE = re.compile(r"(?is)<title[^>]*>(.*?)</title>")
_OG_TITLE_RE = re.compile(r'(?is)<meta[^>]+property=["\']og:title["\'][^>]+content=["\']([^"\']+)["\']')
_OG_TITLE_RE_ALT = re.compile(r'(?is)<meta[^>]+content=["\']([^"\']+)["\'][^>]+property=["\']og:title["\']')


def _clean_title(text: str) -> str:
    import html as html_lib

    text = html_lib.unescape(text or "")
    return re.sub(r"\s+", " ", text).strip()[:200]


def extract_title(body: str, content_type: str = "") -> str:
    if "html" not in (content_type or "").lower() and "<title" not in (body or "")[:5000].lower():
        return ""
    head = (body or "")[:50000]
    m = _TITLE_RE.search(head)
    if m:
        return _clean_title(m.group(1))
    for pattern in (_OG_TITLE_RE, _OG_TITLE_RE_ALT):
        m = pattern.search(head)
        if m:
            return _clean_title(m.group(1))
    return ""


def wayback_availability(url: str, timeout: float = 6.0) -> str:
    try:
        response = requests.get(
            "https://archive.org/wayback/available",
            params={"url": url},
            timeout=timeout,
            headers={"User-Agent": UA, "Accept": "application/json"},
        )
        if response.status_code == 200:
            closest = (response.json().get("archived_snapshots") or {}).get("closest") or {}
            if closest.get("available") and closest.get("url"):
                return str(closest["url"])
    except Exception:
        pass
    return ""


def verify_url(url: str, timeout: float = 10.0, insecure: bool = False, check_wayback: bool = False) -> dict[str, Any]:
    """URL'yi fiilen ziyaret eder; durum, baslik, icerik tipi ve sunucu bilgisini dondurur."""
    info: dict[str, Any] = {
        "status_code": None,
        "final_url": "",
        "content_type": "",
        "content_length": 0,
        "server": "",
        "page_title": "",
        "error": "",
        "elapsed": 0.0,
        "verified_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "wayback_url": "",
    }
    started = time.monotonic()
    try:
        response = requests.get(
            url, timeout=(5, timeout), allow_redirects=True, stream=True,
            headers={
                "User-Agent": UA,
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.7",
                "Accept-Language": "en-US,en;q=0.9",
            },
            verify=not insecure,
        )
        info["status_code"] = int(response.status_code)
        info["final_url"] = response.url
        info["content_type"] = (response.headers.get("Content-Type") or "").split(";")[0].strip()
        info["server"] = (response.headers.get("Server") or "").strip()[:80]
        try:
            info["content_length"] = int(response.headers.get("Content-Length") or 0)
        except ValueError:
            info["content_length"] = 0
        chunks: list[bytes] = []
        total = 0
        for chunk in response.iter_content(chunk_size=16384):
            if not chunk:
                continue
            chunks.append(chunk)
            total += len(chunk)
            if total >= 65536:
                break
        body = b"".join(chunks).decode(response.encoding or "utf-8", errors="ignore")
        info["page_title"] = extract_title(body, info["content_type"])
        if not info["content_length"]:
            info["content_length"] = total
        response.close()
    except requests.RequestException as exc:
        info["error"] = f"{type(exc).__name__}: {exc}"[:200]
    except Exception as exc:
        info["error"] = f"{type(exc).__name__}: {exc}"[:200]
    info["elapsed"] = round(time.monotonic() - started, 3)
    if check_wayback and not info["error"]:
        info["wayback_url"] = wayback_availability(url)
    return info


def verify_result_rows(store, rows: list[dict[str, Any]], *, workers: int = 8, timeout: float = 10.0,
                       insecure: bool = False, check_wayback: bool = False, skip_verified: bool = True) -> int:
    """Verilen sonuc satirlarini paralel dogrular ve veritabanini gunceller."""
    from concurrent.futures import ThreadPoolExecutor, as_completed

    targets = [r for r in rows if not (skip_verified and r.get("verified_at"))]
    if not targets:
        return 0
    updated = 0

    def work(row: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        url = row.get("archive_url") if row.get("source_kind") == "archive" and row.get("archive_url") else row["url"]
        info = verify_url(row["url"], timeout=timeout, insecure=insecure, check_wayback=check_wayback)
        return int(row["id"]), info

    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(targets)))) as pool:
        futures = [pool.submit(work, row) for row in targets]
        for future in as_completed(futures):
            try:
                result_id, info = future.result()
                store.update_result_verification(result_id, info)
                updated += 1
            except Exception:
                continue
    return updated


def resolve_ip(host: str, timeout: float = 3.0) -> str:
    """Hostname'i IP'ye cozer (recon icin)."""
    import socket

    old = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(timeout)
        return socket.gethostbyname(host)
    except Exception:
        return ""
    finally:
        socket.setdefaulttimeout(old)
