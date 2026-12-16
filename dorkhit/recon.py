"""Hedef kesfi (recon): pasif alt alan adlari, canli host taramasi, Shodan InternetDB."""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Any

from .config import Config
from .engines.indexes import get_subdomains, shodan_internetdb
from .enrich import resolve_ip, verify_url
from .utils import normalize_domain


def _probe(host: str, timeout: float, insecure: bool) -> dict[str, Any]:
    ip = resolve_ip(host, timeout=min(3.0, timeout))
    attempts = [f"https://{host}", f"http://{host}"]
    last: dict[str, Any] = {}
    for url in attempts:
        info = verify_url(url, timeout=timeout, insecure=insecure)
        last = info
        if info.get("status_code"):
            return {
                "host": host, "url": info.get("final_url") or url, "ip": ip,
                "status_code": info.get("status_code"), "page_title": info.get("page_title", ""),
                "server": info.get("server", ""), "content_type": info.get("content_type", ""),
                "error": "", "elapsed": info.get("elapsed", 0.0),
            }
    return {
        "host": host, "url": attempts[0], "ip": ip, "status_code": last.get("status_code"),
        "page_title": last.get("page_title", ""), "server": last.get("server", ""),
        "content_type": last.get("content_type", ""), "error": last.get("error", "yanit yok"),
        "elapsed": last.get("elapsed", 0.0),
    }


def run_recon(config: Config, domain: str, *, live: bool = True, timeout: float = 8.0,
              workers: int = 8, max_hosts: int = 0, check_shodan: bool = True) -> dict[str, Any]:
    """Domain etrafinda pasif alt alan adi + canli host + IP zenginlestirme calistirir."""
    started = time.monotonic()
    domain = normalize_domain(domain)
    result: dict[str, Any] = {
        "domain": domain,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "subdomains": [],
        "subdomain_count": 0,
        "subdomain_source": "",
        "subdomain_notes": "",
        "hosts": [],
        "shodan": {},
        "notes": [],
    }
    if not domain:
        result["notes"].append("Gecersiz alan adi")
        return result

    subdomains, source, notes = get_subdomains(domain, timeout=max(timeout, 15.0))
    result["subdomains"] = subdomains
    result["subdomain_count"] = len(subdomains)
    result["subdomain_source"] = source
    result["subdomain_notes"] = notes
    if not subdomains:
        subdomains = [domain]
        result["subdomains"] = subdomains
        result["subdomain_count"] = len(subdomains)
        result["notes"].append("Pasif kaynaktan alt alan adi gelmedi; kok alan adi denenecek.")

    if not live:
        result["elapsed"] = round(time.monotonic() - started, 2)
        return result

    hosts = subdomains[:max_hosts] if max_hosts and max_hosts > 0 else subdomains
    insecure = bool(config.get("general.insecure", False))
    probed: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(hosts)))) as pool:
        futures = {pool.submit(_probe, host, timeout, insecure): host for host in hosts}
        for future in as_completed(futures):
            try:
                probed.append(future.result())
            except Exception as exc:
                host = futures[future]
                probed.append({"host": host, "url": "", "ip": "", "status_code": None,
                               "page_title": "", "server": "", "content_type": "", "error": str(exc), "elapsed": 0.0})
    probed.sort(key=lambda item: (item.get("status_code") is None, item.get("host", "")))
    result["hosts"] = probed
    result["live_count"] = sum(1 for item in probed if item.get("status_code"))

    if check_shodan:
        ips = sorted({item["ip"] for item in probed if item.get("ip") and not item["ip"].startswith("127.")})
        shodan: dict[str, Any] = {}
        for ip in ips[:10]:
            data = shodan_internetdb(ip, timeout=min(timeout, 8.0))
            if data:
                shodan[ip] = {
                    "ports": data.get("ports") or [],
                    "hostnames": data.get("hostnames") or [],
                    "tags": data.get("tags") or [],
                    "vulns": data.get("vulns") or [],
                    "cpes": data.get("cpes") or [],
                }
        result["shodan"] = shodan
    result["elapsed"] = round(time.monotonic() - started, 2)
    return result
