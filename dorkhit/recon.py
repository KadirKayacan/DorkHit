"""Hedef kesfi (recon): alt alan adlari, DNS kayitlari, canli hostlar, teknoloji ve Shodan InternetDB."""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Any

from .config import Config
from .engines.indexes import shodan_internetdb
from .enrich import resolve_ip, verify_url
from .subdomains import DohResolver, enumerate_subdomains, load_wordlist
from .utils import normalize_domain


def _probe(host: str, timeout: float, insecure: bool, meta: dict[str, Any] | None = None,
           resolve_ip_enabled: bool = True) -> dict[str, Any]:
    ip = resolve_ip(host, timeout=min(3.0, timeout)) if resolve_ip_enabled else ""
    attempts = [f"https://{host}", f"http://{host}"]
    last: dict[str, Any] = {}
    for url in attempts:
        info = verify_url(url, timeout=timeout, insecure=insecure)
        last = info
        if info.get("status_code"):
            meta = meta or {}
            return {
                "host": host,
                "url": info.get("final_url") or url,
                "ip": ip or (meta.get("ips") or [""])[0],
                "ips": sorted(set(meta.get("ips") or []) | ({ip} if ip else set())),
                "cnames": list(meta.get("cnames") or []),
                "sources": list(meta.get("sources") or []),
                "status_code": info.get("status_code"),
                "page_title": info.get("page_title", ""),
                "server": info.get("server", ""),
                "tech": info.get("tech") or [],
                "content_type": info.get("content_type", ""),
                "takeover_candidate": bool(meta.get("takeover_candidate")),
                "takeover_service": meta.get("takeover_service") or "",
                "error": "",
                "elapsed": info.get("elapsed", 0.0),
            }
    meta = meta or {}
    return {
        "host": host,
        "url": attempts[0],
        "ip": ip or (meta.get("ips") or [""])[0],
        "ips": sorted(set(meta.get("ips") or []) | ({ip} if ip else set())),
        "cnames": list(meta.get("cnames") or []),
        "sources": list(meta.get("sources") or []),
        "status_code": last.get("status_code"),
        "page_title": last.get("page_title", ""),
        "server": last.get("server", ""),
        "tech": last.get("tech") or [],
        "content_type": last.get("content_type", ""),
        "takeover_candidate": bool(meta.get("takeover_candidate")),
        "takeover_service": meta.get("takeover_service") or "",
        "error": last.get("error", "yanit yok"),
        "elapsed": last.get("elapsed", 0.0),
    }


def run_recon(
    config: Config,
    domain: str,
    *,
    live: bool = True,
    timeout: float = 8.0,
    workers: int = 8,
    max_hosts: int = 0,
    check_shodan: bool = True,
    brute: bool = False,
    wordlist: str | None = None,
    sources: list[str] | None = None,
    resolve_dns: bool = True,
    max_dns_hosts: int = 250,
) -> dict[str, Any]:
    """Domain etrafinda pasif/aktif alt alan adi, DNS, canli host ve IP zenginlestirmesi calistirir."""
    started = time.monotonic()
    domain = normalize_domain(domain)
    result: dict[str, Any] = {
        "domain": domain,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "subdomains": [],
        "subdomain_count": 0,
        "subdomain_source": "",
        "subdomain_notes": "",
        "subdomain_details": [],
        "sources": {},
        "dns": {},
        "wildcard": {"detected": False, "ips": [], "cnames": []},
        "bruteforce": {"enabled": False, "wordlist_size": 0, "checked": 0, "found": 0},
        "hosts": [],
        "shodan": {},
        "notes": [],
        "live_count": 0,
    }
    if not domain:
        result["notes"].append("Gecersiz alan adi")
        result["elapsed"] = round(time.monotonic() - started, 2)
        return result

    enumeration = enumerate_subdomains(
        domain,
        sources=sources,
        timeout=max(timeout, 6.0),
        brute=brute,
        wordlist=wordlist,
        resolver=DohResolver(timeout=min(max(timeout, 3.0), 8.0)),
        resolve_dns=resolve_dns,
        brute_workers=max(8, workers * 2),
        passive_workers=min(6, max(2, workers)),
        max_dns_hosts=max_dns_hosts,
    )
    for key in ("subdomains", "subdomain_count", "subdomain_source", "subdomain_notes", "subdomain_details",
                "sources", "dns", "wildcard", "bruteforce"):
        result[key] = enumeration.get(key, result[key])
    if enumeration.get("subdomain_notes"):
        result["notes"].append(enumeration["subdomain_notes"])
    if result["subdomain_count"] == 0:
        result["notes"].append("Pasif kaynaklardan alt alan adi gelmedi.")

    if not live:
        result["elapsed"] = round(time.monotonic() - started, 2)
        return result

    # Apex + bulunan alt alan adlari (apex her zaman ilk sirada denenir)
    details = {d["host"]: d for d in result.get("subdomain_details") or []}
    hosts_to_probe = [domain] + [h for h in result.get("subdomains") or [] if h != domain]
    if max_hosts and max_hosts > 0:
        hosts_to_probe = hosts_to_probe[:max_hosts]
    insecure = bool(config.get("general.insecure", False))
    probed: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(hosts_to_probe)))) as pool:
        futures = {
            pool.submit(_probe, host, timeout, insecure, details.get(host, {})): host
            for host in hosts_to_probe
        }
        for future in as_completed(futures):
            host = futures[future]
            try:
                probed.append(future.result())
            except Exception as exc:
                probed.append({"host": host, "url": "", "ip": "", "ips": [], "cnames": [], "sources": [],
                               "status_code": None, "page_title": "", "server": "", "tech": [], "content_type": "",
                               "takeover_candidate": False, "takeover_service": "", "error": str(exc), "elapsed": 0.0})
    # Apex once, sonra bulunanlar alfabetik
    probed.sort(key=lambda item: (item.get("host") != domain, item.get("host", "")))
    result["hosts"] = probed
    result["live_count"] = sum(1 for item in probed if item.get("status_code"))

    if check_shodan:
        ips: list[str] = []
        for item in probed:
            for ip in [item.get("ip")] + list(item.get("ips") or []):
                if ip and ip not in ips and not ip.startswith("127."):
                    ips.append(ip)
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


__all__ = ["run_recon", "load_wordlist"]
