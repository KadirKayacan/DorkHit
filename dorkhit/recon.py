"""Target recon: subdomains, DNS records, live hosts, technology stack and Shodan InternetDB."""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Any

from .config import Config
from .engines.indexes import shodan_internetdb
from .enrich import resolve_ip, verify_url
from .subdomains import DohResolver, enumerate_subdomains, load_wordlist
from .utils import beautiful_host, normalize_domain


def _cfg_secret(config: Any, key: str) -> str:
    """Reads Config.secret when available, otherwise config.get or an environment variable."""
    candidates = (f"keys.{key}_api_key", f"keys.{key}")
    try:
        if hasattr(config, "secret"):
            for path in candidates:
                value = str(config.secret(path) or "").strip()
                if value:
                    return value
    except Exception:
        pass
    try:
        if hasattr(config, "get"):
            for path in candidates:
                value = config.get(path, "")
                if value:
                    return str(value).strip()
    except Exception:
        pass
    import os
    return str(os.environ.get(key.upper() + "_API_KEY", "") or "").strip()


def _search_subdomains(config: Config, domain: str, limit: int = 50) -> tuple[list[str], str]:
    """Collects `*.domain` hosts using search-engine dorks (site:*.domain -site:www...)."""
    try:
        from .engines import EngineManager
        manager = EngineManager(config)
    except Exception as exc:
        return [], f"could not start search engine: {type(exc).__name__}: {exc}"[:120]
    query = f"site:*.{domain} -site:www.{domain} -site:{domain}"
    try:
        result = manager.search_chain(query, engine="multi", pages=1, limit=limit, allow_fallback=True)
        try:
            manager.save_stats()
        except Exception:
            pass
    except Exception as exc:
        return [], f"search error: {type(exc).__name__}: {exc}"[:120]
    hosts: set[str] = set()
    for item in result.results:
        candidates = [item.domain, beautiful_host(item.url)]
        for host in candidates:
            host = str(host or "").lower().strip(".")
            if host and host != domain and host.endswith("." + domain):
                hosts.add(host)
    note = "" if hosts else "no subdomains found in search results"
    return sorted(hosts), note


def _tls_info(host: str, timeout: float = 5.0) -> dict[str, Any]:
    """Inspects the TLS certificate of host:443 (issuer, subject, expiry days, SAN count)."""
    import socket
    import ssl
    from datetime import datetime, timezone

    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=min(timeout, 5.0)) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert() or {}
        if not cert:
            return {}
        issuer = {k: v for rdn in cert.get("issuer", ()) for k, v in rdn}
        subject = {k: v for rdn in cert.get("subject", ()) for k, v in rdn}
        not_after = str(cert.get("notAfter") or "")
        days_left: int | None = None
        if not_after:
            try:
                expires = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                days_left = int((expires - datetime.now(timezone.utc)).days)
            except ValueError:
                days_left = None
        return {
            "issuer": issuer.get("organizationName") or issuer.get("commonName") or "",
            "subject": subject.get("commonName") or "",
            "not_after": not_after,
            "days_left": days_left,
            "san_count": len(cert.get("subjectAltName") or ()),
        }
    except Exception:
        return {}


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
                "security_headers": info.get("security_headers") or {},
                "tls": _tls_info(host, timeout=timeout) if url.startswith("https://") else {},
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
        "security_headers": last.get("security_headers") or {},
        "tls": {},
        "takeover_candidate": bool(meta.get("takeover_candidate")),
        "takeover_service": meta.get("takeover_service") or "",
        "error": last.get("error", "no response"),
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
    search_subs: bool = False,
) -> dict[str, Any]:
    """Runs passive/active subdomain, DNS, live host and IP enrichment for a domain."""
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
        "search_subs": {"enabled": False, "found": 0, "note": ""},
        "hosts": [],
        "shodan": {},
        "notes": [],
        "live_count": 0,
    }
    if not domain:
        result["notes"].append("Invalid domain")
        result["elapsed"] = round(time.monotonic() - started, 2)
        return result

    api_keys = {
        "virustotal": _cfg_secret(config, "virustotal"),
        "otx": _cfg_secret(config, "otx"),
        "shodan": _cfg_secret(config, "shodan"),
    }
    extra_hosts: list[str] | None = None
    search_info: dict[str, Any] = {"enabled": bool(search_subs), "found": 0, "note": ""}
    if search_subs:
        extra_hosts, search_note = _search_subdomains(config, domain)
        search_info["found"] = len(extra_hosts)
        search_info["note"] = search_note
        if search_note:
            result["notes"].append(search_note)

    enumeration = enumerate_subdomains(
        domain,
        sources=sources,
        timeout=max(timeout, 6.0),
        brute=brute,
        wordlist=wordlist,
        resolver=DohResolver(timeout=min(max(timeout, 3.0), 8.0)),
        resolve_dns=resolve_dns,
        brute_workers=max(8, workers * 2),
        passive_workers=min(8, max(3, workers)),
        max_dns_hosts=max_dns_hosts,
        api_keys=api_keys,
        extra_hosts=extra_hosts or None,
    )
    for key in ("subdomains", "subdomain_count", "subdomain_source", "subdomain_notes", "subdomain_details",
                "sources", "dns", "wildcard", "bruteforce"):
        result[key] = enumeration.get(key, result[key])
    result["search_subs"] = search_info
    if enumeration.get("subdomain_notes"):
        result["notes"].append(enumeration["subdomain_notes"])
    if result["subdomain_count"] == 0:
        result["notes"].append("No subdomains were found by passive sources.")

    if not live:
        result["elapsed"] = round(time.monotonic() - started, 2)
        return result

    # Apex + discovered subdomains (apex is always probed first)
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
    # Apex first, then the rest alphabetically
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
