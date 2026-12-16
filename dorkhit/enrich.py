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


_TECH_HEADER_NAMES = {
    "server", "x-powered-by", "via", "x-generator", "x-vercel-id", "x-vercel-cache", "cf-ray",
    "x-amz-cf-id", "x-amz-cf-pop", "x-fastly-request-id", "x-served-by", "x-github-request-id",
    "x-nextjs-cache", "x-nextjs-prerender", "x-shopify-stage", "x-drupal-cache", "x-drupal-dynamic-cache",
    "x-azure-ref", "x-msedge-ref", "x-envoy-upstream-service-time", "x-litespeed-cache", "x-jenkins",
    "x-elastic-product", "x-kibana-version", "x-cache", "x-amz-request-id", "x-amzn-requestid",
    "x-frame-options", "x-aspnet-version", "x-aspnetmvc-version", "x-mod-pagespeed", "x-proxy-cache",
    "x-cdn", "x-sucuri-id", "x-powered-by", "x-runtime", "x-request-id", "x-correlation-id",
}

_SERVER_TECH = [
    ("cloudflare", "Cloudflare"), ("nginx", "Nginx"), ("apache", "Apache"), ("openresty", "OpenResty"),
    ("litespeed", "LiteSpeed"), ("lighttpd", "Lighttpd"), ("caddy", "Caddy"), ("microsoft-iis", "IIS"),
    ("iis", "IIS"), ("gunicorn", "Gunicorn"), ("uvicorn", "Uvicorn"), ("waitress", "Waitress"),
    ("envoy", "Envoy"), ("istio", "Istio"), ("amazons3", "Amazon S3"), ("amazon s3", "Amazon S3"),
    ("cloudfront", "Amazon CloudFront"), ("gws", "Google Web Server"), ("google frontend", "Google Frontend"),
    ("akamai", "Akamai"), ("vercel", "Vercel"), ("netlify", "Netlify"), ("github.com", "GitHub Pages"),
    ("tomcat", "Apache Tomcat"), ("coyote", "Apache Tomcat"), ("jetty", "Jetty"), ("kestrel", "Kestrel"),
    ("werkzeug", "Werkzeug/Flask"), ("express", "Express"), ("heroku", "Heroku"), ("sucuri", "Sucuri"),
    ("bigip", "F5 BIG-IP"), ("nginx-ingress", "NGINX Ingress"), ("traefik", "Traefik"),
]

_HEADER_TECH = [
    ("cf-ray", "Cloudflare"), ("x-amz-cf-id", "Amazon CloudFront"), ("x-amz-cf-pop", "Amazon CloudFront"),
    ("x-vercel-id", "Vercel"), ("x-vercel-cache", "Vercel"), ("x-nf-request-id", "Netlify"),
    ("x-github-request-id", "GitHub Pages"), ("x-fastly-request-id", "Fastly"), ("x-served-by", "Fastly/CDN"),
    ("x-azure-ref", "Azure"), ("x-msedge-ref", "Azure Edge"), ("x-shopify-stage", "Shopify"),
    ("x-nextjs-cache", "Next.js"), ("x-nextjs-prerender", "Next.js"), ("x-drupal-cache", "Drupal"),
    ("x-drupal-dynamic-cache", "Drupal"), ("x-litespeed-cache", "LiteSpeed"), ("x-jenkins", "Jenkins"),
    ("x-elastic-product", "Elasticsearch"), ("x-envoy-upstream-service-time", "Envoy"),
    ("x-aspnet-version", "ASP.NET"), ("x-aspnetmvc-version", "ASP.NET MVC"), ("x-mod-pagespeed", "mod_pagespeed"),
    ("x-sucuri-id", "Sucuri"), ("x-amz-request-id", "Amazon S3/CloudFront"),
]

_BODY_TECH = [
    (r"wp-content|wp-includes|wp-json|/wp-admin/", "WordPress"),
    (r"/_next/static|__NEXT_DATA__|__next_f", "Next.js"),
    (r"__NUXT__|/_nuxt/", "Nuxt"),
    (r"ng-version|ng-app=|angular\.min\.js", "Angular"),
    (r"data-reactroot|react\.production|react-dom|__REACT_DEVTOOLS", "React"),
    (r"vue(\.min)?\.js|data-v-[0-9a-f]{6,}|__VUE__", "Vue.js"),
    (r"Drupal\.settings|sites/default/files|drupal\.js", "Drupal"),
    (r"/media/jui/|option=com_|joomla", "Joomla"),
    (r"Magento|mage/cookies|static/version\d+/frontend", "Magento"),
    (r"cdn\.shopify\.com|Shopify\.theme|window\.Shopify", "Shopify"),
    (r"ghost-url|content=\"Ghost", "Ghost"),
    (r"laravel_session|XSRF-TOKEN|Laravel", "Laravel"),
    (r"swagger-ui|SwaggerUIBundle", "Swagger UI"),
    (r"GraphiQL|graphiql", "GraphiQL"),
    (r"Jenkins|hudson", "Jenkins"),
    (r"grafana|Grafana", "Grafana"),
    (r"kibana|Kibana", "Kibana"),
    (r"Prometheus Time Series|prometheus", "Prometheus"),
    (r"phpMyAdmin", "phpMyAdmin"),
    (r"Apache Tomcat|tomcat", "Apache Tomcat"),
    (r"jquery(\.min)?\.js", "jQuery"),
    (r"bootstrap(\.min)?\.(css|js)", "Bootstrap"),
    (r"phpinfo\(\)|PHP Version", "PHP"),
    (r"X-Powered-By:\s*Express|express", "Express"),
]


def detect_tech(headers: dict[str, str] | None = None, body: str = "", title: str = "") -> list[str]:
    """HTTP basliklari, govde ve basliktan teknoloji yigini cikarir (kaba parmak izi)."""
    headers = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    found: list[str] = []

    def add(name: str) -> None:
        if name and name not in found:
            found.append(name)

    server = headers.get("server", "").lower()
    for needle, name in _SERVER_TECH:
        if needle in server:
            add(name)
    powered = headers.get("x-powered-by", "").lower()
    if powered:
        if "php" in powered:
            add("PHP")
        if "asp.net" in powered:
            add("ASP.NET")
        if "express" in powered:
            add("Express")
        if "next.js" in powered:
            add("Next.js")
        if "servlet" in powered or "jsp" in powered:
            add("Java Servlet")
        if "django" in powered:
            add("Django")
        add("X-Powered-By: " + powered[:40])
    via = headers.get("via", "").lower()
    if "vegur" in via or "heroku" in headers.get("x-request-id", "").lower():
        add("Heroku")
    if "cloudfront" in via or "cloudfront" in headers.get("x-cache", "").lower():
        add("Amazon CloudFront")
    for header_name, name in _HEADER_TECH:
        if header_name in headers:
            add(name)
    generator = headers.get("x-generator", "")
    if generator:
        add("Generator: " + generator[:40])
    cookies = headers.get("set-cookie", "").lower()
    if cookies:
        if "phpsessid" in cookies:
            add("PHP")
        if "jsessionid" in cookies:
            add("Java")
        if "csrftoken" in cookies and "django" in body.lower():
            add("Django")
        if "laravel_session" in cookies or "xsrf-token" in cookies:
            add("Laravel")
        if "asp.net_sessionid" in cookies:
            add("ASP.NET")
        if "wordpress_" in cookies or "wp-settings" in cookies:
            add("WordPress")
        if "connect.sid" in cookies:
            add("Express")
    sample = ((body or "")[:30000] + "\n" + (title or "")).lower()
    for pattern, name in _BODY_TECH:
        if re.search(pattern.lower(), sample):
            add(name)
    return found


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
        "tech": [],
        "headers": {},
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
        full_headers = {str(k).lower(): str(v) for k, v in response.headers.items()}
        info["headers"] = {k: v for k, v in full_headers.items() if k in _TECH_HEADER_NAMES}
        info["headers"]["set-cookie"] = "; ".join(
            part.split("=", 1)[0].strip() for part in (response.headers.get("Set-Cookie") or "").split(",") if "=" in part
        ) if response.headers.get("Set-Cookie") else ""
        info["tech"] = detect_tech(full_headers, body, info["page_title"])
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
