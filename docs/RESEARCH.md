# Research Notes

DorkHit v2.0.0 · developer [@kadirkayacan](https://github.com/kadirkayacan) · live checks: 16–17 Dec 2026

## 1. Open-source tools reviewed

| Tool | Approach | Limits / 2026 status | What DorkHit adopted |
|---|---|---|---|
| **pagodo** | Downloads exploit-db GHDB JSON; delayed Google queries with UA/proxy rotation. | Archived Nov 2026 after Google's JS-required interstitial and `/goto` changes broke `yagooglesearch`. Single engine. | GHDB catalog/download; keyless target URL discovery and local dork matching instead of scraping. |
| **go-dork** | Fast Go CLI across Google/Bing/Duck/Yahoo etc. | Regex parsing; search-dependent; no archives, validation or reports. | Pipeline-friendly `--silent`, stdin, clean reports, verification verdicts. |
| **Gdorker** | Anti-block ladder (AdsBot UA, curl_cffi, regional Googles), Bing RSS, DDG vqd, SearXNG, captcha bridge, resume, web UI. | Scraping still breaks on Google changes; results unreliable from shared IPs. | Resume, GHDB support, verification and clean reports — scraping layers removed in 2.0. |
| **dorks_hunter** | ~27 categorized dorks per domain via external `xnldorker`. | External dependency; fixed catalog. | Built-in categorized target profiles (377 dorks, 23 categories). |
| **SiteDorks** | 638 sites in 16 categories; query splitting; CSV lists. | Browser-oriented. | Removed in 1.5.0 to keep the tool focused. |
| **GooFuzz** | Official Google CSE API with bash/jq. | CSE quota only. | Optional Google CSE client; target scans also work without any key. |
| **Fast Google Dorks Scan** | Automated per-site dork combinations. | Google-scraping dependent. | Profile-based target scans + URL inventory discovery. |

## 2. Live endpoint observations (data-center IP, Dec 2026)

| Endpoint | Observation | DorkHit handling |
|---|---|---|
| Google direct search | 429 redirect to `/sorry/` captcha; `udm=14` also 429. | Direct scraper removed in 2.0. Google CSE JSON API is the supported Google path. |
| Google CSE JSON API | Requires key. | Optional first-class search source (`GOOGLE_API_KEY` + `GOOGLE_CX`); quota errors disable CSE for the rest of the scan. |
| DuckDuckGo (vqd/lite/HTML) | Connect timeouts or 202 anomaly wall from shared IPs. | Engine removed in 2.0. |
| Bing RSS/HTML | RSS empty for `site:` queries and returned unrelated sites for dorks; HTML returned a JS shell with zero organic results. | Engine removed in 2.0; poisoned results no longer create fake findings. |
| Brave / Mojeek / Yahoo | Brave 429, Mojeek captcha/403, Yahoo HTTP 500. | Engines removed in 2.0. |
| SearXNG public instances | 30 healthy instances probed: all returned 429, challenge/202/403 or empty pages. | Engine removed in 2.0. |
| Startpage / Ecosia / Yandex / Qwant / Wiby | Anubis wall, firewall, captcha, 403, small-web index. | Removed earlier (1.5.0). |
| Common Crawl index | `collinfo.json` works, but CDX queries returned 504/timeouts repeatedly. | Removed from scan discovery and recon defaults in 2.0. |
| URLScan Search API | Base `page.domain:target` returns up to 100 recent scans; targeted `(page.domain:target ...) AND (filename:term ...)` returns pages containing dork URL terms; `/login`, `/admin`, `.env`, etc. found for test domains. | Primary index source; base inventory + targeted batches derived from `inurl:`/`ext:` dorks. |
| Wayback CDX | `url=target/*` returns JSON (e.g. owasp.org 1,942 URLs in ~2 s); intermittent timeouts/503 on large/spammy domains. | Parallel source with 8 s cap; status reported per source; never blocks other sources. |
| Live robots.txt / sitemap / homepage | 200 and parseable for typical targets (owasp.org 98 URLs, iana.org 21 URLs). | Live discovery source: robots.txt, sitemap index/urlsets (gzip), homepage title and internal links. |
| certspotter / hackertarget / rapiddns / urlscan / subdomain.center | All returned subdomains (subdomain.center returned 500 hosts for example.com, once 503 "server busy"). | Passive recon sources with per-source status. |
| crt.sh / wayback (subdomains) | Transient 502/timeouts. | Fallback sources; errors reported per source. |
| OTX / VirusTotal | Require API keys. | Optional recon sources. |
| Google & Cloudflare DoH | 200 JSON for A/AAAA/MX/NS/TXT. | `DohResolver` with fallback + cache. |
| exploit-db GHDB | 200; 7,944 dorks. | `dorkhit dorks update`. |
| NVD API 2.0 / CISA KEV / FIRST EPSS | 200; CVE-2024-3400 CVSS 10.0, in KEV with ransomware use, EPSS ~1.0; nonexistent ID returns zero results. | Explicit `dorkhit cve` lookups with 7-day cache. |

## 3. Design conclusions (v2.0.0)

- **Stop fighting anti-bot walls.** Scraping search engines from shared IPs produces constant blocked/rate-limit noise and empty scans. Remove the scrapers and focus on sources that work without keys.
- **Research the target, don't ask the user to.** Build a target URL inventory once per scan from URLScan, Wayback and the target's own robots/sitemaps/homepage; evaluate every dork locally against it; verify matched URLs and attach evidence-based verdicts.
- **Increase coverage with targeted queries.** URLScan filename queries are generated from each dork's `inurl:`/`ext:` terms, and live sitemap/homepage links add fresh URLs that archives may not contain.
- **Keep one optional premium path.** Google Programmable Search keys add live global web search and broad content matching; without keys, target scans remain fully functional.
- **Be honest and conservative.** Report per-source inventory counts/errors, classify verification results conservatively, never print secret values, and never attach unrelated CVEs to shared IPs.
- **Keep the tool small.** Two runtime dependencies (`requests`, `rich`), nine focused commands, one clear scan flow, and developer credit in every human-readable output.
