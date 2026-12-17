# Research Notes

DorkHit v2.4.0 · developer [@kadirkayacan](https://github.com/kadirkayacan) · live checks: 16–17 Dec 2026

These notes summarize the open-source tools reviewed and the live endpoint observations that shaped the current design. The tool has evolved since the original v2.0 audit; each observation includes the v2.3 handling.

## 1. Open-source tools reviewed

| Tool | Approach | Limits / 2026 status | What DorkHit adopted |
|---|---|---|---|
| **pagodo** | Downloads exploit-db GHDB JSON; delayed Google queries with UA/proxy rotation. | Archived Nov 2026 after Google's JS-required interstitial and `/goto` changes broke `yagooglesearch`. Single engine. | GHDB catalog/download; keyless target URL discovery and local dork matching; single-query direct Google with block detection. |
| **go-dork** | Fast Go CLI across Google/Bing/Duck/Yahoo etc. | Regex parsing; search-dependent; no archives, validation or reports. | Pipeline-friendly `--silent`, stdin, clean reports, verification verdicts. |
| **Gdorker** | Anti-block ladder (AdsBot UA, curl_cffi, regional Googles), Bing RSS, DDG vqd, SearXNG, captcha bridge, resume, web UI. | Scraping still breaks on Google changes; results unreliable from shared IPs. | Resume, GHDB support, verification, clean reports, honest direct Google fallback and plugin system. |
| **dorks_hunter** | ~27 categorized dorks per domain via external `xnldorker`. | External dependency; fixed catalog. | Built-in categorized target profiles (377 dorks, 23 categories). |
| **SiteDorks** | 638 sites in 16 categories; query splitting; CSV lists. | Browser-oriented. | Removed in 1.5.0 to keep the tool focused. |
| **GooFuzz** | Official Google CSE API with bash/jq. | CSE quota only. | Optional Google CSE client; target scans and global queries also work with direct Google and no key. |
| **Fast Google Dorks Scan** | Automated per-site dork combinations. | Google-scraping dependent. | Profile-based target scans + URL inventory discovery. |

## 2. Live endpoint observations (data-center IP, Dec 2026)

| Endpoint | Observation | DorkHit v2.3 handling |
|---|---|---|
| Google direct search | HTTP returns a JS interstitial (`enablejs` / `SG_REL`) from this data-center IP; headless Chrome hit an unusual-traffic/captcha page; consent cookie needed in some regions. | `google_web.py`: direct Google client enabled by default (HTTP + optional curl_cffi TLS impersonation + optional Playwright/visible-browser fallback). Detects JS wall/captcha/consent/rate-limit honestly; blocked pages are errors, never "0 results"; engine disables for the rest of the scan. |
| Google CSE JSON API | Requires key; quota-limited. | Optional first-class search source (`GOOGLE_API_KEY` + `GOOGLE_CX`); no longer required for global queries when direct Google is reachable. Quota errors disable only that engine. |
| DuckDuckGo (vqd/lite/HTML) | Connect timeouts or 202 anomaly wall from shared IPs. | Not used as a scraper. |
| Bing / Brave / Mojeek / Yahoo HTML | Bing HTML JS/redirect noise; Brave 429/captcha; Mojeek captcha; Yahoo 500. | Scrapers removed. Optional official Bing Web Search v7 and Brave Search APIs supported with keys; `search_engines.py` disables an engine on quota/auth/rate errors. |
| SearXNG public instances | Public instances 429/challenge/empty. | Self-hosted SearXNG JSON endpoint supported as optional client (`search.searx_url`). |
| Startpage / Ecosia / Yandex / Qwant / Wiby | Anubis wall, firewall, captcha, 403, small-web index. | Removed earlier (1.5.0). |
| Common Crawl index | `collinfo.json` works; latest `CC-MAIN-2026-47` CDX query returned JSON; some historical collections returned 504/timeouts. | Added in 2.3 as an independent optional source (`discover_commoncrawl`): recent collections, configurable limit/indexes/budget, failures isolated per source. |
| URLScan Search API | Base `page.domain:target` and targeted `filename:` queries return public scan URLs for test domains. | Primary index source; base inventory + targeted batches derived from `inurl:`/`ext:` dorks. |
| Wayback CDX | `url=target/*` returns JSON; supports `showResumeKey=true` + `resumeKey` pagination; intermittent timeouts/503 on large/spammy domains. | Parallel source with resumeKey pagination (default 10,000 URLs, `sources.wayback_limit`/budget configurable; `--wayback-limit`), per-request timeout and per-source status; never blocks other sources. |
| Live robots.txt / sitemap / homepage | 200 and parseable for typical targets. | Live discovery source: robots.txt, sitemap index/urlsets (gzip), homepage title and internal links. |
| certspotter / hackertarget / rapiddns / urlscan / subdomain.center | Returned subdomains in live checks. | Passive recon sources with per-source status. |
| crt.sh / wayback (subdomains) | Transient 502/timeouts. | Fallback sources; errors reported per source. |
| OTX / VirusTotal | Require API keys. | Optional recon sources. |
| Google & Cloudflare DoH | 200 JSON for A/AAAA/MX/NS/TXT. | `DohResolver` with fallback + cache. |
| exploit-db GHDB | 200; 7,944 dorks. | `dorkhit dorks update`. |
| NVD API 2.0 / CISA KEV / FIRST EPSS | 200; CVE verification works; nonexistent ID returns zero results. | Explicit `dorkhit cve` lookups with 7-day cache. |

## 3. Design conclusions (v2.4.0)

- **Be honest about anti-bot walls.** Direct Google is available without keys, but blocks (JS wall, captcha, consent, rate-limit) are reported as errors/warnings and disable only that engine for the scan.
- **Research the target broadly.** Build a target URL inventory from URLScan, paginated Wayback CDX, recent Common Crawl collections, live robots/sitemaps/homepage links and plugin sources; evaluate dorks locally, then merge direct Google and optional search API results.
- **Verify with content, not assumptions.** Read up to configurable `general.verify_max_bytes` (default 1 MiB, hard ceiling 16 MiB), combine response signatures, query relevance and soft-404/block detection, never print secret values, and store content SHA-256 for change tracking.
- **Prioritise and monitor.** Effective severity + 0–100 priority score order results; `monitor`/`diff` expose added/removed/changed findings over time, with `--fail-on-new` for cron/CI.
- **Integrate.** SARIF 2.1.0 export, local plugin API (dorks + discovery sources), and machine-readable JSON everywhere.
- **Measure independently.** `dorkhit benchmark` and `benchmarks/run.py` run a deterministic offline accuracy/performance suite with quality gates and CI artifacts; `dorkhit selftest` / `benchmarks/controlled_test.py` run a controlled loopback end-to-end HTTP fixture pipeline.
- **Reduce false positives.** Placeholder-secret detection and wildcard/reflected-soft-404 control probes downgrade matching controls; strong candidate-only signatures are preserved.
- **Report actionably.** HTML/JSON/CSV/Markdown/SARIF include risk levels, evidence, sources and remediation guidance; PDF/DOCX/XLSX/JSON/XML/config analyzers surface sensitive data without leaking values.
- **Keep the tool small.** Two runtime dependencies (`requests`, `rich`), optional extras (`playwright`, `curl_cffi`, `PySocks`) only when needed.
