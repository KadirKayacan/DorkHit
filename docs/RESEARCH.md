# Research Notes

DorkHit v1.5.0 · developer [@kadirkayacan](https://github.com/kadirkayacan) · live checks: 16–17 Dec 2026

## 1. Open-source tools reviewed

| Tool | Approach | Limits / 2026 status | What DorkHit adopted |
|---|---|---|---|
| **pagodo** | Downloads exploit-db GHDB JSON; delayed Google queries with UA/proxy rotation. | Archived Nov 2026 after Google's JS-required interstitial and `/goto` redirect changes broke `yagooglesearch`. Single engine. | GHDB catalog/download; multi-engine + CSE/Playwright + archive fallback instead of pure scraping. |
| **go-dork** | Fast Go CLI across Google/Shodan/Bing/Duck/Yahoo/Ask; stdin; `-s` pipeline output; headers/proxy. | Regex parsing; no archives, validation or reports. | Pipeline-friendly `--silent`, stdin, multi-engine, DOM parsing, validation, reports. |
| **Gdorker** | Anti-block ladder (AdsBot UA, curl_cffi, regional Googles), Bing RSS, DDG vqd, SearXNG, captcha bridge, resume, web UI. | Scraping still breaks on Google changes; no relational storage. | DDG vqd flow, Bing RSS, SearXNG, cooldowns, resume, clean reports. |
| **dorks_hunter** | ~27 categorized dorks per domain via external `xnldorker`. | External dependency; fixed catalog. | Built-in categorized target profiles (377 dorks, 23 categories). |
| **SiteDorks** | 638 sites in 16 categories; query splitting; CSV lists. | Browser-oriented. | Removed in 1.5.0 to keep the tool focused. |
| **GooFuzz** | Official Google CSE API with bash/jq. | CSE quota only. | CSE is the first Google layer; automatic fallback to other engines/archives. |
| **Fast Google Dorks Scan** | Automated per-site dork combinations. | Google-scraping dependent. | Profile-based target scans + archive fallback. |

## 2. Live endpoint observations (data-center IP, Dec 2026)

| Endpoint | Observation | DorkHit handling |
|---|---|---|
| Google `search?gbv=1` | 200 JS-required interstitial (`/httpservice/retry/enablejs`), no results. | Google skipped in `auto` unless CSE keys or Playwright are configured; `-e google` forces it. |
| Google CSE JSON API | Requires key. | First Google layer; quota error falls back. |
| DuckDuckGo vqd + lite POST | Works initially with real results; repeated requests from the same IP trigger HTTP 202 anomaly wall. | vqd flow, lite parser, next-page form, anomaly detection, 180 s cooldown. |
| Bing RSS/HTML | Sometimes empty; returned unrelated pages for dork operators. | Relevance filter rejects poison; cooldown. |
| Brave HTML | Occasional 429; returned unrelated Wikipedia page for `site:example.com`. | Parser + relevance filter + cooldown. |
| Mojeek / Yahoo | Mojeek captcha page; Yahoo HTTP 500. | Block/error handling → next engine. |
| SearXNG public instances | 79 healthy instances discovered via searx.space; all tested instances returned anti-bot/403/429 or empty pages. | Auto-discovery + scoring + self-hosted preference (`searx.hosts`). |
| Startpage / Ecosia / Yandex / Baidu / Qwant | Anubis proof-of-work wall, Ecosia firewall, captcha redirects, Qwant 403/error_code=50. | Removed from the engine set in 1.5.0 to reduce dead weight. |
| Wiby | Genuine results, but small-web index not useful for dork operators. | Removed in 1.5.0. |
| Wayback CDX | Intermittent 503, remote `filter=url:` regex sometimes 400; no-filter requests valid JSON. | Short timeout (10 s), local regex filtering, fast failure. |
| Common Crawl wildcard | 200 on some latest collections, 504 on others. | 24h collection cache, 3-collection fallback, local filtering. |
| URLScan Search API | `domain:` + `filename:` gave unrelated results; `page.domain:` + `filename:` correct. Wildcard `page.domain:*.` → 403. | `page.domain:` queries only when URL-level filters exist, then domain-filtered; generic queries skipped to avoid noise. |
| certspotter / hackertarget / rapiddns / urlscan / subdomain.center / Common Crawl | All returned subdomains (subdomain.center returned 500 hosts for example.com, once 503 "server busy"). | Passive subdomain sources with per-source status. |
| crt.sh / wayback (subdomains) | Transient 502/timeouts. | Fallback sources; errors reported per source. |
| bufferover / Sonar OmniSint / Anubis / ThreatMiner | Connection failed / 404 / 403 / 522. | Not used. |
| OTX / VirusTotal / Shodan DNS | Require API keys. | VirusTotal + OTX optional subdomain sources. Shodan removed (shared-IP vulnerability lists caused false CVE attribution). |
| Google & Cloudflare DoH | 200 JSON for A/AAAA/MX/NS/TXT. | `DohResolver` with fallback + cache. |
| exploit-db GHDB | 200; 7,944 dorks. | `dorkhit dorks update`. |
| NVD API 2.0 / CISA KEV / FIRST EPSS | 200; CVE-2024-3400 CVSS 10.0, in KEV with ransomware use, EPSS ~1.0; nonexistent ID returns zero results. | Explicit `dorkhit cve` lookups with 7-day cache. |

## 3. Design conclusions (v1.5.0)

- Keep the interface small: nine commands, no preset/menu gimmicks. Remove features that produced noise or did not hold up (find presets, TUI menu, web dashboard, engine scoring, 5 unreliable engines, Shodan IP vulnerabilities, automatic CVE extraction from page bodies).
- Make scans work even when search engines are blocked: automatic Wayback/URLScan fallback with strict URL-level filters and relevance filtering, plus an explicit summary of blocked engines and zero-result reasons.
- Be honest about correctness: evidence-based verdicts without leaking secret values; CVE checks only on explicit IDs with NVD/KEV/EPSS data and clear reference-vs-mention context.
- Keep dependencies minimal (`requests` + `rich` + standard library) and credit the developer in every human-readable output.
