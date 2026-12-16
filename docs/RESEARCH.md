# Research Notes and Live Observations

DorkHit v1.3.0 · developer [@kadirkayacan](https://github.com/kadirkayacan) · live checks performed 16 Dec 2026

Before building DorkHit, the following open-source dorking/OSINT tools were reviewed (READMEs, CLI flags and source structure) and key endpoints were tested live. This document records what was learned and how it shaped DorkHit.

## 1. Existing tools reviewed

| Tool | Approach and strengths | Limits / 2026 status | What DorkHit adopted |
|---|---|---|---|
| **pagodo** (`opsdisk/pagodo`) | `ghdb_scraper.py` downloads exploit-db GHDB JSON via `X-Requested-With: XMLHttpRequest`; `pagodo.py` searches Google with random 37–60 s delays, result caps, UA rotation and proxy rotation. | Archived 1 Nov 2026: Google's JS-required interstitial and `/goto` redirect changes broke `yagooglesearch`-based scraping. Single engine. | GHDB download/category filtering; replaced scraping with multi-engine + CSE + Playwright + archives. |
| **go-dork** (`dwisiswant0/go-dork`) | Fast Go CLI across Google, Shodan, Bing, Duck, Yahoo, Ask; regex HTML parsing; stdin dork input; `-s` pipeline output; headers/proxy; pagination. | Fragile regexes; no archive/index sources, dedupe, validation or reports. | Pipeline-friendly `--silent`, stdin, multi-engine, pagination; added robust DOM parsing, relevance filter, archive sources, reports. |
| **Gdorker** (`mr0erek/Gdorker`, v3) | Single-file Python tool with anti-block ladder (AdsBot UA, `curl_cffi`, regional Googles, `gbv=1`), Bing RSS, DDG `vqd`, SearXNG/YaCy, manual captcha bridge, H4 dork catalog, external recon links, `--auto-recon` resume, web dashboard, JSONL/CSV/HTML outputs, proxy rotation. | Still scraping-based for Google; no relational storage; archive sources are only external links. | DDG `vqd` flow, Bing RSS, SearXNG, captcha bridge, JSONL streaming, web dashboard, resume, cooldowns; added quality scoring, validation, CVE checks, unified SQLite reports. |
| **dorks_hunter** (`six2dez/dorks_hunter`) | Wrapper around `xnldorker` with ~27 categorized dorks per domain. | Requires external `xnldorker`; fixed catalog; no validation/reports. | Categorized target profiles built in (no external dependency); expanded catalog to 377 dorks in 23 categories. |
| **SiteDorks** (`Zarcolio/sitedorks`) | 638 sites in 16 categories; multi-engine queries; `-count` query splitting; CSV site lists; browser-oriented. | Browser-opening focus; limited automated collection/analysis. | `sitescan` with batching, site categories, CSV import and optional WorldWide.csv download. |
| **GooFuzz** (`m3n0sd0n4ld/GooFuzz`) | Bash + jq using official Google CSE API keys for dork-based fuzzing. | CSE quota only; no fallback engines or archives. | CSE is the first Google layer; quota/block automatically falls back. |
| **Fast Google Dorks Scan** (`IvanGlinkin/Fast-Google-Dorks-Scan`) | Automated per-site dork combinations for admin panels, file types and traversal. | Google-scraping dependent. | Profile-based target scans + deep archive fallback. |

## 2. Live endpoint observations (Dec 2026, data-center IP)

| Endpoint / method | Observation | DorkHit handling |
|---|---|---|
| `google.com/search?gbv=1` (+ `udm=14`, varied `client=`) | HTTP 200, ~95 KB JS-required interstitial (`/httpservice/retry/enablejs`), no results. | `js_required` detection; CSE + Playwright priority; multi-engine fallback. |
| Google CSE JSON API | Requires key; quota errors parsed. | `GoogleEngine._search_cse`; quota → next layer. |
| DDG homepage `vqd` → `lite.duckduckgo.com/lite/` POST | Worked initially (real results, e.g. `genesis.jpl.nasa.gov/ftp/`); after repeated requests from the same IP, HTTP 202 anomaly wall. | `vqd` flow + lite parser + next-page form + anomaly detection + cooldown. |
| Bing RSS / HTML | RSS sometimes empty, sometimes ignored query operators and returned unrelated pages; HTML had no `b_algo` results. | RSS + HTML parsers, relevance filter, cooldown. |
| Brave HTML | First tests 429; later 200; returned irrelevant Wikipedia page for `site:example.com`. | Parser + relevance filter + cooldown. |
| Mojeek HTML | 200 with `<title>Captcha</title>`. | Block detection (`captcha`). |
| Yahoo HTML | HTTP 500. | Network/HTTP error → next engine. |
| SearXNG (`searx.space`, 79 healthy instances) | All tested public instances returned anti-bot/Cloudflare pages, 403/418/429 or empty HTML. | Auto-discovery + scoring + self-hosted preference. |
| Startpage | HTTP 200 Anubis proof-of-work page (`anubis_challenge`). | Detected as `challenge`. |
| Ecosia | HTTP 403 "Ecosia Firewall". | Detected as `challenge`. |
| Yandex / Baidu | Redirect to captcha / security verification pages. | Captcha detection; Yandex parser included. Baidu not added. |
| Qwant API | HTTP 403 `{"status":"error","data":{"error_code":50}}`. | 403/50 → `rate_limited`; JSON parser ready. |
| Yep / Ask / Stract / Mwmbl / Marginalia | Yep 403 Cloudflare; Ask 404; Stract 404; Mwmbl 200 app shell with client-side results; Marginalia returned help content only. | Not added (no reliable server-rendered/JSON results). |
| Wiby | HTTP 200 and genuine results (`blockquote a.tlink`); contributed results in `multi`/`quality` tests. | `WibyEngine` added. |
| Wayback CDX | Intermittent 503 "Temporarily Offline"; `filter=url:` regex sometimes 400; no-filter requests returned valid JSON. | Short timeout, no remote regex (client-side filtering), fast failure. |
| Common Crawl Index | `collinfo.json` 200; wildcard queries sometimes 504, sometimes 200 (limit 500 worked on latest collection). | 24h collection cache, 3-collection fallback, local filtering. |
| URLScan.io Search API | `domain:` + `filename:` produced unrelated results; `page.domain:example.com AND filename:.html` returned the right page. Wildcard `page.domain:*.example.com` → 403. | `page.domain:` query + target-domain result filtering. |
| URLScan subdomains | `domain:example.com` results gave `example.com`, `www.example.com`. | `src_urlscan` source. |
| certspotter API | 200; returned subdomains. | Primary CT source. |
| crt.sh | 502 / connection timeouts. | Fallback CT source; errors reported per source. |
| hackertarget hostsearch | 200; `example.com,172.66.147.243`, `www.example.com,...`. | `src_hackertarget`. |
| rapiddns HTML table | 200; ~97 KB table with host, IP, A/AAAA/CNAME, date. | `src_rapiddns` parser. |
| subdomain.center API | First call 200 with 500 hosts for `example.com`; second call 503 "server busy (64 queries in flight)". | `src_subdomain_center` with one brief retry; 500 result reported. |
| Common Crawl `url=*.example.com` | 200 on CC-MAIN-2026-47 (limit 500) and CC-MAIN-2026-43; some collections 504. | `src_commoncrawl` source. |
| bufferover / Sonar OmniSint / Anubis / ThreatMiner | Connection failed / 404 / 403 Cloudflare / 522. | Not added. |
| OTX passive DNS (no key) | 403 authentication required; with `X-OTX-API-KEY` supported. | Keyed source (`OTX_API_KEY`). |
| VirusTotal / Shodan DNS | Require API keys. | Keyed sources (`VIRUSTOTAL_API_KEY`, `SHODAN_API_KEY`). |
| Google & Cloudflare DoH | 200 JSON for A/AAAA/MX/NS/TXT; CNAME chains inside A answers. | `DohResolver` with endpoint fallback + cache. |
| exploit-db GHDB JSON | 200; 7,944 dorks. | `dorks update`. |
| SiteDorks WorldWide.csv | 636 sites. | `dorks update --sites`, `sitescan --sites sitedorks`. |
| NVD API 2.0 | 200 for `CVE-2024-3400` (CVSS 10.0, Analyzed); empty `vulnerabilities` for non-existent ID. | `cve.verify_cve`. |
| CISA KEV feed | 200; 1,849 entries; `CVE-2024-3400` present with ransomware use. | KEV enrichment (24h cache). |
| FIRST EPSS API | 200; `epss: 0.99999`, percentile 1.0 for `CVE-2024-3400`. | EPSS enrichment. |

## 3. Quality mode in practice

On the live datacenter IP, `dorkhit search "linux kernel"` with the default `quality` mode ran tier-1 (DuckDuckGo, Bing, SearXNG, Brave) in parallel: DuckDuckGo hit the anomaly wall, SearXNG a challenge, Brave a captcha, while Bing returned 10 relevant results. Bing's score rose to 101.7 (rank 1) and the blocked engines dropped to 0.0, persisted in `engine_stats.json`; `dorkhit engines` showed the updated ranking. In a separate `multi` test with Wiby enabled, Wiby contributed results and they were merged cleanly.

## 4. Design conclusions

- Never depend on one engine or one scraping route: combine quality-ranked engines, archives and code indexes.
- Treat every search hit as a hypothesis: verify HTTP access, classify the content with conservative signatures, label findings clearly, and never present a CVE mention as proof of vulnerability.
- Make the easiest path the default: presets and plain-language `find` for beginners, full builder/catalog/engines controls for experts.
- Keep dependencies minimal: `requests` + `rich`, standard library for DOM parsing, DNS-over-HTTPS, TLS inspection, SQLite storage and the web dashboard.
