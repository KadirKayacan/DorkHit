# DorkHit Architecture

Version 2.1.0 · developer [@kadirkayacan](https://github.com/kadirkayacan)

## 1. Flow

```
CLI (cli.py)
  scan / search / suggest / monitor / diff / recon / cve / results / report /
  dorks / plugins / config / doctor
        │
        ▼
Scanner (scanner.py) ── ThreadPoolExecutor ── single-line progress
  ├── discovery.discover_inventory(target, queries=[...])
  │     ├── live    : robots.txt, sitemap index/urlsets (gzip), homepage title + internal links
  │     ├── urlscan : page.domain index + targeted filename: queries from inurl/ext dorks
  │     ├── wayback : CDX url=target/* (2000 cap, status 200, collapsed URL keys)
  │     └── plugins : any source registered by local plugins (parallel, fail-independent)
  ├── matching.match_inventory(query, entries)
  │     └── QueryMatcher: implicit AND, | OR, parentheses, site/-site, ext,
  │                       inurl, intitle, intext, inanchor, before/after, phrases, negation
  ├── search_engines (optional): Google CSE, Bing, Brave, SearXNG -> merge live results
  ├── verification (default on): enrich.verify_url + validate.assess_exposure
  │     └── content signatures + query relevance + soft-404 guard + content SHA-256
  ├── scoring: effective severity + 0-100 priority score
  ▼
Storage (SQLite) → monitor.diff_scans → reports (report.py + sarif.py) → console (ui.py)
```

## 2. Modules

| Module | Responsibility |
|---|---|
| `cli.py` | Focused commands (scan, search, suggest, monitor, diff, recon, cve, results, report, dorks, plugins, config, doctor). Builds context (`cfg`, `console`), clean output routing, developer footer on human-readable output. No interactive menu. |
| `ui.py` | Single-line-safe Rich renderers: banner, footer, scan summary (matched queries, inventory and sources, verification), numbered result blocks, CVE panel, recon view, history table. |
| `discovery.py` | Keyless target URL discovery. `discover_urlscan` uses URLScan Search API with scoped `page.domain:` and targeted `filename:` batches. `discover_wayback` reads Wayback CDX JSON. `discover_live` reads robots.txt, follows sitemap indexes/urlsets, captures homepage title and same-domain links. Entries are validated/scoped to the target and merged by canonical URL. |
| `matching.py` | Compiles each dork into a boolean expression (implicit AND, `|`/OR, parentheses, negation) and evaluates operators against URL/title/snippet fields. Positive/negated `site:` constraints are enforced globally so `site:target a | b` scopes both branches. `inurl` matches the path + host unless the term contains query syntax. |
| `google_cse.py` | Optional Google Programmable Search JSON API client. Quota/forbidden errors raise `GoogleCSEError`; scanner disables CSE for the remaining queries after a quota/forbidden error. |
| `search_engines.py` | Optional Bing v7, Brave Search and SearXNG JSON clients plus `build_search_clients`. Each engine is disabled per-scan on quota/auth/rate errors. |
| `suggest.py` | Smart target-specific dork suggestions from brand, TLD/language, inventory technology/path signals and catalog relevance scoring. |
| `scoring.py` | Effective severity and priority score/label combining dork severity, validation verdict, confidence, exposure kind and liveness. |
| `monitor.py` | Scan-to-scan diff: added/removed/changed URLs, content hash/status/verdict/severity changes and important-change summary. |
| `sarif.py` | SARIF 2.1.0 document builder/exporter (rules, results, locations, fingerprints, properties). |
| `plugins.py` | Local plugin loader/API: dorks, dork files and discovery sources from workspace `plugins/`, config `plugins.paths` or `--plugin`. |
| `scanner.py` | Runs discovery once per target (including plugin sources), evaluates all queries (local matcher + all enabled search APIs), deduplicates by canonical URL, propagates severity, verifies matched rows (default on, `verify_limit` cap), computes monitor baseline diff, writes SQLite + reports, supports resume. |
| `config.py` | Defaults + `~/.dorkhit/config.toml` + env vars (incl. Google/Bing/Brave/SearXNG keys, search settings, plugin paths). Legacy engine/preset/deep/Shodan keys from older configs are dropped on load. |
| `query.py` | Tokenizer/validator, `QueryInfo` extraction, placeholder substitution, scoping (`site:`/`inurl:`/global), exclusions. |
| `storage.py` | SQLite WAL schema: scans, queries, results (unique per scan + canonical URL, metadata merges `seen_in`), events. |
| `enrich.py` | `verify_url`: read-only GET (first 128 KB), content SHA-256, status/title/server/content-type, tech fingerprint, security header presence, optional Wayback availability; passes the dork query to validation. |
| `validate.py` | Content-based conservative exposure classifier. Strong signatures first (private key, cloud credentials, Git config, `.env`, WordPress config, SQL dump, service-account JSON, directory listing, phpinfo, camera streams/interfaces, source maps, API docs, public cloud bucket listings, htpasswd hashes, credential-named config/JSON keys), query relevance terms, then block/soft-404 checks. Verdicts: `confirmed`, `probable`, `informational`, `not_confirmed`, `error`. |
| `cve.py` | Explicit CVE verification: NVD API 2.0 + CISA KEV + FIRST EPSS, context classification, 7-day CVE cache, 24h KEV cache. Never attached automatically to scans. |
| `subdomains.py` | Passive sources: certspotter, crt.sh, hackertarget, rapiddns, urlscan, wayback, subdomain.center; keyed: VirusTotal, OTX. DNS-derived hosts from NS/MX/CNAME/TXT. `DohResolver` (Google + Cloudflare, cached), wildcard-aware brute-force, takeover fingerprints. |
| `recon.py` | Enumeration + live HTTP probing + tech detection + TLS certificate summary (`_tls_info`). No shared-IP vulnerability attribution. |
| `report.py` | Report data (severity/priority, changes) and exports: JSON, JSONL, CSV, TXT, Markdown, self-contained HTML with filters/changes/developer credit, plus SARIF via `sarif.py`. |
| `dorks/` | 377 built-in dorks in 23 categories, catalog with profiles (quick = 15 URL-discoverable dorks), custom files, GHDB cache/update. |

## 3. Why scrapers were removed

Live testing from shared/data-center IPs consistently showed:

- Google direct search → 429 `/sorry/` captcha wall.
- DuckDuckGo → timeout / 202 anomaly wall.
- Bing → empty RSS for `site:` queries, poisoned unrelated RSS for dorks, JS-only HTML without organic results.
- Brave → 429, Mojeek → captcha/403, Yahoo → HTTP 500, SearXNG public instances → 429/challenge/empty.
- Common Crawl index → repeated 504 gateway timeouts.

Keeping those engines only produced `blocked`/`rate limited` noise and zero-result scans. The working keyless path is URL/archive discovery plus local dork matching.

## 4. Known limits

- **Wayback CDX** can be slow or return 503/timeouts; it is capped at 8 seconds and its status is reported per source. Other sources continue independently.
- **URLScan** returns the latest 100 scans for the base query; targeted `filename:` queries extend coverage for dork-specific URL terms. URLScan has no visibility into pages never publicly scanned.
- **Live discovery** is limited to robots.txt, sitemaps (up to 5) and one level of homepage links.
- **Content-only dorks** (`intext:` / body matches) are evaluated against indexed titles/snippets and live metadata; configure Google CSE, Bing, Brave or SearXNG for live full-text web search.
- **Verification** uses the first 128 KB of each response and is conservative. Structural findings are always prioritized over content-only matches; `unknown`/unverified results are not treated as confirmed exposures.
- **Search APIs** are optional and quota-limited; a quota/auth error disables only that engine for the rest of the scan while keyless discovery continues.
- **Plugins** execute local Python code with your privileges; only load plugins you trust. A `probable` finding needs manual review; `confirmed` proves the exposure signature exists, not exploitability.
- **CVE verification** proves an ID exists in NVD and its exploitation signals; it does not prove a scanned site runs vulnerable software.
