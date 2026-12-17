# DorkHit Architecture

Version 2.4.0 · developer [@kadirkayacan](https://github.com/kadirkayacan)

## 1. Flow

```
CLI (cli.py)
  scan / google / search / suggest / monitor / diff / recon / cve / results / report /
  dorks / plugins / config / doctor
        │
        ▼
Scanner (scanner.py) ── ThreadPoolExecutor ── single-line progress
  ├── discovery.discover_inventory(target, queries=[...])
  │     ├── live    : robots.txt, sitemap index/urlsets (gzip), homepage title + internal links
  │     ├── urlscan : page.domain index + targeted filename: queries from inurl/ext dorks
  │     ├── wayback : paginated CDX url=target/* (resumeKey, default 10,000 cap, status 200)
  │     ├── commoncrawl : recent Common Crawl CDX collections (default 2, 3,000 URLs)
  │     └── plugins : any source registered by local plugins (parallel, fail-independent)
  ├── matching.match_inventory(query, entries)
  │     └── QueryMatcher: implicit AND, | OR, parentheses, site/-site, ext,
  │                       inurl, intitle, intext, inanchor, before/after, phrases, negation
  ├── search_engines: direct Google (google_web, default on) + optional Google CSE / Bing /
  │                    Brave / SearXNG -> merge live results; per-engine disable on block
  ├── verification (default on): enrich.verify_url + validate.assess_exposure
  │     ├── content signatures + query relevance + soft-404 guard + content SHA-256
  │     ├── fileanalysis: PDF / DOCX / XLSX / JSON / XML / config sensitive-data analysis
  │     └── false_positive: placeholder detection + wildcard/soft-404 control probe guard
  ├── scoring: effective severity + 0-100 priority score
  ▼
Storage (SQLite) → monitor.diff_scans → reports (report.py + sarif.py + remediation.py) → console (ui.py)
Controlled tests: controlled.py (loopback HTTP fixtures, real verify + Scanner pipeline)
```

## 2. Modules

| Module | Responsibility |
|---|---|
| `cli.py` | Focused commands (scan, google, search, suggest, monitor, diff, recon, cve, results, report, dorks, plugins, config, doctor, benchmark). Builds context (`cfg`, `console`), clean output routing, developer footer on human-readable output. No interactive menu. |
| `ui.py` | Single-line-safe Rich renderers: banner, footer, scan summary (matched queries, inventory and sources, verification), numbered result blocks, CVE panel, recon view, history table. |
| `discovery.py` | Keyless target URL discovery. `discover_urlscan` uses URLScan Search API with scoped `page.domain:` and targeted `filename:` batches. `discover_wayback` paginates Wayback CDX with `showResumeKey`/`resumeKey` up to configurable `sources.wayback_limit` (default 10,000) within a time budget. `discover_commoncrawl` queries recent Common Crawl CDX collections. `discover_live` reads robots.txt, follows sitemap indexes/urlsets, captures homepage title and same-domain links. Entries are validated/scoped to the target and merged by canonical URL. |
| `matching.py` | Compiles each dork into a boolean expression (implicit AND, `|`/OR, parentheses, negation) and evaluates operators against URL/title/snippet fields. Positive/negated `site:` constraints are enforced globally so `site:target a | b` scopes both branches. `inurl` matches the path + host unless the term contains query syntax. |
| `google_cse.py` | Optional Google Programmable Search JSON API client. Quota/forbidden errors raise `GoogleCSEError`; scanner disables CSE for the remaining queries after a quota/forbidden error. |
| `google_web.py` | Direct Google query client (no API key): layered HTTP (browser headers, consent cookies, optional curl_cffi impersonation) and optional Playwright browser fallback/headful captcha solving. Parses classic/modern Google HTML and detects JS wall / captcha / consent / rate-limit blocks; blocked pages raise an error instead of looking empty. |
| `search_engines.py` | Search client builder: direct Google (enabled by default), optional Google CSE, Bing v7, Brave Search, SearXNG. Each engine is disabled per-scan on quota/auth/rate/block errors. |
| `suggest.py` | Smart target-specific dork suggestions from brand, TLD/language, inventory technology/path signals and catalog relevance scoring. |
| `scoring.py` | Effective severity and priority score/label combining dork severity, validation verdict, confidence, exposure kind and liveness. |
| `monitor.py` | Scan-to-scan diff: added/removed/changed URLs, content hash/status/verdict/severity changes and important-change summary. |
| `sarif.py` | SARIF 2.1.0 document builder/exporter (rules, results, locations, fingerprints, properties). |
| `plugins.py` | Local plugin loader/API: dorks, dork files and discovery sources from workspace `plugins/`, config `plugins.paths` or `--plugin`. |
| `scanner.py` | Runs discovery once per target (including plugin sources), evaluates all queries (local matcher + all enabled search APIs), deduplicates by canonical URL, propagates severity, verifies matched rows (default on, `verify_limit` cap), computes monitor baseline diff, writes SQLite + reports, supports resume. |
| `config.py` | Defaults + `~/.dorkhit/config.toml` + env vars (incl. Google/Bing/Brave/SearXNG keys, search settings, source limits, verification caps/false-positive guard, plugin paths). Legacy engine/preset/deep/Shodan keys from older configs are dropped on load. |
| `query.py` | Tokenizer/validator, `QueryInfo` extraction, placeholder substitution, scoping (`site:`/`inurl:`/global), exclusions. |
| `storage.py` | SQLite WAL schema: scans, queries, results (unique per scan + canonical URL, metadata merges `seen_in`), events. |
| `enrich.py` | `verify_url`: read-only GET with configurable size cap (default 1 MiB, hard ceiling 16 MiB), content SHA-256/bytes/truncation metadata, status/title/server/content-type, tech fingerprint, security header presence, optional Wayback availability; passes the dork query and raw bytes to validation; optional false-positive control probe. |
| `validate.py` | Content-based conservative exposure classifier. Strong signatures first (private key, cloud credentials, Git config, `.env`, WordPress config, SQL dump, service-account JSON, directory listing, phpinfo, camera streams/interfaces, source maps, API docs, public cloud bucket listings, htpasswd hashes, credential-named config/JSON keys), file-content analysis (PDF/DOCX/XLSX/JSON/XML/config), placeholder-only downgrade, query relevance terms, block/soft-404 checks. Verdicts: `confirmed`, `probable`, `informational`, `not_confirmed`, `error`; includes `file_analysis`. |
| `cve.py` | Explicit CVE verification: NVD API 2.0 + CISA KEV + FIRST EPSS, context classification, 7-day CVE cache, 24h KEV cache. Never attached automatically to scans. |
| `subdomains.py` | Passive sources: certspotter, crt.sh, hackertarget, rapiddns, urlscan, wayback, subdomain.center; keyed: VirusTotal, OTX. DNS-derived hosts from NS/MX/CNAME/TXT. `DohResolver` (Google + Cloudflare, cached), wildcard-aware brute-force, takeover fingerprints. |
| `recon.py` | Enumeration + live HTTP probing + tech detection + TLS certificate summary (`_tls_info`). No shared-IP vulnerability attribution. |
| `report.py` | Report data (severity/priority/risk/remediation, changes) and exports: JSON, JSONL, CSV, TXT, Markdown, self-contained HTML with risk badges, evidence lists, sources, remediation highlights/column, filters, changes and developer credit, plus SARIF via `sarif.py` (includes remediation/risk properties). |
| `fileanalysis.py` | Stdlib-only content analysis for PDF (text/Flate streams), DOCX/XLSX (safe ZIP XML), JSON, XML and config files. Detects sensitive keys/patterns/PII and reports redacted labels/locations only. |
| `false_positive.py` | Placeholder-secret detection, deterministic control URL builder, control fetch and wildcard/reflected-soft-404 evaluation; suppresses only matching control false positives. |
| `remediation.py` | Maps validation kinds/verdicts to risk level and concrete remediation guidance used in reports. |
| `benchmark.py` | Deterministic offline benchmark: matching accuracy (28 labelled cases), validation accuracy (29 labelled responses incl. PDF/DOCX/XLSX/JSON/XML/config), matcher/validation/scan-pipeline performance, quality gates and JSON output. |
| `controlled.py` | Controlled local end-to-end test: loopback HTTP fixture server with secrets/files/soft-404/wildcard traps; runs real `verify_url`, `Scanner`, SQLite, exports and reports accuracy/performance metrics. |
| `dorks/` | 377 built-in dorks in 23 categories, catalog with profiles (quick = 15 URL-discoverable dorks), custom files, GHDB cache/update. |

## 3. Direct Google and keyless target research

Earlier versions relied on multi-engine scraping, which produced mostly `blocked`/`rate limited` noise from shared/data-center IPs. DorkHit 2.0 moved to keyless URL/archive discovery plus local dork matching; 2.2 added **direct Google querying** as a first-class, honest client, and 2.3 added Common Crawl discovery, paginated Wayback up to configurable limits, deeper verification caps and an offline benchmark:

- `google_web.py` queries Google directly without an API key (HTTP with consent cookies + optional curl_cffi TLS impersonation, then optional Playwright browser fallback or a visible browser for manual captcha solving).
- Classic and modern Google HTML result markup and `/url?q=` / `/goto?url=` redirects are parsed; external result URLs are deduplicated and normalized.
- JS walls, captcha/unusual-traffic pages, consent walls, unsupported browsers and rate limits are detected and reported as engine errors, never as empty results. The engine is disabled for the rest of the scan after a persistent block.
- Optional Google CSE, Bing, Brave and SearXNG API clients remain available for reliable/residential-IP coverage and are configured in `keys.*` / `search.*`.
- Keyless URLScan, paginated Wayback, Common Crawl and live discovery continue to work independently when direct Google is blocked or disabled (`--no-google-web` / `search.google_web=false`).

## 4. Known limits

- **Wayback CDX** can be slow or return 503/timeouts; pagination is bounded by `sources.wayback_limit` (default 10,000), `sources.wayback_max_pages` and `sources.wayback_budget`; source failures are reported per source while others continue.
- **Common Crawl** index queries can return 504/timeouts; DorkHit tries recent collections independently and reports the source unavailable rather than failing the scan.
- **URLScan** returns the latest 100 scans for the base query; targeted `filename:` queries extend coverage for dork-specific URL terms. URLScan has no visibility into pages never publicly scanned.
- **Live discovery** is limited to robots.txt, sitemaps (up to 5) and one level of homepage links.
- **Content-only dorks** (`intext:` / body matches) are evaluated against indexed titles/snippets and live metadata; direct Google (default) and optional Google CSE/Bing/Brave/SearXNG keys add live full-text web search.
- **Verification** reads up to `general.verify_max_bytes` (default 1 MiB, configurable; 0 uses `verify_hard_max_bytes`, default 16 MiB) and is conservative; larger responses are marked truncated.
- **File analysis** is signature/text based (no OCR for scanned PDFs/encrypted docs); evidence/findings hold redacted labels only.
- **False-positive guard** performs a deterministic control request per confirmed/probable/informational candidate when `general.verify_false_positive=true`; control failures never penalize findings. Structural findings are always prioritized over content-only matches; `unknown`/unverified results are not treated as confirmed exposures.
- **Search clients** are optional and quota-limited. Direct Google can hit JS/captcha walls on data-center IPs; blocks disable it for the rest of the scan and are reported as warnings, never as "not found". Install the optional browser extra (`pip install -e ".[browser]"`) or configure API keys / residential proxy for better coverage.
- **Plugins** execute local Python code with your privileges; only load plugins you trust.
- **Benchmark / selftest** are offline synthetic/loopback suites; they complement, but do not replace, live target validation.
- **Validation** is conservative: a `probable` finding needs manual review; `confirmed` proves the exposure signature exists, not exploitability.
- **CVE verification** proves an ID exists in NVD and its exploitation signals; it does not prove a scanned site runs vulnerable software.
