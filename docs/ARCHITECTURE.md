# DorkHit Architecture

Version 1.5.0 · developer [@kadirkayacan](https://github.com/kadirkayacan)

## 1. Flow

```
CLI (cli.py)
  scan / search / recon / cve / results / report / dorks / config / doctor
        │
        ▼
Scanner (scanner.py) ── ThreadPoolExecutor ── single-line progress
  ├── EngineManager.search_chain()   engines/__init__.py
  │     auto  : ordered fallback (DuckDuckGo → Bing → Brave → SearXNG → Mojeek → Yahoo; Google only when ready)
  │     multi : configured engines in parallel, merged by canonical URL
  ├── relevance.filter_relevant()    site/filetype/keyword constraints per engine
  ├── EngineManager.deep_search()    Wayback, Common Crawl, URLScan, grep.app, GitHub (parallel)
  ├── archive fallback               Wayback + URLScan when engines return nothing for a target query
  ├── --smart relaxation             query.relax_variants()
  ├── verify_result_rows()           enrich.py + validate.py
  ▼
Storage (SQLite) → reports (report.py) → console (ui.py)
```

## 2. Modules

| Module | Responsibility |
|---|---|
| `cli.py` | Nine focused commands. Builds context (`cfg`, `console`), clean output, developer footer on human-readable outputs. No interactive menu. |
| `ui.py` | Single-line-safe Rich renderers: banner (developer credit), footer, scan summary (with blocked-engine/zero-result explanation), numbered result blocks with validation badges, CVE panel, recon view, history table. |
| `config.py` | Defaults + `~/.dorkhit/config.toml` + env vars. `engine="auto"` default; keys: Google CSE, GitHub, VirusTotal, OTX, NVD. |
| `query.py` | Tokenizer/validator (English issues), query info extraction, scoping with placeholder substitution (bare `www.` targets preserved), exclusions, progressive relaxation. |
| `relevance.py` | Rejects results violating site/negative-site/filetype/keyword constraints; engines returning only noise are treated as blocked and cooled down. |
| `scanner.py` | Query building (catalog, exclusions, target files from recon JSON), parallel execution, engine cooldown-aware chain, archive fallback, `--deep`, `--smart`, verification, report export, interrupt/resume, JSONL streaming. |
| `storage.py` | SQLite WAL schema: scans, queries, results (unique per scan + canonical URL, metadata merges `seen_in`), events. |
| `enrich.py` | `verify_url`: read-only GET (first 64 KB), status/title/server/content-type, tech fingerprint, security header presence, `assess_exposure`, optional Wayback availability. |
| `validate.py` | Conservative exposure classifier. Strong signatures first (private key, cloud credentials, Git config, `.env`, WordPress config, SQL dump, service-account JSON, directory listing, phpinfo, camera streams/interfaces, source maps, API docs), then block/soft-404 checks. Verdicts: `confirmed`, `probable`, `informational`, `not_confirmed`, `error`. Secret values are never stored in evidence. |
| `cve.py` | Explicit CVE verification: NVD API 2.0 + CISA KEV + FIRST EPSS, context classification (`reference` advisory page vs `mention` on another page), 7-day CVE cache, 24h KEV cache, polite NVD spacing. Not attached automatically to scan reports. |
| `subdomains.py` | Passive sources: certspotter, crt.sh, hackertarget, rapiddns, urlscan, wayback, subdomain.center, Common Crawl; keyed: VirusTotal, OTX. DNS-derived hosts from NS/MX/CNAME/TXT. `DohResolver` (Google + Cloudflare, cached), wildcard-aware brute-force, takeover fingerprints. |
| `recon.py` | Enumeration + live HTTP probing + tech detection + TLS certificate summary (`_tls_info`). No Shodan InternetDB vulnerability lists: shared CDN IPs would produce false attribution. |
| `report.py` | Report data and exports: JSON, JSONL, CSV (verdict, evidence), TXT, Markdown, self-contained HTML with filters and developer credit. |
| `engines/` | Seven engines (Google with CSE/Playwright/HTTP layers, DuckDuckGo vqd+lite, Bing RSS/HTML, Brave, SearXNG discovery, Mojeek, Yahoo) + `EngineManager` + deep index sources (`indexes.py`) + HTTP client (`http.py`). |
| `dorks/` | 377 built-in dorks in 23 categories (English titles), catalog with profiles, custom files, GHDB cache/update. |

## 3. Engine manager

- `resolve_chain("auto")`: ordered fallback; Google is included only when `google_ready()` (CSE keys or Playwright) because direct Google HTML is behind a JS wall. `-e google` forces it.
- `resolve_chain("multi")`: engines from `general.multi_engines` (default all 7) run in parallel; results merge by canonical URL with `seen_in` metadata.
- Cooldowns: `captcha`, `rate_limited`, `anomaly_wall`, `challenge`, `forbidden`, `anti_bot` or irrelevant-only responses cool an engine down (`engine_cooldown`, default 180 s). Deep sources have a separate cooldown (`deep_cooldown`).
- `_run_engine` is pure (returns `_EngineRun`) so it runs safely in pool threads.

## 4. Archive fallback

For target-scoped queries whose search-engine chain returned nothing, `Scanner._process_query` calls `deep_search(query, target=domain, sources=["wayback", "urlscan"])` (configurable, disabled with `--no-archive-fallback`). Results are passed through `filter_relevant`. URLScan queries are only issued when the dork contains URL-level filters (`filetype/ext` or `inurl` terms); otherwise the API would return unrelated pages for the domain. `--deep` runs archive/index sources for every target query regardless of engine results.

## 5. Validation verdicts

1. Strong signatures are checked before soft-404 heuristics.
2. Block/challenge/error pages → `not_confirmed`.
3. Expected sensitive file type with HTTP 200 but no matching signature → `not_confirmed` (custom 404 possible).
4. Login forms → `informational`; camera interfaces/log/config files with partial evidence → `probable`; fallback accessible page → `informational`.
5. Stored in `result.metadata.verification` with tech, headers, security headers, status, title and validation evidence.

## 6. Adding an engine

Subclass `BaseEngine`, implement `search(query, page, limit) -> EngineResponse` with `self.http`, `detect_block_reason` and `self.make_response`/`make_result`. Register in `ENGINE_CLASSES`, `AUTO_ORDER` and `ENGINE_ALIASES` in `engines/__init__.py`; add parser tests.

## 7. Known limits

- Google direct scraping is blocked by JS walls on most data-center IPs; use CSE keys or Playwright for Google.
- Search engines may rate-limit/block an IP after bursts; cooldowns and archive fallback keep scans useful, and the summary clearly reports blocked engines.
- Wayback/Common Crawl/crt.sh can return transient 5xx errors; they are reported per source and never abort a scan or recon.
- Validation is based on the first 64 KB and is conservative; a `probable` finding needs manual review, and `confirmed` proves the exposure signature exists, not exploitability.
- CVE verification proves an ID exists in NVD and its exploitation signals; it does not prove a scanned site runs vulnerable software.
