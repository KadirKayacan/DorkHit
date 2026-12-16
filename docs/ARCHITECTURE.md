# DorkHit Architecture

DorkHit v1.4.0 · developer [@kadirkayacan](https://github.com/kadirkayacan)

This document explains how a query flows through DorkHit and how to extend it.

## 1. Flow overview

```
CLI / TUI (cli.py, tui.py)
  │  find (presets + plain filters) | search | scan | sitescan
  │  QueryItem list + RunOptions
  ▼
Scanner (scanner.py) ── ThreadPoolExecutor ── progress lines / resume
  ├── EngineManager.search_chain()         (engines/__init__.py)
  │     ├── quality mode : rank by reliability, top-N parallel tiers
  │     ├── multi mode   : all configured engines in parallel, merge
  │     └── auto/engine  : sequential fallback chain
  ├── smart relaxation (query.relax_variants)
  ├── deep sources (engines/indexes.py + EngineManager.deep_search)
  ├── verify_result_rows (enrich.py + validate.py)
  ├── enrich_scan_cves (cve.py -> NVD / CISA KEV / EPSS)
  ▼
Storage (storage.py, SQLite) → reports (report.py) → console (ui.py)
```

## 2. Modules

| Module | Responsibility |
|---|---|
| `cli.py` | Argparse command tree (find, recipes, search, scan, sitescan, build, generate, dorks, recon, subdomains, cve, report, results, scans, engines, config, sites, doctor, web, tui). Builds context (`Ctx`: cfg + console) and routes clean output. |
| `tui.py` | Minimal 6-item English menu: quick search (presets or plain filters), target scan, recon, CVE lookup, history & reports, settings & status. |
| `ui.py` | Clean single-line-safe Rich Text renderers: banner (with developer credit), scan summary, numbered result blocks with verdict badges, CVE panel, recon view, history table. |
| `config.py` | Defaults + `~/.dorkhit/config.toml` + environment variables. New keys: `nvd_api_key`, `virustotal_api_key`, `otx_api_key`; general defaults: `engine="quality"`, `quality_top_n=4`. |
| `query.py` | Operator tokenizer/validator (`validate_query` returns English issues), `extract_query_info`, scoping (`apply_scope`, placeholder preservation for bare `www.` targets), `apply_exclusions`, `expand_sites`, `relax_variants`, `generate_dorks`, `build_query`, `operator_variants`. |
| `recipes.py` | 14 presets (`webcams`, `city-cameras`, `exposed-secrets`, `leaked-documents`, `backup-files`, `admin-logins`, `directory-listings`, `config-files`, `databases`, `wordpress`, `iot-devices`, `cloud-buckets`, `source-code-leaks`, `login-pages`) with scope modes `auto`, `global`, `target`. `build_recipe_queries()` fills placeholders, scopes `auto` queries to the target, skips inapplicable items, validates and deduplicates. |
| `relevance.py` | Drops results violating `site:`, `-site:`, `filetype/ext` or keyword constraints. An engine returning only noise is treated as blocked (poisoned results) and put on cooldown. |
| `scanner.py` | Query building (catalog, search, exclusions), parallel execution, progress lines capped to terminal width, `--smart`, `--deep`, verification, CVE enrichment, report export, interrupt/resume, JSONL streaming. Default options include `cve_check=False` (opt-in). |
| `storage.py` | SQLite schema: `scans`, `queries`, `results` (unique per scan + canonical URL, metadata JSON merges `seen_in`), `events`. Thread-safe with `RLock`, WAL mode. |
| `enrich.py` | `verify_url`: read-only GET (first 64 KB), status/title/server/content-type, tech fingerprint (`detect_tech`), security-header presence, `assess_exposure`, optional Wayback availability. `verify_result_rows` runs in parallel and stores verification JSON. |
| `validate.py` | Evidence-based exposure classifier: `detect_kind` from URL patterns and `assess_exposure` with signatures for `.env`, Git config/HEAD, SQL dumps, private keys, AWS/Google/service-account credentials, JWT/tokens in config, source maps, phpinfo, directory listings, camera streams/interfaces, API docs, actuator, login pages, soft-404/block detection. Verdicts: `confirmed`, `probable`, `informational`, `not_confirmed`, `error`. Secret values are never included in evidence. |
| `cve.py` | `extract_cves`, `normalize_cve`, `is_reference_result` / `classify_context` (advisory/reference vs mention), `verify_cve` (NVD API 2.0 + CISA KEV + FIRST EPSS, 7-day cache, 24h KEV cache), `verify_cves`, `build_cve_report` (context per result, summary counts, disclaimer), `enrich_scan_cves`. |
| `subdomains.py` | Passive sources (keyless: certspotter, crt.sh, hackertarget, rapiddns, urlscan, wayback, subdomain.center, Common Crawl; keyed: VirusTotal, OTX, Shodan DNS), DNS-derived hosts, external `extra_hosts` (`search`), DoH resolver, wildcard-aware brute-force, takeover fingerprints, `enumerate_subdomains`. |
| `recon.py` | Orchestrates enumeration, optional `--search-subs` (multi-engine query `site:*.domain -site:www.domain -site:domain`), live HTTP probing (`_probe`), technology detection, TLS certificate summary (`_tls_info`), multi-domain handling. No vulnerability lists are attached to resolved IPs (shared hosting/CDN IPs would be misleading). |
| `report.py` | `build_report_data` (stats merge saved CVEs and validation counts), exports JSON/JSONL/CSV/TXT/Markdown and a self-contained HTML report with filters, verdict badges, CVE table and developer credit. |
| `web.py` | Live dashboard (`ThreadingHTTPServer`), routes `/`, `/api/results`, `/api/stats`. |
| `engines/` | 12 engine implementations + `EngineManager`. `EngineManager` manages lazy engine creation, reliability statistics (`cache/engine_stats.json`), cooldowns, quality scoring/ranking multi-tier search, multi fan-out merging, deep source calls with source cooldowns, and health checks. |
| `dorks/` | `builtin.py` (377 English dorks, 23 categories), `catalog.py` (built-in + custom files + GHDB cache/update), `sites.py` (site categories, CSV import, SiteDorks download). |

## 3. Engine manager details

- **Thread safety**: `HttpClient` sessions are `threading.local`; `RateLimiter` locks per key; `EngineManager` protects engine creation, cooldowns and stats with locks; `_run_engine` is pure (returns a `_EngineRun`) so it can run in parallel for `multi` and `quality`.
- **Cooldowns**: blocked reasons `captcha`, `rate_limited`, `anomaly_wall`, `challenge`, `forbidden`, `anti_bot`, or irrelevant-only results put an engine on cooldown (`engine_cooldown`, default 180 s). Deep sources use a separate cooldown (`deep_cooldown`, default 300 s) for 5xx/timeouts/rate limits.
- **Quality scoring**: `quality_scores()` uses priors (`ENGINE_PRIORS`, Google prior lowered when no CSE keys/Playwright), then for engines with history: success rate, reliability, average time factor and active-cooldown penalty (−40). `quality_ranking()` sorts by score. `quality` search runs `quality_top_n` engines in parallel per tier and continues to lower tiers only while no results were found.
- **Result merging**: canonical URLs (tracking parameters removed, redirects resolved) are merged; `metadata.seen_in` records every engine; longer snippets fill shorter ones.

## 4. Validation verdict flow

`verify_url` → `assess_exposure(url, headers, body, content_type, title, status)`:

1. Strong content signatures first (private key, cloud credentials, Git config, `.env` assignments, WordPress DB constants, SQL dump, service-account JSON, source map, directory listing, phpinfo, auth config, actuator, API docs, server status, `.DS_Store`).
2. Camera stream/image or camera interface markers.
3. Login form detection (`informational`).
4. Token-like values in config/script (`probable`).
5. Block/soft-404 checks (`not_confirmed`).
6. Fallback: expected-file types without matching signature → `not_confirmed`; otherwise `informational`/`probable`.

Stored under `result.metadata.verification` along with `tech`, `headers`, `security_headers`, `cves`, `status_code`, `page_title`.

## 5. CVE verification flow

`enrich_scan_cves(store, scan_id, config)` → `build_cve_report(rows, config)`:

- Extract CVE IDs only from URL/title/snippet/page title (never from page bodies); build mention list with context `reference` (domain in advisory/reference list) or `mention` (any other page).
- Verify up to 20 unique CVEs (most mentioned first) via `verify_cve`: NVD API 2.0 (polite spacing: 6.2 s without `NVD_API_KEY`, 1.1 s with key; skipped only on first call), CISA KEV feed (24h cache), FIRST EPSS. Results cached 7 days in `cache/cve_cache.json`.
- Verification labels: `verified`, `verified_known_exploited`, `not_found`, `unverified`, `invalid`. Network errors never become `not_found`.
- Summary includes counts and the note that a CVE mention is not proof the site is vulnerable. Stored in `scan.stats_json` so reports include it.

## 6. Adding an engine or preset

Add an engine:

```python
class MyEngine(BaseEngine):
    name = "myengine"
    display_name = "My Engine"

    def search(self, query, page=0, limit=10, **kwargs):
        started = time.monotonic()
        try:
            response = self.http.get("https://search.example/", params={"q": query, "page": page + 1},
                                     min_interval=1.5, rate_key="myengine")
        except NetworkError as exc:
            return self.make_response(query, page, error=f"My Engine network error: {exc}", started=started)
        reason = detect_block_reason(response.text, str(response.url), response.status_code)
        if reason:
            return self.make_response(query, page, blocked=True, block_reason=reason, started=started)
        parsed = parse_my_engine_html(response.text)
        results = [self.make_result(u, t, s, query=query, page=page) for u, t, s in parsed[:limit]]
        return self.make_response(query, page, results=results, started=started)
```

Register it in `ENGINE_CLASSES`, `AUTO_ORDER`, `ENGINE_ALIASES` and `ENGINE_PRIORS` in `engines/__init__.py`; add a pure parser function and fixtures/tests.

Add a preset: append an entry to `RECIPES` in `recipes.py` with items created by `_q(title, query, mode, severity)` where `mode` is `auto`, `global` or `target`. All queries must pass `validate_query`.

## 7. Configuration precedence

1. CLI flags (`--engine`, `--pages`, `--workers`, `--proxy`, `-H`, `--quality-top`, `--multi-engines`, ...)
2. Environment variables (`GOOGLE_API_KEY`, `GOOGLE_CX`, `GITHUB_TOKEN`, `SHODAN_API_KEY`, `VIRUSTOTAL_API_KEY`, `OTX_API_KEY`, `NVD_API_KEY`, `DORKHIT_*`)
3. `~/.dorkhit/config.toml`
4. `DEFAULTS` in `config.py`

## 8. Known limits

- Google direct scraping is blocked by JS walls/captchas on most data-center IPs; use CSE keys or Playwright for full Google coverage. Quality mode combines the remaining engines and `--deep` adds archives.
- Public SearXNG instances are frequently behind anti-bot walls; self-hosted instances via `searx.hosts` are recommended.
- Wayback/Common Crawl/crt.sh can return transient 5xx errors; these are reported per source and never abort a recon or scan.
- Validation is conservative and based on the first 64 KB; a `probable` result still needs manual review. A `confirmed` verdict proves the exposure signature exists, not that data is sensitive or that exploitation is possible.
- CVE verification proves an ID exists in NVD and its exploitation status signals; it does not prove a scanned site is running the vulnerable software.
