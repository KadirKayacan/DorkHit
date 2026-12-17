# DorkHit

**Target dorking and exposure discovery — direct Google queries, no API key required.**

Developer: **[@kadirkayacan](https://github.com/kadirkayacan)** · Version `2.4.0` · MIT License

DorkHit researches a target on your behalf: it builds a URL inventory from public indexes and the target's own robots.txt, sitemaps and homepage, queries **Google directly by default** (no API key), evaluates dork expressions locally against the inventory, verifies matched URLs over HTTP with content-aware classification, scores and prioritises findings, tracks exposure changes over time, and exports reports including SARIF 2.1.0. Optional search APIs (Google CSE, Bing, Brave, SearXNG) broaden coverage; a local plugin system adds custom dorks and discovery sources.

Every human-readable output ends with `DorkHit v2.4.0 · developed by @kadirkayacan`.

---

## Why this design

Search engines aggressively challenge scripted access from shared/data-center IPs with JavaScript interstitials, captchas and consent walls. DorkHit therefore combines reliable target research with a **direct Google client** that detects those walls honestly (never treating a block as "0 results"), supports optional `curl_cffi` TLS impersonation and an optional Playwright browser fallback (including a visible browser to solve a captcha). Optional APIs (Google CSE, Bing, Brave, SearXNG) add broader coverage when available.

The reliable keyless core is **target research**:

- **URLScan.io index** — recent public scans of the target, plus targeted filename queries derived from each dork (`inurl:login`, `ext:env`, ...).
- **Wayback Machine CDX** — archived URLs of the target via `resumeKey` pagination (default up to 10,000 unique URLs per scan; configurable `sources.wayback_limit`).
- **Common Crawl index** — recent Common Crawl CDX collections (configurable collections/limit) add URLs that are not present in Wayback, URLScan or live discovery.
- **Live target discovery** — `robots.txt`, sitemap indexes and URL sets (gzip supported), homepage title and internal links.
- **Local dork matching** — the discovered URL inventory is matched against the dork queries using site, ext/filetype, inurl, intitle, intext, inanchor, before/after, phrases, negation, implicit AND, `|` OR and parentheses.
- **Content-based verification (on by default)** — matched URLs are fetched once (read-only, configurable size cap, default 1 MiB) and classified with the matched dork terms, response signatures, **file/structured-content analysis** (PDF, DOCX, XLSX, JSON, XML, config) and soft-404/block detection as `CONFIRMED`, `PROBABLE`, `INFO`, `NOT CONFIRMED` or `ERROR`.
- **False-positive guard** — placeholder-secret detection and wildcard/reflected-soft-404 control probes reduce false confirmations.
- **Actionable reports** — HTML/JSON/CSV/Markdown/SARIF include risk level, evidence, sources, and per-finding remediation guidance.
- **Prioritisation** — each result gets an effective severity and a 0–100 priority score from dork severity, validation verdict, confidence and exposure type.
- **Direct Google (default on)** — `dorkhit google 'query'` / `dorkhit search 'query'` / scans query Google directly without API keys, with JS-wall/captcha detection and optional browser fallback.
- **Optional search APIs** — add Google CSE, Bing, Brave or a SearXNG endpoint to broaden target scans and add alternative global search.
- **Continuous monitoring** — snapshot comparisons show added, removed and changed findings over time.
- **SARIF 2.1.0** — export findings into security tooling and code-scanning dashboards.
- **Plugins** — drop Python files into `~/.dorkhit/plugins/` to add dorks and URL discovery sources.

---

## Installation

Requires Python 3.11+ and only `requests` + `rich`.

```bash
git clone https://github.com/KadirKayacan/DorkHit.git
cd DorkHit
pip install -r requirements.txt
./bin/dorkhit --version
ln -sf "$PWD/bin/dorkhit" ~/.local/bin/dorkhit   # `dorkhit` works from any directory
# or for development/optional extras: pip install -e ".[dev]" / ".[browser]" / ".[tls]"
```

---

## Commands

| Command | Purpose |
|---|---|
| `scan <target>` | Target scan. Discovers URLs for the target, matches dorks locally, verifies content, scores findings and writes reports. Default profile: `quick` (15 URL-focused dorks). |
| `benchmark` | Run the deterministic offline accuracy and performance benchmark (`--iterations`, `--json`, `-o FILE`, `--strict`). |
| `selftest` | Run the controlled local end-to-end test against a loopback HTTP fixture server (no external network; `--strict`, `--json`, `-o FILE`). |
| `google <query>` | Run dork queries directly on Google (live web search; no API key required). Same options as `search`. |
| `search <query>` | Run dork queries. Queries with `site:example.com` use keyless target discovery plus direct Google; global queries use direct Google / configured search APIs. |
| `suggest <target>` | Smart target-specific dork suggestions from brand, TLD/language, optional `--discover` inventory technology/paths and catalog relevance. |
| `monitor <target>` | Run a scan and diff results against the previous completed scan for the same target. `--fail-on-new` exits 2 on important new/changed findings. |
| `diff <old> [new]` | Compare two stored scans: added, removed and changed findings. |
| `recon <domain>` | Subdomain discovery (passive sources + optional brute force), DoH DNS, live HTTP probing, tech fingerprint, TLS and security-header summary. |
| `cve <CVE-ID>` | Verify CVE IDs against NVD, CISA KEV and EPSS. `--scan last` checks CVEs mentioned in stored results. |
| `results [scan]` | With no argument: scan history. With a scan: filter results (`--source`, `--domain`, `--status`, `--verdict`, `--severity`, `--min-priority`, `--sort priority`, `--source-kind`, `--snippets`, `--urls-only`). |
| `report [scan]` | Export a stored scan (`html`, `json`, `jsonl`, `csv`, `md`, `txt`, `sarif`); `--open` opens the HTML report. |
| `dorks` | `list`, `stats`, `show <ID>`, `update` (download 7,944+ GHDB dorks), `export`. Includes custom and plugin dorks. |
| `plugins` | `list` loaded plugins, `validate <path>` a plugin file/directory. |
| `config` | `show`, `set section.key=value`, `get`, `path`, `init`. |
| `doctor` | Dependency, API key, search engine, plugin, internet and source overview. |

### Examples

```bash
# Target scans (keyless)
dorkhit scan example.com
dorkhit scan owasp.org --profile full --show 40
dorkhit scan example.com --no-verify                    # skip HTTP verification
dorkhit scan example.com --profile quick --dry-run      # show generated queries only
dorkhit scan example.com --suggest                      # include smart target-specific dorks
dorkhit scan example.com --limit 10 --show 25 --snippets
dorkhit scan -t example.com -t example.org --workers 4
dorkhit scan --target-file recon.json --profile quick   # scan hosts from recon JSON
dorkhit scan --resume last                              # resume an interrupted scan

# Direct Google queries (no API key)
dorkhit google 'site:example.com ext:env'
dorkhit google '"index of" "parent directory"' --limit-queries 1
dorkhit search 'site:example.com inurl:login'           # target discovery + direct Google
dorkhit search 'site:example.com ext:env | ext:sql'
dorkhit search 'intitle:"index of" "parent directory"'  # global query via direct Google or search API

# Smart suggestions
dorkhit suggest example.com
dorkhit suggest example.com --discover                  # tailor to observed tech/paths
dorkhit suggest example.com.tr --limit 20 --json

# Continuous exposure monitoring
dorkhit monitor example.com                             # scan + diff vs previous scan
dorkhit monitor example.com --fail-on-new               # cron-friendly change detection
dorkhit diff 3 4                                        # compare stored scans

# Results and reports
dorkhit results
dorkhit results last --verdict confirmed --sort priority --snippets
dorkhit results last --severity critical --min-priority 70
dorkhit results last --source wayback --urls-only
dorkhit report last -f html --open
dorkhit report last -f sarif -o findings.sarif

# Plugins
dorkhit plugins list
dorkhit plugins validate examples/plugins/example_plugin.py
dorkhit scan example.com --plugin examples/plugins/example_plugin.py --profile plugin --dry-run

# Recon
dorkhit recon example.com --brute
dorkhit recon example.com --no-live --sources certspotter,rapiddns,urlscan,subdomaincenter

# CVE lookup
dorkhit cve CVE-2024-3400
dorkhit cve --scan last

# Catalog, benchmark, controlled test and health check
dorkhit dorks update
dorkhit dorks list --profile quick --limit 20
dorkhit benchmark --iterations 3 --strict
dorkhit selftest --strict
dorkhit doctor
```

Scan options: `--profile`, `--source`, `--category`, `--severity`, `--dork-file`, `-q/--extra-query`, `--exclude-domain`, `--suggest/--no-suggest`, `--plugin PATH`, `--google-web/--no-google-web`, `--wayback-limit N`, `--limit`, `--limit-queries`, `--workers`, `--timeout`, `--verify/--no-verify`, `--resume`, `-o/--output-dir`, `--formats` (includes `sarif`), `--no-report`, `--show`, `--snippets`, `-s/--silent`, `--json`.

---

## How a scan works

1. **Query generation** — catalog dorks are scoped to the target (`site:target`, `inurl:target` or global placeholders `{domain}`, `{name}`), validated and deduplicated. Plugin dorks and `--suggest` suggestions are included when present.
2. **Inventory discovery** — built-in sources and plugin sources run in parallel:
   - **URLScan** base scan index (`page.domain:target`) plus targeted `filename:` queries built from each dork's `inurl:`/`ext:` terms.
   - **Wayback CDX** (`url=target/*`, status 200, collapsed by URL key) with **resumeKey pagination** up to `sources.wayback_limit` (default 10,000; old 2,000 cap removed; `--wayback-limit` overrides per run) within a configurable time budget.
   - **Common Crawl** recent CDX collections (`collinfo.json` → latest `commoncrawl_indexes`, default 2) with `commoncrawl_limit` (default 3,000) and its own budget; failures are isolated per source.
   - **Live target** — `robots.txt`, sitemap index and URL sitemaps (recursive, up to 5 sitemaps), homepage title and internal links.
   - **Plugin sources** — any source registered by a local plugin (name shows in inventory source counts).
   All entries are scoped to the target domain (subdomains included) and merged by canonical URL.
3. **Local dork matching** — every query is evaluated against the inventory with full operator semantics. Queries needing page content (`intext:` / page body) match archived titles/snippets or live discovery metadata.
4. **Search clients** — direct Google (`google_web`) is enabled by default; optional Google CSE, Bing, Brave and SearXNG clients are added when configured. Every enabled client is queried per dork and results are merged/deduped. Quota/forbidden/rate-limit/captcha/JS-wall errors disable only that engine for the rest of the scan with an event; other engines and keyless discovery continue. Blocked Google pages raise an error (never "0 results").
5. **Content-based verification** — `--verify` is on by default. Matched URLs are fetched concurrently (up to `verify_limit`, default 80), the response body is hashed (SHA-256) for change tracking, and `assess_exposure` combines file/URL kind, content signatures, **file-content analysis** (PDF/DOCX/XLSX/JSON/XML/config), header evidence, soft-404/block detection and the matched dork's expected terms. A control probe against a deterministic nonexistent URL detects wildcard/reflected soft-404 false positives (`general.verify_false_positive`, default true). Secret values are never printed or stored in evidence.
6. **Scoring and prioritisation** — effective severity (low/medium/high/critical) and priority score (0–100) combine dork severity, verdict, confidence, exposure type and HTTP liveness. Scan results are ordered by priority.
7. **Storage, change tracking and reports** — SQLite (`~/.dorkhit/dorkhit.db`) plus automatic reports in `~/.dorkhit/reports/scan-N/`. With `monitor`/`--compare`, added/removed/changed findings are included in terminal, JSON, Markdown and HTML reports.

A scan no longer depends on search-engine access: if Wayback is temporarily unavailable, URLScan + live discovery still run, and the summary reports the inventory per source clearly.

### Direct Google querying (default, no API key)

```bash
dorkhit google 'site:example.com ext:env'
dorkhit search 'intitle:"index of" "parent directory"'
dorkhit scan example.com --google-web     # on by default; --no-google-web disables it
```

Direct Google is enabled by default, so **Google CSE is not required for global queries** when direct Google is reachable. It tries HTTP first (browser headers, consent cookies, optional `curl_cffi` Chrome TLS impersonation) and falls back to Playwright when installed. If Google shows a captcha/JS wall:
- Install the optional browser extra: `pip install -e ".[browser]" && playwright install chromium` (or use a visible browser with `search.google_headless=false` to solve the captcha manually).
- Use `DORKHIT_BROWSER_EXECUTABLE` / `search.google_browser_executable` to point at Chrome/Chromium.
- From data-center IPs, try a residential proxy/VPN or configure Google CSE/Bing/Brave/SearXNG keys below.

Useful settings: `search.google_web` (true), `search.google_tld` (com), `search.google_lang` (en), `search.google_country` (""), `search.google_delay` (1.5s), `search.google_browser` (`auto|playwright|off`), `search.google_headless` (true), `search.google_impersonate` (true), `search.google_profile`, `search.google_browser_executable`.

### Optional search API setup (broader discovery and alternate global queries)

Google CSE:

```bash
dorkhit config set keys.google_api_key=YOUR_KEY
dorkhit config set keys.google_cx=YOUR_CX
# or export GOOGLE_API_KEY / GOOGLE_CX
```

Bing Web Search API v7:

```bash
dorkhit config set keys.bing_api_key=YOUR_KEY
# or export BING_API_KEY / BING_SEARCH_API_KEY
```

Brave Search API:

```bash
dorkhit config set keys.brave_api_key=YOUR_KEY
# or export BRAVE_API_KEY / BRAVE_SEARCH_API_KEY
```

Self-hosted SearXNG (JSON output enabled, optional bearer token):

```bash
dorkhit config set search.searx_url=http://127.0.0.1:8080
# optional: dorkhit config set search.searx_api_key=YOUR_TOKEN
# or export SEARX_URL / SEARX_API_KEY
```

Search APIs are optional. Direct Google works without any key (with browser fallback if needed); if you disable it with `search.google_web=false` / `--no-google-web` and no API keys are configured, global `search` explains how to enable one and `dorkhit doctor` shows which clients are enabled.

---

## Smart dork suggestions

`dorkhit suggest <target>` builds target-specific queries without any API key:

- **Brand intelligence** — brand mentions in documents, backup/config filenames, branded admin/login panels, code-repository leaks, cloud storage buckets and non-production environments.
- **TLD / language hints** — `.tr`, `.de`, `.fr`, `.es`, `.ru`, `.ua`, `.br`, `.pt`, `.nl`, `.it`, `.pl` targets get local-language confidential/password/document keyword patterns.
- **Inventory/technology-aware** (`--discover`) — inspects passive URL inventory for WordPress, Drupal, Joomla, Magento, Shopify, GraphQL, Swagger, Spring Actuator, Jenkins, phpMyAdmin, GitLab, Next.js, Laravel, Grafana, Kibana, exposed `.git`, admin/login/API/uploads/backup/config/dev signals and observed risky filetypes, then proposes follow-up dorks.
- **Catalog relevance** — scores built-in/custom/plugin dorks against observed signals and appends the best matches.

`dorkhit scan target --suggest` (or `dorkhit config set general.suggest=true`) adds the same suggestions to a scan. `general.suggest_limit` controls how many are added (default 10).

---

## Content-based verification and evidence

`--verify` classifies each fetched response and never prints secret values:

| Verdict | Meaning |
|---|---|
| `CONFIRMED` | Strong signature matches the expected exposure (`.env` with multiple `KEY=VALUE` lines, Git config, SQL dump, private key block, service-account JSON, directory listing, phpinfo, source map, accessible camera stream, public cloud bucket listing, exposed htpasswd hashes, credential-named config assignments, etc.) |
| `PROBABLE` | Type/behaviour or content relevance matches but content proof is limited (e.g. generic page containing the dork's expected terms, sensitive JSON keys, archive/document content, GraphQL UI) |
| `INFO` | Reachable but not a vulnerability by itself (login page, robots.txt) |
| `NOT CONFIRMED` | Soft-404/block page, error status, or expected signature missing (checked before query relevance, so error pages never become hits) |
| `ERROR` | Request failed; no claim is made |

Each verification result includes `content_sha256`, `content_bytes`, `content_truncated`, `content_read_cap`, `query_relevance` (`expected_terms`, `matched_terms`, ratio), `tech`, security-header presence and evidence notes. The default read cap is **1 MiB** (`general.verify_max_bytes`, hard ceiling `general.verify_hard_max_bytes` default 16 MiB; set `verify_max_bytes=0` to use the hard ceiling). The matched dork query is passed into verification so content-based dorks (`intext:`/`intitle:`/phrases) are validated against actual page content.

### File and structured-content analysis

`dorkhit/fileanalysis.py` extracts and inspects content using only the standard library:

- **PDF** — decodes uncompressed and FlateDecode streams and inspects text operators (`Tj`/`TJ`), metadata fields and hex strings.
- **DOCX** — safely reads `word/document.xml`, headers/footers/comments and metadata (`docProps/core.xml`, `app.xml`) from the ZIP container (entry/total size limits).
- **XLSX** — reads shared strings, worksheet XML and workbook sheet names.
- **JSON** — walks nested objects/arrays, flags sensitive key names (passwords, tokens, API keys, personal data) and known secret patterns.
- **XML** — walks elements/attributes with namespace-safe local names and flags sensitive keys plus secret/PII patterns.
- **Config files** — `.env`, `.ini`, `.cfg`, `.conf`, `.properties`, `.yaml`, `.yml`, `.toml` key/value inspection and connection-string detection.

Findings are returned as redacted labels/locations (never raw values) under `validation.file_analysis`; strong findings produce `CONFIRMED` / `sensitive_document` or `sensitive_config`, medium/PII findings produce `PROBABLE`, and placeholder-only values are downgraded to `NOT CONFIRMED`.

### False-positive reduction

- **Placeholder detection** — obvious example values (`changeme`, `your_api_key`, `xxxxxxxx`, `<redacted>`, etc.) do not confirm a leak.
- **Wildcard/soft-404 control probes** — for confirmed/probable/informational candidates DorkHit fetches a deterministic nonexistent sibling URL with the same extension. If the control returns the same page/validation (wildcard) or a reflected soft-404 template, the validation is downgraded to `NOT CONFIRMED` with evidence `False-positive guard: ...`. Strong candidate-only signatures are never suppressed by a clean/generic control. Control failures never penalize a finding. Inspect details in `verification.false_positive` (JSON) or the HTML report.
- Disable with `dorkhit config set general.verify_false_positive=false` if extra control requests are undesired.

---

## Severity and prioritisation

DorkHit does not treat every hit equally:

- **Base severity** comes from the dork (`low`/`medium`/`high`/`critical`) and the highest severity across queries matching the same URL is kept.
- **Effective severity** escalates confirmed sensitive exposures (secrets, dumps, Git metadata, cloud buckets, etc.) and downgrades `NOT CONFIRMED`/`ERROR` results to `low`.
- **Priority score (0–100)** combines effective severity, verdict, confidence, sensitive exposure kind and live HTTP status — with a transparent label (`low`, `medium`, `high`, `critical`).
- Terminal scan output orders results by priority and shows `SEVERITY score/100`; HTML, JSON, CSV, Markdown and SARIF include severity/priority fields.
- Filter stored results with `dorkhit results last --severity high --min-priority 60 --sort priority`.

---

## Continuous exposure monitoring

`dorkhit monitor` takes a fresh snapshot of the target and compares it with the latest completed scan of the same target (or `--compare SCAN`):

```bash
dorkhit monitor example.com
dorkhit monitor example.com --compare 12 --json
dorkhit monitor example.com --fail-on-new --no-report   # cron/CI alerting (exit 2)
dorkhit diff 12 13
```

Change detection reports:

- **Added** URLs not present in the baseline,
- **Removed** URLs no longer present,
- **Changed** items where HTTP status, validation verdict/kind, content SHA-256, severity or confidence changed,
- counts of unchanged items and important high/critical new or changed findings.

Changes are saved in scan stats and included in JSON, Markdown and HTML reports (`Changes since scan #N` panel). `--fail-on-new` returns exit code 2 when high/critical priority additions or worsening changes appear.

---

## SARIF 2.1.0 export

For integration with code scanning, SIEM, CI and vulnerability management tools:

```bash
dorkhit report last -f sarif -o findings.sarif
dorkhit scan example.com --formats html,json,sarif -o out/
dorkhit report last --formats all -o out/    # includes scan-N-results.sarif
```

The SARIF log contains schema `https://json.schemastore.org/sarif-2.1.0.json`, tool driver `DorkHit v2.4.0`, one rule per validation kind, results with `ruleId`, level/kind mapped from verdict/severity, physical location URI, URL hash fingerprint, message with hidden-secret evidence, and properties (`riskLevel`, `severity`, `priorityScore`, `remediation`, verdict, confidence, HTTP status, sources, dork query).

---

## Plugin system

Plugins are local Python files loaded from `~/.dorkhit/plugins/`, `plugins.paths` in config, or explicit `--plugin PATH` arguments (also supported on `scan`, `search` and `monitor`):

```python
from dorkhit.models import Dork, SearchResult

PLUGIN_NAME = "example"
PLUGIN_VERSION = "1.0.0"
DESCRIPTION = "Example plugin demonstrating custom dorks and discovery sources."

def discover_example(target, config=None, timeout=10, queries=None):
    return [SearchResult(url=f"https://{target}/.well-known/example",
                         title="Example plugin source", engine="example-plugin",
                         metadata={"source_kind": "plugin"})]

def register(api):
    api.add_dork(Dork(
        id="PLUGIN-EXAMPLE-001", title="Plugin query",
        query="site:{domain} ext:example", category="Plugin",
        severity="medium", profiles=["full", "plugin"],
    ))
    api.add_source("example", discover_example)
```

The API (`register(api)`) supports:

- `api.add_dork(dork_or_dict, **overrides)` / `api.add_dorks([...])`
- `api.add_source(name, discover_fn)` — signature may be `discover(target, config=None, timeout=10, queries=None)`; sync or async; returns `SearchResult` objects or dicts with `url`. Source names `live`, `urlscan`, `wayback`, `commoncrawl` are reserved.
- `api.add_dork_file(path)`

Modules may alternatively expose module-level `DORKS`/`get_dorks()` and `SOURCES`/`get_sources()` without `register`. Plugin dorks get `source="plugin"` and `plugin` tags; plugin sources run in parallel with built-in discovery and appear in inventory source status and events. Errors are isolated per plugin (`dorkhit plugins validate`, `dorkhit doctor`, `plugins list`). See [`examples/plugins/example_plugin.py`](examples/plugins/example_plugin.py).

---

## Independent performance and accuracy benchmark

A deterministic offline benchmark is bundled in `dorkhit/benchmark.py` and `benchmarks/`:

```bash
dorkhit benchmark
dorkhit benchmark --iterations 5 --json
dorkhit benchmark -o benchmark-results.json
python3 benchmarks/run.py --iterations 5 --strict -o benchmark-results.json
```

It measures, without network access or API keys:

- **Matching accuracy** — 28 labelled URL/result cases covering scope, ext/filetype, inurl, intitle, intext, phrases, OR/parentheses, negation, excluded sites and date filters (accuracy/precision/recall/F1 + failure list).
- **Validation accuracy** — 29 labelled synthetic responses covering confirmed exposure signatures, PDF/DOCX/XLSX/JSON/XML/config sensitive-content analysis, >128 KB body signature, placeholder-only negative, probable/document/JSON cases and negative soft-404/block/login/error cases (exact verdict accuracy + binary positive precision/recall/F1 + confusion matrix).
- **Performance** — matcher queries/s and ms/query over a deterministic corpus, validation cases/s, and a mocked end-to-end `Scanner` + SQLite pipeline (queries/s, results/s).
- **Quality gates** — matching accuracy/F1 ≥ 0.95, validation positive F1 ≥ 0.95, validation exact accuracy ≥ 0.90; `--strict` exits 2 on failure.
- **Controlled real-world test** — `dorkhit selftest` starts a loopback HTTP fixture server serving secrets, PDF/DOCX/XLSX/JSON/XML/config files, soft-404 and wildcard traps, then runs real `verify_url` and a real `Scanner` + SQLite + report pipeline against it. Reports verification/scan precision/recall/F1, suppressed wildcard false positives, generated reports and gates.
- CI workflow `.github/workflows/benchmark.yml` runs the tests, the CLI benchmark with `--strict`, the standalone runner, `dorkhit selftest --strict`, the standalone controlled runner and uploads JSON artifacts per Python version.

See [`benchmarks/README.md`](benchmarks/README.md) and `benchmarks/controlled_test.py`.

---

## Dork catalog and profiles

**377 built-in dorks in 23 categories**, all queries validated, plus custom files, plugin dorks and the official exploit-db GHDB (7,944+ dorks via `dorkhit dorks update`).

| Profile | Dorks | Focus |
|---|---:|---|
| `quick` (default) | 15 | URL-discoverable exposure surface: backups, SQL dumps, `.env`, `.git`, WordPress config, Docker/Kubernetes secrets, settings, logs, login/admin, WordPress, actuator, Swagger/API docs, robots/sitemap, dot files |
| `bugbounty` | 264 | Web vulns, config, backups, admin panels, modern web |
| `osint` | 138 | Social, docs, source code, cloud, OSINT |
| `exposed` | 288 | Exposed files, directories, secrets, backups, cloud |
| `admin` | 69 | Login/admin panels, DevOps/K8s/IoT |
| `creds` | 69 | Credentials, keys, tokens, JWT/OAuth |
| `devops` | 33 | CI/CD, containers, Kubernetes, monitoring |
| `full` | 377 | Entire built-in catalog |
| `plugin` | plugin | Dorks registered by local plugins tagged for the plugin profile |
| `ghdb` | 7,944+ | GHDB after `dorkhit dorks update` |

Custom dork files (`--dork-file`): plain text lines (`# Category: Name`, optional `Title<TAB>Query`; `|` is OR), JSON array or JSONL.

---

## CVE verification

CVE lookup is explicit (never attached automatically to scans):

```bash
dorkhit cve CVE-2024-3400
dorkhit cve --scan last
```

Each CVE is checked against **NVD API 2.0**, **CISA KEV** and **FIRST EPSS**, cached 7 days in `~/.dorkhit/cache/cve_cache.json`. Network failures never become "not found". A CVE mention in a result is not proof that a site is vulnerable.

---

## Recon and subdomains

Passive sources run in parallel and fail independently: **certspotter, crt.sh, hackertarget, rapiddns, urlscan, wayback, subdomain.center**. Derived: **dns-records** (NS/MX/CNAME/TXT SPF hosts), optional **bruteforce** (built-in wordlist or `--wordlist`, DoH with wildcard detection). Keyed sources when configured: **VirusTotal** (`VIRUSTOTAL_API_KEY`), **AlienVault OTX** (`OTX_API_KEY`).

Active layer: **DNS-over-HTTPS** (Google + Cloudflare fallback) for apex A/AAAA/CNAME/MX/NS/TXT and host resolution; live HTTPS→HTTP probing with status, title, server and tech fingerprint; **TLS certificate summary**; security-header presence.

Recon does not attach vulnerability/CVE lists to shared hosting/CDN IPs. Unreachable hosts stay in JSON `hosts` with their error and are never counted as live.

JSON fields: `subdomains`, `subdomain_details` (`host`, `sources`, `ips`, `cnames`, `takeover_candidate`, `takeover_service`), `dns`, `wildcard`, `bruteforce`, `sources`, `hosts` (including `tech`, `tls`, `security_headers`).

---

## Output and reports

- Single-line progress, compact summary, numbered result blocks ordered by priority with severity/priority badges and verdicts.
- Summary shows result count, matched-query count, verification verdicts, severity breakdown, inventory/source counts, change summary and result sources.
- Automatic reports in `~/.dorkhit/reports/scan-N/`: self-contained dark HTML report with filters (text, source, kind, HTTP status, verdict, severity), **risk level**, **evidence lists**, **sources**, **remediation guidance**, risk/remediation highlights and developer credit; `scan-N-results.json`, `scan-N-results.csv` (incl. severity/priority/risk/remediation/file analysis), `scan-N-summary.md` (incl. evidence, remediation, changes).
- `-s/--silent` prints only URLs; `--json` returns machine-readable output (with `changes` in monitor mode).
- `dorkhit report last --formats all -o out/` adds JSONL, TXT and SARIF.

---

## Configuration

Config: `~/.dorkhit/config.toml` (`dorkhit config show` masks secrets). Environment variables override the file. Legacy settings from older versions (engines, presets, deep-source flags, Shodan keys) are dropped automatically on load.

| Variable | Purpose |
|---|---|
| `DORKHIT_HOME` | Workspace directory (default `~/.dorkhit`) |
| `DORKHIT_TIMEOUT` | Network timeout override |
| `GOOGLE_API_KEY`, `GOOGLE_CX` | Optional Google Programmable Search JSON API |
| `BING_API_KEY`, `BING_SEARCH_API_KEY` | Optional Bing Web Search API v7 |
| `BRAVE_API_KEY`, `BRAVE_SEARCH_API_KEY` | Optional Brave Search API |
| `SEARX_URL`, `SEARX_API_KEY` | Optional self-hosted SearXNG JSON endpoint (+ bearer token) |
| `VIRUSTOTAL_API_KEY`, `OTX_API_KEY` | Keyed subdomain sources for recon |
| `NVD_API_KEY` | Higher NVD rate limit for CVE verification |

Main settings: `general.timeout` (15), `general.workers` (3), `general.limit_per_query` (50), `general.verify` (true), `general.verify_limit` (80), `general.verify_max_bytes` (1048576), `general.verify_hard_max_bytes` (16777216), `general.verify_false_positive` (true), `general.auto_report` (true), `general.insecure` (false), `general.suggest` (false), `general.suggest_limit` (10), `sources.wayback_limit` (10000), `sources.wayback_page_size` (1000), `sources.wayback_max_pages` (10), `sources.wayback_budget` (45), `sources.commoncrawl_limit` (3000), `sources.commoncrawl_indexes` (2), `sources.commoncrawl_budget` (25), `keys.*`, `search.google_web` (true), `search.google_tld` (`com`), `search.google_lang` (`en`), `search.google_country` (`""`), `search.google_delay` (1.5), `search.google_browser` (`auto`), `search.google_headless` (true), `search.google_impersonate` (true), `search.google_profile`, `search.google_browser_executable`, `search.searx_url`, `search.searx_api_key`, `search.bing_market` (`en-US`), `search.brave_country` (`us`), `plugins.paths` (list), `output.report_formats`. See [`examples/config.toml`](examples/config.toml).

---

## Architecture

```
dorkhit/
├── cli.py          # focused commands, clean output routing, developer footer
├── ui.py           # numbered result blocks, scan summary, changes view, recon, CVE, suggestions, banner/footer
├── discovery.py    # URL inventory: URLScan, paginated Wayback CDX, Common Crawl, live robots/sitemap/homepage + plugin sources
├── matching.py     # dork expression matcher (AND/OR/parens, site/ext/inurl/intitle/intext/...)
├── google_cse.py   # optional Google Programmable Search client
├── google_web.py   # direct Google client (HTTP + optional curl_cffi + Playwright browser fallback)
├── search_engines.py # search client builder: direct Google + optional Google CSE/Bing/Brave/SearXNG
├── suggest.py      # smart target-specific dork suggestions (brand/TLD/inventory/catalog)
├── scanner.py      # inventory discovery, local matching, search API merge, verification, scoring, monitor baseline
├── storage.py      # SQLite: scans / queries / results / events + previous-scan lookup
├── enrich.py       # HTTP verification (configurable cap, default 1 MiB), content SHA-256, tech fingerprint, security headers
├── validate.py     # content-based exposure classification + query relevance
├── fileanalysis.py # PDF/DOCX/XLSX/JSON/XML/config sensitive-data analysis (redacted)
├── false_positive.py # placeholder detection + wildcard/soft-404 control probe guard
├── remediation.py  # per-finding risk/remediation guidance
├── scoring.py      # effective severity + priority score and labels
├── monitor.py      # scan-to-scan change detection (added/removed/changed)
├── sarif.py        # SARIF 2.1.0 export
├── plugins.py      # local plugin loader/API (dorks + discovery sources)
├── report.py       # JSON / JSONL / CSV / TXT / Markdown / HTML / SARIF exports
├── benchmark.py    # deterministic offline matching/validation accuracy + performance benchmark
├── controlled.py   # controlled loopback end-to-end HTTP fixture test pipeline
├── cve.py          # CVE extraction + NVD / CISA KEV / EPSS verification + context
├── subdomains.py   # passive sources, DoH resolver, brute-force, takeover fingerprints
├── recon.py        # subdomain + DNS + live host + tech + TLS orchestration
├── query.py        # dork tokenizer/validator/scoping
├── htmlutil.py     # dependency-free tolerant DOM parser
├── data/subdomains.txt
└── dorks/          # 377 built-in dorks, catalog + GHDB + custom files
benchmarks/         # standalone benchmark/controlled runners + methodology README
```

Details: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) · research notes: [`docs/RESEARCH.md`](docs/RESEARCH.md) · example plugin: [`examples/plugins/example_plugin.py`](examples/plugins/example_plugin.py).

---

## Limitations and transparency

- **Google direct blocks** — from data-center/shared IPs Google may serve a JavaScript/captcha wall. DorkHit reports this honestly and disables direct Google for the remainder of the scan; install the optional browser extra, use a residential proxy/VPN, or configure Google CSE/Bing/Brave/SearXNG keys for reliable global coverage.
- **Content-only dorks** (`intext:` / body matches) are evaluated against indexed titles/snippets and live metadata; direct Google and optional search APIs add live full-text results.
- **Undiscovered URLs** — local matching can only match URLs that discovery returns. DorkHit broadens coverage with URLScan, paginated Wayback, Common Crawl, live sitemap/homepage links, plugin sources and direct Google/search APIs, but no tool can enumerate URLs that no public index or search engine knows about.
- **Wayback/Common Crawl budgets** — pagination is bounded by configurable limits/budgets; very large targets may need higher `sources.wayback_limit`/`wayback_budget` or `sources.commoncrawl_limit`. Common Crawl indexes can be slow/unavailable and fail independently.
- **Verification cap** — responses are read up to `general.verify_max_bytes` (default 1 MiB; set 0 for the hard ceiling `verify_hard_max_bytes`, default 16 MiB) and are conservative. Responses beyond the cap set `content_truncated` and may need a higher limit for signatures located deeper. Structural findings are always prioritized over content-only matches; unverified results are not treated as confirmed exposures.
- **File analysis** inspects text/signatures in PDF, DOCX, XLSX, JSON, XML and config files without OCR; scanned/image-only or encrypted files may yield no extracted text. Reported findings and evidence never include raw secret values.
- **False-positive guard** adds one control request per confirmed/probable/informational candidate when `general.verify_false_positive=true`; disable it for faster/noisy-network scans. Control failures never create negatives.
- **Plugins** execute local Python code with your privileges; only load plugins you trust.
- **Benchmark / selftest** are deterministic offline/loopback suites; they complement, but do not replace, live target validation.

---

## Tests

```bash
cd DorkHit
PYTHONPATH=. python3 -m unittest discover -s tests -v
```

137 network-free tests cover dork tokenization/validation/scoping, matching, URL inventory parsing (URLScan, paginated Wayback CDX, Common Crawl, robots/sitemaps/homepage), search API clients (mocked Google CSE/Bing/Brave/SearXNG), direct Google HTTP/parser/block detection/browser fallback and global queries without CSE, smart suggestions, scanner matching/dedupe/verification/resume/reports, content verification signatures/query relevance/soft-404 precedence and >128 KB reads/configurable cap, PDF/DOCX/XLSX/JSON/XML/config file analysis, placeholder/wildcard false-positive guard, controlled loopback end-to-end verification+scan tests, severity/priority scoring, HTML/JSON/CSV/Markdown/SARIF risk+evidence+remediation reporting, change tracking/diff/monitor reports, plugin loading/catalog/discovery/error isolation, benchmark accuracy/performance gates and CLI, packaging/version/dependency consistency, storage/export/XSS escaping, catalog/GHDB/custom files, subdomain sources/DoH/brute-force/takeover, CVE verification (mocked NVD/KEV/EPSS + cache), and CLI commands.

---

## Legal and ethical notice

DorkHit is for OSINT, security auditing of assets you own or are authorised to test, and legitimate research. Respect search engine and archive API terms and rate limits. You are responsible for complying with applicable laws (KVKK, GDPR, etc.). DorkHit does not bypass access controls; it queries public indexes, public archives, Google/direct search pages, official APIs and publicly reachable URLs. Respect Google's terms and rate limits; do not use it to attack or overload search services.
