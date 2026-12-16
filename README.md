# DorkHit

**Google dorking and OSINT scanner — simple, focused, and self-contained.**

Developer: **[@kadirkayacan](https://github.com/kadirkayacan)** · Version `1.5.0` · MIT License

DorkHit runs Google dorks against a target domain or as free-form queries, using a fallback chain of seven search engines and automatic archive/index fallback when search engines are blocked. It includes a curated dork catalog + GHDB, subdomain/host recon, evidence-based result validation, CVE lookup (NVD/KEV/EPSS), SQLite history and HTML/JSON/CSV reports.

Every human-readable output ends with `DorkHit v1.5.0 · developed by @kadirkayacan`.

---

## Installation

Requires Python 3.11+. Runtime dependencies: `requests`, `rich`.

```bash
cd /opt/DorkHit
pip install -r requirements.txt
./bin/dorkhit --version
ln -sf /opt/DorkHit/bin/dorkhit ~/.local/bin/dorkhit   # `dorkhit` works from any directory
# or: pip install -e .
```

Optional: `pip install playwright && playwright install chromium` (real browser for Google JS walls), `pip install curl_cffi` (TLS impersonation), `pip install PySocks` (SOCKS proxies).

---

## Commands

| Command | Purpose |
|---|---|
| `scan <target>` | Target scan with the built-in dork catalog. Default profile `quick` (14 dorks). Supports multiple targets, `--target-file`, `--verify`, `--deep`. |
| `search <query>` | Run one or more dork queries directly (`-q` or positional, stdin accepted). |
| `recon <domain>` | Subdomain discovery (8 passive sources + optional brute-force), DoH DNS, live HTTP probing, technology fingerprint, TLS certificate summary. |
| `cve <CVE-ID>` | Verify CVE IDs against NVD, CISA KEV and EPSS. `--scan last` checks CVEs mentioned in a stored scan. |
| `results [scan]` | With no argument: list scan history. With a scan: filter results (`--engine`, `--domain`, `--status`, `--verdict`, `--snippets`, `--urls-only`). |
| `report [scan]` | Export a stored scan (`html`, `json`, `jsonl`, `csv`, `md`, `txt`); `--open` opens the HTML report. |
| `dorks` | `list`, `stats`, `show <ID>`, `update` (download 7,944+ GHDB dorks), `export`. |
| `config` | `show`, `set section.key=value`, `get`, `path`, `init`. |
| `doctor` | Dependency, API key, internet and engine health check. |

`dorkhit` with no arguments prints concise help (no menu clutter).

### Examples

```bash
# Target scan
dorkhit scan example.com
dorkhit scan example.com --profile bugbounty --verify --deep
dorkhit scan example.com --profile quick --dry-run          # show queries only
dorkhit scan example.com --profile quick --limit-queries 5 --verify
dorkhit scan -t example.com -t example.org --workers 4
dorkhit scan --target-file recon.json --profile quick       # scan hosts from recon JSON

# Single / multiple dork queries
dorkhit search 'site:example.com ext:env'
dorkhit search -q 'intitle:"index of" "parent directory"' --deep --verify
dorkhit search -e multi 'site:example.com ext:log'

# Recon
dorkhit recon example.com --brute
dorkhit recon example.com --no-live --sources certspotter,rapiddns,urlscan,subdomaincenter,commoncrawl

# CVE lookup
dorkhit cve CVE-2024-3400
dorkhit cve --scan last

# Results and reports
dorkhit results
dorkhit results last --verdict confirmed --snippets
dorkhit report last -f html --open

# Catalog
dorkhit dorks update
dorkhit dorks list --profile quick --limit 20
```

Scan options: `-e/--engine`, `--multi-engines`, `--exclude-domain`, `-p/--pages`, `--workers`, `--delay`, `--timeout`, `--proxy`, `-H/--header`, `--deep`, `--deep-sources`, `--no-archive-fallback`, `--smart`, `--verify`, `--verify-wayback`, `--no-fallback`, `--limit`, `--limit-queries`, `--shuffle`, `--resume`, `-o/--output-dir`, `--formats`, `--no-report`, `--stream-jsonl`, `--show`, `--snippets`, `-s/--silent`, `--json`.

---

## How scanning works

1. **Query generation** — catalog dorks are scoped to the target (`site:target`, `inurl:target`, or global placeholders `{domain}`, `{name}`) and validated.
2. **Engine search** — default mode `auto` tries engines in order until one returns relevant results: DuckDuckGo → Bing → Brave → SearXNG → Mojeek → Yahoo (Google is included first only when CSE keys or Playwright are configured, otherwise use `-e google` explicitly). `-e multi` queries all configured engines in parallel and merges results. Blocked/rate-limited engines are put on cooldown; irrelevant/poisoned engine results are rejected by a site/filetype/keyword relevance filter.
3. **Archive fallback** — when search engines return nothing for a target-scoped query, DorkHit automatically queries archive/index sources (Wayback CDX and URLScan when the query has URL-level filters) so a scan still produces evidence on networks where search engines are blocked. `--deep` runs Wayback, Common Crawl and URLScan for every query; disable automatic fallback with `--no-archive-fallback`.
4. **Smart relaxation (`--smart`)** — if too few results, the query is relaxed in stages (drop dates/soft operators → drop filetype → drop site → unquote phrases → keywords only).
5. **Verification (`--verify`)** — fetches each result (read-only GET, first 64 KB), records HTTP status, title, server, tech stack and an evidence-based verdict.
6. **Storage & reports** — SQLite (`~/.dorkhit/dorkhit.db`), automatic reports in `~/.dorkhit/reports/scan-N/`, resume with `dorkhit scan --resume last` after Ctrl+C.

If every search engine is blocked by the network, the summary says so explicitly and reports the blocked engines instead of pretending the target is clean.

### Engine access notes

Google's direct search HTML is protected by a JS/captcha wall on most data-center IPs. For reliable Google results configure:

```bash
dorkhit config set keys.google_api_key=YOUR_KEY     # free Programmable Search API
dorkhit config set keys.google_cx=YOUR_CX
# or install Playwright and enable:
dorkhit config set general.google_playwright=true
```

Without these, DorkHit uses the other engines and archive fallback. `dorkhit doctor` shows which engines currently work.

---

## Dork catalog and profiles

**377 built-in dorks in 23 categories**, all queries validated, plus the official exploit-db GHDB (7,944+ dorks via `dorkhit dorks update`).

| Profile | Dorks | Focus |
|---|---:|---|
| `quick` (default) | 14 | High-signal exposure check |
| `bugbounty` | 264 | Web vulns, config, backups, admin panels, modern web |
| `osint` | 138 | Social, docs, source code, cloud, Turkish OSINT |
| `exposed` | 288 | Exposed files, directories, secrets, backups, cloud |
| `admin` | 69 | Login/admin panels, DevOps/K8s/IoT |
| `creds` | 69 | Credentials, keys, tokens, JWT/OAuth |
| `devops` | 33 | CI/CD, containers, Kubernetes, monitoring |
| `full` | 377 | Entire built-in catalog |
| `ghdb` | 7,944+ | GHDB after `dorkhit dorks update` |

Custom dork files (`--dork-file`): plain text lines (`# Category: Name`, optional `Title<TAB>Query`; `|` is the OR operator), JSON array or JSONL.

---

## Validation and evidence

`--verify` (optional for `scan`/`search`) classifies each fetched response and never prints secret values:

| Verdict | Meaning |
|---|---|
| `CONFIRMED` | Strong signature matches the expected exposure (`.env` with multiple `KEY=VALUE` lines, Git config, SQL dump, private key block, service-account JSON, directory listing, phpinfo, source map, accessible camera stream, etc.) |
| `PROBABLE` | Type/behaviour matches but content proof is limited (accessible PDF, log file, camera interface page, token-like values) |
| `INFO` | Reachable but not a vulnerability by itself (login page) |
| `NOT CONFIRMED` | Soft-404/block page, error status, or expected signature missing for a sensitive file type |
| `ERROR` | Request failed; no claim is made |

Evidence lines describe what was observed (e.g. "3 environment variable assignments detected (values hidden)"). Filter results with `dorkhit results last --verdict confirmed`.

---

## CVE verification

CVE lookup is explicit (not attached automatically to scans):

```bash
dorkhit cve CVE-2024-3400
dorkhit cve --scan last     # CVE IDs mentioned in result titles/snippets/URLs of a stored scan
```

Each CVE is checked against **NVD API 2.0** (record exists, CVSS score/severity, description), **CISA KEV** (known exploited in the wild) and **FIRST EPSS** (exploitation probability), cached 7 days in `~/.dorkhit/cache/cve_cache.json`. Labels: `NVD verified`, `NVD verified · KEV`, `NVD not found (invalid, reserved or rejected?)`, `NVD unverified (lookup failed)`, `invalid CVE ID`. Network failures never become "not found".

Context is explicit: an advisory/database page (nvd.nist.gov, cve.org, exploit-db.com, vendor advisories, etc.) is labelled a **reference**; a mention on any other page is labelled a **non-advisory mention**. A CVE mention in a search result is not proof that a site is vulnerable.

---

## Recon and subdomains

Passive sources run in parallel and fail independently: **certspotter, crt.sh, hackertarget, rapiddns, urlscan, wayback, subdomain.center, Common Crawl**. Derived: **dns-records** (NS/MX/CNAME/TXT SPF hosts), optional **bruteforce** (433-word built-in list or `--wordlist`, DoH with wildcard detection). Keyed sources when configured: **VirusTotal** (`VIRUSTOTAL_API_KEY`), **AlienVault OTX** (`OTX_API_KEY`).

Active layer: **DNS-over-HTTPS** (Google + Cloudflare fallback) for apex A/AAAA/CNAME/MX/NS/TXT and host A/AAAA/CNAME; live HTTPS→HTTP probing with status, title, server and tech fingerprint; **TLS certificate summary** (issuer, subject, expiry days, SAN count); security-header presence.

Recon does **not** attach vulnerability/CVE lists to resolved IPs: shared hosting/CDN IPs produce misleading results when the host itself is unreachable or unrelated. Unreachable hosts stay in JSON `hosts` with their error and are never counted as live.

JSON fields: `subdomains`, `subdomain_details` (`host`, `sources`, `ips`, `cnames`, `takeover_candidate`, `takeover_service`), `dns`, `wildcard`, `bruteforce`, `sources`, `hosts` (including `tech`, `tls`, `security_headers`).

---

## Output and reports

- Single-line progress, compact summary, numbered result blocks that never wrap into each other, green/yellow/red validation badges.
- Automatic reports in `~/.dorkhit/reports/scan-N/`: `scan-N-report.html` (self-contained dark UI with search, source, kind, HTTP and verdict filters; events; queries; developer credit), `scan-N-results.json`, `scan-N-results.csv` (verdict, evidence), `scan-N-summary.md`.
- `-s/--silent` prints only URLs; `--json` returns machine-readable output.
- `dorkhit report last --formats all -o out/` adds JSONL and TXT.

---

## Configuration and API keys

Config: `~/.dorkhit/config.toml` (`dorkhit config show` masks secrets). Environment variables override the file.

| Variable | Purpose |
|---|---|
| `DORKHIT_HOME` | Workspace directory (default `~/.dorkhit`) |
| `GOOGLE_API_KEY`, `GOOGLE_CX` | Google Programmable Search JSON API (free tier) |
| `GITHUB_TOKEN` | GitHub code search (deep source) |
| `VIRUSTOTAL_API_KEY`, `OTX_API_KEY` | Keyed subdomain sources |
| `NVD_API_KEY` | Higher NVD rate limit for CVE verification |
| `DORKHIT_ENGINE`, `DORKHIT_PROXY`, `DORKHIT_DELAY`, `DORKHIT_TIMEOUT` | Quick overrides |

Older config files with legacy settings (for example `engine = "quality"` or removed engines in `multi_engines`) are normalized automatically on load, so existing workspaces keep working.

Main settings: `engine = "auto"`, `pages`, `delay`, `timeout`, `workers`, `proxy`, `deep`, `deep_sources`, `deep_limit`, `verify`, `smart`, `captcha_bridge`, `google_playwright`, `google_headless`, `google_use_cse`, `google_adsbot`, `google_curl_cffi`, `google_tld`, `searx_auto_discover`, `searx_max_instances`, `auto_report`, `engine_cooldown`, `deep_cooldown`, `multi_workers`, `multi_engines`, `headers`. See [`examples/config.toml`](examples/config.toml).

---

## Architecture

```
dorkhit/
├── cli.py          # 9 focused commands, clean output routing, developer footer
├── ui.py           # numbered result blocks, summary, recon view, CVE panel, banner/footer
├── config.py       # config.toml + env vars + workspace paths
├── query.py        # operator tokenizer/validator, scoping, relaxation, exclusions
├── relevance.py    # site/filetype/keyword relevance filter
├── scanner.py      # parallel scans, fallback, archive fallback, --smart, --verify, resume, reports
├── storage.py      # SQLite: scans / queries / results / events
├── enrich.py       # HTTP verification, tech fingerprint, security headers, validation
├── validate.py     # evidence-based exposure classification
├── cve.py          # CVE extraction + NVD / CISA KEV / EPSS verification + context
├── subdomains.py   # passive sources, DoH resolver, brute-force, takeover fingerprints
├── recon.py        # subdomain + DNS + live host + tech + TLS orchestration
├── report.py       # JSON / JSONL / CSV / TXT / Markdown / HTML exports
├── htmlutil.py     # dependency-free tolerant DOM parser
├── data/subdomains.txt  # built-in 434-entry wordlist
├── engines/        # google, duckduckgo, bing, brave, searx, mojeek, yahoo + indexes + http + base
└── dorks/          # 377 built-in dorks, catalog + GHDB + custom files
```

Details: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) · research notes: [`docs/RESEARCH.md`](docs/RESEARCH.md).

---

## Tests

```bash
cd /opt/DorkHit
PYTHONPATH=. python3 -m unittest discover -s tests -v
```

109 network-free tests cover parsers, query validation/scoping/relaxation, relevance filtering, engine chain/multi fan-out/cooldown, SQLite dedupe/resume, report exports (XSS escaping), catalog/GHDB/custom files, subdomain sources/DoH/brute-force/takeover, validation verdicts, CVE verification (mocked NVD/KEV/EPSS + cache), and CLI commands.

---

## Legal and ethical notice

DorkHit is for OSINT, security auditing of assets you own or are authorised to test, and legitimate research. Respect search engine terms and rate limits. You are responsible for complying with applicable laws (KVKK, GDPR, etc.). DorkHit does not bypass access controls; it queries public search engines, official APIs, public archives and publicly reachable URLs.
