# DorkHit

**Advanced Google Dorking & OSINT Suite — combine 12 search engines, archives and subdomain intelligence without extra tools.**

Developed by **[@kadirkayacan](https://github.com/kadirkayacan)** · Version `1.4.0` · MIT License

DorkHit turns Google dorking into a one-command activity. You do not need to know dork syntax: run a **preset** (`dorkhit find webcams`), answer plain-language questions in the guided menu, or describe what you want with flags (`--keyword`, `--title`, `--filetype`, `--site`). Behind the scenes DorkHit combines 12 search engines, official APIs, archive/index sources, HTTP validation and CVE verification — and it is completely self-contained (no external CLI tools required).

> A CVE mention or a search hit is not proof of a vulnerability. DorkHit verifies every fetched page, assigns an evidence-based verdict, and clearly labels CVE references as *advisory reference* vs *mention on a non-advisory page*. See [Validation](#validation-and-evidence) and [CVE verification](#cve-verification).

---

## Contents

- [Quick start (easiest way)](#quick-start-easiest-way)
- [Presets](#presets)
- [Installation (run `dorkhit` from anywhere)](#installation-run-dorkhit-from-anywhere)
- [Commands](#commands)
- [How scanning works](#how-scanning-works)
- [Search engines and `quality` mode](#search-engines-and-quality-mode)
- [Dork catalog, profiles and GHDB](#dork-catalog-profiles-and-ghdb)
- [Dork builder and generator](#dork-builder-and-generator)
- [Recon and subdomain discovery](#recon-and-subdomain-discovery)
- [Validation and evidence](#validation-and-evidence)
- [CVE verification](#cve-verification)
- [Output, reports and dashboard](#output-reports-and-dashboard)
- [Configuration and API keys](#configuration-and-api-keys)
- [Architecture](#architecture)
- [Tests](#tests)
- [Research and references](#research-and-references)
- [Legal and ethical notice](#legal-and-ethical-notice)

---

## Quick start (easiest way)

```bash
# 1) Run a preset — no dork knowledge needed
dorkhit find webcams
dorkhit find city-cameras
dorkhit find leaked-documents --site example.com
dorkhit find exposed-secrets --site example.com

# 2) Describe what you want in plain language
dorkhit find --site example.com --keyword password --filetype pdf --title report
dorkhit find --site example.com --contains "index of" --filetype env
dorkhit find confidential --site example.com            # positional words become keywords

# 3) Guided interactive menu (6 clean items: quick search, target scan, recon, CVE, history, settings)
dorkhit

# 4) Classic commands
dorkhit scan example.com                                # quick profile (23 dorks) + verification
dorkhit scan example.com --profile bugbounty --deep --verify
dorkhit search 'site:example.com ext:env'
dorkhit recon example.com --brute
dorkhit engines
```

Results are printed as clean numbered blocks:

```
Scan #4 done · target example.com · profile quick
27 unique results · 23/23 queries · 1 blocked event · 2m 10s
Verification: confirmed 4 · probable 6 · info 3 · not confirmed 2 · unverified 12
Sources: bing 21 · urlscan 4 · wayback 2
Reports: /home/user/.dorkhit/reports/scan-4

 1. Example login portal
    https://example.com/admin/login
    bing · search · html · HTTP 200 · PROBABLE: login_page (55%)
...
```

`find` enables HTTP verification by default (use `--no-verify` to skip) and limits each query to 20 results so the terminal stays readable. Use `--show N`, `--snippets`, `-s` (URLs only) or `--json` as needed.

---

## Presets

Run `dorkhit recipes` to list them or `dorkhit recipes <name>` to inspect the queries. Combine with `--site example.com`, `--limit`, `--deep`, `-e multi`, etc.

| Preset | What it finds |
|---|---|
| `webcams` | Internet-facing webcams / IP cameras (Axis, Hikvision, Dahua, DVR/NVR, MJPEG streams, generic webcam servers) |
| `city-cameras` | City, traffic and weather cameras (`Traffic Camera`, live traffic, weather cams, government/university cameras, EarthCam/Windy, Turkish city cams) |
| `exposed-secrets` | `.env`, keys, tokens, private keys, credentials, cloud keys, CI/CD secrets |
| `leaked-documents` | Confidential/internal documents, HR/payroll files, invoices/contracts, customer exports |
| `backup-files` | Backup archives, SQL dumps, database files, old copies |
| `admin-logins` | Admin panels, login portals, dashboards, phpMyAdmin, DevOps UI, VPN panels |
| `directory-listings` | Open directory indexes (`Index of / Parent Directory`) by sensitive folder type |
| `config-files` | `.env`, YAML/TOML, Git, web server, application, Docker/Kubernetes and cloud configs |
| `databases` | SQL dumps, database files, DB admin panels, connection strings |
| `wordpress` | WordPress config, plugins, backups, uploads, logs, old copies |
| `iot-devices` | Routers, NAS, printers, VoIP, UPS, cameras, industrial systems |
| `cloud-buckets` | S3, Google Cloud Storage, Azure Blob, DigitalOcean Spaces, Firebase, open bucket listings |
| `source-code-leaks` | GitHub/GitLab/Bitbucket, paste sites, Trello/Notion, source maps, repo secrets |
| `login-pages` | Sign-in pages, OAuth/SSO endpoints, portals, password reset, webmail |

Aliases work too: `webcam`, `cameras`, `cctv` → `webcams`; `traffic-cameras`, `city-cams` → `city-cameras`; `secrets` → `exposed-secrets`; `documents` → `leaked-documents`, etc.

How scoping works: `webcams`, `city-cameras` and most presets run globally without `--site`; with `--site example.com` their auto-scoped queries become `site:example.com ...` and global-only queries (e.g. explicit third-party sites) are skipped. Presets such as `cloud-buckets` and `source-code-leaks` use `{domain}`/`{name}` placeholders and therefore require `--site`.

---

## Installation (run `dorkhit` from anywhere)

Requirements: **Python 3.11+** (tested on Python 3.14). Runtime dependencies: `requests` and `rich` only.

```bash
cd /opt/DorkHit

# Option A: permanent install (adds the `dorkhit` command)
pip install -e .
dorkhit --version

# Option B: no install, use the launcher
pip install -r requirements.txt
./bin/dorkhit --version
ln -sf /opt/DorkHit/bin/dorkhit ~/.local/bin/dorkhit   # make `dorkhit` available everywhere
dorkhit --version                                       # works from any directory
```

If `~/.local/bin` is not in your `PATH` on another machine, add it (`export PATH="$HOME/.local/bin:$PATH"`) or symlink to a directory that is. In this workspace the link is already created and `dorkhit` works from any directory.

Optional extras:

```bash
pip install playwright && playwright install chromium   # real browser for Google JS walls
pip install curl_cffi                                   # TLS fingerprint impersonation
pip install PySocks                                     # SOCKS proxies
```

All core functionality (searching, recon, validation, CVE verification, reports) works without any of these.

---

## Commands

Primary commands shown by `dorkhit --help`: **`find`, `scan`, `recon`, `cve`, `report`, `results`, `config`, `doctor`**. Advanced power commands remain available (hidden from the main help to keep it clean): `search`, `recipes`, `sitescan`, `build`, `generate`, `dorks`, `subdomains`, `scans`, `engines`, `sites`, `web`, `tui`.

| Command | Purpose |
|---|---|
| `find` | **Easiest**: presets, plain-language filters (`--site`, `--keyword`, `--contains`, `--title`, `--url`, `--filetype`, `--or-term`, `--exclude`, `--before/--after`, `--variants`) or a raw dork query (`dorkhit find 'site:example.com ext:env'`). |
| `recipes` | List/show presets (`webcams`, `city-cameras`, `leaked-documents`, ...). Also `dorkhit find --list-presets`. |
| `scan` | Target scan with built-in catalog. Positional target or `-t`; default profile `quick`. Supports multiple targets and `--target-file` (text, JSON or DorkHit recon JSON). |
| `search` | Free-form dork query (positional or `-q`; stdin accepted). Default engine mode `quality`. |
| `build` (`query`, `builder`) | Build dorks from operators and generate equivalent syntax variants (`ext↔filetype`, `|↔OR`, `site:www.`). `--list-operators` shows a reference. |
| `generate` | Generate dork sets from keywords, extensions and an optional target. |
| `dorks` | `list`, `stats`, `show <ID>`, `update [--sites]`, `export`. |
| `recon` | Multi-source subdomains, DoH DNS, brute-force, HTTP probing, tech stack, TLS, security headers and takeover hints. |
| `subdomains` | Recon without live HTTP probing (subdomains + DNS only). |
| `cve` | Verify CVE IDs against NVD, CISA KEV and EPSS, or verify CVEs found in a submitted scan (`--scan last`). |
| `engines` | Engine reliability scores, history, cooldown and quality ranking. `--reset` clears statistics. |
| `results` | Filter stored results (`--engine`, `--domain`, `--status`, `--source-kind`, `--verdict`, `--snippets`, `--urls-only`). |
| `scans` | Scan history. |
| `report` | Export a scan (`html`, `json`, `jsonl`, `csv`, `md`, `txt`) and `--open` HTML. |
| `web` | Live dashboard at `http://127.0.0.1:8787` (HTML + `/api/results` + `/api/stats`). |
| `doctor` | Dependency, API key, internet and engine health check. |
| `config` | `show`, `set section.key=value`, `get`, `path`, `init`. |
| `sites` | Site category browser / import checker for `sitescan`. |
| `sitescan` | SiteDorks-style: one dork across many sites in batches (`--sites`, `--site-file`, `--batch`). |
| `tui` | Interactive menu (also opens when `dorkhit` is run with no arguments in a terminal). |

Useful scan options: `-e/--engine`, `--quality-top N`, `--multi-engines LIST`, `--exclude-domain`, `-p/--pages`, `--workers`, `--delay`, `--timeout`, `--proxy`, `-H/--header`, `--deep`, `--deep-sources`, `--smart`, `--verify`, `--verify-wayback`, `--cve-check`, `--limit`, `--limit-queries`, `--shuffle`, `-o/--output-dir`, `--formats`, `--no-report`, `--show`, `--snippets`, `-s/--silent`, `--json`.

```bash
# Multiple targets and exclusions
dorkhit scan example.com example.org --profile quick --workers 4
dorkhit scan --target-file recon.json --profile quick --limit-queries 30
dorkhit scan example.com --profile bugbounty --exclude-domain github.com --exclude-domain wikipedia.org

# Dry run: see generated queries without sending requests
dorkhit scan example.com --profile bugbounty --dry-run
dorkhit find webcams --site example.com --dry-run
```

---

## How scanning works

1. **Query building** — built-in catalog/profile, preset, or `find`/`search` query. Templates are scoped (`site:target`, `inurl:target`, or global placeholders `{domain}`, `{name}`, `{root}`) and validated. Invalid queries are skipped with a reason.
2. **Engine execution** — `quality` (default), `auto`, `multi` or an explicit engine. Results are relevance-filtered per engine (site/filetype/keyword constraints), poisoned/irrelevant engines are put on cooldown, and duplicates are merged by canonical URL (`seen_in` tracks every engine that found a URL).
3. **Smart relaxation (`--smart`)** — when results are too few, the query is relaxed in stages: drop date filters and soft operators → drop `filetype/ext` → drop `site:` → unquote phrases → keywords only. Relaxed results carry `relaxed_from` and `variant` metadata.
4. **Deep sources (`--deep`)** — for target-scoped queries, also query Wayback CDX, Common Crawl CDX, URLScan.io, and optionally grep.app/GitHub code search. Third-party-site dorks (e.g. `site:github.com "example.com"`) are skipped with an event because archive URL filtering would not match the dork intent.
5. **Verification (`--verify`)** — fetches each result (read-only GET, first 64 KB) and records HTTP status, title, server, tech stack, TLS/security-header summary, security findings and an exposure verdict (see below). `find` enables this by default.
6. **CVE verification (opt-in)** — when `--cve-check` is passed (or via `dorkhit cve`), CVE IDs explicitly present in result titles, snippets or URLs are checked against NVD, CISA KEV and EPSS. Page bodies and shared-host Shodan data are never turned into CVE lists.
7. **Storage & reports** — everything is stored in SQLite (`~/.dorkhit/dorkhit.db`) with resume support; reports are written automatically to `~/.dorkhit/reports/scan-N/`.

Query resume: press Ctrl+C during a scan; pending queries stay pending and the scan is marked `interrupted`. Continue with `dorkhit scan --resume last` (or `--resume <ID>`).

---

## Search engines and `quality` mode

12 engines: **Google, DuckDuckGo, Bing, SearXNG, Brave, Mojeek, Yahoo, Startpage, Ecosia, Yandex, Qwant, Wiby**. Google has three access layers: official Programmable Search JSON API (`GOOGLE_API_KEY` + `GOOGLE_CX`), Playwright real browser, and direct HTTP (`gbv=1`, AdsBot UA, `curl_cffi` TLS impersonation; handles `/url?q=` and `/goto?url=` redirects).

Engine modes:

| Mode | Behaviour |
|---|---|
| `quality` (default) | Ranks engines by reliability score and runs the top `quality_top_n` (default 4) in parallel, merging results. If no results, tries the next tier (e.g. next 4), and so on. |
| `auto` | Sequential fallback chain; stops at the first engine that returns useful results. |
| `multi` | Runs all configured engines in parallel and merges all results (`--multi-engines` to choose a subset). |
| `<engine name>` | Start with that engine; fall back to the rest unless `--no-fallback`. |

Reliability score (persisted in `~/.dorkhit/cache/engine_stats.json`): each run records `runs`, `success`, `empty`, `blocked`, `errors`, results and elapsed time. Score = `100 × (0.65·reliability + 0.20·success_rate + 0.15·time_factor) + 0.10·prior`, where `reliability = (success − 0.85·blocked − 0.70·errors − 0.15·empty) / runs`; active cooldown subtracts 40 points. `dorkhit engines` shows the table and ranking; `--reset` clears history.

Notes from live testing (Dec 2026, data-center IP): Google direct HTTP returns a JS-required interstitial, DuckDuckGo rate-limits after bursts (`anomaly_wall`), public SearXNG instances often show anti-bot walls, Startpage serves an Anubis proof-of-work challenge, Qwant returns 403/anti-bot, Yandex/Ecosia are blocked; Bing can return irrelevant results for dork operators (the relevance filter catches this). Wiby, Brave and DuckDuckGo work depending on IP/reputation, and quality mode adapts automatically.

---

## Dork catalog, profiles and GHDB

**377 built-in dorks** in 23 categories: Directory Listings, Backups & Old Files, Configuration & Secrets, Credentials, Databases & Logs, Documents, Login & Admin Panels, Web Server & Error Messages, Devices & IoT, Cloud & Storage, DevOps & Infrastructure, Source Code & Leaks, OSINT & Social, Web Vulnerabilities & Bug Bounty, Network & Infrastructure Info, Modern Web & JS Leaks, Identity & Tokens (JWT/OAuth), Kubernetes/Docker/CI-CD, Cloud & SaaS (AWS/Azure/GCP), Mobile & API Surface, Turkish OSINT & Public Sector, Supply Chain & Leaks, File & Metadata Leaks.

| Profile | Dorks | Use |
|---|---:|---|
| `quick` (default for `scan`) | 23 | Fast high-signal check |
| `bugbounty` | 264 | Web vulns, config, backups, admin panels, modern web |
| `osint` | 138 | Social, docs, source code, cloud, Turkish OSINT |
| `exposed` | 288 | Exposed files, directories, secrets, backups, cloud |
| `admin` | 69 | Login/admin panels, DevOps/K8s/IoT |
| `creds` | 69 | Credentials, keys, tokens, JWT/OAuth |
| `devops` | 33 | CI/CD, containers, Kubernetes, monitoring |
| `full` | 377 | Entire built-in catalog |
| `ghdb` | 7,944+ | Exploit-DB GHDB after `dorkhit dorks update` |

```bash
dorkhit dorks update                 # GHDB -> ~/.dorkhit/ghdb.json
dorkhit dorks update --sites         # plus SiteDorks WorldWide.csv (636 sites)
dorkhit dorks list --profile quick --limit 10
dorkhit dorks list --source ghdb --search phpmyadmin --limit 10
dorkhit dorks show DH-061 --json
dorkhit dorks export --profile creds --format json -o creds.json
```

Custom dork files (`--dork-file`): plain text lines (`# Category: Name`, optional `Title<TAB>Query` or `Title :: Query`; `|` is preserved as the OR operator), JSON array, or JSONL.

```bash
dorkhit scan example.com --profile custom --dork-file examples/dorks-extra.txt
```

---

## Dork builder and generator

```bash
dorkhit build -t example.com --inurl admin --filetype env,ini --intitle "index of" --variants 3
dorkhit build --or-term leak --or-term breach --exclude github.com --format txt
dorkhit build --list-operators
dorkhit generate -t example.com -k password --ext pdf,env,json --limit 50
```

`--variants N` produces equivalent syntax variants outside quoted phrases (`ext:` ↔ `filetype:`, `|` ↔ `OR`, `site:www.` → `site:`) and combined variants. `find --variants` applies the same to manual queries.

---

## Recon and subdomain discovery

Passive sources run in parallel and fail independently; each source's status is reported. Free sources: **certspotter, crt.sh, hackertarget, rapiddns, urlscan, wayback, subdomain.center, Common Crawl**. Derived sources: **dns-records** (NS/MX/CNAME/TXT SPF `include:`, `a:`, `mx:`), **bruteforce** (DoH, wildcard detection), **search** (`--search-subs`: `site:*.domain -site:www.domain` via multi-engine search). Keyed sources (auto-enabled when the key is set, or `--sources all`): **VirusTotal** (`VIRUSTOTAL_API_KEY`), **AlienVault OTX** (`OTX_API_KEY`), **Shodan DNS** (`SHODAN_API_KEY`).

Active layer: **DNS-over-HTTPS** (Google + Cloudflare JSON fallback) for apex A/AAAA/CNAME/MX/NS/TXT and per-host A/AAAA/CNAME; built-in **433-word** brute-force (or `--wordlist`), wildcard-aware; **takeover hints** from 60+ CNAME fingerprints; live HTTP probing with status/title/server/tech fingerprint; **TLS certificate summary** (issuer, subject, expiry days, SAN count); security-header presence (CSP, HSTS, XCTO, XFO, Referrer-Policy, Permissions-Policy). Recon deliberately does not attach vulnerability/CVE lists to resolved IPs: shared hosting/CDN IPs would produce misleading results where the host itself is unreachable or unrelated.

```bash
dorkhit recon example.com --brute
dorkhit recon example.com --no-live --sources certspotter,rapiddns,urlscan,subdomaincenter,commoncrawl
dorkhit recon example.com --search-subs --brute --json
dorkhit subdomains example.com --sources all --no-live   # advanced command
dorkhit recon -f domains.txt -o ./recon-out/          # multiple targets: one JSON per domain
dorkhit scan --target-file recon.json --profile quick # feed discovered hosts into a scan
```

Example live result (`example.com`, Dec 2026): 503 subdomains from 6 passive sources + brute-force (500 from subdomain.center; certspotter/urlscan/hackertarget/rapiddns/Common Crawl also contributed); crt.sh and wayback errored transiently and were reported. JSON fields: `subdomains`, `subdomain_details` (`host`, `sources`, `ips`, `cnames`, `takeover_candidate`, `takeover_service`), `dns`, `wildcard`, `bruteforce`, `search_subs`, `sources`, `hosts` (including `tech`, `tls`, `security_headers`). Dead or unreachable hosts stay in `hosts` with their error and are never presented as live.

---

## Validation and evidence

When a result is verified (`--verify`, on by default for `find`), DorkHit fetches it (read-only, max 64 KB) and classifies the response. Secret values are never printed or stored in evidence.

| Verdict | Meaning |
|---|---|
| `confirmed` | Strong content signature matches the expected exposure (e.g. `.env` with multiple `KEY=VALUE` lines, Git config, SQL dump, private key block, directory listing, phpinfo, source map, service account JSON, accessible camera stream) |
| `probable` | Behaviour/type matches but content proof is limited (e.g. accessible PDF, log file, camera interface page, token-like values in config) |
| `informational` | Reachable but not a vulnerability by itself (e.g. login page with password form) |
| `not_confirmed` | Soft-404, block/challenge page, non-success HTTP status, or the expected signature was missing for a sensitive file type |
| `error` | Request failed; no claim is made |

Examples of confirmation: URL ending in `.env` returning two or more environment assignments → `confirmed: env_file (92%)`; `.git/config` with `[core]` and `repositoryformatversion` → `confirmed: git_exposure`; `-----BEGIN ... PRIVATE KEY-----` → `confirmed: private_key`, evidence says *"Private key block detected (value hidden)"*; a custom 404 page returned for `/.env` → `not_confirmed` (10%). Results also include evidence lines, and reports show a validation filter. `dorkhit results last --verdict confirmed --snippets` shows only confirmed findings.

---

## CVE verification

CVE verification is **on demand** (`dorkhit cve ...`) or opt-in for scans (`--cve-check`). DorkHit extracts CVE IDs only from explicit result fields (URL, title, snippet, page title), never from arbitrary page bodies or from shared-IP Shodan vulnerability data. Each unique CVE is checked (max 20 per scan, cached 7 days in `~/.dorkhit/cache/cve_cache.json`):

| Source | What it proves |
|---|---|
| **NVD API 2.0** | The CVE record exists (`exists: true/false/unknown` — network failures are `unverified`, never reported as "not found"), CVSS score/severity, description |
| **CISA KEV** | Whether the CVE is known to be exploited in the wild, vendor/product, ransomware use (cached 24h) |
| **FIRST EPSS** | Exploitation probability score and percentile |
| **Context check** | Whether the hit is an **advisory/reference page** (nvd.nist.gov, cve.org, exploit-db.com, vendor advisories, etc.) or a **mention on a non-advisory page** |

Verification labels: `NVD: verified`, `NVD: verified, known exploited (KEV)`, `NVD: NOT FOUND (invalid, reserved or rejected?)`, `NVD: unverified (lookup failed)`. Console output, JSON, CSV and HTML reports include a CVE panel and explicitly state:

> A CVE mention in a search result is not proof that the referenced site is vulnerable. Manual validation is required.

```bash
dorkhit cve CVE-2024-3400 CVE-2021-44228
dorkhit cve --scan last
dorkhit cve --scan last --json
dorkhit scan example.com --profile bugbounty --verify --cve-check   # opt-in CVE check for mention fields
dorkhit cve --scan last                                             # verify CVEs mentioned in a stored scan
```

Live example: `CVE-2024-3400` → NVD verified, CVSS 10.0 critical, KEV known exploited, EPSS ~100%. Set `NVD_API_KEY` for faster NVD rate limits; `--no-delay` skips polite spacing.

---

## Output, reports and dashboard

- **Clean terminal output**: single-line progress (`[12/23] 3 results (bing)  query`), a 4–5 line scan summary (or a clear hint when every engine was blocked), numbered result blocks that never wrap into each other, aggregated blocked-engine line, and an optional compact CVE panel. Every human-readable output ends with the developer credit line `DorkHit v1.4.0 · developed by @kadirkayacan`.
- **Control volume**: `--show N` (default 15), `--snippets`, `-s/--silent` (URLs only), `--json`, `--stream-jsonl FILE`, `--no-report`.
- **Automatic reports** in `~/.dorkhit/reports/scan-N/`: `scan-N-report.html` (self-contained dark UI with filters: search, source, kind, HTTP status, validation verdict; CVE table; events; queries; developer credit), `scan-N-results.json`, `scan-N-results.csv` (includes verdict, evidence, CVEs), `scan-N-summary.md`.
- **More formats**: `dorkhit report last --formats all -o out/` (adds JSONL and TXT).
- **Live dashboard**: `dorkhit web --scan last` → `http://127.0.0.1:8787/` refreshes every 4 s while a scan runs; `/api/results`, `/api/stats`.
- **Scan history**: `dorkhit scans`, `dorkhit results last --verdict confirmed --snippets`.

---

## Configuration and API keys

Config file: `~/.dorkhit/config.toml` (`dorkhit config show`, mask secrets). Environment variables override the file.

| Variable | Purpose |
|---|---|
| `DORKHIT_HOME` | Workspace directory (default `~/.dorkhit`) |
| `DORKHIT_ENGINE`, `DORKHIT_PROXY`, `DORKHIT_DELAY`, `DORKHIT_TIMEOUT` | Quick overrides |
| `GOOGLE_API_KEY`, `GOOGLE_CX` | Official Google Programmable Search JSON API (free tier) |
| `GITHUB_TOKEN` / `GH_TOKEN` | GitHub code search |
| `SHODAN_API_KEY` | Optional Shodan DNS subdomain source (no vulnerability lists are attached to recon results) |
| `VIRUSTOTAL_API_KEY` | VirusTotal subdomain source |
| `OTX_API_KEY` | AlienVault OTX passive DNS subdomain source |
| `NVD_API_KEY` | Higher NVD rate limit for CVE verification |

Key settings (`[general]`): `engine = "quality"`, `quality_top_n = 4`, `pages`, `delay`, `timeout`, `workers`, `proxy`, `deep`, `deep_sources`, `deep_limit`, `verify`, `smart`, `captcha_bridge`, `google_playwright`, `google_headless`, `google_use_cse`, `google_adsbot`, `google_curl_cffi`, `google_tld`, `searx_auto_discover`, `searx_max_instances`, `auto_report`, `engine_cooldown`, `deep_cooldown`, `multi_workers`, `multi_engines`, `headers`. `[keys]` holds secrets; `[searx] hosts` prioritises your own SearXNG instance(s). See [`examples/config.toml`](examples/config.toml).

Google CSE setup (free): enable Custom Search API in Google Cloud Console → create an API key; create a Programmable Search Engine with "Search the entire Web" and copy the Search Engine ID (cx). Then `dorkhit config set keys.google_api_key=...` and `keys.google_cx=...`. For real-browser Google access: `pip install playwright && playwright install chromium` and `dorkhit config set general.google_playwright=true`.

---

## Architecture

```
dorkhit/
├── cli.py            # argparse commands, find/recipes/cve, clean output routing
├── tui.py            # interactive guided menu (English)
├── ui.py             # clean Rich Text renderers (results, summary, CVEs, recon)
├── config.py         # config.toml + env vars + workspace paths
├── query.py          # operator tokenizer/validator/scoper/relaxer/generator/builder/variants
├── relevance.py      # site/filetype/keyword relevance filter (poisoned-engine detection)
├── recipes.py        # 14 ready-made presets (webcams, city-cameras, ...)
├── scanner.py        # parallel scans, --deep, --smart, --verify, CVE enrichment, resume, reports
├── storage.py        # SQLite: scans/queries/results/events
├── enrich.py         # HTTP verification, tech fingerprint, validation, security headers
├── validate.py       # evidence-based exposure classification (confirmed/probable/...)
├── cve.py            # CVE extraction + NVD/KEV/EPSS verification + context classification
├── subdomains.py     # passive sources, DoH resolver, brute-force, takeover fingerprints, DNS derivation
├── recon.py          # subdomain + DNS + live hosts + tech + TLS + Shodan orchestration
├── report.py         # report data + JSON/JSONL/CSV/TXT/Markdown/HTML exports
├── web.py            # live dashboard (ThreadingHTTPServer)
├── htmlutil.py       # dependency-free tolerant DOM parser
├── models.py, utils.py, storage.py
├── data/subdomains.txt  # built-in 433-word subdomain wordlist
├── engines/
│   ├── __init__.py   # EngineManager: quality scores, multi fan-out, fallback, cooldown, deep_search, stats
│   ├── base.py, http.py
│   ├── google.py, duckduckgo.py, bing.py, searx.py, brave.py, mojeek.py, yahoo.py
│   ├── startpage.py, ecosia.py, yandex.py, qwant.py, wiby.py
│   └── indexes.py    # Wayback, Common Crawl, URLScan, grep.app, GitHub, InternetDB
└── dorks/
    ├── builtin.py    # 377 dorks, 23 categories (English titles)
    ├── catalog.py    # builtin + GHDB + custom files
    └── sites.py      # site collections, SiteDorks CSV
```

Detailed architecture: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md). Notes on the tools reviewed and live endpoint observations: [`docs/RESEARCH.md`](docs/RESEARCH.md).

---

## Tests

```bash
cd /opt/DorkHit
PYTHONPATH=. python3 -m unittest discover -s tests -v
```

139 tests cover HTML/URL parsing, all 12 engine parsers, query validation/relaxation/builder/variants, relevance filtering, engine chain/cooldown/poisoning/multi fan-out, quality scoring/tier fallback/stat persistence, SQLite dedupe/resume, report exports (including XSS escaping), catalog/GHDB/custom files, preset queries, exposure validation verdicts, CVE verification (NVD/KEV/EPSS with mocks and cache), DoH/keyed sources/bruteforce/takeover logic, and CLI commands (find, recipes, scan dry-run, build, engines, config, doctor, results/report). Network-free tests run in a few seconds.

---

## Research and references

Existing open-source projects were reviewed and their strengths combined: **pagodo** (GHDB scraping, delayed search; archived Nov 2026 after Google's JS/goto changes), **go-dork** (multi-engine CLI, stdin/stdout, headers/proxy), **Gdorker** (anti-block ladder, DDG vqd, Bing RSS, SearXNG, captcha bridge, resume, web dashboard), **dorks_hunter** (categorized domain dorks), **SiteDorks** (site collections and query splitting), **GooFuzz** (official Google CSE API), **Fast Google Dorks Scan** (automated per-site dork combinations). DorkHit adds official CSE + Playwright + archive/index sources, quality-aware multi-engine merging, evidence-based validation, CVE verification, broad subdomain recon, presets, and an English, beginner-friendly interface. See [`docs/RESEARCH.md`](docs/RESEARCH.md).

---

## Legal and ethical notice

DorkHit is intended for open-source intelligence (OSINT), security auditing of assets you own or are authorised to test, and legitimate research. Search engines' terms of service may restrict automated querying; respect rate limits. Only use `--deep`, captcha bridge, proxies, presets and recon features against targets you are authorised to assess. You are responsible for complying with applicable laws (e.g. KVKK, GDPR, CFAA) and for how you use any information discovered. DorkHit does not access private systems or bypass access controls; it queries public search engines, official APIs, public archives/indexes and publicly reachable URLs.
