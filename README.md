# DorkHit

**Target dorking and exposure discovery — no search-engine scraping, no API key required.**

Developer: **[@kadirkayacan](https://github.com/kadirkayacan)** · Version `2.0.0` · MIT License

DorkHit researches a target on your behalf: it builds a URL inventory from public indexes and the target's own robots.txt, sitemaps and homepage, evaluates dork expressions locally against that inventory, verifies matched URLs over HTTP and classifies them with evidence-based verdicts. Optional Google Programmable Search (CSE) keys add global web search and broaden target scans.

Every human-readable output ends with `DorkHit v2.0.0 · developed by @kadirkayacan`.

---

## Why this design

Scraping Google, DuckDuckGo, Bing, Brave or SearXNG from scripts is unreliable: data-center and shared IPs are constantly blocked, rate-limited, captcha-walled or served poisoned results. DorkHit 2.0 removes those scrapers instead of showing endless `blocked` / `rate limited` errors.

What actually works reliably without keys is **target research**:

- **URLScan.io index** — recent public scans of the target, plus targeted filename queries derived from each dork (`inurl:login`, `ext:env`, ...).
- **Wayback Machine CDX** — archived URLs of the target (up to 2,000 unique URLs per scan).
- **Live target discovery** — `robots.txt`, sitemap indexes and URL sets (gzip supported), homepage title and internal links.
- **Local dork matching** — the discovered URL inventory is matched against the dork queries using site, ext/filetype, inurl, intitle, intext, inanchor, before/after, phrases, negation, implicit AND, `|` OR and parentheses.
- **Verification (on by default)** — matched URLs are fetched once (read-only, first 64 KB) and classified as `CONFIRMED`, `PROBABLE`, `INFO`, `NOT CONFIRMED` or `ERROR`.
- **Optional Google CSE** — add `GOOGLE_API_KEY` + `GOOGLE_CX` to enable global web search and live search results alongside target discovery.

---

## Installation

Requires Python 3.11+ and only `requests` + `rich`.

```bash
cd /opt/DorkHit
pip install -r requirements.txt
./bin/dorkhit --version
ln -sf /opt/DorkHit/bin/dorkhit ~/.local/bin/dorkhit   # `dorkhit` works from any directory
# or: pip install -e .
```

---

## Commands

| Command | Purpose |
|---|---|
| `scan <target>` | Target scan. Discovers URLs for the target, matches the built-in dork catalog locally, verifies matches and writes reports. Default profile: `quick` (15 URL-focused dorks). |
| `search <query>` | Run dork queries. Queries with `site:example.com` use keyless target discovery; global queries use Google CSE when configured. |
| `recon <domain>` | Subdomain discovery (passive sources + optional brute force), DoH DNS, live HTTP probing, tech fingerprint, TLS and security-header summary. |
| `cve <CVE-ID>` | Verify CVE IDs against NVD, CISA KEV and EPSS. `--scan last` checks CVEs mentioned in stored results. |
| `results [scan]` | With no argument: scan history. With a scan: filter results (`--source`, `--domain`, `--status`, `--verdict`, `--source-kind`, `--snippets`, `--urls-only`). |
| `report [scan]` | Export a stored scan (`html`, `json`, `jsonl`, `csv`, `md`, `txt`); `--open` opens the HTML report. |
| `dorks` | `list`, `stats`, `show <ID>`, `update` (download 7,944+ GHDB dorks), `export`. |
| `config` | `show`, `set section.key=value`, `get`, `path`, `init`. |
| `doctor` | Dependency, API key, internet and source overview. |

### Examples

```bash
# Target scans (keyless)
dorkhit scan example.com
dorkhit scan owasp.org --profile full --show 40
dorkhit scan example.com --no-verify                    # skip HTTP verification
dorkhit scan example.com --profile quick --dry-run      # show generated queries only
dorkhit scan example.com --limit 10 --show 25 --snippets
dorkhit scan -t example.com -t example.org --workers 4
dorkhit scan --target-file recon.json --profile quick   # scan hosts from recon JSON
dorkhit scan --resume last                              # resume an interrupted scan

# Dork queries
dorkhit search 'site:example.com inurl:login'           # keyless target discovery
dorkhit search 'site:example.com ext:env | ext:sql'
dorkhit search 'intitle:"index of" "parent directory"'  # global: requires Google CSE keys

# Recon
dorkhit recon example.com --brute
dorkhit recon example.com --no-live --sources certspotter,rapiddns,urlscan,subdomaincenter

# CVE lookup
dorkhit cve CVE-2024-3400
dorkhit cve --scan last

# Results and reports
dorkhit results
dorkhit results last --verdict confirmed --snippets
dorkhit results last --source wayback --urls-only
dorkhit report last -f html --open

# Catalog and health check
dorkhit dorks update
dorkhit dorks list --profile quick --limit 20
dorkhit doctor
```

Scan options: `--profile`, `--source`, `--category`, `--severity`, `--dork-file`, `-q/--extra-query`, `--exclude-domain`, `--limit`, `--limit-queries`, `--workers`, `--timeout`, `--verify/--no-verify`, `--resume`, `-o/--output-dir`, `--formats`, `--no-report`, `--show`, `--snippets`, `-s/--silent`, `--json`.

---

## How a scan works

1. **Query generation** — catalog dorks are scoped to the target (`site:target`, `inurl:target` or global placeholders `{domain}`, `{name}`), validated and deduplicated.
2. **Inventory discovery** — three sources run in parallel:
   - **URLScan** base scan index (`page.domain:target`) plus targeted `filename:` queries built from each dork's `inurl:`/`ext:` terms.
   - **Wayback CDX** (`url=target/*`, 2,000 URL cap, status 200, collapsed by URL key).
   - **Live target** — `robots.txt`, sitemap index and URL sitemaps (recursive, up to 5 sitemaps), homepage title and internal links.
   All entries are scoped to the target domain (subdomains included) and merged by canonical URL.
3. **Local dork matching** — every query is evaluated against the inventory with full operator semantics. Queries needing page content (`intext:` / page body) match archived titles/snippets or live discovery metadata; configure Google CSE for broader content search.
4. **Optional Google CSE** — when `GOOGLE_API_KEY` + `GOOGLE_CX` are configured, each query is also sent to the Programmable Search JSON API and results are merged. Quota/forbidden errors disable CSE for the rest of the scan instead of repeating errors.
5. **Verification** — `--verify` is on by default. Matched URLs are fetched concurrently (up to `verify_limit`, default 80) and classified with evidence; matched findings are shown in verdict order.
6. **Storage and reports** — SQLite (`~/.dorkhit/dorkhit.db`) plus automatic reports in `~/.dorkhit/reports/scan-N/`.

A scan no longer depends on search-engine access: if Wayback is temporarily unavailable, URLScan + live discovery still run, and the summary reports the inventory per source clearly.

### Optional Google CSE setup (global queries)

```bash
dorkhit config set keys.google_api_key=YOUR_KEY
dorkhit config set keys.google_cx=YOUR_CX
# or export GOOGLE_API_KEY / GOOGLE_CX
```

Without keys, target-scoped `scan` and `search 'site:domain ...'` work normally. Global `search` without a `site:` filter explains how to configure keys.

---

## Dork catalog and profiles

**377 built-in dorks in 23 categories**, all queries validated, plus the official exploit-db GHDB (7,944+ dorks via `dorkhit dorks update`).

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
| `ghdb` | 7,944+ | GHDB after `dorkhit dorks update` |

Custom dork files (`--dork-file`): plain text lines (`# Category: Name`, optional `Title<TAB>Query`; `|` is OR), JSON array or JSONL.

---

## Validation and evidence

`--verify` classifies each fetched response and never prints secret values:

| Verdict | Meaning |
|---|---|
| `CONFIRMED` | Strong signature matches the expected exposure (`.env` with multiple `KEY=VALUE` lines, Git config, SQL dump, private key block, service-account JSON, directory listing, phpinfo, source map, accessible camera stream, etc.) |
| `PROBABLE` | Type/behaviour matches but content proof is limited |
| `INFO` | Reachable but not a vulnerability by itself (login page, robots.txt) |
| `NOT CONFIRMED` | Soft-404/block page, error status, or expected signature missing |
| `ERROR` | Request failed; no claim is made |

Filter stored results with `dorkhit results last --verdict confirmed`.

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

- Single-line progress, compact summary, numbered result blocks.
- Summary shows result count, matched-query count, verification verdicts, inventory size and source counts, and result sources.
- Automatic reports in `~/.dorkhit/reports/scan-N/`: self-contained dark HTML report with filters and developer credit, `scan-N-results.json`, `scan-N-results.csv`, `scan-N-summary.md`.
- `-s/--silent` prints only URLs; `--json` returns machine-readable output.
- `dorkhit report last --formats all -o out/` adds JSONL and TXT.

---

## Configuration

Config: `~/.dorkhit/config.toml` (`dorkhit config show` masks secrets). Environment variables override the file. Legacy settings from older versions (engines, presets, deep-source flags, Shodan keys) are dropped automatically on load.

| Variable | Purpose |
|---|---|
| `DORKHIT_HOME` | Workspace directory (default `~/.dorkhit`) |
| `DORKHIT_TIMEOUT` | Network timeout override |
| `GOOGLE_API_KEY`, `GOOGLE_CX` | Optional Google Programmable Search JSON API |
| `VIRUSTOTAL_API_KEY`, `OTX_API_KEY` | Keyed subdomain sources for recon |
| `NVD_API_KEY` | Higher NVD rate limit for CVE verification |

Main settings: `general.timeout` (15), `general.workers` (3), `general.limit_per_query` (50), `general.verify` (true), `general.verify_limit` (80), `general.auto_report` (true), `general.insecure` (false), `output.report_formats`. See [`examples/config.toml`](examples/config.toml).

---

## Architecture

```
dorkhit/
├── cli.py          # 9 focused commands, clean output routing, developer footer
├── ui.py           # numbered result blocks, scan summary, recon view, CVE panel, banner/footer
├── discovery.py    # URL inventory: URLScan (base + targeted), Wayback CDX, live robots/sitemap/homepage
├── matching.py     # dork expression matcher (AND/OR/parens, site/ext/inurl/intitle/intext/...)
├── google_cse.py   # optional Google Programmable Search client
├── scanner.py      # inventory discovery, local matching, CSE merge, verification, reports
├── storage.py      # SQLite: scans / queries / results / events
├── enrich.py       # HTTP verification, tech fingerprint, security headers
├── validate.py     # evidence-based exposure classification
├── cve.py          # CVE extraction + NVD / CISA KEV / EPSS verification + context
├── subdomains.py   # passive sources, DoH resolver, brute-force, takeover fingerprints
├── recon.py        # subdomain + DNS + live host + tech + TLS orchestration
├── report.py       # JSON / JSONL / CSV / TXT / Markdown / HTML exports
├── query.py        # dork tokenizer/validator/scoping
├── htmlutil.py     # dependency-free tolerant DOM parser
├── data/subdomains.txt
└── dorks/          # 377 built-in dorks, catalog + GHDB + custom files
```

Details: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) · research notes: [`docs/RESEARCH.md`](docs/RESEARCH.md).

---

## Tests

```bash
cd /opt/DorkHit
PYTHONPATH=. python3 -m unittest discover -s tests -v
```

98 network-free tests cover dork tokenization/validation/scoping, the dork expression matcher, URL inventory parsing (URLScan, Wayback CDX, robots/sitemaps/homepage), Google CSE parsing (mocked), scanner matching/dedupe/verification/resume/reports, storage/export/XSS escaping, catalog/GHDB/custom files, subdomain sources/DoH/brute-force/takeover, validation verdicts, CVE verification (mocked NVD/KEV/EPSS + cache), and CLI commands.

---

## Legal and ethical notice

DorkHit is for OSINT, security auditing of assets you own or are authorised to test, and legitimate research. Respect search engine and archive API terms and rate limits. You are responsible for complying with applicable laws (KVKK, GDPR, etc.). DorkHit does not bypass access controls; it queries public indexes, public archives, official APIs and publicly reachable URLs.
