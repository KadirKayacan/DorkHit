#!/usr/bin/env bash
# DorkHit usage examples (use only against authorized targets).
set -euo pipefail
DORKHIT="${DORKHIT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/bin/dorkhit}"

# Target scans (keyless URL discovery + local dork matching + HTTP verification)
"$DORKHIT" scan example.com --dry-run
"$DORKHIT" scan example.com --show 25
"$DORKHIT" scan example.com --suggest --profile quick
"$DORKHIT" scan owasp.org --profile full --no-verify --show 40
"$DORKHIT" scan example.com --wayback-limit 25000 --google-web

# Smart suggestions and continuous monitoring
"$DORKHIT" suggest example.com --discover
"$DORKHIT" monitor example.com --fail-on-new
"$DORKHIT" diff 1 2 || true

# Plugins
"$DORKHIT" plugins list
"$DORKHIT" plugins validate examples/plugins/example_plugin.py

# Multi-target and target list scans
"$DORKHIT" scan -t example.com -t example.org --workers 4
"$DORKHIT" scan --target-file recon.json --profile quick

# Direct Google queries and target-scoped dorks (no API key needed)
"$DORKHIT" google 'site:example.com ext:env'
"$DORKHIT" google '"index of" "parent directory"' --limit-queries 1
"$DORKHIT" search 'site:example.com ext:env'
"$DORKHIT" search 'site:example.com inurl:login' --verify

# Global dork queries (direct Google by default; optional search APIs)
"$DORKHIT" search 'intitle:"index of" "parent directory"'

# Recon and subdomains
"$DORKHIT" recon example.com --brute
"$DORKHIT" recon example.com --no-live --sources certspotter,rapiddns,urlscan,subdomaincenter

# CVE verification
"$DORKHIT" cve CVE-2024-3400
"$DORKHIT" cve --scan last

# Reports and history
"$DORKHIT" results
"$DORKHIT" results last --verdict confirmed --snippets
"$DORKHIT" scan --resume last
"$DORKHIT" report last -f html --open
"$DORKHIT" report last -f sarif -o findings.sarif

# Dork catalog, benchmark and health check
"$DORKHIT" dorks update
"$DORKHIT" benchmark --iterations 3 --strict
"$DORKHIT" selftest --strict
"$DORKHIT" doctor
