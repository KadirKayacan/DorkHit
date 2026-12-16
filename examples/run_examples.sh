#!/usr/bin/env bash
# DorkHit usage examples (use only against authorized targets).
set -euo pipefail
DORKHIT="${DORKHIT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/bin/dorkhit}"

# Target scans (keyless URL discovery + local dork matching + HTTP verification)
"$DORKHIT" scan example.com --dry-run
"$DORKHIT" scan example.com --show 25
"$DORKHIT" scan owasp.org --profile full --no-verify --show 40

# Multi-target and target list scans
"$DORKHIT" scan -t example.com -t example.org --workers 4
"$DORKHIT" scan --target-file recon.json --profile quick

# Target-scoped dork queries (no API key needed)
"$DORKHIT" search 'site:example.com ext:env'
"$DORKHIT" search 'site:example.com inurl:login' --verify

# Global dork queries (require GOOGLE_API_KEY + GOOGLE_CX)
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

# Dork catalog and health check
"$DORKHIT" dorks update
"$DORKHIT" doctor
