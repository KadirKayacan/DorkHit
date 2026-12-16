#!/usr/bin/env bash
# DorkHit usage examples (use only against authorized targets).
set -euo pipefail
DORKHIT="${DORKHIT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/bin/dorkhit}"

# Target scan (default profile: quick)
"$DORKHIT" scan example.com --dry-run
"$DORKHIT" scan example.com --profile quick --verify
"$DORKHIT" scan example.com --profile bugbounty --deep --verify

# Multi-target and target list scans
"$DORKHIT" scan -t example.com -t example.org --workers 4
"$DORKHIT" scan --target-file recon.json --profile quick

# Direct dork queries
"$DORKHIT" search 'site:example.com ext:env'
"$DORKHIT" search -q 'intitle:"index of" "parent directory"' --deep --verify
"$DORKHIT" search 'site:example.com ext:log' -e multi --multi-engines duckduckgo,bing,brave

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
