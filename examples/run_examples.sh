#!/usr/bin/env bash
# DorkHit usage examples (use only against authorized targets).
set -euo pipefail
DORKHIT="${DORKHIT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/bin/dorkhit}"

# 1) Easiest: ready-made presets
"$DORKHIT" find webcams --dry-run
"$DORKHIT" find city-cameras --dry-run
"$DORKHIT" find leaked-documents --site example.com --dry-run

# 2) Plain-language custom search (verification is ON by default for find)
"$DORKHIT" find --site example.com --keyword password --filetype pdf --title report --dry-run
"$DORKHIT" find "index of" --site example.com --contains backup --verify --no-report

# 3) Classic target scan (default profile: quick)
"$DORKHIT" scan example.com --profile quick --deep --verify
"$DORKHIT" scan example.com --profile quick --dry-run

# 4) Multi-engine fan-out with selected engines
"$DORKHIT" search 'linux kernel' -e multi --multi-engines duckduckgo,brave,mojeek,wiby --no-report

# 5) Dork builder and generator
"$DORKHIT" build -t example.com --inurl admin --filetype env,ini --variants 3
"$DORKHIT" generate -t example.com -k password --ext env,json,sql -o dorks.txt

# 6) Recon and subdomains
"$DORKHIT" recon example.com --brute --no-shodan -o recon.json
"$DORKHIT" subdomains example.com --sources subdomaincenter,commoncrawl,certspotter --brute --json

# 7) CVE verification
"$DORKHIT" cve CVE-2024-3400
"$DORKHIT" cve --scan last

# 8) Reports and history
"$DORKHIT" report last -f html -o report.html
"$DORKHIT" results last --verdict confirmed --snippets
"$DORKHIT" engines
