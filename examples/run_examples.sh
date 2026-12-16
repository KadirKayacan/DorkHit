#!/usr/bin/env bash
# DorkHit kullanim ornekleri (yetkili test ortamlarinda calistirin).
set -euo pipefail
DORKHIT="${DORKHIT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/bin/dorkhit}"

# 1) Tek dork + arsiv kaynaklari + HTTP dogrulama
"$DORKHIT" search -q 'site:example.com filetype:html' --deep --deep-sources wayback,urlscan --verify

# 2) Hedef taramasi: kuru calistirma (sorgulari gor)
"$DORKHIT" scan -t example.com --profile quick --dry-run

# 3) Hedef taramasi: hizli profil, derin kaynaklar, dogrulama, ozel rapor dizini
"$DORKHIT" scan -t example.com --profile quick --deep --verify -o ./raporlar

# 4) Dork uretimi ve dosyaya yazma
"$DORKHIT" generate -t example.com -k password -k "api_key" --ext env,json,sql -o dorks.txt

# 5) SiteDorks tarzi arama (once kuru calistirma)
"$DORKHIT" sitescan -q '"password" filetype:pdf' --sites cloud,dev,paste --dry-run

# 6) Recon (coklu kaynak alt alan adi + DoH + brute + teknoloji)
"$DORKHIT" recon -d example.com --brute --no-shodan -o recon.json
"$DORKHIT" subdomains -d example.com --sources subdomaincenter,commoncrawl,certspotter --json
"$DORKHIT" engines

# 7) Son raporu HTML olarak disa aktar
"$DORKHIT" report last -f html -o rapor.html

# 8) Gecmis taramalarin sonuclarini filtrele
"$DORKHIT" results last --status live --snippets
