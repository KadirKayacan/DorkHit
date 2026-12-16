# Piyasa Araştırması ve Teknik Notlar (16 Aralık 2026)

DorkHit geliştirilmeden önce aşağıdaki açık kaynak projelerin README'leri, komut satırı arayüzleri ve kaynak kodları incelendi; kritik uç noktalar aynı gün canlı olarak test edildi. Bu belge hangi fikrin nereden geldiğini ve 2026 sonundaki gerçek davranışları özetler.

## 1. pagodo (`opsdisk/pagodo`)

- **Yapı**: `ghdb_scraper.py` exploit-db `google-hacking-database` uç noktasına `X-Requested-With: XMLHttpRequest` ile istek atıp JSON'daki `url_title` alanlarından dork'ları çıkarır; 14 GHDB kategorisini ayrı dosyalara yazar. `pagodo.py` bu dork'ları `yagooglesearch` ile arar.
- **Öne çıkanlar**: Varsayılan 37–60 saniye rastgele bekleme, dork başına sonuç limiti, proxy rotasyonu, rastgele UA, kategori bazlı GHDB kullanımı.
- **2026 durumu**: README'de 1 Kasım 2026'da arşivlendiği yazıyor. Gerekçe: Temmuz/Ağustos 2026'da Google'ın sonuç dönüş biçimini değiştirmesi (`/goto` yönlendirme URL'leri ve JS zorunlu ara sayfa) nedeniyle `yagooglesearch` güvenilmez hâle geldi.
- **DorkHit'e yansıması**: GHDB indirme/ayrıştırma mantığı yeniden yazıldı (stdlib DOM + JSON önbellek, `dorks update/list/stats`). Google için CSE + Playwright + HTTP merdiveni ve zorunlu çoklu motor yedeği eklendi.

## 2. go-dork (`dwisiswant0/go-dork`)

- **Yapı**: Go ile yazılmış tek ikili; `parser.go` regex tabanlı HTML ayrıştırma kullanır. `-q` ile sorgu, `-e` ile motor (Google, Shodan, Bing, Duck, Yahoo, Ask), `-p` ile sayfa sayısı, `-H` özel başlık, `-x` proxy, `-s` sessiz mod.
- **Öne çıkanlar**: stdin'den dork okuma (`cat dorks.txt | go-dork -p 5`), boru hattına uygun çıktı, hız.
- **Sınırlar**: Shodan dışında API/arşiv yok; regex'ler motor HTML değişimine kırılgan; sonuç saklama, tekilleştirme, rapor yok.
- **DorkHit'e yansıması**: `-s/--silent` ve stdin okuma aynen var; motor sayısı genişletildi; DOM tabanlı ayrıştırma, kalıcı depolama ve raporlama eklendi.

## 3. Gdorker (`mr0erek/Gdorker`, v3)

- **Yapı**: Tek Python dosyası (~1.700 satır). 5 motor: Google, Bing (RSS öncelikli), DuckDuckGo, SearXNG, YaCy.
- **Engel merdiveni**: `AdsBot-Google` UA, `curl_cffi` ile TLS taklidi, bölgesel Google alan adları (`google.com`, `.co.in`, `.de`, `.co.uk`, `.com.br`, `.co.jp`), `gbv=1`, no-cache başlıkları; captcha'da tarayıcı açıp kullanıcıdan Enter bekleme; engellenince DDG/SearXNG'ye düşme.
- **Diğer özellikler**: DDG `vqd` token'ı + lite HTML; Bing RSS; SearXNG JSON; YaCy JSON; H4 dork kataloğu (58 teknik); harici recon bağlantıları (crt.sh, Wayback CDX, PublicWWW, Shodan, Censys...); `--auto-recon` + `--resume-file`; web panosu (stdlib `http.server`); JSONL/CSV/TXT/HTML çıktı; proxy rotasyonu (GitHub PROXY-List); basit zafiyet tarayıcı.
- **Sınırlar**: 2026 Google JS duvarına karşı yine kazıma tabanlı; tek dosya; SQLite/ilişkisel geçmiş yok; arşiv kaynakları yalnızca harici bağlantı listesi olarak sunuluyor.
- **DorkHit'e yansıması**: `vqd` akışı, Bing RSS, SearXNG, captcha köprüsü, JSONL akış, canlı pano, resume, cooldown fikri; üzerine CSE API, Playwright, alaka filtresi, Wayback/Common Crawl/URLScan entegrasyonu, GHDB ve SQLite eklendi.

## 4. dorks_hunter (`six2dez/dorks_hunter`)

- **Yapı**: `domain` ve `output` alan 81 satırlık Python sarmalayıcı; 27 kategorili dork sözlüğünü `xnldorker -i "<dork>" -nb -s duckduckgo,bing,startpage,google,yandex` ile çalıştırır.
- **Kapsam**: `.git`, yedekler, ofis dosyaları, gizli belgeler, config, veritabanı, WordPress, login panelleri, SQL/PHP hataları, path traversal, bulut bucket'ları, paste siteleri, LinkedIn vb.
- **Sınırlar**: Harici `xnldorker` kurulumu gerekir; sonuç doğrulama/rapor yok.
- **DorkHit'e yansıması**: Benzer kategoriler çok daha geniş bir katalogla (271 dork) yerleşik hâle getirildi; harici araç gerektirmez.

## 5. SiteDorks (`Zarcolio/sitedorks`)

- **Yapı**: 638 site, 16 kategori (ai, analysis, cloud, comm, ddns, dev, docs, edu, events, fin, orgs, other, shortener, social, storage...). `-cat`, `-count` (sorgu başına site sayısı), `-engine` (google, baidu, bing, brave, bing-ecosia, duckduckgo, yahoo, yandex), `-site on|off|inurl`, `-excl`, `-browser` seçenekleri; varsayılan olarak tarayıcı açar.
- **Öne çıkanlar**: Site listesini CSV olarak güncelleme, sorguyu site sayısına göre bölme, ülke bazlı listeler, `-echo` ile URL üretme.
- **Sınırlar**: Tarayıcı açma odaklı; otomatik sonuç toplama ve analiz zayıf.
- **DorkHit'e yansıması**: `sitescan` komutu, 13 kategori + CSV içe aktarma + isteğe bağlı `WorldWide.csv` indirme, otomatik çalıştırma/raporlama.

## 6. GooFuzz (`m3n0sd0n4ld/GooFuzz`)

- **Yapı**: Bash + curl + jq; Google Programmable Search API (`cxId` + `apikey`) ile dork tabanlı dizin/dosya/alt alan adı keşfi; `-w` kelime listesi, `-e` uzantılar, `-x` dışlamalar, `-p` sayfa, `-d` gecikme, `-r` proxy.
- **Sınırlar**: Yalnızca CSE kotası; kazıma/alternatif motor yok.
- **DorkHit'e yansıması**: CSE API birinci sınıf Google yolu (`GOOGLE_API_KEY` + `GOOGLE_CX`), kota dolunca otomatik geri çekilme.

## 7. Fast Google Dorks Scan (`IvanGlinkin/Fast-Google-Dorks-Scan`)

- **Yapı**: Bash; hedef site için admin panelleri, dosya tipleri, path traversal gibi dork kombinasyonlarını otomatik çalıştırır; proxy parametreleri ve Docker desteği.
- **DorkHit'e yansıması**: Profil/hedef taraması ve `--deep` yedeği.

## 8. Canlı uç nokta gözlemleri (16 Aralık 2026, veri merkezi IP'si)

| Uç nokta / yöntem | Gözlem | DorkHit'te karşılığı |
|---|---|---|
| `google.com/search?gbv=1` (+ `udm=14`, farklı `client=`) | HTTP 200, ~95 KB, yalnızca `/httpservice/retry/enablejs` ara sayfası; sonuç yok. | `js_required` tespiti, CSE/Playwright önceliği, çoklu motor yedeği. |
| Google CSE JSON API | Anahtar olmadan test edilemedi; kota/anahtar hataları ayrıştırıldı. | `GoogleEngine._search_cse` + kota hatasında geri çekilme; mock testleri. |
| `duckduckgo.com/?q=...&ia=web` → `vqd` → `lite.duckduckgo.com/lite/` POST | Temiz isteklerde 200 ve gerçek sonuçlar (ör. `intitle:"index of" "parent directory"` → `genesis.jpl.nasa.gov/ftp/`). Tekrarlı isteklerde 202 anomaly wall. | `DuckDuckGoEngine`: vqd + POST + next-form sayfalama + 202 tespiti + cooldown. |
| Bing RSS (`format=rss`) / HTML | RSS bazen boş; bazen sorguyu yok sayıp alakasız sonuç (ör. `site:example.com` → "Block Blast" oyunları) döndürdü. HTML'de `b_algo` yok. | RSS+HTML ayrıştırma + alaka filtresi + cooldown. |
| Brave HTML | İlk testlerde 429; sonraki denemelerde 200 ve ör. `example.com` için sonuç. `site:example.com` sorgusunda Wikipedia "Example.com" döndürdü (operatör yok sayıldı). | `BraveEngine` + alaka filtresi. |
| Mojeek HTML | 200 ama `<title>Captcha</title>`. | `detect_block_reason` → captcha. |
| Yahoo HTML | HTTP 500 / boş gövde. | HTTP hatası → sonraki motor. |
| SearXNG (`searx.space` 79 sağlıklı örnek) | Denenen örneklerin tamamı anti-bot/Cloudflare sayfası, 403/418/429 veya boş HTML döndü. | Otomatik keşif + skorlama + kendi hostunu `searx.hosts` ile önceliklendirme. |
| Wayback CDX | Aralıklı olarak 503 "Temporarily Offline"; `filter=url:.*html.*` bazen 400; filtresiz istek 200 ve geçerli JSON. | Kısa timeout, filtresiz geniş çekim + yerel regex süzme, `503/504` → hızlı hata. |
| Common Crawl Index | `collinfo.json` 200; `CC-MAIN-2026-43-index?url=example.com/*` limit=5/40/100 ile çoğunlukla 200, `limit=15` ve 2026-47 bazen 502/504. | 24 saat koleksiyon önbelleği, 3 koleksiyona kadar geri çekilme, yerel süzme, zaman bütçesi. |
| URLScan.io Search API | `domain:example.com` + `filename:` alakasız sonuçlar verdi; `page.domain:example.com AND filename:.html` doğru sonuç (ör. `https://example.com/`). | `page.domain:` sorgusu + sonuçların hedef domain'e göre süzülmesi. |
| certspotter API | 200; `example.com` alt alan adlarını döndürdü. | Birincil alt alan adı kaynağı. |
| crt.sh | 502 Bad Gateway. | Yedek kaynak. |
| Shodan InternetDB | 200; `1.1.1.1` için port/etiket/CPE bilgisi. | Ücretsiz IP zenginleştirme. |
| grep.app API | 429 / HTML bot sayfası. | İsteğe bağlı kod kaynağı; hata olayı olarak kaydedilir. |
| GitHub Kod Arama API | Token gerektirir. | `GITHUB_TOKEN` varsa kullanılır. |
| exploit-db GHDB JSON | 200; 7.944 dork. | `dorks update` ile indirilir ve önbelleklenir. |
| SiteDorks `WorldWide.csv` | 636 site indirildi. | `dorks update --sites` / `sites show sitedorks`. |

Bu gözlemler IP'ye, bölgeye ve saate göre değişebilir. DorkHit'in tasarımı tek bir uç noktanın davranışına bağımlı olmamak üzerinedir: her katman başarısızlığını bir olay olarak kaydeder ve zincirdeki sonraki katmana devreder.

## 9. Ek motor ve recon uç noktası testleri (16 Aralık 2026, ikinci tur)

| Uç nokta / yöntem | Gözlem | DorkHit'te karşılığı |
|---|---|---|
| Qwant `api.qwant.com/v3/search/web` | HTTP 403, `{"status":"error","data":{"error_code":50}}` (anti-bot). | `QwantEngine`: 403/50 → `rate_limited`; JSON parser (`data.result.items`) hazır. |
| Yep `api.yep.com/fs/2/search` | HTTP 403 Cloudflare "Attention Required" sayfası. | (Eklenmedi; Cloudflare arkasında.) |
| Startpage `sp/search` | HTTP 200, 22 KB Anubis proof-of-work sayfası (`anubis_challenge`, `anubis_version`). | `StartpageEngine` + `detect_block_reason` içinde `anubis_challenge` → `challenge`. |
| Ecosia `search?q=` | HTTP 403 "Ecosia Firewall". | `EcosiaEngine` + firewall tespiti. |
| Ask.com `web?q=` | HTTP 404 (arama yolu değişmiş). | Eklenmedi. |
| Yandex `search/?text=` | `showcaptchafast` captcha sayfasına yönlendirme. | `YandexEngine`: URL'de captcha → `blocked/captcha`; HTML parser hazır. |
| Baidu `s?wd=` | 200, "安全验证码" (güvenlik captcha) sayfası. | Eklenmedi. |
| Wiby `?q=linux` | HTTP 200, gerçek sonuçlar (`blockquote a.tlink`); bağımsız küçük web dizini. | `WibyEngine`; `multi` modunda canlı testte sonuç katkısı verdi. |
| Mwmbl `?q=linux` | HTTP 200, 300 KB Svelte uygulama kabuğu; sonuçlar istemci tarafında yükleniyor (statik HTML'de sonuç yok). | Eklenmedi. |
| Marginalia `search?query=` | 200 fakat yalnızca yardım/SSS içeriği; organik sonuç HTML'de yok. | Eklenmedi (önceki turda da kullanılamadı). |
| URLScan `page.domain:*.example.com` | HTTP 403 (wildcard sorgusu reddedildi). | Recon'da standart `page.domain:` / `domain:` sorgusu kullanılır. |
| `api.hackertarget.com/hostsearch` | 200; `example.com,172.66.147.243` ve `www.example.com,...`. | `src_hackertarget`. |
| `rapiddns.io/subdomain/<domain>?full=1` | 200; ~97 KB HTML tablo (host, IP, A/AAAA/CNAME, tarih). | `src_rapiddns` + HTML tablo ayrıştırıcı. |
| `dns.google/resolve` & `cloudflare-dns.com/dns-query` | 200 JSON; A/AAAA/MX/NS/TXT yanıtları (CNAME zinciri A yanıtı içinde). | `DohResolver` (iki uç nokta yedekli, önbellekli). |
| `jldc.me/anubis/subdomains/...` | 301 → `jonlu.ca` üzerinde 403 Cloudflare. | Eklenmedi. |
| `api.threatminer.org/v2/domain.php` | 522 (sunucu erişilemez). | Eklenmedi. |
| Wayback `cdx?url=*.example.com` | 200 JSON; arşivlenmiş hostları döndürdü (zaman zaman 503). | `src_wayback` (isteğe bağlı pasif kaynak, kısa timeout). |
| crt.sh | Zaman zaman 502 / bağlantı hatası. | Yedek CT kaynağı; hata `sources[crtsh]` içinde raporlanır. |

Ek motorların engellenmesi DorkHit için beklenen bir durumdur: her biri kendi `blocked` nedenini (`challenge`, `captcha`, `rate_limited`) döndürür, cooldown'a alınır ve `multi` modunda diğer motorların sonuçlarını etkilemez. Residential IP, kendi proxy'si veya kendi SearXNG örneği kullananlar bu motorlardan ek sonuç alabilir.

## 10. Alt alan adı kaynakları ve `quality` profili testleri (üçüncü tur)

| Uç nokta / yöntem | Gözlem | DorkHit'te karşılığı |
|---|---|---|
| `api.subdomain.center/?domain=example.com` | İlk çağrı 200 JSON dizi (~13 KB, 500 host); ikinci çağrı 503 "server busy (64 queries in flight)". | `src_subdomaincenter`: 503'te 1.2 sn sonra bir kez tekrar; başarısızsa `sources` içinde not. |
| Common Crawl CDX `url=*.example.com` | CC-MAIN-2026-47 limit=100 → 504; limit=500 → 200 (278 satır, hostlar example.com/www.example.com); CC-MAIN-2026-43 limit=100 → 200; bazı koleksiyonlar 504. | `src_commoncrawl`: collinfo 12 saat önbellek, ilk 3 koleksiyonu dener, 504'te sonrakine geçer. |
| `dns.bufferover.run/dns?q=.example.com` | Bağlantı kurulamadı (000). | Eklenmedi. |
| `sonar.omnisint.io/subdomains/example.com` | 404. | Eklenmedi. |
| `otx.alienvault.com/.../passive_dns` (anahtarsız) | 403 `{"detail":"Authentication required"}`. | `src_otx`: `OTX_API_KEY` tanımlıysa otomatik devreye girer. |
| VirusTotal `/domains/{d}/subdomains` | Anahtar olmadan test edilemedi (401 beklenir). | `src_virustotal`: `VIRUSTOTAL_API_KEY` ile. |
| Shodan `/dns/domain/{d}` | Anahtar olmadan test edilemedi. | `src_shodan`: mevcut `SHODAN_API_KEY` ile. |
| crt.sh (`?q=%.example.com&output=json`) | Bu turda bağlantı zaman aşımı / 502. | Yedek CT kaynağı olarak kalır. |
| DNS kayıt türetme | NS/MX/CNAME/TXT (SPF `include:`, `a:`, `mx:`) içindeki aynı alan adına ait hostlar. | `_extract_dns_hosts` → `dns-records` kaynağı. |
| `example.com` tam pasif + brute testi | 3 → **503 alt alan adı** (certspotter 2, urlscan 2, hackertarget 2, rapiddns 3, subdomaincenter 500, commoncrawl 2, brute 1); `crtsh`/`wayback` hata verdi, `dns-records` boş. | Yeni varsayılan kaynak listesi + hata izolasyonu. |
| `quality` modu canlı testi (`linux kernel`) | Tier-1: DuckDuckGo (anomaly), Bing (10 sonuç), SearXNG (challenge), Brave (captcha). Bing puanı 101.7 → 1. sıra; engellenenler 0.0. | `EngineManager.quality_scores/ranking` + tier fallback + `engine_stats.json`. |
| Motor istatistikleri sonrası sıralama | `bing > mojeek > yahoo > startpage > ecosia > yandex > qwant > wiby > google > duckduckgo > searx > brave` | `dorkhit engines` tablosu ile doğrulandı. |

Not: `subdomain.center` gibi toplu API'ler `example.com` gibi test alan adlarında yüzlerce geçersiz/otomatik üretilmiş host döndürebilir; DorkHit hostları alan adı kapsamına göre süzer, DoH ile çözer (varsayılan en fazla 250 host) ve JSON çıktısında kaynak bazında raporlar.
