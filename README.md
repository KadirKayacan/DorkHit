# DorkHit

**Google sınırlarına takılmayan, çok katmanlı dorking ve OSINT motoru.**

DorkHit; Google dorking'i tek başına bir kazıma işlemine indirgemeyen, Python ile yazılmış gelişmiş bir OSINT aracıdır. Google'ın bot engellerine, JS zorunlu ara sayfalarına ve `/goto` yönlendirme değişikliklerine takıldığında otomatik olarak başka arama motorlarına, resmî Programmable Search API'sine, gerçek tarayıcı köprüsüne ve **arşiv / tarama indeksi kaynaklarına** (Wayback Machine, Common Crawl, URLScan.io) düşer. **12 arama motorunu** tek tek (geri çekilme zinciri), `-e multi` ile **aynı anda** veya varsayılan **`quality` profiliyle** geçmiş başarıya göre en güvenilir motorları seçip sonuçları birleştirerek sorgulayabilir; alt alan adı keşfini 11+ kaynak, DoH DNS, brute-force, arama motoru dork'ları ve takeover ipuçlarıyla yapar. Böylece yalnızca Google'da görünen sonuçları değil; Google'dan kaldırılmış, derinlerde kalmış veya bot engeline takılan sonuçları da getirmeyi hedefler.

> Sürüm: `1.2.0` • Araştırma ve canlı doğrulama tarihi: **16 Aralık 2026** • Lisans: MIT

---

## İçindekiler

- [Öne çıkan özellikler](#öne-çıkan-özellikler)
- [Piyasadaki araçların analizi ve DorkHit'in farkı](#piyasadaki-araçların-analizi-ve-dorkhitin-farkı)
- [Kurulum](#kurulum)
- [Hızlı başlangıç](#hızlı-başlangıç)
- [Komut referansı](#komut-referansı)
- [Motor zinciri ve "erişilemeyene erişim" katmanları](#motor-zinciri-ve-erişilemeyene-erişim-katmanları)
- [Dork kataloğu, profiller ve GHDB](#dork-kataloğu-profiller-ve-ghdb)
- [Derin kaynaklar (Deep mode)](#derin-kaynaklar-deep-mode)
- [Yapılandırma ve API anahtarları](#yapılandırma-ve-api-anahtarları)
- [Raporlama, geçmiş ve canlı pano](#raporlama-geçmiş-ve-canlı-pano)
- [Mimari](#mimari)
- [Testler](#testler)
- [Etik ve yasal uyarı](#etik-ve-yasal-uyarı)
- [Kaynaklar ve teşekkür](#kaynaklar-ve-teşekkür)

---

## Öne çıkan özellikler

| Yetenek | Açıklama |
|---|---|
| **Çok katmanlı Google erişimi** | Resmî Google Programmable Search API (CSE) → Playwright ile gerçek tarayıcı → doğrudan HTTP (`gbv=1`, AdsBot UA, `curl_cffi` TLS taklidi). Biri engellenirse sıradaki denenir. |
| **12 arama motoru** | Google, DuckDuckGo, Bing, SearXNG, Brave, Mojeek, Yahoo, Startpage, Ecosia, Yandex, Qwant, Wiby. |
| **Otomatik motor geri çekilmesi** | Google → DuckDuckGo → Bing → SearXNG → Brave → Mojeek → Yahoo → Startpage → Ecosia → Yandex → Qwant → Wiby zinciri. Engel, captcha, rate-limit, ağ hatası ve **zehirlenmiş/alakasız sonuç** durumunda sonraki motora geçer. |
| **`multi` fan-out modu** | `-e multi` (veya `-e all`): seçilen tüm motorları **paralel** sorgular, sonuçları kanonik URL'de birleştirir (`seen_in` ile hangi motorların bulduğu kaydedilir). `--multi-engines` ile motor alt kümesi seçilebilir. |
| **`quality` profili (varsayılan)** | Motor güvenilirlik puanına göre (başarı, engel/hata oranı, hız, cooldown, geçmiş) en iyi `quality_top_n` (varsayılan 4) motoru paralel sorgular; sonuç gelmezse sıradaki tierlere düşer. Puanlar `cache/engine_stats.json` dosyasında kalıcıdır. `dorkhit engines` ile izlenir/sıfırlanır. |
| **Motor istatistikleri** | Her motor çağrısı (başarılı/boş/engel/hata, sonuç sayısı, süre) kaydedilir; `quality` sıralaması ve `dorkhit engines` tablosu bu veriyi kullanır. |
| **Circuit breaker (cooldown)** | Engel yiyen motor kısa süre devre dışı bırakılır; aynı taramada tekrar tekrar boşa istek atılmaz. |
| **Alaka filtresi** | `site:`, `filetype:/ext:` ve anahtar kelime kısıtlarına uymayan sonuçlar elenir. Veri merkezi IP'lerinde sorguyu yok sayıp alakasız sonuç döndüren motorlar tespit edilip atlanır. |
| **Arşiv ve derin kaynaklar (`--deep`)** | Wayback Machine CDX, Common Crawl Index, URLScan.io; isteğe bağlı kod kaynakları (grep.app, GitHub Code Search). Google'ın artık göstermediği eski URL'leri ve gerçek tarayıcı kayıtlarını bulur. |
| **377 yerleşik dork + 7.944 GHDB** | 23 kategoride özenle hazırlanmış 377 dork (modern JS sızıntıları, JWT/OAuth, Kubernetes/CI-CD, bulut, mobil/API, Türkçe OSINT, tedarik zinciri, dosya meta sızıntıları dâhil); `dorks update` ile exploit-db GHDB (7.944+ dork) indirilir ve aranabilir. |
| **Profiller** | `quick` (23), `bugbounty` (264), `osint` (138), `exposed` (288), `admin` (69), `creds` (69), `devops` (33), `full` (377), `ghdb`. Hedef taraması tek komutla kategorilere ayrılmış dork setini çalıştırır. |
| **Dork oluşturucu (`build`)** | Operatörlerden (`--site`, `--inurl`, `--intitle`, `--intext`, `--filetype`, `--or-term`, `--exclude`, `--before/--after`) gecerli dork üretir; `--variants` ile `ext↔filetype`, `| ↔ OR` gibi eşdeğer yazım varyantları çıkarır. |
| **Akıllı sorgu geliştirme** | `generate` ile anahtar kelime/uzantı/hedeften dork üretimi; `--smart` ile sonuç yetersizse sorguyu kademeli gevşetme (tarih → filetype → site → tırnaklar). `--exclude-domain` tüm sorgulara `-site:` ekler. |
| **Çoklu hedef** | `scan` birden fazla `-t` veya `--target-file` kabul eder; DorkHit recon JSON'unu doğrudan okuyup bulunan alt alan adlarını taranacak hedeflere çevirir. |
| **SiteDorks tarzı `sitescan`** | 13 kategoride 150+ site (isteğe bağlı 636 siteye kadar SiteDorks listesi) üzerinde tek dork'u partiler halinde `site:a OR site:b` sorgularına böler. |
| **Gelişmiş Recon** | 8 ücretsiz pasif kaynak (certspotter, crt.sh, hackertarget, rapiddns, urlscan, wayback, subdomain.center, Common Crawl `*.domain`) + DNS kayıtlarından türetilen hostlar + 3 anahtarlı kaynak (VirusTotal, AlienVault OTX, Shodan DNS) + isteğe bağlı arama motoru dork'ları (`--search-subs`); DoH (Google + Cloudflare) ile A/AAAA/CNAME/MX/NS/TXT; wildcard tespitli 433 adaylık brute-force; CNAME takeover ipuçları; canlı HTTP + teknoloji parmak izi ve Shodan InternetDB. |
| **Doğrulama** | `--verify` ile her sonucun HTTP durumu, sayfa başlığı, içerik tipi, sunucu bilgisi ve isteğe bağlı Wayback anlık görüntüsü alınır. |
| **Kalıcı çalışma alanı** | SQLite: tarama, sorgu, sonuç, olay kaydı; URL bazlı tekilleştirme ve motor birleştirme; `--resume` ile kaldığı yerden devam. |
| **Raporlama** | HTML (filtrelenebilir, karanlık temalı, kendi kendine yeten), JSON, JSONL, CSV, Markdown, TXT. Her tarama otomatik olarak `~/.dorkhit/reports/scan-N/` altına yazılır. |
| **Canlı web panosu** | `dorkhit web` ile tarama sürerken 4 saniyede bir yenilenen HTML pano + JSON API. |
| **Etkileşimli menü** | Argüman ezberlemek istemeyenler için `dorkhit` (veya `dorkhit tui`) menüsü. |
| **Bağımlılık dostu** | Çekirdek için yalnızca `requests` + `rich`. HTML ayrıştırma dâhil geri kalan her şey standart kütüphane + kendi DOM çözücümüz. |

---

## Piyasadaki araçların analizi ve DorkHit'in farkı

Aşağıdaki analiz, ilgili projelerin kaynak kodları/README'leri incelenerek ve 16 Aralık 2026'da canlı uç noktalar test edilerek hazırlanmıştır (ayrıntı: [`docs/RESEARCH.md`](docs/RESEARCH.md)).

| Araç | Çalışma mantığı ve güçlü yönleri | Gözlenen sınırlar / 2026 durumu | DorkHit'te nasıl birleşti? |
|---|---|---|---|
| **pagodo** | exploit-db GHDB'yi kazır (kategori kategori JSON), dork'ları gecikmeli olarak Google'da arar; proxy rotasyonu, rastgele UA, GHDB entegrasyonu. | README'sinde **arşivlendiği** duyuruluyor (Kasım 2026): Google'ın JS zorunlu ara sayfası ve `/goto` yönlendirme değişikliği `yagooglesearch` tabanlı kazımayı güvenilmez kıldı. Tek motor. | GHDB indirme + kategori/arama aynen var; üstüne çoklu motor, CSE, Playwright, arşiv kaynakları ve kalıcı raporlama eklendi. |
| **go-dork** | Go ile hızlı; Google, Shodan, Bing, DuckDuckGo, Yahoo, Ask motorları; stdin'den dork okuma, `-s` ile boru hattına uygun çıktı, özel başlık/proxy, sayfalama. | Regex tabanlı kırılgan ayrıştırma; arşiv/indeks yok; Google değişikliklerinden etkilenir; sonuç tekilleştirme/rapor yok. | Aynı boru hattı kolaylığı (`-s`, stdin), çoklu motor, sayfalama, başlık/proxy; yanında sağlam DOM ayrıştırma, alaka filtresi, arşiv ve rapor. |
| **Gdorker** | En yakın rakip: "asla engellenmeyen merdiven" (AdsBot UA, `curl_cffi`, bölgesel Google alan adları, `gbv=1`), Bing RSS, DDG `vqd`, SearXNG/YaCy, manuel captcha köprüsü, H4 dork kataloğu, harici recon linkleri, `--auto-recon` + resume, canlı web panosu, JSONL/CSV/HTML çıktı, proxy rotasyonu. | Google tarafı yine tek kazıma mantığına dayanır ve 2026 JS duvarından etkilenir; araç büyük ölçüde tek dosya; yapılandırılmış veritabanı yok; site bazlı toplu sorgulama ve derin arşiv entegrasyonu sınırlı. | AdsBot/`curl_cffi`/bölgesel alan adları, DDG `vqd`, Bing RSS, SearXNG, captcha köprüsü, JSONL akış, web panosu ve resume fikirleri alındı; üzerine resmî CSE, Playwright, Wayback/Common Crawl/URLScan, SQLite, alaka filtresi ve GHDB eklendi. |
| **dorks_hunter** | Domain için kategorilere ayrılmış dork'ları `xnldorker` üzerinden çalıştırır; hızlı başlangıç, çıktı dosyası. | Harici `xnldorker` bağımlılığı; katalog sabit; sonuç doğrulama/raporlama yok. | Hedef profilleri ve zengin katalog doğrudan gömülü; harici araca gerek yok. |
| **SiteDorks** | 638 siteyi kategorilere ayırır; Google/Bing/Brave/Ecosia/Yahoo/Yandex/DuckDuckGo üzerinden `site:` kombinasyonları kurar; sorguyu site sayısına göre böler; tarayıcıda açar. | Tarayıcı açma odaklı; otomatik sonuç toplama/analiz sınırlı; arşiv yok. | `sitescan` komutu, site kategorileri, parti bölme, SiteDorks listesini indirme, otomatik çalıştırma + raporlama. |
| **GooFuzz** | Resmî Google CSE API (ücretsiz anahtar + cx) ile dork tabanlı dizin/dosya/alt alan adı keşfi; dışlama ve çoklu sayfa desteği. | Yalnızca Google CSE kotasına bağlı; tarayıcı/kazıma yedeği yok; GHDB/çoklu motor yok. | CSE API birinci sınıf Google yolu olarak desteklenir (`GOOGLE_API_KEY` + `GOOGLE_CX`), kota dolarsa otomatik diğer katmanlara düşer. |
| **Fast Google Dorks Scan** | Hedef site için admin paneli, dosya tipleri, path traversal gibi kategorilerde dork kombinasyonlarını otomatikleştirir. | Google'a bağımlı kazıma; modern engellerde kırılgan. | Profil tabanlı hedef taraması + `--deep` ile arşiv/indeks yedeği. |

### 2026'da canlı gözlemlenen Google ve motor davranışları

- **Google doğrudan HTTP**: `gbv=1`, farklı `client=` parametreleri ve `udm=14` denemelerinde bile JS zorunlu ara sayfa (`/httpservice/retry/enablejs`) döndü. Bu yüzden DorkHit'te Google için **CSE API + Playwright + HTTP** üçlü merdiveni ve zorunlu çoklu motor yedeği vardır.
- **DuckDuckGo**: `vqd` token'ı alınıp `lite.duckduckgo.com/lite/` POST edildiğinde temiz sonuç döner; ancak aynı IP'den yoğun kullanımda `202` "anomaly wall" başlar. DorkHit `vqd` akışını uygular, `202` görürse motoru cooldown'a alır.
- **Bing / Brave**: Veri merkezi IP'lerinde `site:` ve dork operatörlerini yok sayıp alakasız sonuç (ör. `site:example.com` için Wikipedia "Example.com") döndürebiliyor. DorkHit'in alaka filtresi bu sonuçları yakalar ve motoru güvenilmez sayıp sonraki motora geçer.
- **Wayback CDX**: Zaman zaman `503 Temporarily Offline` döner ve `filter=url:` regex'leri `400` üretebilir. DorkHit geniş istek atıp filtrelemeyi yerelde yapar, kısa zaman aşımıyla hızlı düşer.
- **URLScan.io**: `domain:` alanı sayfanın yüklediği tüm kaynakları eşleştirdiği için alakasız sonuç üretir; **`page.domain:`** kullanmak ve sonuçları hedef alan adına göre süzmek gerekir. DorkHit bunu yapar.
- **Common Crawl**: Wildcard + uzak regex filtresi sık sık `504` üretebilir; DorkHit filtresiz geniş sayfa çekip yerelde süzer ve koleksiyonlar arasında geri çekilir.
- **SearXNG**: `searx.space` üzerinden keşfedilen halka açık örneklerin çoğu Cloudflare/anti-bot duvarı arkasında olabilir. DorkHit örnekleri skorlar, engellenenleri cezalandırır ve kendi barındırdığınız örneği `config` ile önceliklendirmenize izin verir.
- **Yeni motorlar (canlı test)**: Startpage 2026'da **Anubis proof-of-work** duvarı döndürdü (JS gerektiren PoW; DorkHit `challenge` olarak algılar); Ecosia "Ecosia Firewall" (403); Yandex ve Baidu captcha yönlendirmesi; Qwant 403/error_code=50; Yep Cloudflare 403. **Wiby** ise 200 ile gerçek sonuçlar döndürdü ve `multi` modunda sonuç katkısı sağladı. Bu motorlar özellikle residential IP'lerde veya kendi proxy'lerinizle ek çeşitlilik sunar; engellenirlerse cooldown'a alınır.
- **Recon kaynakları (canlı test)**: certspotter, hackertarget, rapiddns, urlscan.io ve Wayback (host listesi) çalıştı; crt.sh zaman zaman 502/bağlantı hatası verdi (yedek olarak kalır). Google ve Cloudflare DoH JSON uç noktaları A/AAAA/MX/NS/TXT sorgularında çalıştı. URLScan `page.domain:*.example.com` wildcard sorgusu 403 verdiği için standart `page.domain:` / `domain:` sorguları kullanılır.
- **Yeni alt alan adı kaynakları (canlı test)**: **subdomain.center** API'si `example.com` için 500 host döndürdü (yoğunlukta 503 verirse kısa tekrar yapılır); **Common Crawl** `url=*.example.com` sorgusu son koleksiyonlarda çalıştı (`www`, `api` vb.; bazen 504'te sonraki koleksiyona düşer); **DNS kayıtlarından türetme** (NS/MX/CNAME/SPF) ek hostları yakalar. BufferOver ve Sonar OmniSint uç noktaları bu turda yanıt vermedi (eklenmedi); OTX anahtarsız 403 döndürdüğü için anahtarlı kaynak olarak eklendi. Böylece `example.com` canlı testinde 3 → **503 alt alan adı** (brute-force + 6 pasif kaynak) toplandı.
- **`quality` profili (canlı test)**: Varsayılan modda ilk tier (DuckDuckGo, Bing, SearXNG, Brave) paralel çalıştı; DDG/SearXNG/Brave engellenince Bing sonuçları getirdi ve puanı 101.7'ye çıkıp 1. sıraya yerleşti; engellenen üç motor 0.0'a düştü. `engine_stats.json` kalıcı olduğu için sonraki çalıştırmalarda sıralama bu geçmişe göre şekillenir.

---

## Kurulum

Gereksinim: **Python 3.11+** (test edilen: Python 3.14).

```bash
cd /opt/DorkHit

# 1) Kurulum yapmadan calistirma (onerilen hizli yol)
pip install -r requirements.txt
./bin/dorkhit --help

# 2) Kalici kurulum (entry point: dorkhit)
pip install -e .
dorkhit --help

# 3) Sanal ortamla (sistem Python'unu kirletmeden)
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
pip install -e .
```

Zorunlu bağımlılıklar yalnızca `requests` ve `rich`'tir. İsteğe bağlı güçlendirmeler:

```bash
pip install playwright && playwright install chromium   # Google JS duvarini gercek tarayiciyla asmak
pip install curl_cffi                                   # TLS parmak izi taklidi (Google/Brave vb.)
pip install PySocks                                     # socks5:// proxy destegi
```

İlk çalıştırmada `~/.dorkhit/` (veya `DORKHIT_HOME` / `--workspace`) altında yapılandırma, SQLite veritabanı, önbellek ve rapor dizinleri otomatik oluşturulur.

---

## Hızlı başlangıç

```bash
# Tek dork ara: motor zinciri + arsiv kaynaklari + HTTP dogrulama
./bin/dorkhit search -q 'site:example.com ext:env "DB_PASSWORD"' --deep --verify

# Hedef taramasi (bug bounty profili, otomatik HTML/JSON/CSV/MD raporlariyla)
./bin/dorkhit scan -t example.com --profile bugbounty --deep --verify

# Hizli tarama (23 yuksek getirili dork) + derin kaynaklar
./bin/dorkhit scan -t example.com --profile quick --deep

# Tum motorlari ayni anda sorgula ve sonuclari birlestir (multi fan-out)
./bin/dorkhit search -q 'intitle:"index of" "parent directory"' -e multi
./bin/dorkhit search -q 'site:example.com ext:env' -e multi --multi-engines duckduckgo,brave,mojeek,searx

# Coklu hedef: birden fazla alan adi veya recon JSON'undaki alt alan adlari
./bin/dorkhit scan -t example.com -t example.org --profile quick
./bin/dorkhit recon -d example.com -o recon.json
./bin/dorkhit scan --target-file recon.json --profile quick --limit-queries 20

# Calistirmadan once uretilen sorgulari gor
./bin/dorkhit scan -t example.com --profile quick --dry-run

# GHDB'yi indir (exploit-db, ~7.944 dork) ve icinde ara
./bin/dorkhit dorks update
./bin/dorkhit dorks list --source ghdb --search "phpmyadmin" --limit 10

# Alt alan adi + DNS + canli host + teknoloji + Shodan InternetDB kesfi
./bin/dorkhit recon -d example.com --brute
./bin/dorkhit subdomains -d example.com --brute --wordlist kelimeler.txt
./bin/dorkhit subdomains -d example.com --sources subdomaincenter,commoncrawl,certspotter
./bin/dorkhit subdomains -d example.com --search-subs        # arama motoru dork'lariyla da topla

# Motor guvenilirlik puanlari / gecmis istatistikler
./bin/dorkhit engines

# Operatorlerden ozel dork olustur ve yazim varyantlari uret
./bin/dorkhit build -t example.com --inurl admin --filetype env,ini --variants 3
./bin/dorkhit build --list-operators

# Bir dork'u onlarca sitede otomatik parcalayarak ara (SiteDorks tarzi)
./bin/dorkhit sitescan -q '"password" filetype:pdf' --sites cloud,dev,paste --dry-run

# Son taramayi HTML raporla ve tarayicida ac
./bin/dorkhit report last -f html -o rapor.html --open

# Canli pano (tarama surerken 4 saniyede bir yenilenir)
./bin/dorkhit web --scan last

# Etkilesimli menu (arguman yoksa da acilir)
./bin/dorkhit
```

Boru hattı kullanımı:

```bash
# Sadece URL'leri al
./bin/dorkhit search -q 'site:example.com ext:sql' -s | httpx -silent -mc 200

# Stdin'den coklu sorgu
printf 'site:example.com ext:log\nsite:example.com ext:bak\n' | ./bin/dorkhit search -s --deep

# Makine okunur JSON
./bin/dorkhit scan -t example.com --profile quick --json > sonuc.json
```

---

## Komut referansı

| Komut | Ne yapar? | Tipik kullanım |
|---|---|---|
| `search` | Tek veya çoklu dork sorgusunu motor zinciriyle arar; `--deep`, `--verify`, `--smart` destekler. | `dorkhit search -q 'intitle:"index of" "backup"' --deep` |
| `scan` | Hedef alan adı/lar için katalog/profil tabanlı toplu tarama. Çoklu `-t`, `--target-file` (recon JSON dâhil), `--exclude-domain`, `--dry-run`, `--resume`, `--source`, `--category`, `--tag`, `--severity`, `--dork-file`, `-q/--extra-query` destekler. | `dorkhit scan -t example.com --profile bugbounty --deep --verify` |
| `sitescan` | SiteDorks tarzı: dork'u `--sites` kategorileri veya `--site-file` siteleriyle partiler halinde çalıştırır. | `dorkhit sitescan -q 'filetype:sql "password"' --sites paste,cloud` |
| `build` (`query`, `builder`) | Operatörlerden dork kurar; `--variants` ile eşdeğer yazım varyantları üretir; `--list-operators` referansı verir. | `dorkhit build -t example.com --inurl admin --filetype env,ini --variants 3` |
| `dorks` | `list`, `stats`, `show <ID>`, `update [--sites]`, `export` alt komutları. | `dorkhit dorks show DH-061` |
| `generate` | Anahtar kelime, uzantı ve hedeften otomatik dork seti üretir. | `dorkhit generate -t example.com -k password --ext pdf,env` |
| `recon` | Çoklu kaynak alt alan adları, DoH DNS kayıtları, isteğe bağlı brute-force, canlı HTTP + teknoloji, takeover ipuçları ve Shodan InternetDB; çoklu domain (`-d`, `-f`) destekler. | `dorkhit recon -d example.com --brute` |
| `subdomains` | Recon'un yalnızca alt alan adı + DNS modu (HTTP/Shodan yok). | `dorkhit subdomains -d example.com --brute --json` |
| `engines` | Motor güvenilirlik puanları, çalışma/başarı/engel geçmişi, cooldown ve kalite sıralaması; `--reset` ile istatistik sıfırlama. | `dorkhit engines --json` |
| `report` | Kayıtlı taramayı HTML/JSON/JSONL/CSV/MD/TXT olarak dışa aktarır. | `dorkhit report 3 -f html -o rapor.html` |
| `results` | Kayıtlı taramanın sonuçlarını motor/domain/durum/kaynak türüne göre filtreler. | `dorkhit results last --engine wayback --status live` |
| `scans` | Geçmiş taramaları listeler. | `dorkhit scans --limit 10` |
| `web` | SQLite'taki taramayı canlı HTML panoya sunar (`/`, `/api/results`, `/api/stats`). | `dorkhit web --scan last --port 8787` |
| `doctor` | Bağımlılık, anahtar, internet ve motor sağlık kontrolü. | `dorkhit doctor` |
| `config` | `show`, `set`, `get`, `path`, `init`. | `dorkhit config set general.engine=duckduckgo` |
| `sites` | Site kategorilerini listeler, gösterir, dosya içe aktarmayı doğrular. | `dorkhit sites show paste` |
| `tui` | Etkileşimli menü. | `dorkhit tui` |

### Tarama seçenekleri (özet)

| Seçenek | Açıklama |
|---|---|
| `-e/--engine` | `auto` (varsayılan) veya `google`, `duckduckgo`, `bing`, `searx`, `brave`, `mojeek`, `yahoo`. |
| `-p/--pages` | Motor başına sayfa sayısı. |
| `--workers` | Paralel sorgu sayısı (varsayılan 3). |
| `--limit` | Sorgu başına sonuç limiti (0 = sınırsız). |
| `--deep` / `--deep-sources` / `--deep-limit` | Arşiv/tarama indeksi/kod kaynaklarını devreye alır (`wayback,commoncrawl,urlscan,grepapp,github`). |
| `--smart` / `--min-results` / `--max-relaxed` | Sonuç azsa sorguyu kademeli gevşetip yeniden dener. |
| `--verify` / `--verify-wayback` | Sonuçları HTTP ile doğrular; isteğe bağlı Wayback anlık görüntüsü ekler. |
| `--multi-engines` | `-e multi` modunda sorgulanacak motorların virgülle ayrılmış listesi. |
| `--exclude-domain` | Tüm sorgulara `-site:ALANADI` ekler (birden fazla verilebilir). |
| `--no-fallback` | Yalnızca seçilen motoru dener. |
| `--proxy`, `-H/--header`, `--timeout`, `--delay`, `--insecure` | Ağ ve oturum ayarları. |
| `--captcha-bridge` | Captcha/JS duvarında tarayıcıyı açıp kullanıcı onayıyla devam eder. |
| `--limit-queries`, `--shuffle`, `--resume` | Sorgu hacmi ve tekrarlanabilirlik kontrolü. |
| `-s/--silent`, `--json`, `--stream-jsonl` | Boru hattı ve makine okunur çıktı. |
| `-o/--output-dir`, `--formats`, `--no-report` | Rapor çıktıları. |

---

## Motor zinciri ve "erişilemeyene erişim" katmanları

DorkHit'in temel felsefesi: **tek bir arama motorunun insafına kalmamak.** Bir sorgu çalıştırıldığında sırasıyla şu katmanlar devreye girer:

### 1. Google katmanı (`engines/google.py`)

1. **Programmable Search JSON API (CSE)** — `GOOGLE_API_KEY` + `GOOGLE_CX` varsa en güvenilir yol. Günde 100 ücretsiz sorgu kotası vardır; kota dolarsa otomatik olarak alt katmana düşülür.
2. **Playwright köprüsü** — `general.google_playwright=true` ve `playwright` kuruluysa gerçek Chromium açılır; kalıcı profil (`~/.dorkhit/cache/browser-profile`) ve isteğe bağlı manuel captcha köprüsüyle sonuçlar DOM'dan çıkarılır.
3. **Doğrudan HTTP** — `gbv=1`, `hl/gl`, `CONSENT`/`SOCS` çerezleri, rastgele UA, isteğe bağlı **AdsBot UA** (`google_adsbot=true`) ve **curl_cffi** Chrome TLS taklidi (`google_curl_cffi=true`). `h3` + `/url?q=` + yeni `/goto?url=` yönlendirmeleri ve `data-ved`'li bağlantılar ayrıştırılır; JS duvarı, captcha, consent ve rate-limit ayrı ayrı tespit edilir.

Google'ın 2026'daki JS zorunlu ara sayfası nedeniyle HTTP katmanı çoğu veri merkezi IP'sinde `js_required` döner. DorkHit bunu bir hata olarak bırakmaz; olay kaydına yazar ve **zincirin sonraki halkalarına** geçer.

### 2. Alternatif arama motorları

| Motor | Yöntem | Öne çıkan özellik |
|---|---|---|
| **DuckDuckGo** | Ana sayfadan `vqd` token + çerez, `lite.duckduckgo.com/lite/` POST, sonraki sayfa formuyla sayfalama. | 202 anomaly duvarını aşar; engellenince cooldown. |
| **Bing** | Önce RSS (`format=rss`), boşsa HTML (`li.b_algo`). | En az botla mücadele eden yüzey. |
| **SearXNG** | Yapılandırılan hostlar + `searx.space` üzerinden otomatik keşif (12 saat önbellek); JSON önce, HTML yedeği. | Kendi örneğinizi `searx.hosts` ile önceliklendirebilirsiniz; örnekler oturum içinde skorlanır. |
| **Brave** | HTML (`div[data-type="web"]`). | Bağımsız indeks; düşük hacimde etkili. |
| **Mojeek** | HTML. | Bağımsız indeks. |
| **Yahoo** | HTML (`div.algo`, `RU=` yönlendirme çözme). | Bing altyapılı ek çeşitlilik. |
| **Startpage** | HTML (`div.w-gl__result`); Anubis proof-of-work duvarı `challenge` olarak algılanır. | Google sonuçlarının gizlilik odaklı ön yüzü (bazı IP'lerde PoW duvarı). |
| **Ecosia** | HTML (`article.result`); firewall/captcha tespiti. | Bing altyapılı, karbon-nötr arama. |
| **Yandex** | HTML (`li.serp-item`, `OrganicTitle-Link`); captcha yönlendirmesi tespiti. | Bağımsız indeks, farklı bölgesel kapsama. |
| **Qwant** | JSON API (`api.qwant.com/v3/search/web`); 403/error_code=50 anti-bot tespiti. | Avrupa merkezli bağımsız indeks. |
| **Wiby** | HTML (`blockquote a.tlink`). | Kişisel/küçük web sitelerine odaklı bağımsız dizin; Google'ın derinlerine gömülen siteler için ek çeşitlilik. |

**Varsayılan motor modu `quality`'dir** (aşağıda). Klasik sıralı geri çekilme için `-e auto` kullanılır: Google anahtarı/Playwright varsa Google başta; yoksa hızlı ve erişilebilir motorlar (DuckDuckGo → Bing → SearXNG → Brave → Mojeek → Yahoo → Startpage → Ecosia → Yandex → Qwant → Wiby) önce, Google sonda denenir. Herhangi bir motor:

- **engellendiyse** (captcha, 429, challenge, JS duvarı, anomaly wall),
- **hata verdiyse** veya **sonuç döndürmediyse**,
- ya da **yalnızca alakasız sonuç döndürdüyse** (alaka filtresi),

sıradaki motora geçilir. Sonuç geldiyse durulur; aynı URL'yi bulan diğer motorlar `seen_in` alanında birleştirilir.

### 2b. `multi` modu: sonuçları birleştirme

`-e multi` (eş anlamlıları: `all`, `fanout`, `hepsi`, `combine`) geri çekilme zinciri yerine **tüm motorları paralel** çalıştırır (`general.multi_workers`, varsayılan 6):

```bash
# Tum motorlar (config'deki multi_engines listesi)
./bin/dorkhit search -q 'site:example.com ext:env' -e multi --deep --verify

# Sadece secilen motorlar
./bin/dorkhit scan -t example.com --profile quick -e multi --multi-engines duckduckgo,brave,mojeek,searx,wiby
```

- Her motor kendi sayfa döngüsünü, alaka filtresini ve cooldown'ını uygular.
- Sonuçlar kanonik URL'ye göre birleştirilir; aynı URL'yi bulan motorlar `seen_in` alanında toplanır, daha uzun özet ve eksik başlık/arşiv bilgisi tamamlanır.
- Bir motor engellense bile diğerlerinin sonuçları korunur; `multi` özet olayı hangi motorun kaç yeni tekil sonuç kattığını raporlar (`birlestirilen sonuclar -> ...`).
- `--limit` toplam tekil sonuç sayısını sınırlar.

### 2c. `quality` profili: öğrenen motor seçimi (varsayılan)

`quality` (eş anlamlıları: `kalite`, `best`, `smart`) her motor için tutulan güvenilirlik geçmişini kullanır:

- Her motor çağrısında `runs`, `success`, `empty`, `blocked`, `errors`, `results`, `total_elapsed` alanları güncellenir; istatistikler `~/.dorkhit/cache/engine_stats.json` içinde kalıcıdır.
- Puan formülü: Laplacian düzeltmeli başarı oranı + güvenilirlik (başarı − 0.85·engel − 0.70·hata − 0.15·boş) + ortalama süre faktörü + küçük bir başlangıç önceliği (prior). Google anahtarı/Playwright yoksa Google'ın prior'ı düşüktür; aktif cooldown'daki motorlar −40 ceza alır.
- `quality` ilk tierde en yüksek puanlı `quality_top_n` (varsayılan 4) motoru **paralel** çalıştırır (`multi` gibi birleştirir). Sonuç gelmezse sıradaki tierlere düşer; böylece üst tier tamamen engellense bile alt sıradaki çalışan motorlar yakalanır.
- Motor seçimi `--engine quality` veya `general.engine = "quality"` ile kullanılır; `--quality-top N` / `general.quality_top_n` ile tier genişliği değiştirilir.
- `dorkhit engines` puanları, geçmişi, sıralamayı ve cooldown'ı gösterir; `--reset` geçmişi sıfırlar.

```bash
./bin/dorkhit engines
./bin/dorkhit engines --json
./bin/dorkhit search -q 'site:example.com ext:env' --quality-top 6
./bin/dorkhit search -q 'site:example.com ext:env' -e quality   # varsayilan ile ayni
```

Canlı örnek: Bu ortamda `quality` ilk tierde DuckDuckGo/Bing/SearXNG/Brave denedi; DuckDuckGo (anomaly), SearXNG (challenge) ve Brave (captcha) engellenince sonuçlar Bing'den geldi ve Bing puanı 101.7'ye yükselip sıralamada 1. oldu; engellenen motorlar 0.0'a düştü. Sonraki sorgularda `quality` bu geçmişe göre seçim yapar.

### 3. Alaka filtresi (`relevance.py`)

Sorgudaki `site:`, `-site:`, `filetype:`/`ext:` ve anahtar kelimeler çıkarılır; her sonuç URL/title/snippet/domain/mime üzerinden kontrol edilir. `site:example.com` için `wikipedia.org` döndüren bir motorun sonuçları tamamen elenir ve motor "ilgisiz sonuçlar" olarak işaretlenip cooldown'a alınır. Bu, 2026'da veri merkezi IP'lerinde sık görülen "sorguyu yok sayan motor" davranışına karşı kritik bir güvenlik ağıdır.

### 4. Arşiv / indeks / kod kaynakları (`--deep`)

Arama motorları erişilemeyen veya kaldırılmış içerik için bile yedek yol: ayrıntılar aşağıda.

### 5. Doğrulama ve zenginleştirme

`--verify` ile sonuçlar paralel olarak ziyaret edilir; HTTP kodu, nihai URL, sayfa başlığı, içerik tipi, sunucu, içerik uzunluğu ve hata bilgisi veritabanına yazılır. `--verify-wayback` ayrıca Wayback Availability API'den anlık görüntü bağlantısı ekler.

---

## Dork kataloğu, profiller ve GHDB

### Yerleşik katalog (377 dork, 23 kategori)

`Dizin Listeleme`, `Yedek & Eski Dosyalar`, `Yapilandirma & Sirlar`, `Kimlik Bilgileri`, `Veritabani & Loglar`, `Dokumanlar`, `Giris & Yonetim Panelleri`, `Web Sunucu & Hata Mesajlari`, `Cihazlar & IoT`, `Bulut & Depolama`, `DevOps & Altyapi`, `Kaynak Kod & Sizinti`, `OSINT & Sosyal`, `Web Zafiyet & Bug Bounty`, `Ag & Altyapi Bilgisi`, `Modern Web & JS Sizintilari`, `Kimlik & Token (JWT/OAuth)`, `Kubernetes, Docker & CI/CD`, `Bulut & SaaS (AWS/Azure/GCP)`, `Mobil & API Yuzeyi`, `Turkce OSINT & Kamu`, `Tedarik Zinciri & Sizinti`, `Dosya & Meta Sizintilari`.

Her dork'un `mode` alanı hedefe nasıl uyarlanacağını belirtir:

- `site` → `site:hedef sorgu` (sorguda zaten `site:` yoksa),
- `inurl` → `inurl:hedef sorgu`,
- `global` → `{domain}`, `{root}`, `{name}`, `{org}`, `{url}` yer tutucuları doldurulur; üçüncü taraf sitelere (`site:github.com "{domain}"`) yönelen dork'lar olduğu gibi kalır.

### Profiller

| Profil | Dork sayısı | Kullanım amacı |
|---|---:|---|
| `quick` | 23 | Yüksek getirili hızlı kontrol; `--deep` ile birlikte ideal. |
| `bugbounty` | 264 | Web zafiyetleri + yapılandırma + yedek + yönetim panelleri + modern web. |
| `osint` | 138 | Sosyal medya, dokümanlar, kaynak kod, bulut, Türkçe OSINT, hedef izleri. |
| `exposed` | 288 | Açıkta kalan dosyalar, dizinler, sırlar, yedekler, bulut. |
| `admin` | 69 | Giriş panelleri, DevOps/K8s/IoT arayüzleri. |
| `creds` | 69 | Kimlik bilgileri, anahtarlar, tokenlar, JWT/OAuth, parola dosyaları. |
| `devops` | 33 | CI/CD, konteyner, Kubernetes, izleme ve altyapı panelleri. |
| `full` | 377 | Tüm yerleşik katalog. |
| `ghdb` | 7.944+ | `dorks update` sonrası GHDB dork'ları (global kütüphane). |

### GHDB ve özel dosyalar

```bash
./bin/dorkhit dorks update                 # exploit-db GHDB -> ~/.dorkhit/ghdb.json
./bin/dorkhit dorks update --sites         # + SiteDorks WorldWide.csv (636 site)
./bin/dorkhit dorks list --source ghdb --search "phpmyadmin" --limit 20
./bin/dorkhit dorks stats --source all
./bin/dorkhit dorks export --profile creds --format json -o creds.json
```

Özel dork dosyası formatları (`--dork-file`):

```text
# Kategori: Kendi Dorklarim
site:{domain} ext:env "API_KEY"
Ozel indeks kontrolu		intitle:"index of" "{name}"
```

Düz satırlarda sorgunun tamamı korunur (`|` OR operatörü başlık ayırıcı sayılmaz). İsteğe bağlı başlık için sorgudan önce **sekme (TAB)** veya ` :: ` kullanın.

veya JSON/JSONL:

```json
{"title": "Özel kontrol", "query": "site:{domain} inurl:debug", "mode": "site", "severity": "high"}
```

### Sorgu doğrulama ve akıllı gevşetme

`query.py` Google operatörlerini (`site`, `inurl`, `intitle`, `intext`, `filetype/ext`, `before/after`, `|`, tırnaklar, parantezler, negasyon) tokenize eder; dengesiz tırnak/parantez, boş operatör değeri, bilinmeyen operatör, küçük `or`, kaldırılmış `cache:`/`link:` gibi durumları raporlar. `--smart` modunda yetersiz sonuçta sorgu şu sırayla gevşetilir: tarih filtrelerini at ve yumuşak operatörleri düz kelimeye çevir → `filetype/ext` kısıtını at → `site:` kısıtını at → tırnakları kaldır → yalnızca anahtar kelimeler. Bulunan sonuçlar `relaxed_from` ve `variant` meta alanlarıyla işaretlenir.

---

### Dork oluşturucu (`build`)

Elle dork yazmak yerine operatörlerden güvenli biçimde sorgu kuran komut:

```bash
./bin/dorkhit build -t example.com --inurl admin --filetype env,ini --variants 3
./bin/dorkhit build --or-term leak --or-term breach --exclude github.com --format txt
./bin/dorkhit build --list-operators
```

- Değerlerdeki boşluk/özel karakterler otomatik tırnaklanır (`--intitle "index of"` → `intitle:"index of"`).
- Çoklu `--filetype` `(filetype:env | filetype:ini)` biçiminde gruplanır; `--exclude` alan adlarını `-site:` yapar.
- `--variants [N]` aynı anlamı taşıyan yazım varyantları üretir: `ext:` ↔ `filetype:`, `|` ↔ `OR`, `site:www.` → `site:` ve bunların birleşimi. Tırnak içindeki ifadelere dokunulmaz.
- `--json`, `--format txt`, `-o dosya` ile boru hattına veya dosyaya aktarılabilir.

### Ek tarama kolaylıkları

```bash
# Birden fazla hedef tek komutla
./bin/dorkhit scan -t example.com -t example.org --profile quick --workers 4

# Recon JSON'undaki alt alan adlarini hedef listesi olarak kullan
./bin/dorkhit recon -d example.com -o recon.json
./bin/dorkhit scan --target-file recon.json --profile quick --limit-queries 30

# Belirli alan adlarini tum sorgulardan disla
./bin/dorkhit scan -t example.com --profile bugbounty --exclude-domain github.com --exclude-domain wikipedia.org

# Arama sonuclarini arsiv kaynaklari ve HTTP dogrulamasi ile birlestir
./bin/dorkhit search -q 'site:example.com ext:log' -e multi --multi-engines duckduckgo,brave,mojeek --deep --verify
```

`--target-file` satır bazlı metin, JSON dizi veya DorkHit recon JSON'u (`domain`, `subdomains`, `subdomain_details`) kabul eder. `www.` ile başlayan alt alan adları hedef dosyasından geldiğinde korunur (`site:www.example.com`).

## Recon ve alt alan adı keşfi

`recon` (ve yalnızca DNS/alt alan adı modu için `subdomains`) 16 Aralık 2026 canlı testleriyle doğrulanmış çok katmanlı bir keşif hattı kullanır:

| Katman | Kaynak / yöntem | Ne sağlar? |
|---|---|---|
| **Pasif CT** | certspotter (birincil), crt.sh (yedek) | Sertifika şeffaflık kayıtlarından alt alan adları. |
| **Pasif DNS/passif** | hackertarget hostsearch | Host + IP çiftleri. |
| **Pasif DNS geçmişi** | rapiddns HTML tablosu | Host, IP ve CNAME kayıtları (geçmiş dâhil). |
| **Tarama indeksi** | urlscan.io (`page.domain` / `domain`) | Gerçek tarayıcı taramalarında görülen host + IP. |
| **Arşiv** | Wayback CDX (`*.domain`) | Arşivlenmiş eski hostlar. |
| **Subdomain merkezi** | `api.subdomain.center` JSON API | Toplu pasif subdomain listesi (yoğunlukta 503'te kısa tekrar). |
| **Common Crawl** | CDX `url=*.domain` (son koleksiyonlar, 3'e kadar yedek) | Common Crawl arşivindeki hostlar. |
| **DNS kayıtları** | Apex NS/MX/CNAME/TXT (SPF `include:`, `a:`, `mx:`) | Kayıtların işaret ettiği şirket içi hostlar (`dns-records` kaynağı). |
| **Anahtarlı kaynaklar** | VirusTotal (`VIRUSTOTAL_API_KEY`), AlienVault OTX (`OTX_API_KEY`), Shodan DNS (`SHODAN_API_KEY`) | Anahtar tanımlıysa otomatik devreye girer; `--sources all` ile de zorlanabilir. |
| **Arama dork'ları (`--search-subs`)** | `site:*.domain -site:www.domain` sorgusu (multi motor) | Arama motoru indekslerinde görünen alt alan adları (`search` kaynağı). |
| **Aktif DNS (DoH)** | Google DNS + Cloudflare DNS-over-HTTPS (JSON) | Apex A/AAAA/CNAME/MX/NS/TXT; her host için güncel A/AAAA/CNAME. |
| **Brute-force (`--brute`)** | 433 kelimelik yerleşik liste veya `--wordlist` | Wildcard DNS tespiti yapıp sahte sonuçları eleyerek aktif alt alan adı keşfi (paralel DoH). |
| **Takeover ipuçları** | CNAME hedef parmak izleri | github.io, herokuapp.com, s3.amazonaws.com, cloudfront.net, azurewebsites.net, netlify.app, vercel.app vb. 60+ servise bakan CNAME'leri `takeover_candidate` olarak işaretler (manuel doğrulama gerekir). |
| **Canlı HTTP** | HTTPS → HTTP denemesi | Durum kodu, sayfa başlığı, sunucu, içerik tipi, yönlendirme. |
| **Teknoloji parmak izi** | Başlıklar + gövde + çerezler | Cloudflare, Nginx, Apache, IIS, PHP, Laravel, WordPress, Next.js, React, Angular, Vue, Django, Vercel, Netlify, GitHub Pages, Shopify, Grafana, Jenkins vb. |
| **IP zenginleştirme** | Shodan InternetDB (ücretsiz, anahtarsız) | Açık portlar, etiketler, CPE'ler, bilinen zafiyetler. |

```bash
./bin/dorkhit recon -d example.com                  # tam recon (pasif + DoH + HTTP + InternetDB)
./bin/dorkhit recon -d example.com --brute          # + 433 kelimelik brute-force
./bin/dorkhit recon -d example.com --search-subs    # + arama motoru dork'lariyla alt alan adi
./bin/dorkhit recon -d example.com --no-live        # yalnizca alt alan adi + DNS
./bin/dorkhit recon -d example.com --no-doh         # DoH cozumlemesini atla
./bin/dorkhit recon -d example.com --sources certspotter,rapiddns,urlscan,subdomaincenter,commoncrawl
./bin/dorkhit recon -d example.com --sources all    # anahtarli kaynaklar dâhil (anahtar yoksa skipped)
./bin/dorkhit recon -f domains.txt -o ./recon-out/  # coklu hedef; her hedef icin JSON
./bin/dorkhit subdomains -d example.com --brute --json   # boru hatti / JSON
```

Varsayılan pasif kaynaklar: `certspotter, crtsh, hackertarget, rapiddns, urlscan, wayback, subdomaincenter, commoncrawl` (+ `dns-records`, `bruteforce`, `search` koşullarına göre). `--sources all` anahtarlı kaynakları da dener; anahtarı olmayanlar `sources[name].status = "skipped"` olarak raporlanır. Her kaynak paralel çalışır ve kendi hatasını `sources` sözlüğünde bildirir; tek kaynağın çökmesi recon'u durdurmaz.

JSON çıktısında geriye uyumlu alanların yanında `subdomain_details` (her host için `sources`, `ips`, `cnames`, `takeover_candidate`, `takeover_service`), `dns`, `wildcard`, `bruteforce`, `search_subs`, `sources` (kaynak başına durum/not), `hosts` (teknoloji listesiyle) ve `shodan` bulunur. `--brute` çıktısındaki `subdomains` listesi doğrudan `scan --target-file` için kullanılabilir.

## Derin kaynaklar (Deep mode)

`--deep` (veya `scan`/`search` ile) hedef alan adına sahip sorgularda arama motorlarına ek olarak şu kaynakları çalıştırır:

| Kaynak | Ne getirir? | Uygulama notu |
|---|---|---|
| **Wayback Machine CDX** | Kaldırılmış/değişmiş eski URL'ler, anlık görüntü bağlantıları (`web.archive.org/web/{ts}/{url}`). | Uzak regex filtresi yerine geniş çekim + yerel süzme; `503` durumunda hata olayı yazıp hızlı düşer. |
| **Common Crawl Index** | Bağımsız dev arşivdeki URL'ler; koleksiyon, MIME, zaman damgası. | Koleksiyon listesi 24 saat önbelleklenir; `502/504` durumunda eski koleksiyona düşer. |
| **URLScan.io** | Gerçek tarayıcılarla taranmış sayfalar; dosya adı/uzantı filtreleri (`page.domain:hedef AND filename:.env`), tarama sonucuna bağlantı. | Sonuçlar hedef domain + alt alan adlarına göre süzülür. |
| **grep.app** (opsiyonel `--deep-sources grepapp`) | Kod barındırma sitelerinde hedef alan adı geçen dosyalar. | Bot duvarına takılırsa hata olayı olarak kaydedilir. |
| **GitHub Code Search** (opsiyonel `GITHUB_TOKEN` ile) | GitHub genelinde kod araması; metin parçaları. | Token yoksa sessizce atlanır. |

Deep kaynaklar yalnızca hedefle uyumlu sorgularda çalışır: `site:example.com ...` veya hedefi `example.com` olan düz sorgular. Üçüncü taraf sitelere yönelen dork'larda (`site:github.com "example.com"`) arşiv taraması anlamsız olacağı için atlanır ve bu durum olay olarak kaydedilir.

Örnek:

```bash
./bin/dorkhit search -q 'site:example.com filetype:html' --deep --deep-sources wayback,urlscan --verify
```

---

## Yapılandırma ve API anahtarları

Yapılandırma: `~/.dorkhit/config.toml` (veya `--workspace DIR` / `DORKHIT_HOME`). `dorkhit config show` maskeli hâlini gösterir.

```toml
[general]
engine = "quality"         # quality (varsayilan) | auto | multi | google | duckduckgo | ...
quality_top_n = 4          # quality modunda ilk tierde paralel sorgulanacak motor sayisi
pages = 1
delay = 1.5                # istekler arasi minimum bekleme (saniye)
timeout = 15
workers = 3
proxy = ""                 # "http://..." veya virgulle ayrilmis havuz (round-robin)
deep = false
deep_sources = ["wayback", "commoncrawl", "urlscan"]
deep_limit = 100
verify = false
smart = false
captcha_bridge = false
google_playwright = false
google_headless = true
google_use_cse = true
google_adsbot = false
google_curl_cffi = false
google_tld = "com"
searx_auto_discover = true
searx_max_instances = 8
auto_report = true
engine_cooldown = 180      # engellenen motorun dinlenme suresi (saniye)
deep_cooldown = 300        # hata veren derin kaynagin dinlenme suresi (saniye)
multi_workers = 6          # multi fan-out modunda paralel motor sayisi
multi_engines = ["google", "duckduckgo", "bing", "searx", "brave", "mojeek", "yahoo", "startpage", "ecosia", "yandex", "qwant", "wiby"]

[keys]
google_api_key = ""
google_cx = ""
github_token = ""
shodan_api_key = ""        # Shodan DNS alt alan adi kaynagi (InternetDB anahtarsiz calisir)
virustotal_api_key = ""    # VirusTotal alt alan adi kaynagi
otx_api_key = ""           # AlienVault OTX pasif DNS kaynagi

[searx]
hosts = []                 # kendi SearXNG ornekleriniz oncelikli denenir
```

Ortam değişkenleri (config dosyasını ezer):

| Değişken | Etkisi |
|---|---|
| `DORKHIT_HOME` | Çalışma alanı dizini. |
| `GOOGLE_API_KEY`, `GOOGLE_CX` | Resmî Google CSE API. |
| `GITHUB_TOKEN` / `GH_TOKEN` | GitHub kod araması. |
| `SHODAN_API_KEY` | Shodan DNS alt alan adı kaynağı (`api.shodan.io/dns/domain`) ve ileride ek zenginleştirme (InternetDB anahtarsız çalışır). |
| `VIRUSTOTAL_API_KEY` | VirusTotal alt alan adı kaynağı. |
| `OTX_API_KEY` | AlienVault OTX pasif DNS alt alan adı kaynağı. |
| `DORKHIT_PROXY`, `DORKHIT_ENGINE`, `DORKHIT_DELAY`, `DORKHIT_TIMEOUT` | Hızlı genel ayarlar. |

### Google CSE anahtarı nasıl alınır? (ücretsiz)

1. Google Cloud Console → Custom Search API'yi etkinleştirin → API anahtarı oluşturun.
2. [Programmable Search Engine](https://programmablesearchengine.google.com/) → yeni arama motoru → "Search the entire Web" seçin → **Search engine ID (cx)** alın.
3. `./bin/dorkhit config set keys.google_api_key=...` ve `./bin/dorkhit config set keys.google_cx=...` veya ortam değişkenleri.

### Playwright ile gerçek tarayıcı

```bash
pip install playwright && playwright install chromium
./bin/dorkhit config set general.google_playwright=true
```

Captcha çıkarsa `--captcha-bridge` (veya `general.captcha_bridge=true`) tarayıcıyı açıp Enter beklemenizi sağlar; etkileşimsiz ortamlarda askıda kalmaz.

---

## Raporlama, geçmiş ve canlı pano

Her tarama SQLite'a (`~/.dorkhit/dorkhit.db`) yazılır ve varsayılan olarak şu dosyalar üretilir:

```
~/.dorkhit/reports/scan-3/
├── scan-3-report.html      # kendi kendine yeten, filtreli, karanlik temali rapor
├── scan-3-results.json     # tarama + istatistik + sorgular + olaylar + sonuclar
├── scan-3-results.csv      # URL, baslik, ozet, motor, kaynak, dogrulama...
└── scan-3-summary.md       # ozet + sonuc tablosu + sorgu listesi
```

Ek formatlar: `jsonl`, `txt` (`--formats all`). HTML rapor; arama kutusu, motor/kaynak türü ve doğrulama durumu filtreleri, motor dağılım grafikleri, olay ve sorgu günlükleri içerir.

```bash
./bin/dorkhit scans                            # gecmis taramalar
./bin/dorkhit results last --status live --snippets
./bin/dorkhit results 3 --engine wayback --urls-only
./bin/dorkhit report 3 --formats all -o ./raporlar
./bin/dorkhit web --scan 3 --host 127.0.0.1 --port 8787
```

Web panosu uç noktaları: `/` (HTML), `/api/results`, `/api/stats`.

### Kaldığı yerden devam

`scan` sırasında Ctrl+C ile keserseniz tamamlanmamış sorgular `pending` kalır; tarama `interrupted` olarak işaretlenir. `--resume last` (veya `--resume <ID>`) yalnızca bekleyen sorguları çalıştırır, önceki sonuçları korur ve raporları günceller.

```bash
./bin/dorkhit scan -t example.com --profile bugbounty --deep --workers 4
# ... Ctrl+C ...
./bin/dorkhit scan --resume last --deep --workers 4
```

---

## Mimari

```
dorkhit/
├── cli.py            # argparse komutlari, cikti yonlendirme
├── tui.py            # etkilesimli menu
├── config.py         # config.toml + ortam degiskenleri + yollar
├── query.py          # tokenizer/dogrulama/sablon/kapsam/genisletme/gevsetme/uretici + build_query + operator_variants
├── relevance.py      # site/filetype/anahtar kelime alaka filtresi
├── scanner.py        # paralel yurutme, --deep, --smart, --verify, resume, dislamalar, rapor tetikleme
├── storage.py        # SQLite: scans/queries/results/events
├── report.py         # HTML/JSON/JSONL/CSV/MD/TXT + konsol tablolari
├── enrich.py         # HTTP dogrulama + teknoloji parmak izi + Wayback availability
├── subdomains.py     # pasif kaynaklar, DoH cozumleyici, brute-force, takeover ipuclari
├── recon.py          # alt alan adi + DNS + canli host + teknoloji + Shodan InternetDB
├── web.py            # canli pano (ThreadingHTTPServer)
├── htmlutil.py       # bagimliliksiz toleransli DOM cozucu
├── models.py         # SearchResult, EngineResponse, Dork, QueryItem...
├── utils.py          # URL cozumleme/normalizasyon, proxy havuzu, rate limiter
├── data/
│   └── subdomains.txt # 433 kelimelik alt alan adi brute-force listesi
├── engines/
│   ├── __init__.py   # EngineManager: zincir, multi fan-out, cooldown, deep_search, saglik
│   ├── base.py, http.py
│   ├── google.py, duckduckgo.py, bing.py, searx.py, brave.py, mojeek.py, yahoo.py
│   ├── startpage.py, ecosia.py, yandex.py, qwant.py, wiby.py
│   └── indexes.py    # Wayback, Common Crawl, URLScan, grep.app, GitHub, certspotter, InternetDB
└── dorks/
    ├── builtin.py    # 377 dork, 23 kategori
    ├── catalog.py    # katalog + GHDB + ozel dosyalar
    └── sites.py      # site koleksiyonlari, SiteDorks CSV
```

Ayrıntılı akışlar ve yeni motor ekleme rehberi: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

---

## Testler

```bash
cd /opt/DorkHit
PYTHONPATH=. python3 -m unittest discover -s tests -v
```

122 test; HTML/URL ayrıştırıcıları, 12 motorun tamamının parser'ları (gerçek DDG fixture'ı dâhil), sorgu doğrulama/gevşetme/oluşturucu/varyantlar, alaka filtresi, motor zinciri + cooldown + zehirli sonuç geri çekilmesi + `multi` fan-out birleştirmesi, `quality` puanlama/tier fallback/istatistik kalıcılığı, SQLite tekilleştirme/resume, rapor üretimi (XSS kaçışı dâhil), katalog/GHDB/özel dork dosyaları, pasif alt alan adı kaynakları (subdomain.center, Common Crawl, anahtarlı VT/OTX/Shodan)/DNS kayıt türetme/DoH/brute-force/takeover mantığı, teknoloji parmak izi, çoklu hedef ve CLI komutlarını kapsar. Ağ gerektirmeyen testler saniyeler içinde tamamlanır.

Canlı uç noktalar zamanla değiştiği için entegrasyon doğrulaması için şu komutlar kullanılabilir:

```bash
./bin/dorkhit doctor                 # motor saglik kontrolu
./bin/dorkhit dorks update           # GHDB canli test
./bin/dorkhit recon -d example.com   # certspotter + canli host + InternetDB
./bin/dorkhit search -q 'site:example.com filetype:html' --deep --deep-sources urlscan --verify
```

---

## Etik ve yasal uyarı

DorkHit yalnızca **açık kaynak istihbaratı (OSINT)**, kendi varlıklarınızın güvenlik denetimi ve yetkili sızma testleri için tasarlanmıştır. Arama motorlarının kullanım koşulları scraping'i sınırlayabilir; yoğun istekler IP engeline yol açabilir. `--deep`, captcha köprüsü ve proxy özelliklerini yalnızca yetkili olduğunuz hedeflerde ve yürürlükteki yasalara uygun şekilde kullanın. Erişim kontrolüyle korunan sistemlere izinsiz erişim, veri sızıntısı istismarı veya KVKK/GDPR ihlalleri sorumluluğu kullanıcıya aittir.

DorkHit hiçbir "gizli" veya erişim kontrolüyle korunan veriyi büyüyle getirmez; yaptığı şey, **herkese açık arama motoru sonuçlarını, resmî API'leri, arşivleri ve tarama indekslerini** daha dayanıklı ve birleşik biçimde sorgulamaktır.

---

## Kaynaklar ve teşekkür

Bu araç, aşağıdaki açık kaynak projelerin çalışma mantıkları incelenerek ve avantajları birleştirilerek geliştirildi:

- [opsdisk/pagodo](https://github.com/opsdisk/pagodo) — GHDB kazıma ve gecikmeli dork çalıştırma
- [dwisiswant0/go-dork](https://github.com/dwisiswant0/go-dork) — çoklu motor, boru hattı kullanımı, başlık/proxy
- [mr0erek/Gdorker](https://github.com/mr0erek/Gdorker) — engel merdiveni, DDG `vqd`, Bing RSS, SearXNG, captcha köprüsü, resume, web panosu
- [six2dez/dorks_hunter](https://github.com/six2dez/dorks_hunter) — hedef odaklı kategorik dork setleri
- [Zarcolio/sitedorks](https://github.com/Zarcolio/sitedorks) — site koleksiyonları ve sorgu bölme (indirilen CSV listesi GPL-3.0 lisanslıdır ve yalnızca istek üzerine indirilir)
- [m3n0sd0n4ld/GooFuzz](https://github.com/m3n0sd0n4ld/GooFuzz) — Google CSE API kullanımı
- [IvanGlinkin/Fast-Google-Dorks-Scan](https://github.com/IvanGlinkin/Fast-Google-Dorks-Scan) — hedef bazlı otomatik dork kombinasyonları
- [exploit-db Google Hacking Database](https://www.exploit-db.com/google-hacking-database) — GHDB dork verisi
- [searx.space](https://searx.space/) — SearXNG örnek sağlık verisi

DorkHit kodu MIT lisanslıdır; yukarıdaki projelerin kendi lisansları ve veri kaynaklarının kullanım koşulları geçerlidir.
