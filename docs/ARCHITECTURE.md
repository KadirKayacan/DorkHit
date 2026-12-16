# DorkHit Mimarisi

Bu belge DorkHit'in iç yapısını, bir sorgunun uçtan uca nasıl işlendiğini ve yeni bir motor/kaynak eklemeyi anlatır.

## 1. Genel akış

```
                 ┌──────────────────────────────┐
                 │  CLI / TUI / Web             │
                 │  cli.py / tui.py / web.py    │
                 └──────────────┬───────────────┘
                                │  QueryItem listesi + RunOptions
                                ▼
                 ┌──────────────────────────────┐
                 │  Scanner (scanner.py)        │
                 │  ThreadPoolExecutor          │
                 │  --deep  --smart  --verify   │
                 │  resume / rapor tetikleme    │
                 └───────┬──────────────┬───────┘
                         │              │
             ┌───────────▼────┐   ┌─────▼─────────────────────────┐
             │ EngineManager  │   │ Deep kaynaklar (indexes.py)   │
             │ search_chain() │   │ Wayback / CommonCrawl /       │
             │ cooldown       │   │ URLScan / grep.app / GitHub   │
             │ relevance      │   └─────┬─────────────────────────┘
             └───┬────────┬───┘         │
                 │        │             │
      ┌──────────▼─┐  ┌───▼─────────┐   │
      │ BaseEngine │  │ SearchResult │◄──┘
      │ Google     │  │ (models.py)  │
      │ DuckDuckGo │  └──────┬───────┘
      │ Bing       │         │
      │ SearXNG    │         ▼
      │ Brave ...  │  ┌──────────────────────────────┐
      └────────────┘  │ Storage (storage.py, SQLite) │
                      │ scans/queries/results/events │
                      └──────┬───────────┬───────────┘
                             │           │
                   ┌─────────▼──┐   ┌────▼─────────────┐
                   │ enrich.py  │   │ report.py        │
                   │ --verify   │   │ HTML/JSON/CSV/MD │
                   └────────────┘   └──────────────────┘
```

## 2. Modüller

| Modül | Sorumluluk |
|---|---|
| `cli.py` | `argparse` komut ağacı, bağlam (`Ctx`: cfg + console) oluşturma, çıktı biçimleri (tablo/sessiz/JSON). |
| `tui.py` | Rich tabanlı menü; aynı `Scanner`/`report`/`recon` API'lerini çağırır. |
| `config.py` | Varsayılanlar + `~/.dorkhit/config.toml` + ortam değişkenleri; `Config.get("bolum.anahtar")`. |
| `query.py` | Operatör tokenizer'ı, doğrulama, `extract_query_info`, şablon/scope uygulama, `expand_sites`, `relax_variants`, `generate_dorks`. |
| `relevance.py` | `filter_relevant(results, query)`: site/negatif site/filetype/keyword kısıtlarına göre sonuç süzme. |
| `scanner.py` | Sorgu seti üretme (çoklu hedef, `--exclude-domain`), paralel yürütme, `--smart` gevşetme, `--deep` çağrıları, doğrulama, kesme/resume, rapor tetikleme. |
| `storage.py` | SQLite şeması ve thread-safe CRUD; URL tekilleştirme + `seen_in` birleştirme. |
| `enrich.py` | `verify_url` (HTTP durum/başlık/sunucu/içerik tipi + teknoloji parmak izi), `verify_result_rows`, `wayback_availability`, `resolve_ip`. |
| `subdomains.py` | Pasif alt alan adı kaynakları (certspotter, crt.sh, hackertarget, rapiddns, urlscan, wayback, subdomain.center, Common Crawl) + anahtarlı kaynaklar (VirusTotal, OTX, Shodan DNS) + DNS kayıt türetme + arama hostları; `DohResolver` (Google/Cloudflare), wildcard tespitli brute-force, takeover CNAME parmak izleri. |
| `recon.py` | Alt alan adı + DoH DNS + canlı host + teknoloji + Shodan InternetDB orkestrasyonu; çoklu domain; `--search-subs` ile arama dork'larından host toplama. |
| `web.py` | SQLite'tan her istekte taze rapor üreten `ThreadingHTTPServer`. |
| `htmlutil.py` | Bağımlılıksız DOM çözücü (`Node`, `parse_html`); script/style metnini atar, kapanmamış etiketleri tolere eder. |
| `utils.py` | Yönlendirme çözme (`unwrap_url`), kanonik URL, kök alan adı, proxy havuzu, `RateLimiter`, UA listesi. |
| `models.py` | `SearchResult`, `EngineResponse`, `Dork`, `QueryItem`, `ChainEvent`, `ScanSummary`. |
| `engines/*` | Motor uygulamaları + `EngineManager` + indeks/arşiv kaynakları. |
| `dorks/*` | 377 yerleşik dork, GHDB/özel dosya kataloğu, site koleksiyonları. |

## 3. Sorgu yaşam döngüsü

1. **Üretim**
   - `search`: `-q` veya stdin satırları → `QueryItem(source="manual")`.
   - `scan`: `DorkCatalog.search(profile, category, tags, severity, source, text)` → `scope_query_items(dorks, target)` → `apply_scope` + `template_substitute`. Geçersiz (error seviyeli) sorgular atlanır, tekrarlar birleştirilir.
   - `sitescan`: `get_sites` + `expand_sites(query, sites, batch_size)`.
   - `generate`: `generate_dorks(keywords, filetypes, target)`.
2. **Kayıt**: `Scanner.run` yeni taramada `scans` + `queries` satırlarını oluşturur; resume'da `reset_incomplete` ile `running` sorgular `pending`e çekilir ve yalnızca bekleyenler alınır.
3. **Yürütme** (`_process_query`, worker thread):
   - `manager.search_chain(query, engine, pages, limit, allow_fallback)` çağrılır.
   - Zincirdeki her motor için sayfalar sırayla çağrılır (`engine.search(query, page, limit=10)`).
   - Her yanıt için: engel → `blocked_engines` + cooldown; hata → `errors`; boş → sonraki motor; sonuç → `filter_relevant`; tamamen alakasızsa motor engellenmiş sayılır; kısmen alakasızsa yalnızca ilgili sonuçlar alınır.
   - Sonuçlar `canonicalize_url` anahtarıyla birleştirilir (`merge_from` → `seen_in`).
   - `--smart`: sonuç sayısı `min_results` altındaysa `relax_variants` ile en fazla `max_relaxed` varyant denenir; sonuçlara `relaxed_from`/`variant` yazılır.
   - `--deep`: `deep_domain(query, target)` hedefle uyumlu bir alan adı döndürürse `manager.deep_search(...)` çağrılır. Üçüncü taraf `site:` dork'larında atlanır ve olay yazılır.
4. **Kalıcılaştırma**: her sonuç `store.upsert_result(scan_id, query_id, result)` ile yazılır; yeni sonuçlar akış dosyasına (`--stream-jsonl`) eklenir.
5. **Sorgu kapanışı**: `finish_query(status, engines, result_count, error, elapsed)`. Durum: motor sonuç verdiyse `done`, yalnızca engeller varsa `blocked`, aksi hâlde `done`.
6. **Doğrulama**: `--verify` ise tarama sonunda doğrulanmamış tüm sonuçlar `verify_result_rows` ile paralel ziyaret edilir ve `update_result_verification` ile yazılır.
7. **Rapor**: `build_report_data` istatistikleri hesaplar; `stats_json` güncellenir; `output_dir` veya `reports/scan-N` altına istenen formatlar yazılır.

## 4. Motor sözleşmesi ve yeni motor ekleme

Her motor `BaseEngine` türetir ve tek metodu uygular:

```python
class YeniMotorEngine(BaseEngine):
    name = "yenimotor"
    display_name = "Yeni Motor"

    def search(self, query: str, page: int = 0, limit: int = 10, **kwargs) -> EngineResponse:
        started = time.monotonic()
        try:
            resp = self.http.get("https://ornek.test/search", params={"q": query, "page": page + 1},
                                 min_interval=1.5, rate_key="yenimotor")
        except NetworkError as exc:
            return self.make_response(query, page, error=str(exc), started=started)
        reason = detect_block_reason(resp.text, str(resp.url), resp.status_code)
        if reason:
            return self.make_response(query, page, blocked=True, block_reason=reason, started=started)
        parsed = parse_ornek_html(resp.text)          # [(url, title, snippet)]
        results = [self.make_result(u, t, s, query=query, page=page, metadata={"route": "html"})
                   for u, t, s in parsed[:limit]]
        return self.make_response(query, page, results=results, started=started)
```

Ek adımlar:

1. Ayrıştırıcıyı saf fonksiyon olarak yazın (`parse_xxx_html(text)`) — birim testi kolay olur.
2. `engines/__init__.py` içindeki `ENGINE_CLASSES` sözlüğüne ekleyin; `AUTO_ORDER` ve `ENGINE_ALIASES` tercihlerini güncelleyin.
3. Engellenme tespiti için `engines/http.py::detect_block_reason` anahtar kelimelerini genişletin.
4. `tests/test_parsers.py` ve `tests/fixtures/` altına örnek HTML/JSON ekleyin.

Yeni bir derin kaynak için `engines/indexes.py` içinde `SourceResponse` döndüren bir fonksiyon yazın ve `EngineManager.deep_search` içindeki `wanted` dallarına ekleyin.

## 5. Alaka filtresi ayrıntıları

`filter_relevant` sorgu bilgisini `extract_query_info` ile çıkarır:

- **site**: `host == site` veya `host.endswith("." + site)` (www toleransı); `-site:` eşleşenler elenir.
- **filetype/ext**: URL yolu `.uzanti` ile bitmeli ya da meta `mime`/`file_format` uzantıyı içermeli.
- **anahtar kelimeler**: tırnaklı ifadeler ve düz kelimeler; stopword'ler (`index`, `of`, `the`, `site`, `http`, `com` ...) atılır. Kalan token'lardan en az biri URL+başlık+özet+display_link+mime içinde geçmelidir.

Hiçbir kısıt yoksa tüm sonuçlar korunur. Bu filtre özellikle veri merkezi IP'lerinde sorguyu yok sayan motorlara karşı zincirin doğru motora geçmesini sağlar.

## 6. Veritabanı şeması (özet)

- `scans(id, created_at, updated_at, finished_at, kind, target, profile, status, options_json, stats_json, total_queries, done_queries, result_count)`
- `queries(id, scan_id, idx, query, source, dork_id, title, category, severity, mode, tags_json, status, engines_json, result_count, error, elapsed, started_at, finished_at)`
- `results(id, scan_id, query_id, url, canonical_url, title, snippet, engine, filetype, domain, source_kind, archive_url, status_code, content_type, server, page_title, verified_at, metadata_json, created_at, UNIQUE(scan_id, canonical_url))`
- `events(id, scan_id, query_id, ts, engine, kind, message)`

`Storage` tek bağlantıyı `RLock` ile korur; WAL modu açıktır. `seen_in`, `verification`, `relaxed_from`, `searx_host`, `route` gibi ek bilgiler `metadata_json` içinde tutulur.

## 7. Eşzamanlılık ve hata yönetimi

- Sorgular `ThreadPoolExecutor` ile paralel çalışır (`--workers`). Motor nesneleri paylaşılır; `HttpClient` oturumları `threading.local`'dır, `RateLimiter` anahtar başına kilit kullanır, DDG/SearX durumları kendi kilitleriyle korunur.
- `EngineManager._cooldowns` motor başına engel zamanı tutar; engel türü `captcha`, `rate_limited`, `anomaly_wall`, `challenge`, `forbidden` veya alakasız sonuçsa cooldown uygulanır.
- `KeyboardInterrupt`: `stop_event` set edilir, bekleyen future'lar iptal edilir, çalışanlar tamamlanır, tarama `interrupted` işaretlenir; bekleyen sorgular resume için saklanır.
- Ağ hataları motoru çökertmez; `EngineResponse.error` / `blocked` olarak döner ve olay kaydına yazılır.
- Raporlama hataları tarama sonucunu bozmaz; uyarı basılır.

## 8. Yapılandırma önceliği

1. CLI seçenekleri (`--engine`, `--pages`, `--workers`, `--proxy`, `-H` ...)
2. Ortam değişkenleri (`GOOGLE_API_KEY`, `GOOGLE_CX`, `GITHUB_TOKEN`, `DORKHIT_ENGINE`, `DORKHIT_PROXY`, ...)
3. `config.toml`
4. `DEFAULTS` (`config.py`)

## 9. Çoklu motor (`multi`) akışı

`EngineManager.search_chain(engine="multi")` çağrısı:

1. `resolve_chain("multi")` → `config.general.multi_engines` (boşsa `AUTO_ORDER`, 12 motor).
2. `ThreadPoolExecutor` ile her motor için `_run_engine(name, query, pages, limit, respect_cooldown=True)` paralel çalıştırılır. `_run_engine` saftır: kendi sonuç listesini, olaylarını ve engel/hata durumunu döndürür; paylaşılan `ChainResult`'u değiştirmez.
3. Sonuçlar zincir sırasına göre toplanır: olaylar yayılır, her motorun sonuçları `_merge_into` ile kanonik URL anahtarında birleştirilir (`merge_from` → `seen_in`, daha uzun özet, eksik başlık/arşiv tamamlama). `limit` toplam tekil sonucu sınırlar.
4. Yalnızca yeni tekil sonuç ekleyen motorlar `engines_used` listesine girer; `multi` olayı katkıları raporlar. Engel yiyen motorlar `blocked_engines` + cooldown'a yazılır; diğer motorların sonuçları etkilenmez.

`_run_engine` aynı zamanda tek-motor zincir adımıdır: engel/hata → sonuç yok → sıradaki motor; sonuç → dur. Alaka filtresi her iki modda da motor başına uygulanır.

### 9b. `quality` profili ve motor istatistikleri

- Her `_run_engine` çağrısı sonunda `update_engine_stats(engine, results_count, blocked, error, empty, elapsed)` çağrılır; `EngineManager._stats` sözlüğü `runs/success/empty/blocked/errors/results/total_elapsed/last_blocked/last_success` alanlarını tutar ve `save_stats()` ile `cache/engine_stats.json` dosyasına atomik yazılır (Scanner.run sonu, recon arama kaynağı).
- `quality_scores()` her motor için: `runs == 0` ise prior (Google anahtarı yoksa Google 40, diğerleri `ENGINE_PRIORS`); aksi hâlde
  `score = 100*(0.65*reliability + 0.20*success_rate + 0.15*time_factor) + 0.10*prior`
  burada `success_rate = (success+1)/(runs+2)`, `reliability = (success - 0.85*blocked - 0.70*errors - 0.15*empty)/runs`, `time_factor = max(0, 1 - min(avg_time,20)/25)`. Aktif cooldown'daki motorlardan 40 puan düşülür; sonuç 0..130 aralığına kırpılır.
- `quality_ranking()` puanlara göre sıralar. `search_chain(engine="quality")`, `quality_top_n` (varsayılan 4) büyüklüğünde tier'lar hâlinde `_search_multi` çalıştırır; bir tier sonuç ürettiyse durur, aksi hâlde sonraki tier'a geçer. `allow_fallback=False` ise yalnızca ilk motor denenir.
- `engine_info()` CLI `engines` komutu için puan, sıra, geçmiş, ortalama süre ve cooldown satırlarını üretir; `reset_stats()` geçmişi ve dosyayı siler.

## 10. Recon / alt alan adı akışı

```
run_recon(domain)
  ├─ [--search-subs] _search_subdomains -> site:*.domain multi motor sonuclari -> extra_hosts ("search")
  ├─ enumerate_subdomains(domain, api_keys, extra_hosts)
  │    ├─ pasif kaynaklar (ThreadPool, timeout 12 sn)  -> records[host] = {sources, ips, cnames}
  │    │    keyless: certspotter, crtsh, hackertarget, rapiddns, urlscan, wayback,
  │    │             subdomaincenter, commoncrawl
  │    │    keyed  : virustotal, otx, shodan (anahtar yoksa "skipped")
  │    ├─ extra_hosts -> "search" kaynagi
  │    ├─ DohResolver.records(domain) -> apex A/AAAA/CNAME/MX/NS/TXT
  │    │    └─ _extract_dns_hosts (NS/MX/CNAME/TXT-SPF) -> "dns-records" kaynagi
  │    ├─ [--brute] detect_wildcard -> brute_force_subdomains (DoH, paralel)
  │    └─ DoH resolve_host(host) (ilk max_dns_hosts host) -> guncel IP/CNAME
  ├─ takeover_hint(cnames)                            -> takeover_candidate / service
  ├─ [live] her host icin _probe (https -> http)      -> status/baslik/server/tech
  ├─ [shodan] benzersiz IP'ler icin InternetDB        -> ports/tags/vulns/cpes
  └─ render_recon / JSON
```

`DohResolver` yanıtları `(name, type)` anahtarıyla önbelleğe alır; endpoint sırası Google → Cloudflare'dir. `brute_force_subdomains` wildcard probe'unun IP/CNAME kümeleriyle birebir örtüşen adayları sahte (wildcard) sayıp eler. `enumerate_subdomains` kaynak hatalarını `sources[name] = {count, status, note}` olarak raporlar; hiçbir kaynak hatası tüm recon'u düşürmez.

`run_recon` çıktısındaki `subdomains` listesi (apex hariç) `scan --target-file` tarafından doğrudan okunabilir; `www.` ile başlayan hostlar hedef dosyasından geldiğinde korunur ve `apply_scope` `site:www.example.com` üretir.

## 11. Dork oluşturucu ve sorgu varyantları

- `build_query(...)` parçaları sırayla birleştirir: site → before/after → inurl/intitle/intext → filetype grubu → OR grubu → terimler → tırnaklı ifadeler → dışlamalar → ham ekler. Değerlerde boşluk/`|`/parantez varsa tırnaklanır.
- `operator_variants(query)` tırnak dışındaki bölümlerde `ext:` ↔ `filetype:`, `|` ↔ `OR`, `site:www.` → `site:` dönüşümlerini ve bunların birleşimini üretir; her aday `validate_query` ile denetlenir.
- `apply_exclusions` tüm sorgulara `-site:domain` ekler; `apply_scope` negatif `-site:` ifadesini olumlu kapsam saymaz.

## 12. Çoklu hedef ve dışlamalar

`cli._load_scan_targets` girdileri şu kaynaklardan toplar: çoklu `-t/--target`, `--target-file` (düz metin, JSON dizi, DorkHit recon JSON'u). Satır bazlı/JSON hedeflerinde `www.` korunur; `-t` URL girdilerinde `www.` atılır. Her hedef için `Scanner.scan_target` ayrı bir tarama kaydı oluşturur; çoklu hedefte JSON çıktısı `{"scans": [...]}` biçimindedir, sessiz modda URL'ler tekilleştirilerek yazılır.

## 13. Bilinen sınırlar

- Google'ın JS duvarı ve captcha'sı otomatik olarak yalnızca CSE API veya Playwright (manuel köprüyle) ile aşılabilir; HTTP katmanı çoğu bulut IP'sinde `js_required` döner — bu bir hata değil, zincirin beklenen davranışıdır.
- Halka açık SearXNG örnekleri sık sık anti-bot duvarı arkasındadır; kendi örneğiniz en iyi sonucu verir.
- Wayback Machine ve Common Crawl zaman zaman 5xx döner; DorkHit bunu olay olarak kaydeder ve diğer kaynaklarla devam eder.
- `--deep` büyük profillerde (özellikle `bugbounty`/`full`) yavaştır; `quick` profili veya `--limit-queries` ile başlayın.
- Grep.app/GitHub kod araması token/bot duvarına bağlıdır; başarısızlıklar olay kaydına yazılır.
