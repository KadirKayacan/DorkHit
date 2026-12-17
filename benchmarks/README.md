# DorkHit independent benchmark

This directory contains a standalone runner for DorkHit's offline, deterministic
accuracy and performance benchmark. The benchmark does not use the network, any
API key, or real target data.

## Methodology

- **Matching accuracy** — 28 labelled URL/result cases evaluate the local dork
  expression matcher (site/scoping, ext/filetype, inurl, intitle, intext,
  phrases, OR/parentheses, negation, date filters, excluded sites). Reported:
  accuracy, precision, recall, F1 and failure list.
- **Validation accuracy** — 29 labelled synthetic HTTP responses evaluate the
  content-based exposure classifier (`assess_exposure`): `.env`, Git config,
  SQL dump, private key, phpinfo, directory listing, service-account JSON,
  source map, cloud bucket listing, htpasswd, sensitive config, WordPress
  config, >128 KB body signature, camera, PDF/DOCX/XLSX/JSON/XML content
  analysis, placeholder-only secrets and negative cases (soft-404, block page,
  login, clean page, HTTP errors, request error).
  Reported: exact verdict accuracy, binary positive precision/recall/F1,
  confusion counts and failure list.
- **Performance** — repeated execution of:
  - local query matcher over a deterministic URL corpus (queries/s, ms/query),
  - content validation over the labelled corpus (cases/s),
  - a mocked end-to-end `Scanner` pipeline with SQLite storage (queries/s, results/s).
- **Quality gates** — default thresholds: matching accuracy/F1 ≥ 0.95,
  validation positive F1 ≥ 0.95, validation exact accuracy ≥ 0.90.

## Run

```bash
dorkhit benchmark
dorkhit benchmark --iterations 5 --json
dorkhit benchmark -o benchmark-results.json
python3 benchmarks/run.py --iterations 5 -o benchmark-results.json
```

A second controlled suite runs real HTTP verification and a real `Scanner` +
SQLite + export pipeline against a loopback fixture server:

```bash
dorkhit selftest --strict
python3 benchmarks/controlled_test.py --strict --json
```

CI runs `pytest`, `dorkhit benchmark --strict`, `dorkhit selftest --strict` and
their standalone runners in `.github/workflows/benchmark.yml`, uploading JSON
artifacts per Python version.

Benchmarks are deterministic for a given Python build; performance numbers vary
by CPU and should be compared as trends on the same runner.
