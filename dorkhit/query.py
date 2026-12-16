"""Dork sorgu dili: ayristirma, dogrulama, hedefe uyarlama, genisletme, gevsetme."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import quote_plus

from .models import QueryItem
from .utils import dedupe_preserve, normalize_domain, root_domain

# Google destekli (veya tarihsel olarak bilinen) operatorler.
OPERATORS = {
    "site", "inurl", "allinurl", "intitle", "allintitle", "intext", "allintext",
    "filetype", "ext", "before", "after", "inanchor", "allinanchor", "cache",
    "related", "link", "info", "define", "source", "stocks", "location",
    "daterange", "filenames", "author", "app", "AROUND",
}
DEPRECATED_OPERATORS = {"cache", "link", "info", "related", "stocks", "location"}
CORE_RESTRICTIVE_OPS = {"site", "filetype", "ext"}
SOFT_OPS = {"inurl", "allinurl", "intitle", "allintitle", "intext", "allintext", "inanchor", "allinanchor"}
DATE_OPS = {"before", "after", "daterange"}
URL_SCHEMES = {"http", "https", "ftp", "mailto", "file", "data", "javascript", "chrome", "about", "view-source"}

_WS_RE = re.compile(r"\s+")
_OP_WORD_RE = re.compile(r"^(-?)([A-Za-z_][A-Za-z0-9_]*):(.*)$", re.S)


@dataclass
class Token:
    kind: str          # op | phrase | term | lparen | rparen | pipe
    raw: str
    name: str = ""     # operator adi (kucuk harf)
    value: str = ""    # operator degiskeni veya tirnaksiz ifade
    negated: bool = False


@dataclass
class QueryIssue:
    level: str         # error | warning | info
    message: str


@dataclass
class QueryInfo:
    raw: str = ""
    sites: list[str] = field(default_factory=list)
    excluded_sites: list[str] = field(default_factory=list)
    filetypes: list[str] = field(default_factory=list)
    inurl_terms: list[str] = field(default_factory=list)
    intitle_terms: list[str] = field(default_factory=list)
    intext_terms: list[str] = field(default_factory=list)
    phrases: list[str] = field(default_factory=list)
    keywords: list[str] = field(default_factory=list)
    operators: list[str] = field(default_factory=list)
    negated_terms: list[str] = field(default_factory=list)


def _tokenize(query: str) -> list[Token]:
    tokens: list[Token] = []
    i = 0
    n = len(query)
    while i < n:
        ch = query[i]
        if ch.isspace():
            i += 1
            continue
        if ch == "(":
            tokens.append(Token("lparen", "("))
            i += 1
            continue
        if ch == ")":
            tokens.append(Token("rparen", ")"))
            i += 1
            continue
        if ch == "|":
            tokens.append(Token("pipe", "|"))
            i += 1
            continue
        if ch == '"':
            j = i + 1
            buf: list[str] = []
            while j < n:
                if query[j] == "\\" and j + 1 < n:
                    buf.append(query[j + 1])
                    j += 2
                    continue
                if query[j] == '"':
                    break
                buf.append(query[j])
                j += 1
            raw = query[i:j + 1]
            tokens.append(Token("phrase", raw, value="".join(buf)))
            i = j + 1
            continue
        # Normal kelime / operator; gomulu tirnak ifadeleri destekler: intitle:"index of"
        j = i
        buf = []
        while j < n and not query[j].isspace() and query[j] not in "()|":
            if query[j] == '"':
                k = j + 1
                inner: list[str] = []
                while k < n:
                    if query[k] == "\\" and k + 1 < n:
                        inner.append(query[k + 1])
                        k += 2
                        continue
                    if query[k] == '"':
                        break
                    inner.append(query[k])
                    k += 1
                buf.append('"' + "".join(inner) + '"')
                j = k + 1
                continue
            buf.append(query[j])
            j += 1
        raw = query[i:j]
        i = j
        if not raw:
            i += 1
            continue
        m = _OP_WORD_RE.match(raw)
        if m and m.group(2).lower() in OPERATORS and m.group(2).lower() != "around":
            neg, name, remainder = m.group(1), m.group(2).lower(), m.group(3)
            # Gercek URL semasi mi? (ornek: http://...)
            if name in URL_SCHEMES and remainder.startswith("//"):
                tokens.append(Token("term", raw))
                continue
            value = remainder
            if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
                value = value[1:-1]
            tokens.append(Token("op", raw, name=name, value=value, negated=bool(neg)))
        else:
            tokens.append(Token("term", raw, value=raw))
    return tokens


def parse_tokens(query: str) -> list[Token]:
    return _tokenize(query or "")


def _render(tokens: list[Token]) -> str:
    parts: list[str] = []
    for tok in tokens:
        text = tok.raw
        if tok.kind == "lparen":
            text = "(" + text
        if tok.kind == "rparen":
            text = text + ")"
        parts.append(text)
    # Parantezleri kelimelere yapistirmadan duzgun boslukla birlestir.
    out = ""
    for part in parts:
        if not out:
            out = part
        elif part in (")",) or out.endswith("("):
            out += part
        else:
            out += " " + part
    return _WS_RE.sub(" ", out).strip()


def validate_query(query: str) -> list[QueryIssue]:
    issues: list[QueryIssue] = []
    q = (query or "").strip()
    if not q:
        return [QueryIssue("error", "Sorgu bos olamaz.")]

    # Tirnak dengesi (kacis karakterlerini atlayarak)
    unescaped = re.sub(r"\\.", "", q)
    if unescaped.count('"') % 2 == 1:
        issues.append(QueryIssue("error", "Cift tirnaklar dengesiz; ifadeleri kapatin."))

    # Tirnakli ifadelerin icindeki parantezler operator sayilmaz.
    no_quotes = re.sub(r'"(?:\\.|[^"\\])*"', '""', q)
    depth = 0
    min_depth = 0
    for ch in no_quotes:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            min_depth = min(min_depth, depth)
    if depth != 0 or min_depth < 0:
        issues.append(QueryIssue("error", "Parantezler dengesiz."))

    tokens = _tokenize(q)
    prev_kind = None
    for idx, tok in enumerate(tokens):
        next_kind = tokens[idx + 1].kind if idx + 1 < len(tokens) else None
        if tok.kind == "pipe" and (prev_kind in (None, "pipe", "lparen") or next_kind in (None, "pipe", "rparen")):
            issues.append(QueryIssue("error", "'|' (OR) operatorunun her iki yaninda da ifade olmali."))
        if tok.kind == "op":
            if not tok.value.strip():
                issues.append(QueryIssue("error", f"'{tok.name}:' operatoru deger bekliyor."))
            if tok.name in DEPRECATED_OPERATORS:
                issues.append(QueryIssue("warning", f"'{tok.name}:' Google tarafindan kaldirildi; arsiv kaynaklari (deep) deneyin."))
            if tok.name in ("filetype", "ext") and tok.value.startswith("."):
                issues.append(QueryIssue("warning", f"'{tok.name}:{tok.value}' nokta iceriyor; 'filetype:pdf' gibi noktasiz yazin."))
            if tok.name == "site" and ("/" in tok.value or tok.value.startswith("http")):
                issues.append(QueryIssue("warning", "site: degeri yol/sema icermemeli; yalnizca alan adi veya *.alanadi yazin."))
        elif tok.kind == "term":
            m = re.match(r"^-?([A-Za-z_][A-Za-z0-9_]*):(.*)$", tok.raw)
            if m and m.group(1).lower() not in OPERATORS and m.group(1).lower() not in URL_SCHEMES:
                issues.append(QueryIssue("warning", f"Bilinmeyen operator olabilir: '{m.group(1)}:'"))
            if tok.raw in ("or", "Or", "oR"):
                issues.append(QueryIssue("warning", "'OR' buyuk harfle yazilmali (aksi halde kelime sayilir)."))
        prev_kind = tok.kind

    if len(q) > 400:
        issues.append(QueryIssue("warning", "Sorgu 400 karakterden uzun; bazi motorlar kisaltabilir."))
    if tokens and all(t.kind == "term" and t.raw.startswith("-") for t in tokens):
        issues.append(QueryIssue("warning", "Yalnizca negatif terimlerden olusan sorgu sonuc dondurmeyebilir."))

    if "filetype:" in q.lower() and re.search(r"\bext:", q, re.I):
        issues.append(QueryIssue("info", "filetype: ve ext: birlikte kullanilmis; ikisi de ayni amaca hizmet eder."))
    return issues


def extract_query_info(query: str) -> QueryInfo:
    info = QueryInfo(raw=query or "")
    tokens = _tokenize(query or "")
    plain_terms: list[str] = []
    for tok in tokens:
        if tok.kind == "phrase":
            if tok.value.strip():
                info.phrases.append(tok.value.strip())
                info.keywords.append(tok.value.strip())
            continue
        if tok.kind in ("lparen", "rparen", "pipe"):
            continue
        if tok.kind == "term":
            value = tok.value.strip()
            if not value or value.upper() in ("OR", "AND"):
                continue
            if tok.raw.startswith("-") and len(value) > 1:
                info.negated_terms.append(value[1:])
                continue
            plain_terms.append(value)
            info.keywords.append(value)
            continue
        if tok.kind == "op":
            if tok.name not in info.operators:
                info.operators.append(tok.name)
            value = tok.value.strip()
            if tok.negated:
                if tok.name == "site":
                    info.excluded_sites.append(normalize_domain(value))
                    info.negated_terms.append(value)
                continue
            if tok.name == "site":
                normalized = normalize_domain(value)
                if normalized:
                    info.sites.append(normalized)
            elif tok.name in ("filetype", "ext"):
                for part in re.split(r"[|,]", value):
                    cleaned = part.strip().lstrip(".").lower()
                    if cleaned:
                        info.filetypes.append(cleaned)
            elif tok.name in ("inurl", "allinurl"):
                info.inurl_terms.append(value)
                info.keywords.append(value)
            elif tok.name in ("intitle", "allintitle"):
                info.intitle_terms.append(value)
                info.keywords.append(value)
            elif tok.name in ("intext", "allintext"):
                info.intext_terms.append(value)
                info.keywords.append(value)
            elif tok.name in ("inanchor", "allinanchor"):
                info.keywords.append(value)
            # before/after/define vb. anahtar kelime sayilmaz
    info.sites = dedupe_preserve([s for s in info.sites if s])
    info.filetypes = dedupe_preserve(info.filetypes)
    info.keywords = dedupe_preserve([k for k in info.keywords if k])
    return info


def _target_domain(target: str) -> str:
    """Hedefi kapsam icin normalize eder.

    Sema/yol iceren URL girdilerinde 'www.' atilir; ancak ciplak 'www.example.com'
    hedefi (ornek: recon'dan gelen alt alan adi) korunur.
    """
    raw = str(target or "").strip()
    if raw and "://" not in raw and "/" not in raw and raw.lower().startswith("www."):
        return raw.lower().strip(".")
    return normalize_domain(raw) or raw.lower().strip(".")


def target_placeholders(target: str) -> dict[str, str]:
    domain = _target_domain(target)
    root = root_domain(domain) or domain
    name = root.split(".")[0] if root else ""
    org = name
    return {
        "domain": domain,
        "target": domain,
        "host": domain,
        "root": root,
        "name": name,
        "org": org,
        "url": f"https://{domain}" if domain else "",
    }


def template_substitute(query: str, target: str | None) -> str:
    q = query or ""
    if not target:
        return q
    for key, value in target_placeholders(target).items():
        q = q.replace("{" + key + "}", value)
    return q


def apply_scope(query: str, target: str | None, mode: str = "site") -> str:
    """Katalog dork'unu hedefe uyarlar: site:domain / inurl:domain / global."""
    q = template_substitute(query, target).strip()
    if not target:
        return _WS_RE.sub(" ", q).strip()
    domain = _target_domain(target)
    if mode == "site":
        # Negatif -site: ifadesi olumlu kapsam sayilmaz; yalnizca pozitif site: varsa ekleme.
        if not re.search(r"(?:^|\s)site:", q, re.I):
            q = f"site:{domain} {q}".strip()
    elif mode == "inurl":
        low = q.lower()
        if f"inurl:{domain}".lower() not in low and not re.search(r"(?:^|\s)site:", q, re.I):
            q = f"inurl:{domain} {q}".strip()
    return _WS_RE.sub(" ", q).strip()


def scope_query_items(dorks, target: str | None) -> list[QueryItem]:
    items: list[QueryItem] = []
    for dork in dorks:
        query = apply_scope(dork.query, target, dork.mode)
        items.append(QueryItem(
            query=query,
            source=dork.source,
            dork_id=dork.id,
            title=dork.title,
            category=dork.category,
            severity=dork.severity,
            mode=dork.mode,
            tags=list(dork.tags),
        ))
    return items


def expand_sites(query: str, sites: list[str], batch_size: int = 8, operator: str = "site") -> list[str]:
    """Bir sorguyu site listesiyle (site:a OR site:b ...) seklinde parcalara boler."""
    cleaned = dedupe_preserve([normalize_domain(s) for s in sites if normalize_domain(s)])
    if not cleaned:
        return [query]
    batch_size = max(1, int(batch_size))
    out: list[str] = []
    for i in range(0, len(cleaned), batch_size):
        batch = cleaned[i:i + batch_size]
        clause = " OR ".join(f"{operator}:{s}" for s in batch)
        out.append(f"{clause} {query}".strip() if query.strip() else clause)
    return [ _WS_RE.sub(" ", q).strip() for q in out]


def _join_tokens(tokens: list[Token]) -> str:
    return _render(tokens)


def relax_variants(query: str, max_variants: int = 3) -> list[str]:
    """Sonuc gelmezse sorguyu kademeli olarak gevseten alternatifler uretir."""
    original = _WS_RE.sub(" ", (query or "").strip())
    if not original or max_variants <= 0:
        return []
    tokens = _tokenize(original)
    candidates: list[str] = []

    # 1) Tarih filtrelerini at, yumusak operatorleri duz kelimeye cevir.
    step1: list[Token] = []
    for tok in tokens:
        if tok.kind == "op" and tok.name in DATE_OPS and not tok.negated:
            continue
        if tok.kind == "op" and tok.name in SOFT_OPS and not tok.negated:
            words = tok.value.strip().strip('"')
            for word in words.split():
                step1.append(Token("term", word, value=word))
            continue
        step1.append(tok)
    candidates.append(_join_tokens(step1))

    # 2) Icerik kisitlarini (filetype/ext) at, site + anahtar kelimeler kalsin.
    step2: list[Token] = []
    for tok in step1:
        if tok.kind == "op" and tok.name in ("filetype", "ext") and not tok.negated:
            continue
        step2.append(tok)
    candidates.append(_join_tokens(step2))

    # 3) site: kisitini kaldir, ayni dokuyu evrensel ara.
    step3: list[Token] = []
    for tok in step2:
        if tok.kind == "op" and tok.name == "site" and not tok.negated:
            continue
        step3.append(tok)
    candidates.append(_join_tokens(step3))

    # 4) Ifadelerdeki tirnaklari kaldir (es anlamli kelimeler daha genis eslesir).
    step4: list[Token] = []
    for tok in step3:
        if tok.kind == "phrase":
            for word in tok.value.split():
                step4.append(Token("term", word, value=word))
            continue
        step4.append(tok)
    candidates.append(_join_tokens(step4))

    # 5) Son care: yalnizca anahtar kelimeler (VE/OR baglaclarini koru).
    info = extract_query_info(original)
    if info.keywords:
        candidates.append(" ".join(f'"{k}"' if " " in k else k for k in info.keywords[:4]))

    seen = {original}
    out: list[str] = []
    for cand in candidates:
        cand = _WS_RE.sub(" ", (cand or "").strip())
        if not cand or cand in seen:
            continue
        # Sadece anlamsiz kisaltmalari (ornek: tek basina "site:x") atla.
        if re.fullmatch(r"(-?\w+:\S+\s*)+", cand) and not extract_query_info(cand).keywords:
            continue
        seen.add(cand)
        out.append(cand)
        if len(out) >= max_variants:
            break
    return out


def apply_exclusions(query: str, excludes: list[str] | None) -> str:
    """Sorguya `-site:domain` dislamalarini ekler (zaten varsa tekrar eklemez)."""
    q = normalize_query_text(query)
    if not excludes:
        return q
    low = q.lower()
    for raw in excludes:
        if not raw or not str(raw).strip():
            continue
        value = str(raw).strip()
        if value.lower().startswith("-site:"):
            domain = normalize_domain(value[6:]) or value[6:].strip().lower()
        else:
            domain = normalize_domain(value) or value.lower().strip(".")
        if not domain:
            continue
        clause = f"-site:{domain}"
        if clause in low:
            continue
        q = f"{q} {clause}".strip()
        low = q.lower()
    return normalize_query_text(q)


def _quote_value(value: str) -> str:
    """Operator degeri bosluk veya ozel karakter iceriyorsa tirnaklar."""
    value = str(value).strip()
    if not value:
        return ""
    if value.startswith('"') and value.endswith('"') and len(value) >= 2:
        return value
    if re.search(r"[\s|()]", value):
        return '"' + value.replace('"', "") + '"'
    return value


def _is_operator_value(value: str) -> bool:
    return bool(re.match(r"^[\w.*/:@-]+$", value))


def build_query(
    *,
    site: str | list[str] | None = None,
    inurl: list[str] | None = None,
    intitle: list[str] | None = None,
    intext: list[str] | None = None,
    filetype: list[str] | None = None,
    terms: list[str] | None = None,
    phrases: list[str] | None = None,
    or_terms: list[str] | None = None,
    exclude: list[str] | None = None,
    before: str | None = None,
    after: str | None = None,
    extra: list[str] | None = None,
) -> str:
    """Operatörlerden gecerli bir Google dork sorgusu kurar (dork olusturucu)."""
    parts: list[str] = []

    sites = [site] if isinstance(site, str) else list(site or [])
    for raw in sites:
        raw = str(raw).strip()
        if not raw:
            continue
        if raw.lower().startswith("site:"):
            parts.append(raw)
        else:
            domain = normalize_domain(raw) or raw.lower().strip(".")
            if domain:
                parts.append(f"site:{domain}")

    for label, value in (("before", before), ("after", after)):
        if value and str(value).strip():
            parts.append(f"{label}:{str(value).strip()}")

    for op_name, values in (("inurl", inurl), ("intitle", intitle), ("intext", intext)):
        for value in values or []:
            text = _quote_value(str(value))
            if text:
                parts.append(f"{op_name}:{text}")

    exts: list[str] = []
    for raw in filetype or []:
        for part in re.split(r"[,\s]+", str(raw)):
            cleaned = part.strip().lstrip(".").lower()
            if cleaned and cleaned not in exts:
                exts.append(cleaned)
    if exts:
        if len(exts) == 1:
            parts.append(f"filetype:{exts[0]}")
        else:
            parts.append("(" + " | ".join(f"filetype:{e}" for e in exts) + ")")

    if or_terms:
        alternatives: list[str] = []
        for value in or_terms:
            text = _quote_value(str(value))
            if text:
                alternatives.append(text)
        if len(alternatives) == 1:
            parts.append(alternatives[0])
        elif len(alternatives) > 1:
            parts.append("(" + " | ".join(alternatives) + ")")

    for value in terms or []:
        text = str(value).strip()
        if not text:
            continue
        parts.append(f'"{text}"' if " " in text else text)

    for value in phrases or []:
        text = str(value).strip().strip('"')
        if text:
            parts.append(f'"{text}"')

    for raw in exclude or []:
        value = str(raw).strip()
        if not value:
            continue
        if value.lower().startswith("-site:"):
            parts.append(value)
        elif value.startswith("-"):
            parts.append(value)
        elif "." in value and " " not in value:
            domain = normalize_domain(value) or value.lower()
            if domain:
                parts.append(f"-site:{domain}")
        else:
            parts.append(f'-"{value}"' if " " in value else f"-{value}")

    for raw in extra or []:
        value = str(raw).strip()
        if value:
            parts.append(value)

    return normalize_query_text(" ".join(p for p in parts if p))


def _transform_unquoted(text: str, fn) -> str:
    """Cift tirnakli ifadelerin disindaki bolumlere fn uygular."""
    out: list[str] = []
    i = 0
    n = len(text)
    buf: list[str] = []

    def flush() -> None:
        if buf:
            out.append(fn("".join(buf)))
            buf.clear()

    while i < n:
        ch = text[i]
        if ch == '"':
            flush()
            j = i + 1
            while j < n:
                if text[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if text[j] == '"':
                    break
                j += 1
            out.append(text[i:j + 1])
            i = j + 1
            continue
        buf.append(ch)
        i += 1
    flush()
    return "".join(out)


def operator_variants(query: str, max_variants: int = 5) -> list[str]:
    """Ayni anlama gelen farkli Google yazim varyantlari uretir (ext/filetype, OR/| ...)."""
    original = normalize_query_text(query)
    if not original or max_variants <= 0:
        return []

    variants: list[str] = []
    seen = {original}

    def add(candidate: str) -> None:
        candidate = normalize_query_text(candidate)
        if not candidate or candidate in seen:
            return
        if any(i.level == "error" for i in validate_query(candidate)):
            return
        seen.add(candidate)
        variants.append(candidate)

    has_ext = bool(re.search(r"\bext:", original, re.I))
    has_ft = bool(re.search(r"\bfiletype:", original, re.I))

    def to_filetype(text: str) -> str:
        return _transform_unquoted(text, lambda s: re.sub(r"\bext:", "filetype:", s, flags=re.I))

    def to_ext(text: str) -> str:
        return _transform_unquoted(text, lambda s: re.sub(r"\bfiletype:", "ext:", s, flags=re.I))

    def pipe_to_or(text: str) -> str:
        return _transform_unquoted(text, lambda s: re.sub(r"\s*\|\s*", " OR ", s))

    def or_to_pipe(text: str) -> str:
        return _transform_unquoted(text, lambda s: re.sub(r"\s+OR\s+", " | ", s))

    def strip_www(text: str) -> str:
        return _transform_unquoted(text, lambda s: re.sub(r"\bsite:www\.", "site:", s, flags=re.I))

    if has_ext:
        add(to_filetype(original))
    if has_ft:
        add(to_ext(original))
    if re.search(r"\|", original):
        add(pipe_to_or(original))
    if re.search(r"\sOR\s", original):
        add(or_to_pipe(original))
    if re.search(r"\bsite:www\.", original, re.I):
        add(strip_www(original))

    # Birlestirilmis varyant (ext/filetype + OR/pipe)
    combo = original
    if has_ext:
        combo = to_filetype(combo)
    elif has_ft:
        combo = to_ext(combo)
    if re.search(r"\|", combo):
        combo = pipe_to_or(combo)
    elif re.search(r"\sOR\s", combo):
        combo = or_to_pipe(combo)
    add(combo)

    return variants[:max_variants]


def generate_dorks(
    keywords: list[str],
    filetypes: list[str] | None = None,
    target: str | None = None,
    limit: int = 100,
    include_operators: bool = True,
) -> list[QueryItem]:
    """Anahtar kelime/uzanti/hedeften otomatik dork seti uretir."""
    kws = dedupe_preserve([k.strip() for k in (keywords or []) if k and k.strip()])
    exts = dedupe_preserve([e.strip().lstrip(".").lower() for e in (filetypes or []) if e and e.strip()])
    domain = normalize_domain(target) if target else ""
    prefix = f"site:{domain} " if domain else ""

    items: list[QueryItem] = []

    def add(title: str, query: str, category: str = "Uretilmis", severity: str = "medium") -> None:
        if len(items) >= limit:
            return
        query = _WS_RE.sub(" ", query).strip()
        if query and all(it.query != query for it in items):
            items.append(QueryItem(query=query, source="generated", title=title, category=category, severity=severity))

    for kw in kws:
        quoted = f'"{kw}"' if " " in kw else kw
        if include_operators:
            add(f"{kw} - baslikta", f'{prefix}intitle:{quoted}', "Uretilmis / Baslik")
            add(f"{kw} - URL'de", f'{prefix}inurl:{quoted}', "Uretilmis / URL")
            add(f"{kw} - metinde", f'{prefix}intext:{quoted}', "Uretilmis / Metin")
            add(f"{kw} - tam ifade", f"{prefix}{quoted}".strip(), "Uretilmis / Genel")
            add(f"{kw} - dizin listeleme", f'{prefix}intitle:"index of" {quoted}', "Uretilmis / Dizin")
            add(f"{kw} - yapilandirma/anahtar", f'{prefix}{quoted} (ext:env OR ext:ini OR ext:conf OR ext:cfg OR ext:yml OR ext:yaml)', "Uretilmis / Yapilandirma", "high")
        for ext in exts:
            add(f"{kw} - {ext} dosyalari", f"{prefix}{quoted} filetype:{ext}", "Uretilmis / Dosya")
    # Dosya uzantilari tek basina da anlamli
    if exts and include_operators:
        doc_kws = " OR ".join(quoted_or_word(k) for k in (kws[:3] or ["gizli", "confidential", "internal"]))
        add("Dosya uzantisi taramasi", f"{prefix}({doc_kws}) ({' OR '.join(f'filetype:{e}' for e in exts[:8])})", "Uretilmis / Dosya")
    if not items and domain:
        add("Hedef genel", f"site:{domain}", "Uretilmis / Genel")
    return items


def quoted_or_word(text: str) -> str:
    return f'"{text}"' if " " in text else text


def search_url(query: str, engine: str = "google") -> str:
    """Raporlarda tiklanabilir arama baglantisi uretir."""
    q = quote_plus(query)
    engine = (engine or "google").lower()
    templates = {
        "google": "https://www.google.com/search?q={q}",
        "duckduckgo": "https://duckduckgo.com/?q={q}",
        "bing": "https://www.bing.com/search?q={q}",
        "brave": "https://search.brave.com/search?q={q}",
        "mojeek": "https://www.mojeek.com/search?q={q}",
        "yahoo": "https://search.yahoo.com/search?p={q}",
    }
    return templates.get(engine, templates["google"]).format(q=q)


def normalize_query_text(query: str) -> str:
    return _WS_RE.sub(" ", (query or "").strip())
