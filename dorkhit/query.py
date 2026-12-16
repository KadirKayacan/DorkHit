"""Dork query language: parsing, validation, target scoping, expansion, relaxation."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import quote_plus

from .models import QueryItem
from .utils import dedupe_preserve, normalize_domain, root_domain

# Operators supported by Google (or historically known).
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
    name: str = ""     # operator name (lowercase)
    value: str = ""    # operator operand or unquoted phrase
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
        # Plain word / operator; supports embedded quoted phrases: intitle:"index of"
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
            # Is this a real URL scheme? (e.g. http://...)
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
        return [QueryIssue("error", "Query cannot be empty.")]

    # Tirnak dengesi (kacis karakterlerini atlayarak)
    unescaped = re.sub(r"\\.", "", q)
    if unescaped.count('"') % 2 == 1:
        issues.append(QueryIssue("error", "Unbalanced double quotes; close all phrases."))

    # Parentheses inside quoted phrases are not operators.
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
        issues.append(QueryIssue("error", "Unbalanced parentheses."))

    tokens = _tokenize(q)
    prev_kind = None
    for idx, tok in enumerate(tokens):
        next_kind = tokens[idx + 1].kind if idx + 1 < len(tokens) else None
        if tok.kind == "pipe" and (prev_kind in (None, "pipe", "lparen") or next_kind in (None, "pipe", "rparen")):
            issues.append(QueryIssue("error", "The '|' (OR) operator needs an expression on both sides."))
        if tok.kind == "op":
            if not tok.value.strip():
                issues.append(QueryIssue("error", f"Operator '{tok.name}:' requires a value."))
            if tok.name in DEPRECATED_OPERATORS:
                issues.append(QueryIssue("warning", f"'{tok.name}:' is no longer supported by Google; try archive sources (--deep)."))
            if tok.name in ("filetype", "ext") and tok.value.startswith("."):
                issues.append(QueryIssue("warning", f"'{tok.name}:{tok.value}' contains a dot; write it without the dot, e.g. filetype:pdf."))
            if tok.name == "site" and ("/" in tok.value or tok.value.startswith("http")):
                issues.append(QueryIssue("warning", "site: value should be a domain or *.domain, not a URL/path."))
        elif tok.kind == "term":
            m = re.match(r"^-?([A-Za-z_][A-Za-z0-9_]*):(.*)$", tok.raw)
            if m and m.group(1).lower() not in OPERATORS and m.group(1).lower() not in URL_SCHEMES:
                issues.append(QueryIssue("warning", f"Possible unknown operator: '{m.group(1)}:'"))
            if tok.raw in ("or", "Or", "oR"):
                issues.append(QueryIssue("warning", "'OR' must be uppercase (otherwise it is treated as a word)."))
        prev_kind = tok.kind

    if len(q) > 400:
        issues.append(QueryIssue("warning", "Query is longer than 400 characters; some engines may truncate it."))
    if tokens and all(t.kind == "term" and t.raw.startswith("-") for t in tokens):
        issues.append(QueryIssue("warning", "A query with only negative terms may return no results."))

    if "filetype:" in q.lower() and re.search(r"\bext:", q, re.I):
        issues.append(QueryIssue("info", "Both filetype: and ext: are used; they serve the same purpose."))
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
            # before/after/define etc. are not counted as keywords
    info.sites = dedupe_preserve([s for s in info.sites if s])
    info.filetypes = dedupe_preserve(info.filetypes)
    info.keywords = dedupe_preserve([k for k in info.keywords if k])
    return info


def _target_domain(target: str) -> str:
    """Normalizes a target for scoping.

    For URL inputs containing a scheme/path, 'www.' is stripped; a bare
    'www.example.com' target (e.g. a subdomain from recon) is preserved.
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
    """Scopes a catalog dork to a target: site:domain / inurl:domain / global."""
    q = template_substitute(query, target).strip()
    if not target:
        return _WS_RE.sub(" ", q).strip()
    domain = _target_domain(target)
    if mode == "site":
        # A negative -site: is not a positive scope; only add site: if none is present.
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


def _join_tokens(tokens: list[Token]) -> str:
    return _render(tokens)


def relax_variants(query: str, max_variants: int = 3) -> list[str]:
    """Generates progressively relaxed alternatives when results are scarce."""
    original = _WS_RE.sub(" ", (query or "").strip())
    if not original or max_variants <= 0:
        return []
    tokens = _tokenize(original)
    candidates: list[str] = []

    # 1) Drop date filters and turn soft operators into plain words.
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

    # 2) Drop content restrictions (filetype/ext); keep site + keywords.
    step2: list[Token] = []
    for tok in step1:
        if tok.kind == "op" and tok.name in ("filetype", "ext") and not tok.negated:
            continue
        step2.append(tok)
    candidates.append(_join_tokens(step2))

    # 3) Remove the site: restriction to search the same pattern globally.
    step3: list[Token] = []
    for tok in step2:
        if tok.kind == "op" and tok.name == "site" and not tok.negated:
            continue
        step3.append(tok)
    candidates.append(_join_tokens(step3))

    # 4) Remove quotes from phrases (individual words match more broadly).
    step4: list[Token] = []
    for tok in step3:
        if tok.kind == "phrase":
            for word in tok.value.split():
                step4.append(Token("term", word, value=word))
            continue
        step4.append(tok)
    candidates.append(_join_tokens(step4))

    # 5) Last resort: keywords only.
    info = extract_query_info(original)
    if info.keywords:
        candidates.append(" ".join(f'"{k}"' if " " in k else k for k in info.keywords[:4]))

    seen = {original}
    out: list[str] = []
    for cand in candidates:
        cand = _WS_RE.sub(" ", (cand or "").strip())
        if not cand or cand in seen:
            continue
        # Skip meaningless shortcuts (e.g. a bare "site:x").
        if re.fullmatch(r"(-?\w+:\S+\s*)+", cand) and not extract_query_info(cand).keywords:
            continue
        seen.add(cand)
        out.append(cand)
        if len(out) >= max_variants:
            break
    return out


def apply_exclusions(query: str, excludes: list[str] | None) -> str:
    """Appends `-site:domain` exclusions to a query (skips duplicates)."""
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


def search_url(query: str, engine: str = "google") -> str:
    """Builds a clickable search URL for reports."""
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
