"""Evaluate dork expressions against locally discovered URL inventories.

The matcher implements the operator semantics used by target discovery:
site, -site, ext/filetype, inurl, intitle, intext, inanchor, before/after,
quoted phrases, plain keywords, implicit AND, `|` OR and parentheses.
"""

from __future__ import annotations

import re
from typing import Any, Callable
from urllib.parse import unquote, urlsplit

from .models import SearchResult
from .query import Token, tokenize_query
from .utils import beautiful_host

_DIGITS_RE = re.compile(r"\D+")


def _host_matches(host: str, site: str) -> bool:
    host = (host or "").lower().strip(".")
    site = (site or "").lower().strip()
    if site.startswith("*."):
        site = site[2:]
    site = site.strip(".")
    if not host or not site:
        return False
    return host == site or host.endswith("." + site)


def _value_parts(value: str) -> list[str]:
    return [part.strip() for part in re.split(r"[|,]", str(value or "")) if part.strip()]


def _date_digits(entry: SearchResult) -> str:
    meta = entry.metadata or {}
    for key in ("timestamp", "time", "date"):
        raw = str(meta.get(key) or "")
        digits = _DIGITS_RE.sub("", raw)
        if len(digits) >= 8:
            return digits[:8]
    return ""


def _normalize_date(value: str) -> str:
    digits = _DIGITS_RE.sub("", str(value or ""))
    if not digits:
        return ""
    if len(digits) == 4:
        digits += "0101"
    elif len(digits) == 6:
        digits += "01"
    return digits[:8]


def _ext_matches(entry: SearchResult, values: list[str]) -> bool:
    url_low = unquote(entry.url or "").lower()
    path = urlsplit(entry.url or "").path.lower()
    meta = entry.metadata or {}
    mime = str(
        meta.get("mime") or meta.get("mime_type") or meta.get("mimeType") or entry.content_type or ""
    ).lower()
    for raw in values:
        for ext in _value_parts(raw):
            ext = ext.lstrip(".").lower()
            if not ext:
                continue
            if ext == "~" and (path.endswith("~") or "~" in path.rsplit("/", 1)[-1]):
                return True
            if path.endswith("." + ext):
                return True
            if re.search(rf"\.{re.escape(ext)}(?:$|[?#&/])", url_low):
                return True
            if mime and (mime == ext or re.search(rf"(?:^|[/+.-]){re.escape(ext)}(?:$|[/+.;-])", mime)):
                return True
    return False


def _eval_atom(token: Token, ctx: dict[str, Any], entry: SearchResult) -> bool:
    kind = token.kind
    if kind == "phrase":
        value = (token.value or "").lower().strip()
        return bool(value) and value in ctx["haystack"]
    if kind == "term":
        value = (token.value or "").strip().lower()
        if not value:
            return True
        if value in ("or", "and"):
            return True
        negated = value.startswith("-") and len(value) > 1
        if negated:
            value = value[1:]
        found = value in ctx["haystack"]
        return not found if negated else found
    if kind != "op":
        return True

    name = (token.name or "").lower()
    value = (token.value or "").strip()
    low = value.lower()
    negated = bool(token.negated)

    if name == "site":
        # Positive/negative site constraints are enforced globally before the
        # expression is evaluated, so the atom itself is neutral.
        return True
    if name in ("filetype", "ext"):
        result = _ext_matches(entry, [value])
    elif name in ("inurl", "allinurl"):
        hay = ctx["url_low"] if any(ch in low for ch in ("?", "=", "&")) else ctx["url_no_query"]
        result = bool(low) and low in hay
    elif name in ("intitle", "allintitle"):
        result = bool(low) and low in ctx["title_low"]
    elif name in ("intext", "allintext"):
        result = bool(low) and low in ctx["content_low"]
    elif name in ("inanchor", "allinanchor"):
        result = bool(low) and low in (ctx["title_low"] + " " + ctx["snippet_low"])
    elif name in ("before", "after"):
        bound = _normalize_date(value)
        date = ctx["date"]
        if not bound or not date:
            result = True
        elif name == "before":
            result = date < bound
        else:
            result = date >= bound
    elif name == "daterange":
        result = True
    else:
        # Unknown/deprecated operator: fall back to a full-text check.
        result = bool(low) and low in ctx["haystack"]
    return not result if negated else result


def _compile_expression(tokens: list[Token]) -> Callable[[dict[str, Any], SearchResult], bool]:
    pos = 0
    n = len(tokens)

    def peek() -> Token | None:
        return tokens[pos] if pos < n else None

    def eat() -> Token | None:
        nonlocal pos
        tok = peek()
        if tok is not None:
            pos += 1
        return tok

    def is_or(tok: Token | None) -> bool:
        if tok is None:
            return False
        if tok.kind == "pipe":
            return True
        return tok.kind == "term" and (tok.value or "").strip().lower() == "or"

    def is_and_keyword(tok: Token | None) -> bool:
        return tok is not None and tok.kind == "term" and (tok.value or "").strip().lower() == "and"

    def parse_primary() -> Callable[[dict[str, Any], SearchResult], bool]:
        tok = peek()
        if tok is None:
            return lambda ctx, entry: True
        if tok.kind == "lparen":
            eat()
            node = parse_or()
            if peek() is not None and peek().kind == "rparen":  # type: ignore[union-attr]
                eat()
            return node
        if tok.kind in ("rparen", "pipe"):
            eat()
            return lambda ctx, entry: True
        eat()
        return lambda ctx, entry, t=tok: _eval_atom(t, ctx, entry)

    def parse_and() -> Callable[[dict[str, Any], SearchResult], bool]:
        nodes: list[Callable[[dict[str, Any], SearchResult], bool]] = []
        while True:
            tok = peek()
            if tok is None or tok.kind in ("pipe", "rparen") or is_or(tok):
                break
            if is_and_keyword(tok):
                eat()
                continue
            nodes.append(parse_primary())
        if not nodes:
            return lambda ctx, entry: True
        if len(nodes) == 1:
            return nodes[0]

        def combined(ctx: dict[str, Any], entry: SearchResult) -> bool:
            return all(node(ctx, entry) for node in nodes)
        return combined

    def parse_or() -> Callable[[dict[str, Any], SearchResult], bool]:
        nodes: list[Callable[[dict[str, Any], SearchResult], bool]] = [parse_and()]
        while is_or(peek()):
            eat()
            nodes.append(parse_and())
        if len(nodes) == 1:
            return nodes[0]

        def combined(ctx: dict[str, Any], entry: SearchResult) -> bool:
            return any(node(ctx, entry) for node in nodes)
        return combined

    return parse_or()


class QueryMatcher:
    """Compiled dork expression that can be tested against many entries."""

    def __init__(self, query: str):
        self.query = query or ""
        self.tokens = tokenize_query(self.query)
        self.positive_sites = [
            t.value.strip().lower()
            for t in self.tokens
            if t.kind == "op" and (t.name or "").lower() == "site" and not t.negated and t.value.strip()
        ]
        self.excluded_sites = [
            t.value.strip().lower()
            for t in self.tokens
            if t.kind == "op" and (t.name or "").lower() == "site" and t.negated and t.value.strip()
        ]
        self._expression = _compile_expression(self.tokens)
        self.has_constraints = any(
            t.kind in ("op", "phrase", "term") for t in self.tokens
        )

    def matches(self, entry: SearchResult) -> bool:
        if not self.has_constraints:
            return False
        host = (entry.domain or beautiful_host(entry.url)).lower()
        if self.excluded_sites and any(_host_matches(host, site) for site in self.excluded_sites):
            return False
        if self.positive_sites and not any(_host_matches(host, site) for site in self.positive_sites):
            return False

        meta = entry.metadata or {}
        url_low = unquote(entry.url or "").lower()
        parsed_url = urlsplit(url_low)
        url_no_query = f"{parsed_url.scheme}://{parsed_url.netloc}{parsed_url.path}".lower()
        title_low = (entry.title or "").lower()
        snippet_low = (entry.snippet or "").lower()
        body_low = str(meta.get("body") or meta.get("description") or "").lower()
        content_low = " ".join(part for part in (title_low, snippet_low, body_low) if part)
        haystack = " ".join(part for part in (url_low, title_low, snippet_low, body_low) if part)
        ctx = {
            "url_low": url_low,
            "url_no_query": url_no_query,
            "title_low": title_low,
            "snippet_low": snippet_low,
            "content_low": content_low,
            "haystack": haystack,
            "date": _date_digits(entry),
        }
        try:
            return bool(self._expression(ctx, entry))
        except Exception:
            return False


def matches_query(query: str, entry: SearchResult) -> bool:
    return QueryMatcher(query).matches(entry)


def match_inventory(query: str, entries: list[SearchResult], limit: int = 0) -> list[SearchResult]:
    """Returns copies of inventory entries matching the dork query."""
    matcher = QueryMatcher(query)
    out: list[SearchResult] = []
    for entry in entries:
        if not matcher.matches(entry):
            continue
        clone = SearchResult(
            url=entry.url,
            title=entry.title,
            snippet=entry.snippet,
            engine=entry.engine,
            query=query,
            archive_url=entry.archive_url,
            is_archive=entry.is_archive,
            filetype=entry.filetype,
            domain=entry.domain,
            metadata=dict(entry.metadata or {}),
        )
        clone.metadata.setdefault("query", query)
        out.append(clone)
        if limit and len(out) >= limit:
            break
    return out


__all__ = ["QueryMatcher", "matches_query", "match_inventory"]
