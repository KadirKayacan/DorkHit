"""Motor sonuclari icin alaka/zehir kontrolu.

Bazi motorlar (ozellikle veri merkezi IP'lerinde Bing) sorguyu umursamadan
alakasiz sonuc dondurebilir. Bu modul sorgunun site/filetype/anahtar kelime
kisitlarina uymayan sonuclari eler; motor tamamen alakasizsa zincirin sonraki
motora gecmesini saglar.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from .models import SearchResult
from .query import extract_query_info

STOPWORDS = {
    "index", "of", "the", "and", "for", "with", "from", "into", "onto", "this", "that",
    "are", "was", "were", "has", "have", "had", "can", "all", "any", "not", "but", "you",
    "your", "our", "its", "their", "about", "over", "under", "site", "inurl", "intitle",
    "intext", "allinurl", "allintitle", "allintext", "filetype", "ext", "http", "https",
    "www", "com", "net", "org", "html", "htm", "php", "asp", "aspx", "jsp", "true", "false",
}


def _host_matches(host: str, site: str) -> bool:
    host = (host or "").lower().strip(".")
    site = (site or "").lower().strip().lstrip("*.").strip(".")
    if not host or not site:
        return False
    if host == site or host.endswith("." + site):
        return True
    if site.startswith("www.") and host == site[4:]:
        return True
    return False


def _ext_matches(result: SearchResult, filetypes: list[str]) -> bool:
    url_low = (result.url or "").lower()
    path = urlsplit(result.url or "").path.lower()
    mime = str(result.metadata.get("mime") or result.metadata.get("mime_type") or result.metadata.get("file_format") or "").lower()
    for ext in filetypes:
        ext = ext.lower().lstrip(".")
        if path.endswith("." + ext) or f".{ext}?" in url_low or f".{ext}#" in url_low:
            return True
        # CSE'nin sagladigi mime bilgisi: application/pdf -> pdf
        if ext and ext in mime:
            return True
    return False


def _keyword_tokens(keywords: list[str]) -> list[str]:
    tokens: list[str] = []
    for keyword in keywords:
        for token in re.split(r"[^0-9A-Za-zÇĞİÖŞÜçğıöşü_.-]+", keyword or ""):
            token = token.strip("._-").lower()
            if len(token) < 3 or token in STOPWORDS:
                continue
            if token not in tokens:
                tokens.append(token)
    return tokens


def filter_relevant(results: list[SearchResult], query: str) -> list[SearchResult]:
    """Sorgu kisitlarina uyan sonuclari dondurur. Kisit yoksa hepsini dondurur."""
    if not results:
        return []
    info = extract_query_info(query)
    tokens = _keyword_tokens(info.keywords)
    if not info.sites and not info.filetypes and not info.excluded_sites and not tokens:
        return list(results)
    kept: list[SearchResult] = []
    for result in results:
        host = (result.domain or "").lower()
        haystack = " ".join([
            result.url or "", result.title or "", result.snippet or "",
            str(result.metadata.get("display_link") or ""), str(result.metadata.get("mime") or ""),
        ]).lower()
        if info.excluded_sites and any(_host_matches(host, site) for site in info.excluded_sites):
            continue
        if info.sites and not any(_host_matches(host, site) for site in info.sites):
            # Bazi sonuclarda domain bos olabilir; URL'den turet
            host2 = (urlsplit(result.url or "").hostname or "").lower()
            if not any(_host_matches(host2, site) for site in info.sites):
                continue
        if info.filetypes and not _ext_matches(result, info.filetypes):
            continue
        if tokens and not any(tok in haystack for tok in tokens):
            continue
        kept.append(result)
    return kept
