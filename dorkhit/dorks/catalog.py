"""Dork catalog: built-in dorks + GHDB + user files."""

from __future__ import annotations

import html
import json
import re
import time
from pathlib import Path
from typing import Any, Callable, Iterable

import requests

from ..config import Config
from ..models import Dork
from ..plugins import load_plugins
from ..query import validate_query, normalize_query_text
from .builtin import build_builtin_dorks

GHDB_URL = "https://www.exploit-db.com/google-hacking-database"
GHDB_CATEGORIES: dict[str, str] = {
    "1": "Footholds",
    "2": "File Containing Usernames",
    "3": "Sensitive Directories",
    "4": "Web Server Detection",
    "5": "Vulnerable Files",
    "6": "Vulnerable Servers",
    "7": "Error Messages",
    "8": "Files Containing Juicy Info",
    "9": "Files Containing Passwords",
    "10": "Sensitive Online Shopping Info",
    "11": "Network or Vulnerability Data",
    "12": "Pages Containing Login Portals",
    "13": "Various Online Devices",
    "14": "Advisories and Vulnerabilities",
}

_A_TAG_RE = re.compile(r"<a[^>]*>(.*?)</a>", re.S | re.I)
_TAG_RE = re.compile(r"<[^>]+>")


def _clean_ghdb_title(raw: str) -> str:
    m = _A_TAG_RE.search(raw or "")
    text = m.group(1) if m else (raw or "")
    text = _TAG_RE.sub("", text)
    text = html.unescape(text)
    return re.sub(r"\s+", " ", text.replace("\t", " ")).strip()


def load_dork_file(path: str | Path) -> list[Dork]:
    """Reads a plain text (.txt), JSON or JSONL dork file."""
    file_path = Path(path).expanduser()
    if not file_path.exists():
        raise FileNotFoundError(f"Dork file not found: {file_path}")
    text = file_path.read_text(encoding="utf-8", errors="ignore").strip()
    dorks: list[Dork] = []
    if not text:
        return dorks
    suffix = file_path.suffix.lower()

    # JSON array or object
    if suffix == ".json" or (text.startswith("[") or text.startswith("{")):
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            data = None
        if isinstance(data, dict) and "dorks" in data:
            data = data["dorks"]
        if isinstance(data, list):
            for idx, item in enumerate(data, start=1):
                if not isinstance(item, dict):
                    continue
                query = normalize_query_text(str(item.get("query") or item.get("dork") or ""))
                if not query:
                    continue
                dorks.append(Dork(
                    id=str(item.get("id") or f"FILE-{idx:03d}"),
                    title=str(item.get("title") or query[:60]),
                    query=query,
                    category=str(item.get("category") or "Custom"),
                    mode=str(item.get("mode") or ("site" if "{domain}" not in query and "{target}" not in query else "global")),
                    tags=list(item.get("tags") or []),
                    severity=str(item.get("severity") or "medium"),
                    profiles=list(item.get("profiles") or ["custom", "full"]),
                    source="custom",
                    description=str(item.get("description") or ""),
                ))
            if dorks:
                return dorks

    category = "Custom"
    idx = 0
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("#"):
            m = re.match(r"#\s*(?:category|kategori)\s*[:\-]\s*(.+)$", line, re.I)
            if m:
                category = m.group(1).strip()
            continue
        if suffix == ".jsonl":
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                item = None
            if isinstance(item, dict) and (item.get("query") or item.get("dork")):
                idx += 1
                query = normalize_query_text(str(item.get("query") or item.get("dork")))
                dorks.append(Dork(
                    id=str(item.get("id") or f"FILE-{idx:03d}"),
                    title=str(item.get("title") or query[:60]),
                    query=query,
                    category=str(item.get("category") or category),
                    mode=str(item.get("mode") or "site"),
                    tags=list(item.get("tags") or []),
                    severity=str(item.get("severity") or "medium"),
                    profiles=list(item.get("profiles") or ["custom", "full"]),
                    source="custom",
                    description=str(item.get("description") or ""),
                ))
                continue
        # Plain line: query only; optional "title<TAB>query" or "title :: query".
        # NOTE: '|' is NOT a separator; it is Google's OR operator.
        title = ""
        query = line
        if "\t" in line:
            left, right = line.split("\t", 1)
            if left.strip() and right.strip():
                title, query = left.strip(), right.strip()
        elif " :: " in line:
            left, right = line.split(" :: ", 1)
            if left.strip() and right.strip():
                title, query = left.strip(), right.strip()
        query = normalize_query_text(query)
        if not query:
            continue
        idx += 1
        dorks.append(Dork(
            id=f"FILE-{idx:03d}",
            title=title or query[:64],
            query=query,
            category=category,
            mode="site" if "{domain}" in query or "{target}" in query else "global",
            tags=["custom"],
            severity="medium",
            profiles=["custom", "full"],
            source="custom",
        ))
    return dorks


class DorkCatalog:
    """Combines built-in, GHDB and custom dork sources behind one interface."""

    def __init__(self, config: Config | None = None, plugin_paths: Iterable[str] | None = None):
        self.config = config
        self.builtin: list[Dork] = build_builtin_dorks()
        self.ghdb: list[Dork] = []
        self.ghdb_meta: dict[str, Any] = {}
        self.custom: list[Dork] = []
        self.plugin_manager = load_plugins(config, extra_paths=plugin_paths, include_workspace=config is not None)
        self.plugin: list[Dork] = list(self.plugin_manager.dorks)
        if config is not None:
            self._load_ghdb_cache()

    # -- loading ---------------------------------------------------------
    def _load_ghdb_cache(self) -> None:
        path = self.config.ghdb_path if self.config else None
        if not path or not Path(path).exists():
            return
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            return
        self.ghdb_meta = {"updated_at": data.get("updated_at"), "total": data.get("total", 0), "source": "GHDB"}
        self.ghdb = [self._ghdb_to_dork(item) for item in data.get("dorks", []) if item.get("query")]

    @staticmethod
    def _ghdb_to_dork(item: dict[str, Any]) -> Dork:
        cat_name = item.get("category") or "GHDB"
        query = normalize_query_text(str(item.get("query") or ""))
        return Dork(
            id=f"GHDB-{item.get('id', '0')}",
            title=query[:80],
            query=query,
            category=f"GHDB / {cat_name}",
            mode="global",
            tags=["ghdb"],
            severity="medium",
            profiles=["ghdb"],
            source="ghdb",
            description=f"GHDB #{item.get('id', '')} ({item.get('date', '')})",
        )

    def add_custom_file(self, path: str | Path) -> int:
        dorks = load_dork_file(path)
        # Do not add the same query twice
        existing = {d.query for d in self.custom}
        added = 0
        for dork in dorks:
            if dork.query not in existing:
                existing.add(dork.query)
                self.custom.append(dork)
                added += 1
        return added

    # -- GHDB update -----------------------------------------------------
    def update_ghdb(self, timeout: float = 30.0) -> int:
        """Downloads exploit-db GHDB data and saves it to ~/.dorkhit/ghdb.json."""
        headers = {
            "Accept": "application/json, text/javascript, */*; q=0.01",
            "Accept-Language": "en-US,en;q=0.9",
            "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
            "X-Requested-With": "XMLHttpRequest",
            "Referer": GHDB_URL,
        }
        last_error: Exception | None = None
        response = None
        for attempt in range(3):
            try:
                response = requests.get(GHDB_URL, headers=headers, timeout=timeout)
                if response.status_code == 200:
                    break
                last_error = RuntimeError(f"GHDB HTTP {response.status_code}")
            except requests.RequestException as exc:
                last_error = exc
            time.sleep(1.5 * (attempt + 1))
        if response is None or response.status_code != 200:
            raise RuntimeError(f"Could not download GHDB: {last_error}")
        payload = response.json()
        rows = payload.get("data") or []
        items: list[dict[str, Any]] = []
        for row in rows:
            query = _clean_ghdb_title(row.get("url_title", ""))
            if not query:
                continue
            category = row.get("category") or {}
            cat_title = category.get("cat_title") or GHDB_CATEGORIES.get(str(row.get("cat_id", "")), "GHDB")
            items.append({
                "id": str(row.get("id", "")),
                "query": query,
                "category": cat_title,
                "date": row.get("date", ""),
                "author": (row.get("author") or {}).get("name", ""),
                "cat_id": str(row.get("cat_id", "")),
                "url": f"https://www.exploit-db.com/ghdb/{row.get('id', '')}",
            })
        out = {
            "source": "exploit-db Google Hacking Database",
            "url": GHDB_URL,
            "updated_at": time.time(),
            "total": len(items),
            "dorks": items,
        }
        if self.config is not None:
            Path(self.config.ghdb_path).write_text(json.dumps(out, ensure_ascii=False), encoding="utf-8")
        self.ghdb_meta = {"updated_at": out["updated_at"], "total": len(items), "source": "GHDB"}
        self.ghdb = [self._ghdb_to_dork(item) for item in items]
        return len(items)

    # -- querying --------------------------------------------------------
    def all(self) -> list[Dork]:
        return self.builtin + self.custom + self.plugin + self.ghdb

    def by_source(self, source: str | None = "builtin") -> list[Dork]:
        source = (source or "all").lower()
        if source in ("builtin", "default"):
            return list(self.builtin) + list(self.custom) + list(self.plugin)
        if source == "ghdb":
            return list(self.ghdb)
        if source == "custom":
            return list(self.custom)
        if source == "plugin":
            return list(self.plugin)
        return self.all()

    def get(self, dork_id: str) -> Dork | None:
        needle = dork_id.strip().lower()
        for dork in self.all():
            if dork.id.lower() == needle:
                return dork
        return None

    def categories(self, source: str | None = "all") -> dict[str, int]:
        counts: dict[str, int] = {}
        for dork in self.by_source(source):
            counts[dork.category] = counts.get(dork.category, 0) + 1
        return dict(sorted(counts.items()))

    def stats(self) -> dict[str, Any]:
        return {
            "builtin": len(self.builtin),
            "custom": len(self.custom),
            "plugin": len(self.plugin),
            "ghdb": len(self.ghdb),
            "total": len(self.all()),
            "ghdb_updated_at": self.ghdb_meta.get("updated_at"),
            "categories": len(self.categories("builtin")),
            "plugin_errors": list(self.plugin_manager.errors),
        }

    def search(
        self,
        profile: str | None = None,
        category: str | None = None,
        tags: Iterable[str] | None = None,
        severity: str | None = None,
        source: str | None = "all",
        text: str | None = None,
        limit: int | None = None,
        include_deprecated: bool = True,
    ) -> list[Dork]:
        pool = self.by_source(source)
        wanted_tags = {t.strip().lower() for t in (tags or []) if t and t.strip()}
        profile_l = (profile or "").strip().lower()
        category_l = (category or "").strip().lower()
        severity_l = (severity or "").strip().lower()
        text_l = (text or "").strip().lower()

        def match(dork: Dork) -> bool:
            if profile_l and profile_l not in ("all", "*"):
                if profile_l not in [p.lower() for p in dork.profiles]:
                    return False
            if category_l and category_l not in ("all",):
                if category_l not in dork.category.lower() and category_l not in [t.lower() for t in dork.tags]:
                    return False
            if wanted_tags:
                dork_tags = {t.lower() for t in dork.tags}
                if not wanted_tags.issubset(dork_tags):
                    return False
            if severity_l and dork.severity.lower() != severity_l:
                return False
            if text_l:
                haystack = " ".join([dork.id, dork.title, dork.query, dork.category, " ".join(dork.tags)]).lower()
                if text_l not in haystack:
                    return False
            return True

        out = [d for d in pool if match(d)]
        if not include_deprecated:
            out = [d for d in out if not any(i.level == "error" for i in validate_query(d.query))]
        if limit is not None and limit >= 0:
            out = out[:limit]
        return out

    def profiles(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for dork in self.builtin + self.custom + self.plugin:
            for profile in dork.profiles:
                counts[profile] = counts.get(profile, 0) + 1
        return dict(sorted(counts.items()))
