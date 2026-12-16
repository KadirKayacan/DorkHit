"""DorkHit veri modelleri."""

from __future__ import annotations

import time
from dataclasses import asdict, dataclass, field
from typing import Any

from .utils import canonicalize_url, clean_url, is_search_engine_url, url_extension, beautiful_host, root_domain


@dataclass
class SearchResult:
    """A single search/archive result."""

    url: str
    title: str = ""
    snippet: str = ""
    engine: str = "unknown"
    query: str = ""
    page: int = 0
    archive_url: str = ""
    is_archive: bool = False
    filetype: str = ""
    domain: str = ""
    canonical_url: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)
    # Dogrulama / zenginlestirme alanlari
    status_code: int | None = None
    content_type: str = ""
    server: str = ""
    page_title: str = ""
    verified_at: str = ""

    def __post_init__(self) -> None:
        self.url = clean_url(self.url) if self.url else ""
        if not self.domain and self.url:
            self.domain = beautiful_host(self.url)
        if not self.filetype and self.url:
            self.filetype = url_extension(self.url)
        if not self.canonical_url and self.url:
            self.canonical_url = canonicalize_url(self.url) or self.url

    @property
    def root_domain(self) -> str:
        return root_domain(self.domain)

    @property
    def source_kind(self) -> str:
        return str(self.metadata.get("source_kind") or ("archive" if self.is_archive else "search"))

    def merge_from(self, other: "SearchResult") -> None:
        """Merges metadata when another engine/source also found the same URL."""
        seen = list(self.metadata.get("seen_in") or [self.engine])
        other_labels = [other.engine] + list(other.metadata.get("seen_in") or [])
        for label in other_labels:
            if label and label not in seen:
                seen.append(label)
        self.metadata["seen_in"] = seen
        if not self.title and other.title:
            self.title = other.title
        if len(other.snippet or "") > len(self.snippet or ""):
            self.snippet = other.snippet
        if not self.archive_url and other.archive_url:
            self.archive_url = other.archive_url
        if not self.filetype and other.filetype:
            self.filetype = other.filetype

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["source_kind"] = self.source_kind
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "SearchResult":
        allowed = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in allowed})


@dataclass
class EngineResponse:
    """Single-page response from an engine."""

    results: list[SearchResult] = field(default_factory=list)
    engine: str = "unknown"
    query: str = ""
    page: int = 0
    blocked: bool = False
    block_reason: str = ""
    error: str = ""
    elapsed: float = 0.0
    raw_count: int = 0
    route: str = ""

    @property
    def ok(self) -> bool:
        return not self.blocked and not self.error

    def to_dict(self) -> dict[str, Any]:
        return {
            "engine": self.engine,
            "query": self.query,
            "page": self.page,
            "blocked": self.blocked,
            "block_reason": self.block_reason,
            "error": self.error,
            "elapsed": self.elapsed,
            "raw_count": self.raw_count,
            "route": self.route,
            "results": [r.to_dict() for r in self.results],
        }


@dataclass
class Dork:
    """A dork definition from the catalog."""

    id: str
    title: str
    query: str
    category: str
    mode: str = "site"          # site | inurl | global
    tags: list[str] = field(default_factory=list)
    severity: str = "medium"    # low | medium | high | critical
    profiles: list[str] = field(default_factory=list)
    source: str = "builtin"
    description: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Dork":
        allowed = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in allowed})


@dataclass
class QueryItem:
    """A query to run in a scan plus its metadata."""

    query: str
    source: str = "manual"
    dork_id: str = ""
    title: str = ""
    category: str = "General"
    severity: str = "medium"
    mode: str = "global"
    tags: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Event:
    ts: float
    scan_id: int | None
    query_id: int | None
    engine: str
    kind: str          # blocked | error | fallback | info | deep | verify
    message: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class EngineHealth:
    engine: str
    ok: bool
    detail: str = ""
    results: int = 0
    elapsed: float = 0.0
    blocked: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScanSummary:
    scan_id: int
    status: str
    queries_total: int = 0
    queries_done: int = 0
    results_total: int = 0
    new_results: int = 0
    elapsed: float = 0.0
    stats: dict[str, Any] = field(default_factory=dict)
    output_files: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def now_ts() -> float:
    return time.time()
