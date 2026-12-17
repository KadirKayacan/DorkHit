"""SQLite workspace: scans, queries, results, events and resume state."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Iterable

from .models import QueryItem, SearchResult
from .utils import canonicalize_url
from .scoring import severity_rank

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    finished_at REAL,
    kind TEXT NOT NULL DEFAULT 'search',
    target TEXT DEFAULT '',
    profile TEXT DEFAULT '',
    status TEXT NOT NULL DEFAULT 'running',
    options_json TEXT DEFAULT '{}',
    stats_json TEXT DEFAULT '{}',
    total_queries INTEGER DEFAULT 0,
    done_queries INTEGER DEFAULT 0,
    result_count INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS queries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    idx INTEGER NOT NULL DEFAULT 0,
    query TEXT NOT NULL,
    source TEXT DEFAULT 'manual',
    dork_id TEXT DEFAULT '',
    title TEXT DEFAULT '',
    category TEXT DEFAULT 'Genel',
    severity TEXT DEFAULT 'medium',
    mode TEXT DEFAULT 'global',
    tags_json TEXT DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'pending',
    engines_json TEXT DEFAULT '[]',
    result_count INTEGER DEFAULT 0,
    error TEXT DEFAULT '',
    elapsed REAL DEFAULT 0,
    started_at REAL,
    finished_at REAL,
    FOREIGN KEY(scan_id) REFERENCES scans(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_queries_scan ON queries(scan_id, status);
CREATE TABLE IF NOT EXISTS results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    query_id INTEGER,
    url TEXT NOT NULL,
    canonical_url TEXT NOT NULL,
    title TEXT DEFAULT '',
    snippet TEXT DEFAULT '',
    engine TEXT DEFAULT '',
    filetype TEXT DEFAULT '',
    domain TEXT DEFAULT '',
    source_kind TEXT DEFAULT 'search',
    archive_url TEXT DEFAULT '',
    status_code INTEGER,
    content_type TEXT DEFAULT '',
    server TEXT DEFAULT '',
    page_title TEXT DEFAULT '',
    verified_at TEXT DEFAULT '',
    metadata_json TEXT DEFAULT '{}',
    created_at REAL NOT NULL,
    UNIQUE(scan_id, canonical_url),
    FOREIGN KEY(scan_id) REFERENCES scans(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_results_scan ON results(scan_id);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER,
    query_id INTEGER,
    ts REAL NOT NULL,
    engine TEXT DEFAULT '',
    kind TEXT DEFAULT '',
    message TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_events_scan ON events(scan_id);
"""

SCAN_FIELDS = {"status", "stats_json", "total_queries", "done_queries", "result_count", "finished_at", "updated_at", "profile", "target", "kind"}


class Storage:
    def __init__(self, db_path: str | Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False, timeout=30)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA foreign_keys=ON")
            self._conn.executescript(SCHEMA)
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.close()
            except Exception:
                pass

    # -- helpers ---------------------------------------------------------
    @staticmethod
    def _row(row: sqlite3.Row | None) -> dict[str, Any] | None:
        return dict(row) if row is not None else None

    def _scan_row(self, row: sqlite3.Row | None) -> dict[str, Any] | None:
        data = self._row(row)
        if data is None:
            return None
        try:
            data["options"] = json.loads(data.pop("options_json") or "{}")
        except ValueError:
            data["options"] = {}
        try:
            data["stats"] = json.loads(data.pop("stats_json") or "{}")
        except ValueError:
            data["stats"] = {}
        return data

    def _query_row(self, row: sqlite3.Row) -> dict[str, Any]:
        data = dict(row)
        try:
            data["tags"] = json.loads(data.pop("tags_json") or "[]")
        except ValueError:
            data["tags"] = []
        try:
            data["engines"] = json.loads(data.pop("engines_json") or "[]")
        except ValueError:
            data["engines"] = []
        return data

    def _result_row(self, row: sqlite3.Row) -> dict[str, Any]:
        data = dict(row)
        try:
            data["metadata"] = json.loads(data.pop("metadata_json") or "{}")
        except ValueError:
            data["metadata"] = {}
        return data

    # -- scans -----------------------------------------------------------
    def create_scan(self, kind: str, target: str, profile: str, options: dict[str, Any], total_queries: int = 0) -> int:
        now = time.time()
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO scans(created_at, updated_at, kind, target, profile, status, options_json, total_queries) "
                "VALUES (?, ?, ?, ?, ?, 'running', ?, ?)",
                (now, now, kind, target or "", profile or "", json.dumps(options, ensure_ascii=False, default=str), total_queries),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def add_queries(self, scan_id: int, items: Iterable[QueryItem]) -> list[int]:
        ids: list[int] = []
        now = time.time()
        with self._lock:
            for idx, item in enumerate(items):
                cur = self._conn.execute(
                    "INSERT INTO queries(scan_id, idx, query, source, dork_id, title, category, severity, mode, tags_json, status) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending')",
                    (scan_id, idx, item.query, item.source, item.dork_id, item.title, item.category,
                     item.severity, item.mode, json.dumps(item.tags, ensure_ascii=False)),
                )
                ids.append(int(cur.lastrowid))
            self._conn.execute("UPDATE scans SET total_queries = total_queries + ?, updated_at = ? WHERE id = ?",
                               (len(ids), now, scan_id))
            self._conn.commit()
        return ids

    def pending_queries(self, scan_id: int) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM queries WHERE scan_id = ? AND status IN ('pending', 'running') ORDER BY idx, id",
                (scan_id,),
            ).fetchall()
        return [self._query_row(r) for r in rows]

    def reset_incomplete(self, scan_id: int) -> int:
        """Resets interrupted (running) queries back to pending and returns how many were reset."""
        with self._lock:
            cur = self._conn.execute(
                "UPDATE queries SET status = 'pending', started_at = NULL WHERE scan_id = ? AND status = 'running'",
                (scan_id,),
            )
            self._conn.commit()
            return cur.rowcount

    def mark_query_started(self, query_id: int) -> None:
        with self._lock:
            self._conn.execute("UPDATE queries SET status = 'running', started_at = ? WHERE id = ?", (time.time(), query_id))
            self._conn.commit()

    def finish_query(self, query_id: int, status: str, engines: list[str], result_count: int,
                     error: str = "", elapsed: float = 0.0) -> None:
        now = time.time()
        with self._lock:
            self._conn.execute(
                "UPDATE queries SET status = ?, engines_json = ?, result_count = ?, error = ?, elapsed = ?, finished_at = ? WHERE id = ?",
                (status, json.dumps(engines, ensure_ascii=False), result_count, error[:500], elapsed, now, query_id),
            )
            scan_id = self._conn.execute("SELECT scan_id FROM queries WHERE id = ?", (query_id,)).fetchone()
            if scan_id is not None:
                sid = int(scan_id["scan_id"])
                self._conn.execute(
                    "UPDATE scans SET done_queries = (SELECT COUNT(*) FROM queries WHERE scan_id = ? AND status IN ('done','blocked','error','skipped')), "
                    "updated_at = ? WHERE id = ?",
                    (sid, now, sid),
                )
            self._conn.commit()

    def update_scan(self, scan_id: int, **fields: Any) -> None:
        updates: list[str] = []
        values: list[Any] = []
        for key, value in fields.items():
            if key not in SCAN_FIELDS:
                continue
            if key == "stats_json" and not isinstance(value, str):
                value = json.dumps(value, ensure_ascii=False, default=str)
            updates.append(f"{key} = ?")
            values.append(value)
        if not updates:
            return
        if "updated_at" not in fields:
            updates.append("updated_at = ?")
            values.append(time.time())
        values.append(scan_id)
        with self._lock:
            self._conn.execute(f"UPDATE scans SET {', '.join(updates)} WHERE id = ?", values)
            self._conn.commit()

    def get_scan(self, scan_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        return self._scan_row(row)

    def latest_scan(self, statuses: Iterable[str] | None = None) -> dict[str, Any] | None:
        with self._lock:
            if statuses:
                status_list = list(statuses)
                placeholders = ",".join("?" for _ in status_list)
                row = self._conn.execute(
                    f"SELECT * FROM scans WHERE status IN ({placeholders}) ORDER BY id DESC LIMIT 1", status_list
                ).fetchone()
            else:
                row = self._conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 1").fetchone()
        return self._scan_row(row)

    def find_previous_scan(self, target: str, *, exclude_scan_id: int | None = None,
                           statuses: Iterable[str] = ("done", "completed")) -> dict[str, Any] | None:
        """Finds the most recent completed scan for the same target."""
        target = str(target or "").strip().lower()
        if not target:
            return None
        status_list = list(statuses)
        placeholders = ",".join("?" for _ in status_list)
        params: list[Any] = [target, *status_list]
        sql = f"SELECT * FROM scans WHERE lower(target) = ? AND status IN ({placeholders})"
        if exclude_scan_id is not None:
            sql += " AND id != ?"
            params.append(int(exclude_scan_id))
        sql += " ORDER BY id DESC LIMIT 1"
        with self._lock:
            row = self._conn.execute(sql, params).fetchone()
        return self._scan_row(row)

    def list_scans(self, limit: int = 30) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT s.*, (SELECT COUNT(*) FROM results r WHERE r.scan_id = s.id) AS unique_results "
                "FROM scans s ORDER BY s.id DESC LIMIT ?", (max(1, limit),)
            ).fetchall()
        out: list[dict[str, Any]] = []
        for row in rows:
            data = self._scan_row(row)
            if data is not None:
                out.append(data)
        return out

    def get_queries(self, scan_id: int, status: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if status:
                rows = self._conn.execute("SELECT * FROM queries WHERE scan_id = ? AND status = ? ORDER BY idx, id", (scan_id, status)).fetchall()
            else:
                rows = self._conn.execute("SELECT * FROM queries WHERE scan_id = ? ORDER BY idx, id", (scan_id,)).fetchall()
        return [self._query_row(r) for r in rows]

    # -- results ---------------------------------------------------------
    def _find_result(self, scan_id: int, canonical: str) -> sqlite3.Row | None:
        return self._conn.execute(
            "SELECT id, metadata_json FROM results WHERE scan_id = ? AND canonical_url = ?", (scan_id, canonical)
        ).fetchone()

    def upsert_result(self, scan_id: int, query_id: int | None, result: SearchResult) -> tuple[bool, int]:
        canonical = result.canonical_url or canonicalize_url(result.url) or result.url
        result.canonical_url = canonical
        meta = dict(result.metadata or {})
        labels = [result.engine] + list(meta.get("seen_in") or [])
        seen_in: list[str] = []
        for label in labels:
            if label and label not in seen_in:
                seen_in.append(label)
        meta["seen_in"] = seen_in
        now = time.time()
        with self._lock:
            existing = self._find_result(scan_id, canonical)
            if existing is not None:
                old_meta: dict[str, Any] = {}
                try:
                    old_meta = json.loads(existing["metadata_json"] or "{}")
                except ValueError:
                    old_meta = {}
                merged = dict(old_meta)
                for key, value in meta.items():
                    if key == "seen_in":
                        continue
                    if key == "severity":
                        if severity_rank(value) > severity_rank(merged.get("severity")):
                            merged[key] = value
                        continue
                    if key not in merged or merged.get(key) in (None, "", [], {}):
                        merged[key] = value
                all_seen: list[str] = []
                for label in list(old_meta.get("seen_in") or []) + seen_in:
                    if label and label not in all_seen:
                        all_seen.append(label)
                merged["seen_in"] = all_seen
                self._conn.execute(
                    "UPDATE results SET title = CASE WHEN (title IS NULL OR title = '') THEN ? ELSE title END, "
                    "snippet = CASE WHEN length(?) > length(COALESCE(snippet, '')) THEN ? ELSE snippet END, "
                    "archive_url = CASE WHEN (archive_url IS NULL OR archive_url = '') THEN ? ELSE archive_url END, "
                    "metadata_json = ? WHERE id = ?",
                    (result.title, result.snippet, result.snippet, result.archive_url,
                     json.dumps(merged, ensure_ascii=False, default=str), existing["id"]),
                )
                self._conn.commit()
                return False, int(existing["id"])
            cur = self._conn.execute(
                "INSERT INTO results(scan_id, query_id, url, canonical_url, title, snippet, engine, filetype, domain, source_kind, "
                "archive_url, metadata_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (scan_id, query_id, result.url, canonical, result.title, result.snippet, result.engine,
                 result.filetype, result.domain, result.source_kind, result.archive_url,
                 json.dumps(meta, ensure_ascii=False, default=str), now),
            )
            self._conn.execute(
                "UPDATE scans SET result_count = (SELECT COUNT(*) FROM results WHERE scan_id = ?), updated_at = ? WHERE id = ?",
                (scan_id, now, scan_id),
            )
            self._conn.commit()
            return True, int(cur.lastrowid)

    def get_results(self, scan_id: int, *, limit: int | None = None, engine: str | None = None,
                    domain: str | None = None, status: str | None = None, source_kind: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM results WHERE scan_id = ? ORDER BY id", (scan_id,)).fetchall()
        out: list[dict[str, Any]] = []
        for row in rows:
            data = self._result_row(row)
            if engine:
                labels = [str(data.get("engine") or "")] + [str(x) for x in (data.get("metadata", {}).get("seen_in") or [])]
                if not any(engine.lower() in label.lower() for label in labels):
                    continue
            if domain and domain.lower() not in (data.get("domain") or "").lower():
                continue
            if source_kind and (data.get("source_kind") or "").lower() != source_kind.lower():
                continue
            if status:
                code = data.get("status_code")
                if status == "live" and not (code and 200 <= int(code) < 400):
                    continue
                if status == "unverified" and data.get("verified_at"):
                    continue
                if status.isdigit() and code != int(status):
                    continue
            out.append(data)
            if limit and len(out) >= limit:
                break
        return out

    def update_result_verification(self, result_id: int, info: dict[str, Any]) -> None:
        with self._lock:
            row = self._conn.execute("SELECT metadata_json FROM results WHERE id = ?", (result_id,)).fetchone()
            if row is None:
                return
            try:
                meta = json.loads(row["metadata_json"] or "{}")
            except ValueError:
                meta = {}
            meta["verification"] = info
            if info.get("wayback_url") and not info.get("wayback_url", "").endswith("web/*/" + meta.get("url", "")):
                meta["wayback_url"] = info["wayback_url"]
            self._conn.execute(
                "UPDATE results SET status_code = ?, content_type = ?, server = ?, page_title = ?, verified_at = ?, metadata_json = ? WHERE id = ?",
                (info.get("status_code"), info.get("content_type", ""), info.get("server", ""),
                 info.get("page_title", ""), info.get("verified_at", ""),
                 json.dumps(meta, ensure_ascii=False, default=str), result_id),
            )
            self._conn.commit()

    # -- events ----------------------------------------------------------
    def add_event(self, scan_id: int | None, query_id: int | None, engine: str, kind: str, message: str) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO events(scan_id, query_id, ts, engine, kind, message) VALUES (?, ?, ?, ?, ?, ?)",
                (scan_id, query_id, time.time(), engine or "", kind or "", (message or "")[:1000]),
            )
            self._conn.commit()

    def get_events(self, scan_id: int, limit: int = 500) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM events WHERE scan_id = ? ORDER BY id DESC LIMIT ?", (scan_id, max(1, limit))
            ).fetchall()
        return [dict(r) for r in reversed(rows)]

    def get_query_counts(self, scan_id: int) -> dict[str, int]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT status, COUNT(*) AS n FROM queries WHERE scan_id = ? GROUP BY status", (scan_id,)
            ).fetchall()
        return {str(r["status"]): int(r["n"]) for r in rows}
