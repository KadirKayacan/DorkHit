"""DorkHit configuration: ~/.dorkhit/config.toml + environment variables."""

from __future__ import annotations

import copy
import os
import tomllib
from pathlib import Path
from typing import Any

DEFAULTS: dict[str, Any] = {
    "general": {
        "timeout": 15,
        "workers": 3,
        "limit_per_query": 50,
        "verify": True,
        "verify_limit": 80,
        "auto_report": True,
        "insecure": False,
        "suggest": False,
        "suggest_limit": 10,
        "verify_max_bytes": 1048576,
        "verify_hard_max_bytes": 16777216,
        "verify_false_positive": True,
    },
    "sources": {
        "wayback_limit": 10000,
        "wayback_page_size": 1000,
        "wayback_max_pages": 10,
        "wayback_budget": 45,
        "commoncrawl_limit": 3000,
        "commoncrawl_indexes": 2,
        "commoncrawl_budget": 25,
    },
    "keys": {
        "google_api_key": "",
        "google_cx": "",
        "bing_api_key": "",
        "brave_api_key": "",
        "virustotal_api_key": "",
        "otx_api_key": "",
        "nvd_api_key": "",
    },
    "search": {
        "searx_url": "",
        "searx_api_key": "",
        "bing_market": "en-US",
        "brave_country": "us",
        "google_web": True,
        "google_tld": "com",
        "google_lang": "en",
        "google_country": "",
        "google_delay": 1.5,
        "google_impersonate": True,
        "google_browser": "auto",
        "google_headless": True,
        "google_browser_executable": "",
        "google_profile": "",
    },
    "plugins": {
        "paths": [],
    },
    "output": {
        "format": "table",
        "report_formats": ["html", "json", "csv", "md"],
    },
}

ENV_MAP: dict[str, tuple[str, str]] = {
    "DORKHIT_TIMEOUT": ("general", "timeout"),
    "GOOGLE_API_KEY": ("keys", "google_api_key"),
    "GOOGLE_CX": ("keys", "google_cx"),
    "GOOGLE_CSE_CX": ("keys", "google_cx"),
    "BING_API_KEY": ("keys", "bing_api_key"),
    "BING_SEARCH_API_KEY": ("keys", "bing_api_key"),
    "BRAVE_API_KEY": ("keys", "brave_api_key"),
    "BRAVE_SEARCH_API_KEY": ("keys", "brave_api_key"),
    "SEARX_URL": ("search", "searx_url"),
    "SEARX_API_KEY": ("search", "searx_api_key"),
    "VIRUSTOTAL_API_KEY": ("keys", "virustotal_api_key"),
    "OTX_API_KEY": ("keys", "otx_api_key"),
    "NVD_API_KEY": ("keys", "nvd_api_key"),
}

_SECRET_KEYS = {"google_api_key", "bing_api_key", "brave_api_key", "searx_api_key", "virustotal_api_key", "otx_api_key", "nvd_api_key"}
_REMOVED_GENERAL_KEYS = {
    "engine", "pages", "delay", "proxy", "user_agent", "captcha_bridge", "deep", "smart",
    "min_results", "quality_top_n", "searx_auto_discover", "searx_max_instances",
    "google_adsbot", "google_curl_cffi", "google_playwright", "google_use_cse",
    "google_headless", "google_tld", "deep_sources", "deep_limit", "headers",
    "engine_cooldown", "deep_cooldown", "multi_workers", "multi_engines",
}


def _normalize_config(data: dict[str, Any]) -> None:
    """Drops legacy settings from older config files (engines, presets, deep sources)."""
    general = data.setdefault("general", {})
    for key in list(general):
        if key in _REMOVED_GENERAL_KEYS:
            general.pop(key, None)
    data.pop("searx", None)
    keys = data.get("keys")
    if isinstance(keys, dict):
        keys.pop("shodan_api_key", None)


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(base)
    for key, value in (override or {}).items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _deep_merge(out[key], value)
        else:
            out[key] = copy.deepcopy(value)
    return out


def _coerce(value: str) -> Any:
    lowered = value.strip().lower()
    if lowered in ("true", "yes", "1", "on"):
        return True
    if lowered in ("false", "no", "0", "off"):
        return False
    try:
        if "." in value:
            return float(value)
        return int(value)
    except ValueError:
        return value


def _toml_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, (list, tuple)):
        return "[" + ", ".join(_toml_value(v) for v in value) + "]"
    text = str(value).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
    return f'"{text}"'


def _dump_toml(data: dict[str, Any]) -> str:
    lines: list[str] = []
    scalars = [(k, v) for k, v in data.items() if not isinstance(v, dict)]
    tables = [(k, v) for k, v in data.items() if isinstance(v, dict)]
    for key, value in scalars:
        lines.append(f"{key} = {_toml_value(value)}")
    for section, values in tables:
        if lines:
            lines.append("")
        lines.append(f"[{section}]")
        for key, value in values.items():
            if isinstance(value, dict):
                continue
            lines.append(f"{key} = {_toml_value(value)}")
    return "\n".join(lines).rstrip() + "\n"


class Config:
    """Holds configuration data together with workspace paths."""

    def __init__(self, data: dict[str, Any], home: Path, config_file: Path):
        self.data = data
        self.home = Path(home).expanduser()
        self.config_file = Path(config_file).expanduser()

    # -- paths -----------------------------------------------------------
    @property
    def cache_dir(self) -> Path:
        return self.home / "cache"

    @property
    def reports_dir(self) -> Path:
        return self.home / "reports"

    @property
    def db_path(self) -> Path:
        return self.home / "dorkhit.db"

    @property
    def ghdb_path(self) -> Path:
        return self.home / "ghdb.json"

    def ensure_dirs(self) -> None:
        self.home.mkdir(parents=True, exist_ok=True)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.reports_dir.mkdir(parents=True, exist_ok=True)

    # -- access ----------------------------------------------------------
    def get(self, path: str, default: Any = None) -> Any:
        node: Any = self.data
        for part in path.split("."):
            if not isinstance(node, dict) or part not in node:
                return default
            node = node[part]
        return node

    def set(self, path: str, value: Any) -> None:
        parts = path.split(".")
        node = self.data
        for part in parts[:-1]:
            if not isinstance(node.get(part), dict):
                node[part] = {}
            node = node[part]
        node[parts[-1]] = value

    def section(self, name: str) -> dict[str, Any]:
        value = self.data.get(name, {})
        return value if isinstance(value, dict) else {}

    def save(self) -> None:
        self.home.mkdir(parents=True, exist_ok=True)
        self.config_file.write_text(_dump_toml(self.data), encoding="utf-8")

    def secret(self, path: str) -> str:
        return str(self.get(path, "") or "").strip()

    def masked_dict(self) -> dict[str, Any]:
        data = copy.deepcopy(self.data)
        keys = data.get("keys", {})
        for key in list(keys):
            if key in _SECRET_KEYS and keys.get(key):
                value = str(keys[key])
                keys[key] = value[:4] + "…" + value[-2:] if len(value) > 8 else "•••"
        return data

    def copy_with(self, **overrides: str) -> "Config":
        data = copy.deepcopy(self.data)
        for path, value in overrides.items():
            if value is None:
                continue
            parts = path.split("__")
            node = data
            for part in parts[:-1]:
                node = node.setdefault(part, {})
            node[parts[-1]] = value
        return Config(data, self.home, self.config_file)


def resolve_home(home: str | os.PathLike[str] | None = None) -> Path:
    if home:
        return Path(home).expanduser().resolve()
    env = os.environ.get("DORKHIT_HOME")
    if env:
        return Path(env).expanduser().resolve()
    return (Path.home() / ".dorkhit").resolve()


def load_config(home: str | os.PathLike[str] | None = None, config_file: str | os.PathLike[str] | None = None) -> Config:
    resolved_home = resolve_home(home)
    resolved_home.mkdir(parents=True, exist_ok=True)
    path = Path(config_file).expanduser() if config_file else resolved_home / "config.toml"

    data = copy.deepcopy(DEFAULTS)
    if path.exists():
        try:
            with path.open("rb") as fh:
                file_data = tomllib.load(fh)
            data = _deep_merge(data, file_data)
        except (tomllib.TOMLDecodeError, OSError):
            # A broken config should not lock the tool; continue with defaults.
            pass

    for env_name, (section, key) in ENV_MAP.items():
        env_value = os.environ.get(env_name)
        if env_value is not None and env_value != "":
            coerced: Any = env_value
            if key in ("delay", "timeout"):
                try:
                    coerced = float(env_value)
                except ValueError:
                    coerced = env_value
            data.setdefault(section, {})[key] = coerced

    _normalize_config(data)
    cfg = Config(data, resolved_home, path)
    cfg.ensure_dirs()
    return cfg


def parse_set_value(raw: str) -> Any:
    """Converts a CLI 'section.key=value' string to an appropriate type."""
    value = raw.strip()
    if (value.startswith("[") and value.endswith("]")) or "," in value:
        inner = value.strip("[]")
        return [part.strip() for part in inner.split(",") if part.strip()]
    return _coerce(value)
