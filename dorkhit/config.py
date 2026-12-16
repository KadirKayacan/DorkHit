"""DorkHit configuration: ~/.dorkhit/config.toml + environment variables."""

from __future__ import annotations

import copy
import os
import tomllib
from pathlib import Path
from typing import Any

DEFAULTS: dict[str, Any] = {
    "general": {
        "engine": "auto",
        "pages": 1,
        "delay": 1.5,
        "timeout": 15,
        "workers": 3,
        "proxy": "",
        "user_agent": "",
        "captcha_bridge": False,
        "verify": False,
        "deep": False,
        "smart": False,
        "min_results": 1,
        "limit_per_query": 0,
        "insecure": False,
        "searx_auto_discover": True,
        "searx_max_instances": 8,
        "google_adsbot": False,
        "google_curl_cffi": False,
        "google_playwright": False,
        "google_use_cse": True,
        "google_headless": True,
        "google_tld": "com",
        "deep_sources": ["wayback", "commoncrawl", "urlscan"],
        "deep_limit": 100,
        "auto_report": True,
        "headers": {},
        "engine_cooldown": 180,
        "deep_cooldown": 300,
        "multi_workers": 6,
        "multi_engines": [
            "google", "duckduckgo", "bing", "brave", "searx", "mojeek", "yahoo",
        ],
    },
    "keys": {
        "google_api_key": "",
        "google_cx": "",
        "github_token": "",
        "virustotal_api_key": "",
        "otx_api_key": "",
        "nvd_api_key": "",
    },
    "searx": {
        "hosts": [],
    },
    "output": {
        "format": "table",
        "report_formats": ["html", "json", "csv", "md"],
    },
}

ENV_MAP: dict[str, tuple[str, str]] = {
    "DORKHIT_ENGINE": ("general", "engine"),
    "DORKHIT_PROXY": ("general", "proxy"),
    "DORKHIT_DELAY": ("general", "delay"),
    "DORKHIT_TIMEOUT": ("general", "timeout"),
    "GOOGLE_API_KEY": ("keys", "google_api_key"),
    "GOOGLE_CX": ("keys", "google_cx"),
    "GOOGLE_CSE_CX": ("keys", "google_cx"),
    "GITHUB_TOKEN": ("keys", "github_token"),
    "GH_TOKEN": ("keys", "github_token"),
    "VIRUSTOTAL_API_KEY": ("keys", "virustotal_api_key"),
    "OTX_API_KEY": ("keys", "otx_api_key"),
    "NVD_API_KEY": ("keys", "nvd_api_key"),
}

_SECRET_KEYS = {"google_api_key", "github_token", "virustotal_api_key", "otx_api_key", "nvd_api_key"}
SUPPORTED_ENGINES = ("google", "duckduckgo", "bing", "brave", "searx", "mojeek", "yahoo")
LEGACY_ENGINES = {"quality": "auto", "scored": "auto", "best": "auto"}
LEGACY_ENGINE_NAMES = {"ddg": "duckduckgo", "duck": "duckduckgo", "searxng": "searx", "google-cse": "google", "google_cse": "google"}


def _normalize_config(data: dict[str, Any]) -> None:
    """Migrates legacy settings from older config files so scans never fail on them."""
    general = data.setdefault("general", {})
    engine = str(general.get("engine") or "auto").strip().lower()
    engine = LEGACY_ENGINES.get(engine, engine)
    engine = LEGACY_ENGINE_NAMES.get(engine, engine)
    general["engine"] = engine
    general.pop("quality_top_n", None)
    raw_multi = general.get("multi_engines")
    if isinstance(raw_multi, list):
        cleaned: list[str] = []
        for item in raw_multi:
            name = LEGACY_ENGINE_NAMES.get(str(item).strip().lower(), str(item).strip().lower())
            if name in SUPPORTED_ENGINES and name not in cleaned:
                cleaned.append(name)
        general["multi_engines"] = cleaned or list(SUPPORTED_ENGINES)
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
