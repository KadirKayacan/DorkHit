"""Local plugin system for DorkHit.

Plugins are Python files that register extra dorks and/or URL discovery sources
through a small API object. They are loaded from the workspace ``plugins/``
directory, ``plugins.paths`` in config, or explicit ``--plugin`` paths.

Example plugin::

    from dorkhit.models import Dork, SearchResult

    PLUGIN_NAME = "example"
    PLUGIN_VERSION = "1.0.0"

    def register(api):
        api.add_dork(Dork(
            id="PLUGIN-EXAMPLE-1", title="Example query",
            query="site:{domain} ext:example", category="Plugin", profiles=["full"],
        ))
        def discover(target, config=None, timeout=10, queries=None):
            return [SearchResult(url=f"https://{target}/plugin-endpoint",
                                 title="Plugin source", engine="example-plugin")]
        api.add_source("example", discover)
"""

from __future__ import annotations

import asyncio
import hashlib
import importlib.util
import inspect
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable

from .config import Config
from .models import Dork, SearchResult

RESERVED_SOURCE_NAMES = {"live", "urlscan", "wayback", "commoncrawl"}


@dataclass
class PluginAPI:
    """Registration interface handed to plugin ``register(api)`` functions."""

    plugin_name: str = "plugin"
    plugin_path: str = ""
    dorks: list[Dork] = field(default_factory=list)
    sources: dict[str, Callable[..., Any]] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)

    def add_dork(self, dork: Dork | dict[str, Any], **overrides: Any) -> Dork:
        if isinstance(dork, dict):
            data = dict(dork)
            if overrides:
                data.update(overrides)
            if not data.get("id"):
                data["id"] = f"PLUGIN-{self.plugin_name.upper()}-{len(self.dorks) + 1:03d}"
            query = str(data.get("query") or data.get("dork") or "").strip()
            if not query:
                raise ValueError("plugin dork requires a query")
            data["query"] = query
            data.setdefault("title", query[:60])
            data.setdefault("category", "Plugin")
            data.setdefault("source", "plugin")
            data["source"] = "plugin"
            data.setdefault("profiles", ["full", "plugin"])
            tags = list(data.get("tags") or [])
            if "plugin" not in tags:
                tags.append("plugin")
            tags.append(f"plugin:{self.plugin_name}")
            data["tags"] = tags
            dork = Dork(**{k: v for k, v in data.items() if k in Dork.__dataclass_fields__})
        else:
            if not dork.query:
                raise ValueError("plugin dork requires a query")
            dork.source = "plugin"
            if not dork.id:
                dork.id = f"PLUGIN-{self.plugin_name.upper()}-{len(self.dorks) + 1:03d}"
            if not dork.profiles:
                dork.profiles = ["full", "plugin"]
            if "plugin" not in dork.tags:
                dork.tags.append("plugin")
            dork.tags.append(f"plugin:{self.plugin_name}")
        self.dorks.append(dork)
        return dork

    def add_dorks(self, dorks: Iterable[Dork | dict[str, Any]]) -> None:
        for dork in dorks or []:
            self.add_dork(dork)

    def add_source(self, name: str, discover_fn: Callable[..., Any]) -> None:
        source_name = str(name or "").strip().lower()
        if not source_name:
            raise ValueError("plugin source requires a name")
        if source_name in RESERVED_SOURCE_NAMES:
            raise ValueError(f"source name '{source_name}' is reserved")
        if not callable(discover_fn):
            raise ValueError(f"source '{source_name}' must be callable")
        if source_name in self.sources:
            raise ValueError(f"source '{source_name}' already registered in this plugin")
        self.sources[source_name] = discover_fn

    def add_dork_file(self, path: str | Path) -> int:
        from .dorks.catalog import load_dork_file
        dorks = load_dork_file(path)
        for dork in dorks:
            if not dork.id or dork.id.startswith("FILE-"):
                dork.id = f"PLUGIN-{self.plugin_name.upper()}-{len(self.dorks) + 1:03d}"
            self.add_dork(dork)
        return len(dorks)


@dataclass
class LoadedPlugin:
    name: str
    version: str = "0.0.0"
    description: str = ""
    path: str = ""
    dorks: list[Dork] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["dorks"] = [d.to_dict() for d in self.dorks]
        return data


@dataclass
class PluginManager:
    plugins: list[LoadedPlugin] = field(default_factory=list)
    dorks: list[Dork] = field(default_factory=list)
    sources: dict[str, Callable[..., Any]] = field(default_factory=dict)
    errors: list[dict[str, str]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "count": len(self.plugins),
            "dorks": len(self.dorks),
            "sources": sorted(self.sources.keys()),
            "plugins": [p.to_dict() for p in self.plugins],
            "errors": list(self.errors),
        }


def _iter_plugin_files(path: Path) -> list[Path]:
    if path.is_file():
        return [path] if path.suffix.lower() == ".py" else []
    if not path.is_dir():
        return []
    files: list[Path] = []
    for child in sorted(path.iterdir()):
        if child.is_file() and child.suffix.lower() == ".py" and not child.name.startswith("_"):
            files.append(child)
    return files


def _collect_paths(config: Config | None, extra_paths: Iterable[str | Path] | None,
                   include_workspace: bool) -> list[Path]:
    raw: list[str | Path] = []
    if include_workspace and config is not None:
        workspace_plugins = Path(config.home) / "plugins"
        if workspace_plugins.is_dir():
            raw.append(workspace_plugins)
    if config is not None:
        configured = config.get("plugins.paths", [])
        if isinstance(configured, str):
            configured = [configured]
        if isinstance(configured, (list, tuple)):
            raw.extend(configured)
    if extra_paths:
        raw.extend(extra_paths)
    out: list[Path] = []
    seen: set[str] = set()
    for item in raw:
        if not item:
            continue
        path = Path(str(item)).expanduser()
        if not path.is_absolute():
            path = Path.cwd() / path
        key = str(path.resolve()) if path.exists() else str(path)
        if key in seen:
            continue
        seen.add(key)
        out.append(path)
    return out


def _call_plugin_source(fn: Callable[..., Any], target: str, config: Config | None,
                        timeout: float, queries: list[str] | None) -> list[SearchResult]:
    """Invokes a plugin source while tolerating narrower signatures."""
    try:
        signature = inspect.signature(fn)
        params = signature.parameters
        accepts_kwargs = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
        candidates = {
            "target": target,
            "domain": target,
            "config": config,
            "timeout": timeout,
            "queries": queries,
        }
        if accepts_kwargs:
            kwargs = dict(candidates)
            # Avoid passing both target and domain when **kwargs is accepted.
            kwargs.pop("domain", None)
        else:
            kwargs = {name: value for name, value in candidates.items() if name in params}
            # Do not pass both aliases if a plugin declares both.
            if "target" in params and "domain" in params:
                kwargs.pop("domain", None)
            if not kwargs:
                positional = [p for p in params.values() if p.kind in (
                    inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)]
                if positional:
                    kwargs = {positional[0].name: target}
        if inspect.iscoroutinefunction(fn):
            result = asyncio.run(fn(**kwargs))
        else:
            result = fn(**kwargs)
            if inspect.isawaitable(result):
                result = asyncio.run(result)
    except Exception as exc:
        raise RuntimeError(f"{type(exc).__name__}: {exc}") from exc
    if result is None:
        return []
    if not isinstance(result, list):
        result = list(result)
    entries: list[SearchResult] = []
    for item in result:
        if isinstance(item, SearchResult):
            entries.append(item)
        elif isinstance(item, dict) and item.get("url"):
            entries.append(SearchResult(**{k: v for k, v in item.items() if k in SearchResult.__dataclass_fields__}))
    return entries


def call_plugin_source(fn: Callable[..., Any], target: str, config: Config | None,
                       timeout: float, queries: list[str] | None) -> list[SearchResult]:
    return _call_plugin_source(fn, target, config, timeout, queries)


def load_plugins(config: Config | None = None, extra_paths: Iterable[str | Path] | None = None,
                 *, include_workspace: bool = True) -> PluginManager:
    """Loads local plugin files. Errors are isolated per plugin."""
    manager = PluginManager()
    paths = _collect_paths(config, extra_paths, include_workspace)
    file_entries: list[tuple[Path, str, str | None]] = []
    for path in paths:
        if path.is_file():
            file_entries.append((path, str(path), None))
        elif path.is_dir():
            for file_path in _iter_plugin_files(path):
                stem = file_path.stem
                file_entries.append((file_path, str(file_path.parent), stem))
        elif str(path):
            manager.errors.append({"path": str(path), "error": "plugin path not found"})
    seen_files: set[str] = set()
    for file_path, origin, origin_name in file_entries:
        key = str(file_path.resolve()) if file_path.exists() else str(file_path)
        if key in seen_files:
            continue
        seen_files.add(key)
        if not file_path.exists():
            manager.errors.append({"path": str(file_path), "error": "plugin file not found"})
            continue
        module_hash = hashlib.sha1(key.encode("utf-8", "ignore")).hexdigest()[:10]
        module_name = f"dorkhit_plugin_{file_path.stem}_{module_hash}"
        try:
            spec = importlib.util.spec_from_file_location(module_name, file_path)
            if spec is None or spec.loader is None:
                raise RuntimeError("could not create module spec")
            module = importlib.util.module_from_spec(spec)
            sys.modules[module_name] = module
            try:
                spec.loader.exec_module(module)
            except Exception:
                sys.modules.pop(module_name, None)
                raise
        except Exception as exc:
            manager.errors.append({"path": str(file_path), "error": f"{type(exc).__name__}: {exc}"})
            continue
        plugin_name = str(getattr(module, "PLUGIN_NAME", "") or file_path.stem).strip()
        version = str(getattr(module, "PLUGIN_VERSION", "") or "0.0.0")
        description_raw = str(getattr(module, "DESCRIPTION", "") or "").strip()
        if not description_raw:
            doc = str(getattr(module, "__doc__", "") or "").strip()
            description_raw = doc.splitlines()[0].strip() if doc else ""
        description = description_raw
        api = PluginAPI(plugin_name=plugin_name, plugin_path=str(file_path))
        try:
            register = getattr(module, "register", None)
            if callable(register):
                returned = register(api)
                if returned is not None:
                    api.errors.append("register(api) return value is ignored")
            module_dorks = getattr(module, "DORKS", None)
            if module_dorks is None:
                getter = getattr(module, "get_dorks", None)
                if callable(getter):
                    module_dorks = getter()
            if module_dorks is not None:
                if callable(module_dorks) and not isinstance(module_dorks, (list, tuple)):
                    module_dorks = module_dorks()
                api.add_dorks(module_dorks)
            module_sources = getattr(module, "SOURCES", None)
            if module_sources is None:
                getter = getattr(module, "get_sources", None)
                if callable(getter):
                    module_sources = getter()
            if isinstance(module_sources, dict):
                for source_name, source_fn in module_sources.items():
                    api.add_source(str(source_name), source_fn)
            elif callable(module_sources):
                module_sources = module_sources()
                if isinstance(module_sources, dict):
                    for source_name, source_fn in module_sources.items():
                        api.add_source(str(source_name), source_fn)
        except Exception as exc:
            api.errors.append(f"register: {type(exc).__name__}: {exc}")
        loaded = LoadedPlugin(
            name=plugin_name, version=version, description=description,
            path=str(file_path), dorks=list(api.dorks), sources=sorted(api.sources),
            errors=list(api.errors),
        )
        if not api.dorks and not api.sources and not api.errors:
            loaded.errors.append("plugin registered no dorks or sources")
        manager.plugins.append(loaded)
        for dork in api.dorks:
            manager.dorks.append(dork)
        for source_name, source_fn in api.sources.items():
            if source_name in manager.sources:
                loaded.errors.append(f"source '{source_name}' already provided by another plugin")
                manager.errors.append({"path": str(file_path), "error": f"duplicate source '{source_name}'"})
                continue
            manager.sources[source_name] = source_fn
        for err in api.errors:
            manager.errors.append({"path": str(file_path), "error": err})
    return manager


__all__ = [
    "PluginAPI", "LoadedPlugin", "PluginManager", "load_plugins", "call_plugin_source",
    "RESERVED_SOURCE_NAMES",
]
