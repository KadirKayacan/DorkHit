"""Example DorkHit plugin: adds a custom dork and a discovery source."""

from __future__ import annotations

from dorkhit.models import Dork, SearchResult

PLUGIN_NAME = "example"
PLUGIN_VERSION = "1.0.0"
DESCRIPTION = "Example plugin demonstrating custom dorks and discovery sources."


def discover_example(target: str, config=None, timeout: float = 10.0, queries=None) -> list[SearchResult]:
    """Return extra target URLs (replace with a real passive source)."""
    return [SearchResult(
        url=f"https://{target}/.well-known/example-plugin",
        title="Example plugin source",
        snippet="URL contributed by the DorkHit example plugin",
        engine="example-plugin",
        metadata={"source_kind": "plugin"},
    )]


def register(api) -> None:
    api.add_dork(Dork(
        id="PLUGIN-EXAMPLE-001",
        title="Plugin example query",
        query="site:{domain} ext:example-plugin",
        category="Plugin",
        mode="site",
        tags=["plugin", "example"],
        severity="medium",
        profiles=["full", "plugin"],
        source="plugin",
    ))
    api.add_source("example", discover_example)
