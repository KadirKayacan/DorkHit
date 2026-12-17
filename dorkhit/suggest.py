"""Smart target-specific dork suggestions.

Combines domain heuristics (brand, TLD/language, observed inventory paths and
technologies) with catalog relevance scoring to propose high-value queries that
are tailored to a specific target.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Iterable

from .config import Config
from .models import SearchResult
from .query import apply_scope, normalize_query_text, validate_query
from .utils import beautiful_host, normalize_domain, root_domain, urlsplit

_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}

_TECH_PATTERNS: list[tuple[str, tuple[str, ...]]] = [
    ("wordpress", ("wp-content", "wp-includes", "wp-json", "wp-admin", "wp-login")),
    ("drupal", ("drupal", "sites/default/files")),
    ("joomla", ("joomla", "option=com_")),
    ("magento", ("magento", "/static/version", "/frontend/")),
    ("shopify", ("cdn.shopify.com", "myshopify")),
    ("graphql", ("graphql", "graphiql")),
    ("swagger", ("swagger", "openapi", "api-docs")),
    ("actuator", ("actuator/env", "actuator/heapdump", "actuator/mappings", "/actuator")),
    ("jenkins", ("jenkins",)),
    ("phpmyadmin", ("phpmyadmin", "pma/")),
    ("gitlab", ("gitlab",)),
    ("nextjs", ("_next/static", "__next_data__")),
    ("laravel", ("laravel", "telescope")),
    ("grafana", ("grafana",)),
    ("kibana", ("kibana",)),
    ("git-exposed", ("/.git/", ".git/config", ".git/head")),
]

_PATH_SIGNALS: list[tuple[str, tuple[str, ...]]] = [
    ("admin", ("/admin", "/wp-admin", "/administrator", "/cpanel", "/panel")),
    ("login", ("/login", "/signin", "/auth", "/session")),
    ("api", ("/api", "/api/", "/v1/", "/v2/", "/rest/")),
    ("uploads", ("/uploads", "/upload", "/files", "/media")),
    ("backup", ("backup", ".bak", "backup.zip", "backup.sql", ".old", "dump.sql")),
    ("config", (".env", "config", "settings", ".yml", ".yaml", ".ini", ".conf")),
    ("dev", ("/dev", "/staging", "/test", "/uat", "/old", "/sandbox", "/beta")),
    ("secrets", (".git", ".svn", ".htpasswd", "id_rsa", ".pem", ".key", "credentials")),
]

_LANGUAGE_QUERIES: dict[str, tuple[str, str]] = {
    ".tr": ("tr", '("şifre" | "kullanıcı adı" | "yönetim paneli" | "fatura" | "sözleşme" | "gizli")'),
    ".de": ("de", '("passwort" | "benutzer" | "rechnung" | "vertraulich" | "geheim")'),
    ".at": ("de", '("passwort" | "benutzer" | "rechnung" | "vertraulich" | "geheim")'),
    ".ch": ("de", '("passwort" | "benutzer" | "rechnung" | "vertraulich" | "geheim")'),
    ".fr": ("fr", '("mot de passe" | "identifiant" | "facture" | "confidentiel" | "secret")'),
    ".be": ("fr", '("mot de passe" | "identifiant" | "facture" | "confidentiel" | "secret")'),
    ".es": ("es", '("contraseña" | "usuario" | "factura" | "confidencial" | "secreto")'),
    ".mx": ("es", '("contraseña" | "usuario" | "factura" | "confidencial" | "secreto")'),
    ".ar": ("es", '("contraseña" | "usuario" | "factura" | "confidencial" | "secreto")'),
    ".ru": ("ru", '("пароль" | "логин" | "конфиденциально" | "база данных" | "секрет")'),
    ".ua": ("ru", '("пароль" | "логін" | "конфіденційно" | "база даних")'),
    ".by": ("ru", '("пароль" | "логин" | "конфиденциально" | "база данных")'),
    ".kz": ("ru", '("пароль" | "логин" | "конфиденциально" | "база данных")'),
    ".br": ("pt", '("senha" | "usuário" | "confidencial" | "fatura" | "segredo")'),
    ".pt": ("pt", '("senha" | "utilizador" | "confidencial" | "fatura" | "segredo")'),
    ".nl": ("nl", '("wachtwoord" | "gebruiker" | "vertrouwelijk" | "factuur")'),
    ".it": ("it", '("password" | "utente" | "riservato" | "fattura")'),
    ".pl": ("pl", '("hasło" | "użytkownik" | "poufne" | "faktura")'),
}


@dataclass
class DorkSuggestion:
    query: str
    title: str
    category: str = "Targeted"
    severity: str = "medium"
    reason: str = ""
    score: float = 0.0
    tags: list[str] = field(default_factory=list)
    source: str = "suggestion"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _domain_parts(target: str) -> tuple[str, str, str, str]:
    domain = normalize_domain(target) or str(target or "").strip().lower()
    root = root_domain(domain) or domain
    labels = [part for part in domain.split(".") if part]
    brand = labels[-3] if len(labels) >= 3 and labels[-2] in ("com", "co", "org", "net", "gov", "edu") and len(labels[-1]) == 2 else (labels[-2] if len(labels) >= 2 else (labels[0] if labels else ""))
    if root:
        root_labels = root.split(".")
        brand = root_labels[0] if root_labels else brand
    if not brand or len(brand) < 2:
        brand = (labels[0] if labels else domain)
    tld = "." + labels[-1] if labels else ""
    return domain, root, brand, tld


def _signals_from_inventory(entries: Iterable[SearchResult] | None) -> tuple[set[str], set[str], set[str]]:
    tech: set[str] = set()
    path_signals: set[str] = set()
    observed_terms: set[str] = set()
    for entry in entries or []:
        url = str(getattr(entry, "url", "") or "")
        title = str(getattr(entry, "title", "") or "")
        snippet = str(getattr(entry, "snippet", "") or "")
        low = f"{url} {title} {snippet}".lower()
        for name, needles in _TECH_PATTERNS:
            if any(n in low for n in needles):
                tech.add(name)
                observed_terms.add(name)
        try:
            path = urlsplit(url).path.lower()
        except ValueError:
            path = ""
        for name, needles in _PATH_SIGNALS:
            if any(n in path or n in url.lower() for n in needles):
                path_signals.add(name)
                observed_terms.add(name)
        for key in ("query", "topic"):
            val = str((getattr(entry, "metadata", {}) or {}).get(key) or "").lower()
            if val:
                observed_terms.add(val[:40])
    return tech, path_signals, observed_terms


def _add(out: list[DorkSuggestion], seen: set[str], target_domain: str, query: str, title: str,
         category: str, severity: str, reason: str, score: float, tags: list[str] | None = None) -> None:
    query = apply_scope(normalize_query_text(query), target_domain, "site")
    if not query:
        return
    key = query.lower()
    if key in seen:
        return
    if any(issue.level == "error" for issue in validate_query(query)):
        return
    seen.add(key)
    out.append(DorkSuggestion(
        query=query, title=title, category=category, severity=severity, reason=reason,
        score=round(score, 2), tags=list(tags or []),
    ))


def generate_suggestions(target: str, config: Config | None = None, *,
                         inventory: Iterable[SearchResult] | None = None,
                         limit: int = 15) -> list[DorkSuggestion]:
    """Returns target-specific dork suggestions ordered by relevance score."""
    domain, root, brand, tld = _domain_parts(target)
    if not domain:
        return []
    tech, path_signals, observed = _signals_from_inventory(inventory)
    inventory_list = list(inventory or [])
    out: list[DorkSuggestion] = []
    seen: set[str] = set()

    # 1) Domain/brand intelligence — always available, no network required.
    if len(brand) >= 2:
        _add(out, seen, domain,
             f'"{brand}" (ext:pdf | ext:docx | ext:xlsx | ext:pptx)',
             f"{brand} documents", "Documents", "medium",
             "Public documents mentioning the brand may leak internal data", 68, ["brand", "documents"])
        _add(out, seen, domain,
             f'"{brand}" (ext:env | ext:sql | ext:bak | ext:log | ext:old)',
             f"{brand} backup and config files", "Backups & Secrets", "high",
             "Brand-specific backup/config filenames are high-value exposure candidates", 78,
             ["brand", "backup", "secret"])
        _add(out, seen, domain,
             f'intitle:"{brand}" (inurl:admin | inurl:login | inurl:panel | inurl:yonetim)',
             f"{brand} admin and login panels", "Login & Admin Panels", "medium",
             "Branded admin/login portals are common audit entry points", 55,
             ["brand", "admin", "login"])
        _add(out, seen, domain,
             f'"{brand}" (site:github.com | site:gitlab.com) (password | api_key | secret | token)',
             f"{brand} source-code leaks", "Code & Repositories", "high",
             "Public code repositories may contain credentials or internal URLs for the brand", 72,
             ["brand", "code", "secret"])
        _add(out, seen, domain,
             f'"{brand}" (site:s3.amazonaws.com | site:storage.googleapis.com | site:blob.core.windows.net)',
             f"{brand} cloud storage buckets", "Cloud Storage", "high",
             "Publicly indexed cloud buckets often expose backups and customer data", 70,
             ["brand", "cloud"])
        _add(out, seen, root,
             'inurl:dev | inurl:staging | inurl:test | inurl:uat | inurl:old | inurl:backup',
             f"{brand} non-production environments", "Exposure Surface", "medium",
             "Staging/dev environments frequently contain weaker controls than production", 60,
             ["environment", "staging"])

    # 2) TLD / language-specific keyword patterns.
    lang = _LANGUAGE_QUERIES.get(tld.lower())
    if lang:
        lang_code, terms = lang
        _add(out, seen, domain,
             f"{terms} (ext:pdf | ext:docx | ext:xlsx | ext:csv | ext:txt | ext:log)",
             f"{brand} local-language document leaks ({lang_code})",
             "Documents", "medium",
             f".{tld.lstrip('.')} target: local-language confidential/password keywords ({lang_code})",
             66, ["language", lang_code])

    # 3) Inventory/technology-aware suggestions (when discovery data is available).
    if tech:
        tech_reason = "Detected technologies in target URL inventory: " + ", ".join(sorted(tech))
        if "wordpress" in tech:
            _add(out, seen, domain,
                 "inurl:wp-content (inurl:uploads | inurl:plugins | inurl:themes) (ext:zip | ext:log | ext:bak)",
                 "WordPress content and backup exposure", "CMS", "high",
                 tech_reason, 86, ["wordpress", "cms"])
            _add(out, seen, domain,
                 'inurl:wp-json intext:"name" | inurl:wp-config.php.bak | inurl:wp-config.txt',
                 "WordPress REST/config exposure", "CMS", "high", tech_reason, 80, ["wordpress"])
        if "drupal" in tech:
            _add(out, seen, domain, "inurl:sites/default/files (ext:sql | ext:zip | ext:tar | ext:log)",
                 "Drupal public files directory", "CMS", "high", tech_reason, 82, ["drupal"])
        if "joomla" in tech:
            _add(out, seen, domain, "inurl:configuration.php.bak | inurl:administrator (inurl:index.php)",
                 "Joomla configuration/admin exposure", "CMS", "high", tech_reason, 80, ["joomla"])
        if "magento" in tech:
            _add(out, seen, domain, "inurl:env.php | inurl:local.xml | inurl:downloader | intext:mage",
                 "Magento configuration exposure", "CMS", "high", tech_reason, 80, ["magento"])
        if "shopify" in tech:
            _add(out, seen, domain, "inurl:collections (inurl:products | ext:json) | inurl:admin",
                 "Shopify storefront/admin paths", "CMS", "medium", tech_reason, 62, ["shopify"])
        if "graphql" in tech:
            _add(out, seen, domain, "inurl:graphql (inurl:graphiql | inurl:playground | intext:introspection)",
                 "Exposed GraphQL interface", "API", "high", tech_reason, 84, ["graphql", "api"])
        if "swagger" in tech:
            _add(out, seen, domain, "inurl:swagger (inurl:index.html | inurl:ui) | inurl:openapi.json | inurl:api-docs",
                 "Swagger/OpenAPI documentation", "API", "medium", tech_reason, 70, ["swagger", "api"])
        if "actuator" in tech:
            _add(out, seen, domain, "inurl:actuator (env | heapdump | mappings | beans | configprops)",
                 "Spring Boot Actuator endpoints", "API", "critical", tech_reason, 90,
                 ["actuator", "java", "secret"])
        if "jenkins" in tech:
            _add(out, seen, domain, 'intitle:"Dashboard [Jenkins]" | inurl:jnlpJars/jenkins-cli.jar',
                 "Jenkins panel exposure", "DevOps", "high", tech_reason, 76, ["jenkins", "devops"])
        if "phpmyadmin" in tech:
            _add(out, seen, domain, 'intitle:phpMyAdmin | inurl:phpmyadmin/index.php | inurl:pma',
                 "phpMyAdmin panel exposure", "Database", "high", tech_reason, 76, ["phpmyadmin", "database"])
        if "gitlab" in tech:
            _add(out, seen, domain, 'inurl:/users/sign_in | intitle:"GitLab" | inurl:/-/metrics',
                 "GitLab instance exposure", "DevOps", "medium", tech_reason, 68, ["gitlab", "devops"])
        if "nextjs" in tech:
            _add(out, seen, domain, "inurl:_next/static (ext:js.map | ext:map) | inurl:__NEXT_DATA__",
                 "Next.js source map/build exposure", "Web", "medium", tech_reason, 64, ["nextjs"])
        if "laravel" in tech:
            _add(out, seen, domain, "inurl:telescope | inurl:.env (intext:APP_KEY | intext:APP_DEBUG)",
                 "Laravel debug/telescope exposure", "Web", "high", tech_reason, 82, ["laravel"])
        if "grafana" in tech:
            _add(out, seen, domain, 'intitle:"Grafana" | inurl:/d/ | inurl:api/dashboards',
                 "Grafana dashboards exposure", "DevOps", "medium", tech_reason, 68, ["grafana", "devops"])
        if "kibana" in tech:
            _add(out, seen, domain, 'intitle:"Kibana" | inurl:app/kibana | inurl:5601',
                 "Kibana dashboards exposure", "DevOps", "medium", tech_reason, 68, ["kibana", "devops"])
        if "git-exposed" in tech:
            _add(out, seen, domain, "inurl:.git (config | HEAD | index | logs) | intext:repositoryformatversion",
                 "Exposed Git metadata", "Source & Secrets", "critical", tech_reason, 92,
                 ["git", "secret"])

    if path_signals:
        path_reason = "Observed URL path signals in inventory: " + ", ".join(sorted(path_signals))
        if "admin" in path_signals or "login" in path_signals:
            _add(out, seen, domain, "inurl:admin (ext:bak | ext:old | ext:zip | ext:log) | inurl:login (intext:password)",
                 "Admin/login path follow-up", "Login & Admin Panels", "medium", path_reason, 64,
                 ["admin", "login"])
        if "api" in path_signals:
            _add(out, seen, domain, "inurl:api (ext:json | ext:yaml | ext:yml | inurl:v1 | inurl:v2) | inurl:swagger",
                 "API schema and endpoint exposure", "API", "medium", path_reason, 66, ["api"])
        if "uploads" in path_signals:
            _add(out, seen, domain, "inurl:uploads (ext:pdf | ext:docx | ext:xlsx | ext:zip | ext:sql | ext:log)",
                 "Uploads directory content exposure", "Uploads", "medium", path_reason, 68, ["uploads"])
        if "backup" in path_signals:
            _add(out, seen, domain, "inurl:backup (ext:zip | ext:tar.gz | ext:sql | ext:bak) | inurl:dump.sql",
                 "Backup file follow-up", "Backups & Secrets", "high", path_reason, 78, ["backup"])
        if "config" in path_signals:
            _add(out, seen, domain, "inurl:config (ext:env | ext:json | ext:yml | ext:bak) | inurl:.env",
                 "Configuration file follow-up", "Configuration & Secrets", "high", path_reason, 76,
                 ["config", "secret"])
        if "dev" in path_signals:
            _add(out, seen, domain, "inurl:dev (inurl:admin | inurl:login | ext:env | ext:bak) | inurl:staging",
                 "Dev/staging environment follow-up", "Exposure Surface", "medium", path_reason, 64, ["dev"])
        if "secrets" in path_signals:
            _add(out, seen, domain, "inurl:.git/HEAD | inurl:.env | inurl:id_rsa | inurl:.htpasswd | inurl:.pem",
                 "Secret artifact follow-up", "Source & Secrets", "critical", path_reason, 86,
                 ["secret", "git"])

    if inventory_list:
        # Inventory-driven high-cardinality filetype checks.
        exts = sorted({str(e.filetype).lower() for e in inventory_list if getattr(e, "filetype", "")})
        interesting = [ext for ext in exts if ext in ("sql", "env", "bak", "log", "zip", "tar", "gz", "json", "xml", "yml", "yaml", "ini", "conf", "csv", "xlsx", "pdf")]
        if interesting:
            sample = interesting[:8]
            alt = " | ".join(f"ext:{ext}" for ext in sample)
            _add(out, seen, domain, f"{alt} (\"{brand}\" | intext:password | intext:secret | intext:api_key)",
                 "Sensitive filetype follow-up", "Exposure Surface", "medium",
                 "File types observed in target inventory: " + ", ".join(sample), 62,
                 ["inventory", "filetype"])

    # 4) Catalog relevance: score built-in/custom/plugin dorks against detected signals.
    if config is not None:
        try:
            from .dorks.catalog import DorkCatalog
            catalog = DorkCatalog(config)
            pool = catalog.search(profile="full", source="builtin")
        except Exception:
            pool = []
        signal_tokens = {token.lower() for token in observed} | {s.lower() for s in path_signals}
        scored: list[tuple[float, Any]] = []
        for dork in pool:
            haystack = " ".join([dork.title, dork.category, dork.query, " ".join(dork.tags)]).lower()
            score = 0.0
            matched = [tok for tok in signal_tokens if tok and tok in haystack]
            if matched:
                score += 5.0 + min(3.0, 0.75 * len(matched))
            if dork.severity.lower() in ("critical", "high"):
                score += 1.5
            if any(tag in haystack for tag in ("secret", "config", "backup", "exposure", "api")):
                score += 0.8
            if inventory_list and any(tag in haystack for tag in ("backup", "config", "listing", "log", "sensitive")):
                score += 0.6
            if score >= 4.0:
                scored.append((score, dork, matched))
        scored.sort(key=lambda item: (-item[0], -_SEVERITY_RANK.get(item[1].severity.lower(), 0), item[1].id))
        for score, dork, matched in scored:
            if sum(1 for s in out if s.source == "suggestion" and s.category == dork.category) > 8:
                continue
            scope_mode = dork.mode if dork.mode in ("site", "inurl") else "site"
            query = apply_scope(dork.query, target, scope_mode)
            reason = "Catalog match"
            if matched:
                reason += " for signals: " + ", ".join(sorted(matched)[:4])
            _add(out, seen, domain, query, dork.title, dork.category, dork.severity,
                 reason, min(58.0 + score, 88.0), list(dork.tags))
            if len(out) >= max(limit * 2, 30):
                break

    # De-duplicate near-identical generated queries and sort by score.
    out.sort(key=lambda s: (-s.score, -_SEVERITY_RANK.get(s.severity.lower(), 0), s.title))
    return out[: max(1, int(limit or 15))]


def suggestions_to_query_items(suggestions: Iterable[DorkSuggestion]) -> list[Any]:
    from .models import QueryItem
    items: list[QueryItem] = []
    for s in suggestions:
        items.append(QueryItem(
            query=s.query, source="suggestion", dork_id="SUGGEST", title=s.title,
            category=s.category, severity=s.severity, mode="site", tags=list(s.tags) + ["suggested", s.reason[:80]],
        ))
    return items


__all__ = ["DorkSuggestion", "generate_suggestions", "suggestions_to_query_items"]
