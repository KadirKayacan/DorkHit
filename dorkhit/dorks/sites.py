"""SiteDorks tarzi hazir site koleksiyonlari ve CSV ice aktarma."""

from __future__ import annotations

import csv
import io
from pathlib import Path

SITE_CATEGORIES: dict[str, list[str]] = {
    "cloud": [
        "s3.amazonaws.com", "storage.googleapis.com", "blob.core.windows.net",
        "digitaloceanspaces.com", "firebaseio.com", "cloudfront.net",
        "azurewebsites.net", "herokuapp.com", "vercel.app", "netlify.app",
        "render.com", "fly.dev", "backblazeb2.com", "wasabisys.com",
        "r2.cloudflarestorage.com", "appspot.com",
    ],
    "dev": [
        "github.com", "gitlab.com", "bitbucket.org", "codeberg.org", "gitea.com",
        "sourceforge.net", "stackoverflow.com", "stackshare.io", "npmjs.com",
        "pypi.org", "hub.docker.com", "jfrog.io", "sonarcloud.io", "readthedocs.io",
        "gist.github.com", "gitlab.io", "github.io",
    ],
    "paste": [
        "pastebin.com", "paste.ee", "justpaste.it", "rentry.co", "controlc.com",
        "ideone.com", "codepen.io", "jsfiddle.net", "replit.com", "gist.github.com",
        "ghostbin.co", "hackmd.io", "write.as", "paste.centos.org", "dpaste.org",
    ],
    "docs": [
        "docs.google.com", "drive.google.com", "scribd.com", "slideshare.net",
        "notion.site", "notion.so", "readthedocs.io", "gitbook.io", "calameo.com",
        "issuu.com", "yumpu.com", "docs.microsoft.com", "dropbox.com",
    ],
    "social": [
        "linkedin.com", "twitter.com", "x.com", "facebook.com", "instagram.com",
        "reddit.com", "youtube.com", "tiktok.com", "pinterest.com", "t.me",
        "medium.com", "quora.com", "news.ycombinator.com", "threads.net",
        "mastodon.social", "vk.com", "weibo.com",
    ],
    "forms": [
        "forms.gle", "typeform.com", "jotform.com", "forms.office.com",
        "surveymonkey.com", "airtable.com", "trello.com", "miro.com",
        "figma.com", "canva.com", "lucidchart.com", "docs.google.com",
    ],
    "fin": [
        "crunchbase.com", "pitchbook.com", "bloomberg.com", "glassdoor.com",
        "indeed.com", "f6s.com", "wellfound.com", "kariyer.net", "secretcv.com",
        "emlakjet.com", "sahibinden.com",
    ],
    "ai": [
        "chatgpt.com", "chat.openai.com", "claude.ai", "perplexity.ai",
        "huggingface.co", "replicate.com", "civitai.com", "poe.com",
        "character.ai", "grok.com", "gemini.google.com", "notebooklm.google.com",
    ],
    "storage": [
        "dropbox.com", "box.com", "mega.nz", "mediafire.com", "wetransfer.com",
        "onedrive.live.com", "4shared.com", "drive.google.com", "sendspace.com",
    ],
    "orgs": [
        "atlassian.net", "trello.com", "wordpress.com", "blogspot.com",
        "medium.com", "github.io", "gitlab.io", "netlify.app", "vercel.app",
        "herokuapp.com", "azurewebsites.net", "readthedocs.io",
    ],
    "comm": [
        "discord.com", "discord.gg", "t.me", "telegram.me", "zoom.us",
        "whereby.com", "meet.google.com", "teams.microsoft.com",
    ],
    "shortener": [
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "buff.ly",
        "is.gd", "cutt.ly", "rb.gy", "shorturl.at", "t.ly", "rebrand.ly",
        "tiny.cc", "lnkd.in",
    ],
    "edu": [
        "coursera.org", "udemy.com", "edx.org", "khanacademy.org",
        "researchgate.net", "academia.edu", "scribd.com", "slideplayer.com",
    ],
    "tr": [
        "kariyer.net", "sahibinden.com", "hepsiburada.com", "trendyol.com",
        "yemeksepeti.com", "getir.com", "mynet.com", "hurriyet.com.tr",
        "milliyet.com.tr", "ntv.com.tr", "ekşi.io", "eksisozluk.com",
    ],
}

SITEDORKS_URL = "https://raw.githubusercontent.com/Zarcolio/sitedorks/master/csv/WorldWide.csv"


def category_names() -> list[str]:
    return sorted(SITE_CATEGORIES)


def get_sites(categories: list[str] | None = None, extra_sites: list[str] | None = None) -> list[str]:
    """Istenen kategorilerdeki (bos ise tumu) tekil site listesini dondurur."""
    out: list[str] = []
    seen: set[str] = set()

    def add(domain: str) -> None:
        value = (domain or "").strip().lower().strip(".")
        if value and value not in seen:
            seen.add(value)
            out.append(value)

    cats = categories or category_names()
    for cat in cats:
        key = cat.strip().lower()
        if key in SITE_CATEGORIES:
            for domain in SITE_CATEGORIES[key]:
                add(domain)
        elif key in ("all", "hepsi", "*"):
            for values in SITE_CATEGORIES.values():
                for domain in values:
                    add(domain)
    for domain in extra_sites or []:
        add(domain)
    return out


def load_sites_file(path: str | Path) -> list[tuple[str, str]]:
    """CSV (domain,kategori) veya satir bazli metin dosyasindan siteleri okur."""
    file_path = Path(path).expanduser()
    if not file_path.exists():
        raise FileNotFoundError(f"Site dosyasi bulunamadi: {file_path}")
    text = file_path.read_text(encoding="utf-8", errors="ignore")
    rows: list[tuple[str, str]] = []
    seen: set[str] = set()
    sample = "\n".join(text.splitlines()[:20])
    is_csv = "," in sample
    if is_csv:
        reader = csv.reader(io.StringIO(text))
        for row in reader:
            if not row or row[0].strip().startswith("#") or not row[0].strip():
                continue
            domain = row[0].strip().lower()
            category = row[1].strip().lower() if len(row) > 1 and row[1].strip() else "custom"
            if not domain or " " in domain:
                # Baslik satiri veya aciklama olabilir
                continue
            if domain not in seen:
                seen.add(domain)
                rows.append((domain, category))
    else:
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            domain = line.split()[0].strip().lower()
            if domain not in seen:
                seen.add(domain)
                rows.append((domain, "custom"))
    return rows


def load_sitedorks_csv(path: str | Path) -> dict[str, list[str]]:
    """sitedorks WorldWide.csv formatindan kategori -> domain haritasi uretir."""
    result: dict[str, list[str]] = {}
    for domain, category in load_sites_file(path):
        result.setdefault(category or "custom", []).append(domain)
    return result


def fetch_sitedorks(dest: Path, timeout: float = 25.0) -> int:
    """Zarcolio/sitedorks WorldWide.csv dosyasini indirir (GPL-3.0, veri listesi)."""
    import requests

    response = requests.get(SITEDORKS_URL, timeout=timeout, headers={"User-Agent": "DorkHit/1.0"})
    response.raise_for_status()
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(response.text, encoding="utf-8")
    return len(load_sites_file(dest))
