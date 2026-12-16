"""Bagimliliksiz, toleransli kucuk bir HTML DOM cozucu.

BeautifulSoup/lxml kurulumu gerektirmeden arama motoru sonuc sayfalarini
guvenilir bicimde ayristirmak icin yazildi. Bozuk/kapanmamis etiketlere karsi
dayaniklidir ve yalnizca ihtiyac duyulan sorgu yardimcilarini sunar.
"""

from __future__ import annotations

import re
from html.parser import HTMLParser
from typing import Iterable, Iterator

VOID_TAGS = {
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link",
    "meta", "param", "source", "track", "wbr",
}
RAW_TEXT_TAGS = {"script", "style", "template"}
AUTO_CLOSE_SAME = {"p", "li", "option", "tr", "td", "th", "dt", "dd"}
# Bu etiketler acildiginda ustteki <p> kapanmis sayilir.
P_CLOSERS = {
    "address", "article", "aside", "blockquote", "details", "div", "dl",
    "fieldset", "figcaption", "figure", "footer", "form", "h1", "h2", "h3",
    "h4", "h5", "h6", "header", "hgroup", "hr", "main", "menu", "nav", "ol",
    "p", "pre", "section", "table", "ul",
}
_WS_RE = re.compile(r"\s+")


class Node:
    """Basit DOM dugumu. `tag` bos ise metin dugumudur."""

    __slots__ = ("tag", "attrs", "children", "parent", "text")

    def __init__(self, tag: str = "", attrs: dict[str, str] | None = None, parent: "Node | None" = None):
        self.tag = tag
        self.attrs = attrs or {}
        self.children: list[Node] = []
        self.parent = parent
        self.text = ""

    # -- gezinme ---------------------------------------------------------
    @property
    def is_text(self) -> bool:
        return self.tag == ""

    def append(self, child: "Node") -> None:
        child.parent = self
        self.children.append(child)

    def get(self, attr: str, default: str = "") -> str:
        value = self.attrs.get(attr)
        return default if value is None else value

    def classes(self) -> set[str]:
        return set(self.get("class").split())

    def has_class(self, name: str) -> bool:
        return name in self.classes()

    def ancestors(self) -> Iterator["Node"]:
        node = self.parent
        while node is not None:
            yield node
            node = node.parent

    def element_children(self) -> list["Node"]:
        return [c for c in self.children if not c.is_text]

    def iter_descendants(self) -> Iterator["Node"]:
        for child in self.children:
            yield child
            if not child.is_text:
                yield from child.iter_descendants()

    def _matches(
        self,
        tag: str | None,
        class_: str | Iterable[str] | None,
        id_: str | None,
        attrs: dict[str, str] | None,
        text_contains: str | None,
    ) -> bool:
        if self.is_text:
            return False
        if tag is not None and self.tag != tag.lower():
            return False
        if class_ is not None:
            wanted = {class_} if isinstance(class_, str) else set(class_)
            if not wanted.issubset(self.classes()):
                return False
        if id_ is not None and self.get("id") != id_:
            return False
        if attrs:
            for key, value in attrs.items():
                actual = self.get(key)
                if value is None:
                    if key not in self.attrs:
                        return False
                elif actual != value:
                    return False
        if text_contains is not None and text_contains.lower() not in self.get_text().lower():
            return False
        return True

    def find_all(
        self,
        tag: str | None = None,
        class_: str | Iterable[str] | None = None,
        id_: str | None = None,
        attrs: dict[str, str] | None = None,
        text_contains: str | None = None,
        recursive: bool = True,
        limit: int | None = None,
    ) -> list["Node"]:
        """Eslesen tum dugumleri belge sirasinda dondurur."""
        out: list[Node] = []
        stack: list[Node] = list(reversed(self.children))
        while stack:
            node = stack.pop()
            if node.is_text:
                continue
            if node._matches(tag, class_, id_, attrs, text_contains):
                out.append(node)
                if limit is not None and len(out) >= limit:
                    return out
            if recursive:
                stack.extend(reversed(node.children))
        return out

    def find(
        self,
        tag: str | None = None,
        class_: str | Iterable[str] | None = None,
        id_: str | None = None,
        attrs: dict[str, str] | None = None,
        text_contains: str | None = None,
        recursive: bool = True,
    ) -> "Node | None":
        found = self.find_all(tag=tag, class_=class_, id_=id_, attrs=attrs,
                              text_contains=text_contains, recursive=recursive, limit=1)
        return found[0] if found else None

    def get_text(self, sep: str = " ", strip: bool = True) -> str:
        parts: list[str] = []
        stack: list[Node] = [self]
        while stack:
            node = stack.pop()
            if node.is_text:
                if node.text:
                    parts.append(node.text)
                continue
            if node.tag in RAW_TEXT_TAGS:
                continue
            stack.extend(reversed(node.children))
        text = sep.join(p for p in parts if p)
        if strip:
            text = _WS_RE.sub(" ", text).strip()
        return text

    def closest(self, tag: str | None = None, class_: str | None = None) -> "Node | None":
        node: Node | None = self
        while node is not None:
            if not node.is_text and node._matches(tag, class_, None, None, None):
                return node
            node = node.parent
        return None

    def __repr__(self) -> str:  # pragma: no cover - debug kolayligi
        if self.is_text:
            return f"<text {self.text[:30]!r}>"
        return f"<{self.tag} {self.attrs}>"


class _DomParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.root = Node("#document")
        self.stack: list[Node] = [self.root]

    def _attrs(self, attrs: list[tuple[str, str | None]]) -> dict[str, str]:
        return {k.lower(): ("" if v is None else v) for k, v in attrs}

    def _open(self, tag: str, attrs: dict[str, str]) -> Node:
        # Kaba da olsa yaygin kapanmamis etiketleri otomatik kapat.
        if tag in AUTO_CLOSE_SAME:
            while len(self.stack) > 1 and self.stack[-1].tag == tag:
                self.stack.pop()
        if tag in P_CLOSERS and len(self.stack) > 1 and self.stack[-1].tag == "p":
            self.stack.pop()
        if tag == "tr":
            while len(self.stack) > 1 and self.stack[-1].tag in ("td", "th", "tr"):
                self.stack.pop()
        elif tag in ("td", "th") and len(self.stack) > 1 and self.stack[-1].tag in ("td", "th"):
            self.stack.pop()
        elif tag == "li" and len(self.stack) > 1 and self.stack[-1].tag == "li":
            self.stack.pop()
        node = Node(tag, attrs)
        self.stack[-1].append(node)
        return node

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        node = self._open(tag, self._attrs(attrs))
        if tag not in VOID_TAGS:
            self.stack.append(node)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        self._open(tag, self._attrs(attrs))

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag in VOID_TAGS:
            return
        for i in range(len(self.stack) - 1, 0, -1):
            if self.stack[i].tag == tag:
                del self.stack[i:]
                return

    def handle_data(self, data: str) -> None:
        if not data:
            return
        top = self.stack[-1]
        if top.tag in RAW_TEXT_TAGS:
            return
        text_node = Node("")
        text_node.text = data
        top.append(text_node)


def parse_html(html: str) -> Node:
    """HTML metnini DOM agacina cevirir. Hatali girdide bile bos kok dondurur."""
    if not html:
        return Node("#document")
    parser = _DomParser()
    try:
        parser.feed(html)
        parser.close()
    except Exception:  # pragma: no cover - HTMLParser nadiren patlar
        pass
    return parser.root


def strip_tags(html: str) -> str:
    """Etiketleri temizleyip bosluklari normalize eder (hafif regex yontemi)."""
    if not html:
        return ""
    text = re.sub(r"(?is)<(script|style)[^>]*>.*?</\1>", " ", html)
    text = re.sub(r"(?s)<[^>]+>", " ", text)
    return _WS_RE.sub(" ", text).strip()
