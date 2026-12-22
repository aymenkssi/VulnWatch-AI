"""
Lecture des flux RSS / Atom de la veille (onglet « Veille RSS »).

Le flux est téléchargé avec requests (délai, proxy système, en-tête
User-Agent), puis analysé par feedparser, qui gère RSS 0.9x / 1.0 / 2.0
et Atom ainsi que les flux mal formés.

Le contenu vient de sites externes : le résumé HTML est réduit à du texte
brut (aucune balise conservée), et seuls les liens http(s) sont gardés.
"""

import calendar
import hashlib
import html
import re
from datetime import datetime, timezone
from html.parser import HTMLParser
from xml.etree import ElementTree

import feedparser
import requests


USER_AGENT = "VulnWatch-AI/1.0 (veille RSS)"
TIMEOUT = (10, 30)
MAX_FEED_BYTES = 10 * 1024 * 1024
SUMMARY_MAX_CHARS = 1500

CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)


class RssError(Exception):
    pass


# =========================================================
# TEXTE BRUT
# =========================================================

class _TextExtractor(HTMLParser):

    BLOCK = {"p", "br", "div", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6", "pre"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts = []
        self.skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self.skip += 1
        elif tag in self.BLOCK:
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self.skip:
            self.skip -= 1
        elif tag in self.BLOCK:
            self.parts.append("\n")

    def handle_data(self, data):
        if not self.skip:
            self.parts.append(data)


def html_to_text(value, max_chars=SUMMARY_MAX_CHARS):
    """HTML -> texte brut, espaces normalisés, tronqué à max_chars."""

    if not value:
        return ""

    parser = _TextExtractor()

    try:
        parser.feed(str(value))
        parser.close()
        text = "".join(parser.parts)
    except Exception:
        text = re.sub(r"<[^>]+>", " ", str(value))

    text = html.unescape(text)
    text = re.sub(r"[ \t\r\f\v]+", " ", text)
    text = re.sub(r"\s*\n\s*", "\n", text).strip()
    text = re.sub(r"\n{3,}", "\n\n", text)

    if len(text) > max_chars:
        text = text[:max_chars].rsplit(" ", 1)[0] + " …"

    return text


def safe_link(value):
    """Lien gardé seulement s'il est en http(s)."""

    value = str(value or "").strip()

    return value if re.match(r"^https?://", value, re.IGNORECASE) else None


def extract_cves(*texts):

    found = []

    for text in texts:

        for match in CVE_PATTERN.findall(str(text or "")):

            cve = match.upper()

            if cve not in found:
                found.append(cve)

    return found


def _to_iso(struct_time):

    if not struct_time:
        return None

    try:
        return datetime.fromtimestamp(
            calendar.timegm(struct_time), tz=timezone.utc
        ).isoformat()
    except (TypeError, ValueError, OverflowError):
        return None


# =========================================================
# TÉLÉCHARGEMENT ET ANALYSE
# =========================================================

def fetch_feed(url, etag=None, modified=None):
    """
    Télécharge et analyse un flux. Retourne un dict :
      {"status": "ok" | "not_modified", "title", "items": [...],
       "etag", "modified"}
    Lève RssError en cas d'échec (réseau, HTTP, contenu illisible).
    `etag` / `modified` : en-têtes de la lecture précédente, pour ne pas
    retélécharger un flux inchangé (HTTP 304).
    """

    if not safe_link(url):
        raise RssError("Adresse de flux invalide (http ou https attendu).")

    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "application/rss+xml, application/atom+xml, application/xml;q=0.9, */*;q=0.8"
    }

    if etag:
        headers["If-None-Match"] = etag

    if modified:
        headers["If-Modified-Since"] = modified

    try:

        with requests.get(url, headers=headers, timeout=TIMEOUT, stream=True) as response:

            if response.status_code == 304:
                return {"status": "not_modified", "title": None, "items": [],
                        "etag": etag, "modified": modified}

            if response.status_code >= 400:
                raise RssError(f"HTTP {response.status_code}")

            chunks = []
            size = 0

            for chunk in response.iter_content(64 * 1024):

                size += len(chunk)

                if size > MAX_FEED_BYTES:
                    raise RssError("Flux trop volumineux (> 10 Mo).")

                chunks.append(chunk)

            content = b"".join(chunks)
            new_etag = response.headers.get("ETag")
            new_modified = response.headers.get("Last-Modified")

    except requests.exceptions.RequestException as error:
        raise RssError(f"Flux injoignable : {error.__class__.__name__}") from error

    parsed = feedparser.parse(content)

    if not parsed.entries and parsed.get("bozo"):
        raise RssError(
            f"Contenu illisible : {parsed.get('bozo_exception') or 'format inconnu'}"
        )

    feed_title = html_to_text((parsed.get("feed") or {}).get("title"), 200) or None

    return {
        "status": "ok",
        "title": feed_title,
        "items": [normalize_entry(entry) for entry in parsed.entries],
        "etag": new_etag,
        "modified": new_modified
    }


def normalize_entry(entry):
    """Entrée feedparser -> article VulnWatch."""

    title = html_to_text(entry.get("title"), 500) or "(sans titre)"
    link = safe_link(entry.get("link"))

    raw_summary = entry.get("summary") or ""

    if not raw_summary and entry.get("content"):
        raw_summary = (entry["content"][0] or {}).get("value") or ""

    summary = html_to_text(raw_summary)

    published = (
        _to_iso(entry.get("published_parsed"))
        or _to_iso(entry.get("updated_parsed"))
        or _to_iso(entry.get("created_parsed"))
    )

    guid = str(entry.get("id") or entry.get("guid") or link or "").strip()

    if not guid:
        guid = "sha1:" + hashlib.sha1(f"{title}|{published}".encode("utf-8")).hexdigest()

    tags = [
        html_to_text(t.get("term"), 80) for t in entry.get("tags") or []
        if t.get("term")
    ]

    return {
        "guid": guid[:500],
        "title": title,
        "link": link,
        "summary": summary,
        "author": html_to_text(entry.get("author"), 200) or None,
        "published": published,
        "tags": tags[:15],
        "cves": extract_cves(title, raw_summary, " ".join(tags))
    }


# =========================================================
# OPML (liste d'abonnements)
# =========================================================

def parse_opml(data):
    """
    Liste d'abonnements OPML (export FeedFlow, Feedly, Inoreader...) ->
    [{"category", "title", "url", "site_url"}]. La catégorie est le
    dossier parent du flux. Lève RssError si le fichier n'est pas un OPML.
    """

    if hasattr(data, "getvalue"):
        data = data.getvalue()

    if isinstance(data, str):
        data = data.encode("utf-8")

    # Pas d'entités ni de DTD dans un OPML : refusées (protection contre
    # les fichiers piégés de type « billion laughs »).
    if b"<!DOCTYPE" in data[:2048].upper() or b"<!ENTITY" in data.upper():
        raise RssError("Fichier OPML refusé : DTD ou entités non autorisées.")

    try:
        root = ElementTree.fromstring(data)
    except ElementTree.ParseError as error:
        raise RssError(f"Fichier OPML illisible : {error}") from error

    if root.tag.lower() != "opml":
        raise RssError("Ce fichier n'est pas un OPML (élément <opml> attendu).")

    feeds = []

    def walk(node, category):

        for outline in node.findall("outline"):

            url = outline.get("xmlUrl") or outline.get("xmlurl")
            label = (outline.get("title") or outline.get("text") or "").strip()

            if url:
                if safe_link(url):
                    feeds.append({
                        "category": category,
                        "title": label or url,
                        "url": url.strip(),
                        "site_url": safe_link(outline.get("htmlUrl"))
                    })
            else:
                walk(outline, label or category)

    body = root.find("body")

    walk(body if body is not None else root, None)

    return feeds
