"""
Stockage de l'onglet « Veille RSS » : flux suivis, articles, CVE citées
et mots-clés surveillés.

Module autonome (comme scan_store) : ses tables sont créées à la demande,
une seule fois par process. Écritures groupées dans une connexion.
"""

import json
from datetime import datetime, timedelta, timezone

from database import get_connection, get_app_config, set_app_config


KEYWORDS_KEY = "rss_keywords"
SYNC_KEY = "rss_feeds"

# Abonnements de départ (export FeedFlow de l'équipe), chargés au premier
# affichage si aucun flux n'est encore configuré.
DEFAULT_FEEDS = [
    ("Fuites de données", "FrenchBreaches - Dernières fuites de données", "https://frenchbreaches.com/feed.xml"),
    ("Veille logiciels SCC", "GLPI Releases", "https://github.com/glpi-project/glpi/releases.atom"),
    ("Veille logiciels SCC", "NodeJS Security Releases", "https://nodejs.org/en/feed/vulnerability.xml"),
    ("Veille logiciels SCC", "PHP Releases", "https://www.php.net/news.rss"),
    ("Veille logiciels SCC", "WordPress Security Releases", "https://wordpress.org/news/category/security/feed"),
    ("Veille logiciels SCC", "WP Rocket releases", "https://github.com/wp-media/wp-rocket/releases.atom"),
    ("News cyber", "The Hacker News", "https://feeds.feedburner.com/TheHackersNews"),
    ("News cyber", "tldrcve: CVEs", "https://tldrcve.com/feed.xml"),
]

# Mots-clés de départ : les logiciels suivis par la catégorie « Veille
# logiciels SCC », plus quelques éditeurs souvent visés. Modifiables dans
# l'onglet.
DEFAULT_KEYWORDS = [
    "GLPI", "PHP", "WordPress", "Node.js", "WP Rocket",
    "Fortinet", "Ivanti", "Citrix", "VMware", "Exchange", "SharePoint"
]

_TABLES_READY = False


def _now():

    return datetime.now(timezone.utc).isoformat()


# =========================================================
# SCHÉMA
# =========================================================

def ensure_rss_tables():

    global _TABLES_READY

    if _TABLES_READY:
        return

    conn = get_connection()

    conn.execute("""
        CREATE TABLE IF NOT EXISTS rss_feeds (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            category TEXT,
            title TEXT NOT NULL,
            url TEXT NOT NULL UNIQUE,
            active INTEGER DEFAULT 1,
            etag TEXT,
            last_modified TEXT,
            last_fetch_at TEXT,
            last_status TEXT,
            last_error TEXT,
            item_count INTEGER DEFAULT 0,
            added_at TEXT
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS rss_items (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            feed_id INTEGER NOT NULL,
            guid TEXT NOT NULL,
            title TEXT,
            link TEXT,
            summary TEXT,
            author TEXT,
            tags_json TEXT,
            published TEXT,
            fetched_at TEXT,
            reviewed INTEGER DEFAULT 0,
            reviewed_by TEXT,
            reviewed_at TEXT,
            starred INTEGER DEFAULT 0,
            UNIQUE (feed_id, guid)
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS rss_item_cves (
            item_id INTEGER NOT NULL,
            cve_id TEXT NOT NULL,
            UNIQUE (item_id, cve_id)
        )
    """)

    for sql in (
        "CREATE INDEX IF NOT EXISTS idx_rss_items_published ON rss_items(published)",
        "CREATE INDEX IF NOT EXISTS idx_rss_items_feed ON rss_items(feed_id)",
        "CREATE INDEX IF NOT EXISTS idx_rss_item_cves_cve ON rss_item_cves(cve_id)"
    ):
        conn.execute(sql)

    conn.commit()
    conn.close()

    _TABLES_READY = True


# =========================================================
# FLUX
# =========================================================

def seed_default_feeds():
    """Abonnements de départ, seulement si aucun flux n'existe."""

    ensure_rss_tables()

    conn = get_connection()

    empty = conn.execute("SELECT COUNT(*) AS n FROM rss_feeds").fetchone()["n"] == 0

    if empty:
        for category, title, url in DEFAULT_FEEDS:
            conn.execute(
                "INSERT OR IGNORE INTO rss_feeds (category, title, url, active, added_at) "
                "VALUES (?, ?, ?, 1, ?)",
                (category, title, url, _now())
            )
        conn.commit()

    conn.close()

    return empty


def get_feeds(active_only=False):

    ensure_rss_tables()

    conn = get_connection()

    rows = conn.execute(
        "SELECT f.*, (SELECT COUNT(*) FROM rss_items i WHERE i.feed_id = f.id) AS stored_items "
        "FROM rss_feeds f "
        + ("WHERE f.active = 1 " if active_only else "")
        + "ORDER BY f.category COLLATE NOCASE, f.title COLLATE NOCASE"
    ).fetchall()

    conn.close()

    return [dict(r) for r in rows]


def import_feeds(feeds):
    """
    Ajoute des flux ({category, title, url}) ; un flux déjà suivi (même
    adresse) est ignoré. Retourne (ajoutés, déjà présents).
    """

    ensure_rss_tables()

    conn = get_connection()

    added = 0

    for feed in feeds:

        cursor = conn.execute(
            "INSERT OR IGNORE INTO rss_feeds (category, title, url, active, added_at) "
            "VALUES (?, ?, ?, 1, ?)",
            (feed.get("category"), feed.get("title") or feed["url"], feed["url"], _now())
        )

        added += cursor.rowcount

    conn.commit()
    conn.close()

    return added, len(feeds) - added


def save_feeds(rows):
    """
    Remplace la liste des flux par `rows` (id / category / title / url /
    active ; id None pour un nouveau flux). Un flux retiré est supprimé
    avec ses articles. Lève ValueError si la saisie est invalide.
    """

    from collectors.rss import safe_link

    ensure_rss_tables()

    cleaned = []
    seen = set()

    for row in rows:

        url = (row.get("url") or "").strip()
        title = (row.get("title") or "").strip()

        if not url and not title:
            continue

        if not safe_link(url):
            raise ValueError(f"Adresse invalide pour « {title or url} » : http(s) attendu.")

        if url.lower() in seen:
            raise ValueError(f"Flux en double : {url}")

        seen.add(url.lower())

        row_id = row.get("id")
        row_id = int(row_id) if row_id not in (None, "") else None

        cleaned.append((
            row_id, (row.get("category") or "").strip() or None,
            title or url, url, 1 if row.get("active") else 0
        ))

    conn = get_connection()

    kept = {c[0] for c in cleaned if c[0] is not None}

    removed = [
        r["id"] for r in conn.execute("SELECT id FROM rss_feeds")
        if r["id"] not in kept
    ]

    for feed_id in removed:
        conn.execute(
            "DELETE FROM rss_item_cves WHERE item_id IN "
            "(SELECT id FROM rss_items WHERE feed_id = ?)", (feed_id,)
        )
        conn.execute("DELETE FROM rss_items WHERE feed_id = ?", (feed_id,))
        conn.execute("DELETE FROM rss_feeds WHERE id = ?", (feed_id,))

    # Adresse temporaire d'abord : permet d'échanger deux adresses sans
    # heurter la contrainte UNIQUE.
    for row_id, _, _, _, _ in cleaned:
        if row_id is not None:
            conn.execute("UPDATE rss_feeds SET url = ? WHERE id = ?", (f"__tmp_{row_id}", row_id))

    for row_id, category, title, url, active in cleaned:

        if row_id is None:
            conn.execute(
                "INSERT INTO rss_feeds (category, title, url, active, added_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (category, title, url, active, _now())
            )
        else:
            conn.execute(
                "UPDATE rss_feeds SET category = ?, title = ?, url = ?, active = ? "
                "WHERE id = ?",
                (category, title, url, active, row_id)
            )

    conn.commit()
    conn.close()

    return len(removed)


def record_fetch(feed_id, status, error=None, etag=None, modified=None,
                 item_count=None):

    conn = get_connection()

    conn.execute(
        "UPDATE rss_feeds SET last_fetch_at = ?, last_status = ?, last_error = ?, "
        "etag = COALESCE(?, etag), last_modified = COALESCE(?, last_modified), "
        "item_count = COALESCE(?, item_count) WHERE id = ?",
        (_now(), status, error, etag, modified, item_count, feed_id)
    )

    conn.commit()
    conn.close()


# =========================================================
# ARTICLES
# =========================================================

def save_items(feed_id, items):
    """
    Enregistre les articles d'un flux en une transaction. Un article déjà
    connu (même guid) garde son état lu / important ; titre, résumé et
    liens sont mis à jour. Retourne le nombre de NOUVEAUX articles.
    """

    ensure_rss_tables()

    conn = get_connection()
    now = _now()
    new = 0

    for item in items:

        cursor = conn.execute(
            """
            INSERT INTO rss_items (feed_id, guid, title, link, summary, author,
                                   tags_json, published, fetched_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(feed_id, guid) DO UPDATE SET
                title = excluded.title, link = excluded.link,
                summary = excluded.summary, author = excluded.author,
                tags_json = excluded.tags_json,
                published = COALESCE(excluded.published, rss_items.published)
            """,
            (
                feed_id, item["guid"], item["title"], item["link"], item["summary"],
                item.get("author"), json.dumps(item.get("tags") or [], ensure_ascii=False),
                item.get("published") or now, now
            )
        )

        item_id = conn.execute(
            "SELECT id, fetched_at FROM rss_items WHERE feed_id = ? AND guid = ?",
            (feed_id, item["guid"])
        ).fetchone()

        if item_id["fetched_at"] == now and cursor.rowcount:
            new += 1

        for cve in item.get("cves") or []:
            conn.execute(
                "INSERT OR IGNORE INTO rss_item_cves (item_id, cve_id) VALUES (?, ?)",
                (item_id["id"], cve)
            )

    conn.commit()
    conn.close()

    return new


def set_reviewed(item_ids, reviewed, user):

    if not item_ids:
        return

    conn = get_connection()

    conn.executemany(
        "UPDATE rss_items SET reviewed = ?, reviewed_by = ?, reviewed_at = ? WHERE id = ?",
        [
            (1 if reviewed else 0, user if reviewed else None,
             _now() if reviewed else None, item_id)
            for item_id in item_ids
        ]
    )

    conn.commit()
    conn.close()


def set_starred(item_id, starred):

    conn = get_connection()
    conn.execute("UPDATE rss_items SET starred = ? WHERE id = ?", (1 if starred else 0, item_id))
    conn.commit()
    conn.close()


def get_keywords():

    raw = get_app_config(KEYWORDS_KEY)

    if raw is None:
        return list(DEFAULT_KEYWORDS)

    try:
        return [k for k in json.loads(raw) if str(k).strip()]
    except (ValueError, TypeError):
        return list(DEFAULT_KEYWORDS)


def set_keywords(keywords):

    cleaned = []

    for keyword in keywords:

        keyword = str(keyword).strip()

        if keyword and keyword.lower() not in (k.lower() for k in cleaned):
            cleaned.append(keyword[:60])

    set_app_config(KEYWORDS_KEY, json.dumps(cleaned, ensure_ascii=False))

    return cleaned


def _keyword_clause(keywords, params):

    parts = []

    for keyword in keywords:
        parts.append("(i.title LIKE ? OR i.summary LIKE ?)")
        params.extend([f"%{keyword}%", f"%{keyword}%"])

    return "(" + " OR ".join(parts) + ")" if parts else "0"


def get_items(categories=None, feed_ids=None, days=None, search=None,
              only_cves=False, only_unreviewed=False, only_starred=False,
              only_keywords=False, only_kev=False, only_parc=False,
              keywords=None, limit=25, offset=0):
    """
    Articles filtrés, du plus récent au plus ancien. Retourne
    (articles, total). Chaque article porte ses CVE (liste).
    """

    ensure_rss_tables()

    where = ["f.active = 1"]
    params = []

    if categories:
        where.append(f"COALESCE(f.category, '') IN ({', '.join('?' for _ in categories)})")
        params.extend(categories)

    if feed_ids:
        where.append(f"i.feed_id IN ({', '.join('?' for _ in feed_ids)})")
        params.extend(feed_ids)

    if days:
        where.append("i.published >= ?")
        params.append((datetime.now(timezone.utc) - timedelta(days=int(days))).isoformat())

    if search:
        where.append("(i.title LIKE ? OR i.summary LIKE ? OR i.id IN "
                     "(SELECT item_id FROM rss_item_cves WHERE cve_id LIKE ?))")
        params.extend([f"%{search}%"] * 3)

    if only_cves:
        where.append("i.id IN (SELECT item_id FROM rss_item_cves)")

    if only_unreviewed:
        where.append("i.reviewed = 0")

    if only_starred:
        where.append("i.starred = 1")

    if only_keywords:
        where.append(_keyword_clause(keywords or [], params))

    if only_kev:
        where.append(
            "i.id IN (SELECT c.item_id FROM rss_item_cves c JOIN vulnerabilities v "
            "ON v.cve_id = c.cve_id WHERE v.source LIKE '%CISA%')"
        )

    if only_parc:
        where.append(
            "i.id IN (SELECT c.item_id FROM rss_item_cves c WHERE c.cve_id IN "
            "(SELECT cve_id FROM defender_vulnerabilities) OR c.cve_id IN "
            "(SELECT cve_id FROM inventory_cve_summary WHERE affected_devices > 0))"
        )

    sql_where = " AND ".join(where)

    conn = get_connection()

    total = conn.execute(
        f"SELECT COUNT(*) AS n FROM rss_items i JOIN rss_feeds f ON f.id = i.feed_id "
        f"WHERE {sql_where}", params
    ).fetchone()["n"]

    rows = conn.execute(
        f"""
        SELECT i.*, f.title AS feed_title, f.category AS category,
               (SELECT GROUP_CONCAT(c.cve_id, ',') FROM rss_item_cves c
                 WHERE c.item_id = i.id) AS cves
        FROM rss_items i JOIN rss_feeds f ON f.id = i.feed_id
        WHERE {sql_where}
        ORDER BY i.published DESC, i.id DESC
        LIMIT ? OFFSET ?
        """,
        params + [int(limit), int(offset)]
    ).fetchall()

    conn.close()

    items = []

    for row in rows:
        item = dict(row)
        item["cves"] = sorted(set((item["cves"] or "").split(",")) - {""})
        try:
            item["tags"] = json.loads(item.pop("tags_json") or "[]")
        except (ValueError, TypeError):
            item["tags"] = []
        items.append(item)

    return items, total


def get_summary(keywords=None):
    """Indicateurs de l'onglet."""

    ensure_rss_tables()

    conn = get_connection()

    day = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    week = (datetime.now(timezone.utc) - timedelta(days=7)).isoformat()

    base = "FROM rss_items i JOIN rss_feeds f ON f.id = i.feed_id WHERE f.active = 1"

    stats = {
        "total": conn.execute(f"SELECT COUNT(*) AS n {base}").fetchone()["n"],
        "last_24h": conn.execute(f"SELECT COUNT(*) AS n {base} AND i.published >= ?", (day,)).fetchone()["n"],
        "last_7d": conn.execute(f"SELECT COUNT(*) AS n {base} AND i.published >= ?", (week,)).fetchone()["n"],
        "unreviewed_7d": conn.execute(
            f"SELECT COUNT(*) AS n {base} AND i.published >= ? AND i.reviewed = 0", (week,)
        ).fetchone()["n"],
        "cves_7d": conn.execute(
            f"SELECT COUNT(DISTINCT c.cve_id) AS n FROM rss_item_cves c JOIN rss_items i "
            f"ON i.id = c.item_id JOIN rss_feeds f ON f.id = i.feed_id "
            f"WHERE f.active = 1 AND i.published >= ?", (week,)
        ).fetchone()["n"]
    }

    params = [week]
    clause = _keyword_clause(keywords or [], params)

    stats["keywords_7d"] = conn.execute(
        f"SELECT COUNT(*) AS n {base} AND i.published >= ? AND {clause}", params
    ).fetchone()["n"]

    stats["categories"] = [
        r["category"] for r in conn.execute(
            "SELECT DISTINCT COALESCE(category, '') AS category FROM rss_feeds "
            "WHERE active = 1 ORDER BY category COLLATE NOCASE"
        ).fetchall()
    ]

    conn.close()

    return stats


def get_cve_context(cve_ids):
    """
    Croisement des CVE citées avec VulnWatch : catalogue CISA KEV,
    priorité, CVSS NVD, équipements Defender, équipements touchés selon
    l'inventaire × NVD. Tolère l'absence des tables (base neuve).
    """

    if not cve_ids:
        return {}

    cve_ids = list(cve_ids)
    placeholders = ", ".join("?" for _ in cve_ids)
    context = {cve: {} for cve in cve_ids}

    conn = get_connection()

    queries = [
        (
            f"SELECT cve_id, source, priority, cvss_v3_score FROM vulnerabilities "
            f"WHERE cve_id IN ({placeholders})",
            lambda r: {"kev": "CISA" in (r["source"] or ""), "priority": r["priority"],
                       "cvss": r["cvss_v3_score"], "known": True}
        ),
        (
            f"SELECT cve_id, COUNT(DISTINCT device_id) AS n FROM defender_vulnerabilities "
            f"WHERE cve_id IN ({placeholders}) GROUP BY cve_id",
            lambda r: {"defender_devices": r["n"]}
        ),
        (
            f"SELECT cve_id, affected_devices AS n FROM inventory_cve_summary "
            f"WHERE cve_id IN ({placeholders})",
            lambda r: {"inventory_devices": r["n"]}
        )
    ]

    for sql, mapper in queries:
        try:
            for row in conn.execute(sql, cve_ids).fetchall():
                context[row["cve_id"]].update(mapper(row))
        except Exception:
            pass

    conn.close()

    return context
