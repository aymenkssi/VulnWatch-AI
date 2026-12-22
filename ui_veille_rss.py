"""
Onglet « Veille RSS » de VulnWatch-AI : lecture des flux d'actualité
(fuites de données, versions de logiciels suivis, actualité cyber, CVE),
croisés avec les données VulnWatch.

À brancher dans app.py :

    from ui_veille_rss import render_veille_rss
    ...
    with tab_rss:
        render_veille_rss(is_admin=IS_ADMIN, render_job=render_job,
                          current_user=CURRENT_USER["username"])

Rôle Lecteur : lecture, filtres. Actualisation, gestion des flux, des
mots-clés et marquage lu / important : administrateurs.
"""

import re
from datetime import datetime, timezone

import pandas as pd
import streamlit as st

from database import get_sync_state
from services.jobs import start_job, is_job_running
from collectors.rss import parse_opml, RssError
from rss_store import (
    SYNC_KEY,
    seed_default_feeds,
    get_feeds,
    import_feeds,
    save_feeds,
    get_items,
    get_summary,
    get_cve_context,
    get_keywords,
    set_keywords,
    set_reviewed,
    set_starred
)


JOB_KEY = "sync_rss"
JOB_SCRIPT = "sync_rss.py"
JOB_LABEL = "Synchronisation des flux RSS"
PAGE_SIZE = 20

PERIODS = {
    "24 dernières heures": 1,
    "7 derniers jours": 7,
    "30 derniers jours": 30,
    "90 derniers jours": 90,
    "Tout": None
}

_MD_SPECIAL = re.compile(r"([\\`*_{}\[\]()#+\-.!|<>~$])")


def _md(text):
    """Texte externe affiché tel quel (aucun Markdown ni HTML interprété)."""

    return _MD_SPECIAL.sub(r"\\\1", str(text or ""))


def _md_url(url):

    return str(url).replace(" ", "%20").replace("(", "%28").replace(")", "%29")


def _when(iso_value):

    if not iso_value:
        return ""

    try:
        value = datetime.fromisoformat(iso_value)
    except ValueError:
        return str(iso_value)[:16]

    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)

    delta = datetime.now(timezone.utc) - value
    local = value.astimezone().strftime("%d/%m/%Y %H:%M")

    if delta.total_seconds() < 3600:
        return f"il y a {max(1, int(delta.total_seconds() // 60))} min · {local}"

    if delta.days < 1:
        return f"il y a {int(delta.total_seconds() // 3600)} h · {local}"

    return local


def _cve_badges(cves, context):

    parts = []

    for cve in cves[:12]:

        info = context.get(cve) or {}
        marks = []

        if info.get("kev"):
            marks.append("🔴 KEV")

        devices = max(info.get("defender_devices") or 0, info.get("inventory_devices") or 0)

        if devices:
            marks.append(f"🖥️ {devices} équipement(s)")

        if info.get("cvss"):
            marks.append(f"CVSS {info['cvss']}")

        parts.append(f"`{cve}`" + (f" ({' · '.join(marks)})" if marks else ""))

    if len(cves) > 12:
        parts.append(f"+{len(cves) - 12} autre(s)")

    return "  ·  ".join(parts)


# =========================================================
# SECTIONS
# =========================================================

def _render_sync(is_admin, render_job):

    state = get_sync_state(SYNC_KEY)
    running = is_job_running(JOB_KEY)

    c1, c2 = st.columns([3, 1])

    if state:
        icon = {"OK": "🟢", "WARNING": "🟠", "RUNNING": "🟠"}.get(state.get("status"), "🔴")
        c1.caption(
            f"{icon} Dernière synchronisation : {_when(state.get('last_run_at'))} "
            f"(automatique toutes les heures) — {state.get('detail') or ''}"
        )
    else:
        c1.caption("⚪ Aucune synchronisation pour le moment : elle démarre automatiquement.")

    if c2.button(
        "Actualiser les flux", key="rss_sync_btn", width="stretch",
        disabled=(not is_admin) or running
    ):
        start_job(JOB_KEY, JOB_SCRIPT, JOB_LABEL)

    if render_job is not None:
        render_job(JOB_KEY, warning_state_key=SYNC_KEY, place="_rss")


def _render_feeds(is_admin):

    feeds = get_feeds()
    errors = sum(1 for f in feeds if f["active"] and f["last_status"] == "ERROR")

    title = f"Flux suivis ({len(feeds)})" + (f" · {errors} en erreur" if errors else "")
    result = st.session_state.pop("rss_feeds_result", None)

    with st.expander(title, expanded=result is not None):

        if result:
            st.success(result)

        table = pd.DataFrame([
            {
                "id": f["id"],
                "category": f["category"] or "",
                "title": f["title"],
                "url": f["url"],
                "active": bool(f["active"]),
                "etat": (
                    "⚪ jamais lu" if not f["last_fetch_at"]
                    else "🟢 OK" if f["last_status"] == "OK"
                    else f"🔴 {f['last_error'] or 'erreur'}"
                ),
                "articles": f["stored_items"],
                "lu": _when(f["last_fetch_at"])
            }
            for f in feeds
        ], columns=["id", "category", "title", "url", "active", "etat", "articles", "lu"])

        if not is_admin:
            st.dataframe(
                table.drop(columns=["id"]).rename(columns={
                    "category": "Catégorie", "title": "Flux", "url": "Adresse",
                    "active": "Actif", "etat": "État", "articles": "Articles",
                    "lu": "Dernière lecture"
                }),
                width="stretch", hide_index=True
            )
            return

        st.caption(
            "Modifiez les cellules, ajoutez un flux avec « + » en bas du tableau, "
            "supprimez-en un en le cochant puis 🗑 (ses articles sont supprimés). "
            "Décochez « Actif » pour suspendre un flux sans perdre ses articles."
        )

        edited = st.data_editor(
            table,
            key="rss_feeds_editor",
            num_rows="dynamic",
            width="stretch",
            hide_index=True,
            column_order=["category", "title", "url", "active", "etat", "articles", "lu"],
            disabled=["etat", "articles", "lu"],
            column_config={
                "category": st.column_config.TextColumn("Catégorie"),
                "title": st.column_config.TextColumn("Flux", required=True),
                "url": st.column_config.TextColumn("Adresse du flux (RSS / Atom)", required=True),
                "active": st.column_config.CheckboxColumn("Actif", default=True),
                "etat": st.column_config.TextColumn("État"),
                "articles": st.column_config.NumberColumn("Articles"),
                "lu": st.column_config.TextColumn("Dernière lecture")
            }
        )

        if st.button("Enregistrer les flux", key="rss_feeds_save", type="primary"):

            try:
                removed = save_feeds([
                    {
                        "id": None if pd.isna(r["id"]) else int(r["id"]),
                        "category": r["category"] if isinstance(r["category"], str) else "",
                        "title": r["title"] if isinstance(r["title"], str) else "",
                        "url": r["url"] if isinstance(r["url"], str) else "",
                        "active": bool(r["active"]) if not pd.isna(r["active"]) else True
                    }
                    for r in edited.to_dict("records")
                ])
            except ValueError as error:
                st.error(str(error))
            else:
                st.session_state.pop("rss_feeds_editor", None)
                st.session_state["rss_feeds_result"] = (
                    "Flux enregistrés"
                    + (f" ({removed} supprimé(s) avec leurs articles)." if removed else ".")
                    + " Cliquez sur « Actualiser les flux » pour lire les nouveaux."
                )
                st.rerun()

        st.markdown("**Importer une liste d'abonnements (OPML)**")

        f1, f2 = st.columns([3, 1])

        upload = f1.file_uploader(
            "Fichier OPML (export FeedFlow, Feedly, Inoreader...)",
            type=["opml", "xml"], key="rss_opml_file"
        )

        if f2.button(
            "Importer", key="rss_opml_import", width="stretch",
            disabled=not (hasattr(upload, "name") and hasattr(upload, "getvalue"))
        ):

            try:
                feeds_found = parse_opml(upload)
            except RssError as error:
                st.error(str(error))
            else:
                added, existing = import_feeds(feeds_found)
                st.session_state["rss_feeds_result"] = (
                    f"{len(feeds_found)} flux dans le fichier : {added} ajouté(s), "
                    f"{existing} déjà suivi(s)."
                )
                st.rerun()


def _render_keywords(is_admin):

    keywords = get_keywords()
    result = st.session_state.pop("rss_keywords_result", None)

    with st.expander(f"Mots-clés surveillés ({len(keywords)})", expanded=result is not None):

        if result:
            st.success(result)

        st.caption(
            "Un article qui cite l'un de ces mots (titre ou résumé, majuscules "
            "indifférentes) est signalé 🔎 et peut être isolé avec le filtre "
            "« Mots-clés surveillés ». Exemples : logiciels du parc, éditeurs, "
            "nom de l'entreprise ou de ses clients."
        )

        text = st.text_area(
            "Un mot-clé par ligne", value="\n".join(keywords), height=180,
            key="rss_keywords_text", disabled=not is_admin
        )

        if is_admin and st.button("Enregistrer les mots-clés", key="rss_keywords_save"):
            saved = set_keywords(text.splitlines())
            st.session_state.pop("rss_keywords_text", None)
            st.session_state["rss_keywords_result"] = f"{len(saved)} mot(s)-clé(s) enregistré(s)."
            st.rerun()


def _render_articles(is_admin, current_user, keywords, summary):

    feeds = [f for f in get_feeds() if f["active"]]
    feed_names = {f["id"]: f["title"] for f in feeds}

    f1, f2, f3 = st.columns([2, 3, 2])

    categories = f1.multiselect(
        "Catégorie", [c or "(sans catégorie)" for c in summary["categories"]],
        key="rss_f_categories", placeholder="Toutes"
    )
    selected_feeds = f2.multiselect(
        "Flux", list(feed_names), format_func=lambda i: feed_names.get(i, str(i)),
        key="rss_f_feeds", placeholder="Tous"
    )
    period = f3.selectbox("Période", list(PERIODS), index=1, key="rss_f_period")

    search = st.text_input(
        "Rechercher (titre, résumé, CVE)", key="rss_f_search",
        placeholder="ex. GLPI, ransomware, CVE-2026-…"
    )

    t1, t2, t3, t4, t5, t6 = st.columns(6)

    only_unreviewed = t1.checkbox("Non lus", key="rss_f_unreviewed")
    only_keywords = t2.checkbox("Mots-clés surveillés", key="rss_f_keywords")
    only_cves = t3.checkbox("Cite une CVE", key="rss_f_cves")
    only_kev = t4.checkbox("CVE KEV", key="rss_f_kev", help="CVE du catalogue CISA KEV (exploitée).")
    only_parc = t5.checkbox(
        "CVE sur le parc", key="rss_f_parc",
        help="CVE vue par Defender ou touchant l'inventaire selon NVD."
    )
    only_starred = t6.checkbox("Importants ⭐", key="rss_f_starred")

    filters = dict(
        categories=[("" if c == "(sans catégorie)" else c) for c in categories] or None,
        feed_ids=selected_feeds or None,
        days=PERIODS[period],
        search=search.strip() or None,
        only_cves=only_cves, only_unreviewed=only_unreviewed,
        only_starred=only_starred, only_keywords=only_keywords,
        only_kev=only_kev, only_parc=only_parc, keywords=keywords
    )

    # Nouvelle recherche -> retour à la première page.
    signature = repr(sorted((k, repr(v)) for k, v in filters.items()))

    if st.session_state.get("rss_filters_sig") != signature:
        st.session_state["rss_filters_sig"] = signature
        st.session_state["rss_page"] = 1

    _, total = get_items(limit=1, **filters)
    pages = max(1, -(-total // PAGE_SIZE))

    st.session_state["rss_page"] = min(max(1, st.session_state.get("rss_page", 1)), pages)

    h1, h2, h3 = st.columns([3, 1, 1])

    h1.markdown(f"**{total:,} article(s)**".replace(",", " "))

    page = h2.number_input(
        f"Page (sur {pages})", min_value=1, max_value=pages, step=1, key="rss_page"
    )

    items, _ = get_items(limit=PAGE_SIZE, offset=(page - 1) * PAGE_SIZE, **filters)

    unread_ids = [i["id"] for i in items if not i["reviewed"]]

    if h3.button(
        f"Page lue ({len(unread_ids)})", key="rss_mark_page",
        help="Marque comme lus les articles non lus de cette page.",
        width="stretch", disabled=(not is_admin) or not unread_ids
    ):
        set_reviewed(unread_ids, True, current_user or "VulnWatch")
        st.rerun()

    if not items:
        st.info("Aucun article ne correspond à ces filtres.")
        return

    context = get_cve_context({c for i in items for c in i["cves"]})

    for item in items:
        _render_item(item, context, keywords, is_admin, current_user)


def _render_item(item, context, keywords, is_admin, current_user):

    text = f"{item['title']} {item['summary']}".lower()
    matched = [k for k in keywords if k.lower() in text]

    with st.container(border=True):

        body, actions = st.columns([12, 2])

        star = "⭐ " if item["starred"] else ""
        dot = "" if item["reviewed"] else "🔵 "
        title = _md(item["title"])

        body.markdown(
            f"{dot}{star}**[{title}]({_md_url(item['link'])})**" if item["link"]
            else f"{dot}{star}**{title}**"
        )

        meta = [
            _md(item["feed_title"]),
            _md(item["category"]) if item["category"] else None,
            _when(item["published"]),
            f"lu par {_md(item['reviewed_by'])}" if item["reviewed"] and item["reviewed_by"] else None
        ]

        body.caption(" · ".join(m for m in meta if m))

        if matched:
            body.markdown("🔎 " + " ".join(f"`{_md(k)}`" for k in matched))

        if item["cves"]:
            body.markdown(_cve_badges(item["cves"], context), unsafe_allow_html=False)

        if item["summary"]:
            excerpt = item["summary"] if len(item["summary"]) <= 420 else item["summary"][:420].rsplit(" ", 1)[0] + " …"
            body.caption(_md(excerpt).replace("\n", "  \n"))

        if actions.button(
            "Marquer non lu" if item["reviewed"] else "Marquer lu",
            key=f"rss_read_{item['id']}", width="stretch", disabled=not is_admin
        ):
            set_reviewed([item["id"]], not item["reviewed"], current_user or "VulnWatch")
            st.rerun()

        if actions.button(
            "Retirer ⭐" if item["starred"] else "Important ⭐",
            key=f"rss_star_{item['id']}", width="stretch", disabled=not is_admin
        ):
            set_starred(item["id"], not item["starred"])
            st.rerun()


# =========================================================
# ONGLET
# =========================================================

def render_veille_rss(is_admin=False, render_job=None, current_user=None):

    st.subheader("Veille RSS")

    st.caption(
        "Actualités des flux suivis : fuites de données, versions et correctifs "
        "des logiciels suivis, actualité cyber et nouvelles CVE. Les CVE citées "
        "sont croisées avec VulnWatch (catalogue CISA KEV, score NVD, équipements "
        "touchés selon Defender ou l'inventaire)."
    )

    seed_default_feeds()

    _render_sync(is_admin, render_job)

    keywords = get_keywords()
    summary = get_summary(keywords)

    k1, k2, k3, k4, k5 = st.columns(5)

    k1.metric("Articles (24 h)", summary["last_24h"])
    k2.metric("Articles (7 j)", summary["last_7d"])
    k3.metric("Non lus (7 j)", summary["unreviewed_7d"])
    k4.metric("Mots-clés (7 j)", summary["keywords_7d"])
    k5.metric("CVE citées (7 j)", summary["cves_7d"])

    c1, c2 = st.columns(2)

    with c1:
        _render_feeds(is_admin)

    with c2:
        _render_keywords(is_admin)

    st.divider()

    if summary["total"] == 0:
        st.info(
            "Aucun article pour le moment. La première synchronisation démarre "
            "automatiquement à l'ouverture de l'application ; un administrateur "
            "peut aussi cliquer sur « Actualiser les flux »."
        )
        return

    _render_articles(is_admin, current_user, keywords, summary)
