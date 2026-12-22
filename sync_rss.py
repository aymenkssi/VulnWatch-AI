"""
Synchronisation des flux RSS de l'onglet « Veille RSS ».

Lancé en arrière-plan (bouton « Actualiser les flux », synchro
automatique horaire, tâche planifiée) via services/jobs.py. Chaque flux
actif est lu ; un flux inchangé depuis la lecture précédente n'est pas
retéléchargé (ETag / Last-Modified). Un flux en échec n'empêche pas les
autres d'être lus.
"""

import sys

from database import initialize_database, set_sync_state
from rss_store import (
    SYNC_KEY,
    ensure_rss_tables,
    seed_default_feeds,
    get_feeds,
    save_items,
    record_fetch
)
from collectors.rss import fetch_feed, RssError
from services.jobs import report_progress


def main():

    print()
    print("=" * 60)
    print("VulnWatch AI - Synchronisation des flux RSS")
    print("=" * 60)
    print()

    initialize_database()
    ensure_rss_tables()
    seed_default_feeds()

    feeds = get_feeds(active_only=True)

    if not feeds:
        set_sync_state(SYNC_KEY, "WARNING", "Aucun flux actif.")
        print("Aucun flux actif.")
        return

    set_sync_state(SYNC_KEY, "RUNNING", f"Lecture de {len(feeds)} flux...")

    new_total = 0
    errors = []

    for index, feed in enumerate(feeds, start=1):

        report_progress(index - 1, len(feeds), f"Flux « {feed['title']} »", force=True)

        try:

            result = fetch_feed(feed["url"], feed.get("etag"), feed.get("last_modified"))

        except RssError as error:

            errors.append(f"{feed['title']} : {error}")
            record_fetch(feed["id"], "ERROR", str(error))
            print(f"[{index}/{len(feeds)}] {feed['title']} : ERREUR {error}")
            continue

        if result["status"] == "not_modified":

            record_fetch(feed["id"], "OK", None)
            print(f"[{index}/{len(feeds)}] {feed['title']} : inchangé")
            continue

        new = save_items(feed["id"], result["items"])
        new_total += new

        record_fetch(
            feed["id"], "OK", None, result.get("etag"), result.get("modified"),
            len(result["items"])
        )

        print(
            f"[{index}/{len(feeds)}] {feed['title']} : "
            f"{len(result['items'])} article(s), {new} nouveau(x)"
        )

    report_progress(len(feeds), len(feeds), "Synchronisation terminée", force=True)

    detail = f"{new_total} nouvel(s) article(s), {len(feeds)} flux lus"

    if errors:
        detail += f", {len(errors)} en erreur : " + " ; ".join(errors[:3])

    set_sync_state(SYNC_KEY, "WARNING" if errors else "OK", detail)

    print()
    print(detail)

    # Code retour 0 même avec des flux en erreur : les autres flux sont
    # enregistrés, l'avertissement est visible dans l'onglet.
    if errors and len(errors) == len(feeds):
        sys.exit(1)


if __name__ == "__main__":
    main()
