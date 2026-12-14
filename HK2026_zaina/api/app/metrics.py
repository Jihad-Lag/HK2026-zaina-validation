"""Métriques Prometheus : noms et libellés imposés par le kit.

Toute écriture en base doit incrémenter son compteur APRÈS le commit, avec le
même libellé que la ligne écrite. Au démarrage, ``reconcile_from_db`` remet les
compteurs au niveau de la vérité terrain pour que les tableaux de bord D et G
(qui comparent API et base) restent cohérents après un redémarrage.
"""

from __future__ import annotations

from prometheus_client import Counter, Gauge, Histogram

REJECTION_CAUSES = ("structure", "pow", "hash", "key", "signature", "clock", "replay")
DENIAL_REASONS = ("role", "case", "reason", "approval", "export")
class metrics:  # noqa: N801 - espace de noms, comme dans le socle
    # --- 14 métriques obligatoires -----------------------------------------
    logs_received = Counter("hk_logs_received_total", "Événements reçus (avant contrôles)")
    logs_accepted = Counter("hk_logs_accepted_total", "Événements acceptés et stockés")
    batches = Counter("hk_batches_total", "Lots traités", ["result"])
    ingestion_seconds = Histogram(
        "hk_ingestion_seconds",
        "Réception complète -> écriture durable Hot",
        buckets=(0.005, 0.01, 0.02, 0.03, 0.05, 0.075, 0.1, 0.15, 0.25, 0.5, 1.0, 2.5),
    )
    pow_validations = Counter("hk_pow_validations_total", "Contrôles de preuve de travail", ["result"])
    pow_difficulty = Gauge("hk_pow_difficulty", "Difficulté PoW exigée (bits)")
    replication_lag = Gauge("hk_replication_lag_seconds", "Retard de réplication", ["node"])
    storage_healthy = Gauge("hk_storage_healthy", "1 si le stockage répond", ["node"])
    integrity_last_verification = Gauge(
        "hk_integrity_last_verification_timestamp", "Horodatage Unix de la dernière vérification"
    )
    integrity_incidents = Counter("hk_integrity_incidents_total", "Corruptions détectées")
    restorations = Counter("hk_restorations_total", "Restaurations", ["source", "target"])
    secret_redactions = Counter("hk_secret_redactions_total", "Secrets masqués", ["kind"])
    privacy_erasure = Counter("hk_privacy_erasure_total", "Crypto-effacements", ["result"])
    forensic_access = Counter("hk_forensic_access_total", "Accès forensiques", ["result"])

    # --- 15 métriques de tableau de bord -----------------------------------
    http_requests = Counter(
        "hk_http_requests_total", "Requêtes HTTP par route, méthode et code", ["route", "method", "code"]
    )
    http_duration = Histogram(
        "hk_http_request_duration_seconds",
        "Durée des requêtes HTTP par route",
        ["route"],
        buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0),
    )
    build_info = Gauge("hk_build_info", "Identité du rendu (valeur 1)", ["team"])
    custody_chain_length = Gauge("hk_custody_chain_length", "Nombre de maillons dans custody (lu en base)")
    privacy_subjects = Gauge(
        "hk_privacy_subjects", "Sujets dont la clé est active ou détruite (lu en base)", ["state"]
    )
    integrity_incidents_open = Gauge("hk_integrity_incidents_open", "Incidents d'intégrité non résolus (lu en base)")
    rejections = Counter("hk_rejections_total", "Lots refusés par cause", ["cause"])
    pow_window_events = Gauge("hk_pow_window_events", "Événements comptés dans la fenêtre glissante de 1 s")
    replication_writes = Counter("hk_replication_writes_total", "Écritures d'objets par nœud", ["node", "result"])
    replication_pending = Gauge("hk_replication_pending_objects", "Objets en attente de copie par nœud", ["node"])
    integrity_objects_verified = Counter("hk_integrity_objects_verified_total", "Objets N1 relus et vérifiés")
    integrity_verification_seconds = Histogram(
        "hk_integrity_verification_duration_seconds",
        "Durée d'un passage du vérificateur",
        buckets=(0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0, 10.0),
    )
    chain_valid = Gauge("hk_chain_valid", "1 si la chaîne recalculée est intacte", ["chain"])
    audit_entries = Counter("hk_audit_entries_total", "Lignes ajoutées au journal d'audit", ["action", "result"])
    forensic_denials = Counter("hk_forensic_denials_total", "Accès forensiques refusés par motif", ["reason"])


def init_label_sets() -> None:
    """Crée les séries à zéro pour éviter « pas de mesure » dans Grafana."""
    for result in ("accepted", "rejected"):
        metrics.batches.labels(result=result)
        metrics.pow_validations.labels(result=result)
    for node in ("n1", "n2", "n3"):
        metrics.replication_lag.labels(node=node).set(0)
        metrics.storage_healthy.labels(node=node).set(0)
        metrics.replication_pending.labels(node=node).set(0)
        for result in ("ok", "failed"):
            metrics.replication_writes.labels(node=node, result=result)
    metrics.restorations.labels(source="n2", target="n1")
    for kind in ("token", "password", "cookie", "key"):
        metrics.secret_redactions.labels(kind=kind)
    for result in ("success", "failed"):
        metrics.privacy_erasure.labels(result=result)
    for result in ("allowed", "denied"):
        metrics.forensic_access.labels(result=result)
    metrics.pow_difficulty.set(6)
    metrics.pow_window_events.set(0)
    metrics.build_info.labels(team=_team_slug()).set(1)
    for cause in REJECTION_CAUSES:
        metrics.rejections.labels(cause=cause)
    for reason in DENIAL_REASONS:
        metrics.forensic_denials.labels(reason=reason)
    # hk_audit_entries_total n'est PAS pré-initialisé : le tableau de bord G
    # compare ses libellés (action, result) à la vérité terrain en base. Créer
    # 40 séries à zéro ferait apparaître des barres absentes côté base.


def _team_slug() -> str:
    import os

    return os.environ.get("HK_TEAM_SLUG", "inconnue")


async def reconcile_from_db(pool) -> None:
    """Remet les compteurs comparés à la base au niveau du contenu réel.

    Appelé une fois au démarrage, avant d'accepter des requêtes.
    """
    async with pool.connection() as conn:
        cur = await conn.execute(
            "SELECT (SELECT count(*) FROM custody),"
            " (SELECT count(*) FROM rejections),"
            " (SELECT coalesce(sum(event_count), 0) FROM custody),"
            " (SELECT count(*) FROM integrity_incidents),"
            " (SELECT count(*) FROM integrity_incidents WHERE status = 'restored'),"
            " (SELECT count(*) FROM subject_keys WHERE destroyed_at IS NOT NULL),"
            " (SELECT count(*) FROM audit_log WHERE action = 'forensic_search'),"
            " (SELECT count(*) FROM audit_log WHERE action = 'forensic_denied'),"
            " (SELECT coalesce(sum(n_events), 0) FROM rejections)"
        )
        (
            custody_count,
            rejection_count,
            events_accepted,
            incidents_count,
            restored_count,
            erased_count,
            forensic_allowed,
            forensic_denied,
            events_rejected,
        ) = await cur.fetchone()

        cur = await conn.execute("SELECT cause, count(*) FROM rejections GROUP BY cause")
        by_cause = {cause: total for cause, total in await cur.fetchall()}

        cur = await conn.execute(
            "SELECT action, result, count(*) FROM audit_log GROUP BY action, result"
        )
        audit_rows = await cur.fetchall()

    metrics.batches.labels(result="accepted").inc(int(custody_count))
    metrics.batches.labels(result="rejected").inc(int(rejection_count))
    metrics.logs_accepted.inc(int(events_accepted))
    # Le compteur « reçus » n'a pas de table dédiée : il est reconstruit à
    # partir des événements acceptés et du nombre d'événements des lots
    # refusés, pour ne jamais afficher un écart reçu-accepté négatif après un
    # redémarrage.
    metrics.logs_received.inc(int(events_accepted) + int(events_rejected))
    metrics.integrity_incidents.inc(int(incidents_count))
    metrics.restorations.labels(source="n2", target="n1").inc(int(restored_count))
    metrics.privacy_erasure.labels(result="success").inc(int(erased_count))
    metrics.forensic_access.labels(result="allowed").inc(int(forensic_allowed))
    metrics.forensic_access.labels(result="denied").inc(int(forensic_denied))
    for cause, total in by_cause.items():
        metrics.rejections.labels(cause=cause).inc(int(total))
    for action, result, total in audit_rows:
        metrics.audit_entries.labels(action=action, result=result).inc(int(total))
