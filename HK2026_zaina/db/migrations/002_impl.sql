-- HK 2026 — ajouts nécessaires à l'implémentation de l'équipe zaina.
-- Ce fichier est appliqué automatiquement après 001_socle.sql sur une base
-- neuve. Les colonnes d'origine des tables lues par les tableaux de bord sont
-- conservées ; on ne fait qu'ajouter.

-- Outbox de réplication vers N1/N2/N3. Une ligne par lot et par nœud, écrite
-- dans la même transaction que events/custody : un lot refusé ne laisse donc
-- aucun travail de copie derrière lui.
CREATE TABLE IF NOT EXISTS archive_objects (
    batch_id        uuid        NOT NULL,
    node            text        NOT NULL,
    object_key      text        NOT NULL,
    manifest_key    text        NOT NULL,
    size_bytes      bigint      NOT NULL,
    sha256          text        NOT NULL,
    manifest_size   bigint      NOT NULL,
    manifest_sha256 text        NOT NULL,
    status          text        NOT NULL DEFAULT 'pending',
    version_id      text,
    attempts        integer     NOT NULL DEFAULT 0,
    last_error      text,
    created_at      timestamptz NOT NULL DEFAULT now(),
    uploaded_at     timestamptz,
    PRIMARY KEY (batch_id, node)
);
CREATE INDEX IF NOT EXISTS archive_objects_pending
    ON archive_objects (node, created_at) WHERE status = 'pending';
CREATE INDEX IF NOT EXISTS archive_objects_batch
    ON archive_objects (batch_id);

-- Contenu canonique exact du maillon d'audit, pour que le jury puisse
-- recalculer SHA256(previous_hash + content) sans dépendre du formatage des
-- colonnes SQL.
ALTER TABLE audit_log ADD COLUMN IF NOT EXISTS content text;

-- Référence non sensible de la clé détruite (empreinte tronquée du blob
-- chiffré), conservée comme preuve d'effacement.
ALTER TABLE subject_keys ADD COLUMN IF NOT EXISTS key_ref text;

-- Nombre d'événements d'un lot refusé : preuve minimale supplémentaire qui
-- permet de réconcilier hk_logs_received_total sans stocker de contenu.
ALTER TABLE rejections ADD COLUMN IF NOT EXISTS n_events integer NOT NULL DEFAULT 0;

-- Un seul incident ouvert par objet, même si deux vérifications se croisent.
CREATE UNIQUE INDEX IF NOT EXISTS integrity_incidents_one_open
    ON integrity_incidents (batch_id, node, object_key)
    WHERE status = 'open';

-- Accélère les listes filtrées du journal d'audit.
CREATE INDEX IF NOT EXISTS audit_log_action_result ON audit_log (action, result, seq DESC);
CREATE INDEX IF NOT EXISTS audit_log_at ON audit_log (at DESC);
