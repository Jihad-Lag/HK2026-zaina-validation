# Équipe zaina — Chronique de confiance

Solution HK 2026 Phase 1 : réception contrôlée de lots signés, nettoyage et
pseudonymisation avant tout stockage, chiffrement par sujet, archivage hot +
N1/N2/N3 (dont deux copies WORM), preuves Merkle et chaîne de garde,
détection/réparation automatique d'une archive altérée, recherche forensique
contrôlée et crypto-effacement.

## Démarrer, arrêter, repartir de zéro

Prérequis : Docker avec Compose, images du kit chargées localement, aucun
accès réseau requis au démarrage si le bundle d'images est déjà présent.

```bash
docker compose build --pull=false
docker compose up -d --pull never      # API : http://localhost:19443  ·  Grafana : http://localhost:19300 (Synthèse du jury)
docker compose ps                      # état des 12 services
curl -s http://localhost:19443/health  # healthy attendu
curl -s http://localhost:19443/storage/status
curl -s http://localhost:19443/integrity/status
docker compose logs -f api             # suivre l'API (aucun contenu de lot n'est journalisé)
docker compose down                    # arrêter (les données restent dans les volumes)
docker compose down -v                 # tout effacer et repartir de zéro
```

Le démarrage est entièrement automatique : `storage-init` crée/vérifie les
buckets (N1 versionné, N2/N3 Object Lock COMPLIANCE), TimescaleDB applique
`db/migrations/001_socle.sql` puis `002_impl.sql` sur volume neuf, puis l'API
démarre ses tâches de fond. Aucune migration manuelle, aucune donnée
préchargée. Les ports publiés sont uniquement `${HK_PUBLIC_PORT}` (API) et
`${HK_GRAFANA_PORT}` (Grafana) ; ni la base ni MinIO ne sont exposés.

Contrôles de réception utiles pendant le développement (depuis le dossier du
kit) : envoyer un lot du corpus ou du générateur sur
`POST http://localhost:19443/ingest/batch`, puis vérifier
`GET /metrics`, `/storage/status` et les tableaux de bord Grafana.

## Notre architecture

Un seul processus API (FastAPI/uvicorn) reçoit les lots et héberge les tâches
de fond, ce qui évite toute coordination inter-processus pour la chaîne de
garde et les clés :

1. **Réception** : lecture bornée du corps, validation stricte du schéma
   (ordre 1), preuve de travail sur le `payload_hash` annoncé avec difficulté
   serveur 6/8 selon la fenêtre glissante d'1 s (ordre 2), `payload_hash`
   recalculé (3), empreinte de clé égale à `HK_GENERATOR_KEY_FINGERPRINT`
   (4), signature ECDSA P-256 sur les octets canoniques (5), fraîcheur ±120 s
   (6), rejeu par `batch_id` en base + réservation en mémoire des lots en
   cours (7). Les octets canoniques des `logs` sont calculés une fois et
   réutilisés pour le hash et la signature.
2. **Nettoyage avant stockage** : identifiants du lot retirés des textes
   libres, secrets masqués, puis pseudonymisation HMAC-SHA256 par domaine
   (`ip:`, `subject:`, `actor:`). Les valeurs brutes ne partent que dans un
   blob chiffré par sujet.
3. **Préparation** : feuilles et racine Merkle sur les événements reçus,
   objet d'archive (événements pseudonymisés + blobs AES-GCM par sujet) et
   manifeste (racine, `payload_hash`, SHA-256 et taille de l'objet), écrits
   dans un spool local fsyncé avant l'engagement.
4. **Écriture durable** : un writer unique groupe jusqu'à 8 lots et commit
   en une transaction `events` (COPY) + `custody` (chaîne sérialisée par
   verrou consultatif PostgreSQL partagé avec l'effacement) +
   `archive_objects` (outbox de réplication) + nouvelles `subject_keys`.
   Les compteurs Prometheus ne bougent qu'après commit.
5. **Réplication** : trois boucles indépendantes copient objet + manifeste
   vers N1, N2, N3 depuis l'outbox et le spool, avec repli inter-nœuds si le
   spool a disparu. Un arrêt de N2 ne bloque jamais l'ingestion ; au retour,
   les lignes `pending` sont simplement reprises.
6. **Intégrité** : toutes les `HK_INTEGRITY_INTERVAL_SECONDS` secondes
   (plafonnées à 10), le scanner relit les objets N1 récents, recalcule leur
   SHA-256 et compare au hash conservé en base (`archive_objects`), jamais à
   un hash lu sur N1. Corruption : incident + audit, puis réparation depuis
   N2 (nouvelle version, anciennes versions purgées) et clôture. Les chaînes
   custody et audit sont revalidées en continu, avec recalcul complet
   périodique et lors de `POST /integrity/verify`.
7. **Forensique / vie privée** : voir ci-dessous. Rejets, accès, déchiffrements
   et effacements écrivent dans le journal d'audit chaîné ; les métriques
   sont réconciliées depuis la base au démarrage.

Fichiers clés : `api/app/main.py` (routes, cycle de vie), `validation.py`
(contrôle n°1), `cleaning.py` (minimisation/masquage), `crypto.py` (clés par
sujet), `archive.py` (Merkle, objet, manifeste, spool), `writer.py`
(commit groupé), `replication.py` (outbox N1/N2/N3), `integrity.py`
(scanner + réparation + chaînes), `forensics.py`, `privacy.py`, `audit.py`,
`rejections.py`, `metrics.py`, `storage_stats.py`, `pow_window.py`.

Schéma : `db/migrations/002_impl.sql` ajoute uniquement des tables/colonnes
(outbox `archive_objects`, `audit_log.content`, `subject_keys.key_ref`,
`rejections.n_events`, index). Les colonnes lues par les tableaux de bord
fournis sont inchangées.

## Nos choix de vie privée

- **Champs conservés en clair dans les index** : uniquement le nécessaire à
  la preuve et à la recherche — identifiants de lot/événement, horodatages,
  types, nœud source nettoyé, action nettoyée, statut, type d'événement,
  hash de feuille, et les pseudonymes HMAC. Jamais d'IP, de `subject_id` ou
  d'`actor` en clair dans `events`, les objets, les manifestes ou les logs
  (accès HTTP désactivés côté uvicorn, aucune valeur de champ journalisée).
- **Textes** : avant tout stockage, les identifiants bruts présents dans le
  lot sont remplacés par `[IDENTIFIANT]` dans `free_text`, `action` et
  `source_node`, les IPv4 restantes par `[IP]`, puis les secrets sont masqués
  avec des marqueurs `[MASKED_TOKEN]`, `[MASKED_PASSWORD]`,
  `[MASKED_COOKIE]`, `[MASKED_KEY]` (détection : en-têtes Authorization et
  Cookie, Bearer long, JWT, paires nom=valeur `token/password/secret/api_key/
  session…`, clés privées PEM, clés AWS/Stripe, identifiants dans les URL,
  marqueurs `HKDEV-…`). Ces marqueurs évitent volontairement la forme
  `[SECRET:…]` qui serait elle-même signalée comme suspicion par le détecteur
  du kit. Les comptes par type alimentent `hk_secret_redactions_total{kind}`.
- **Données personnelles archivées** : un blob AES-GCM par sujet et par lot
  (clé de données aléatoire de 32 octets par sujet, enveloppée par une KEK
  HKDF dérivée de `HK_MASTER_KEY`, nonce aléatoire, AAD lié au lot et au
  pseudonyme). L'objet archivé ne contient ni le texte masqué en clair, ni
  les identifiants bruts : seules les copies N1/N2/N3 et le spool portent les
  blobs chiffrés. Les clés nouvelles ne touchent la base que dans la
  transaction du lot accepté : un lot refusé ne laisse aucune clé orpheline.
- **Crypto-effacement** : Bearer jury + les deux approbations exigés. La même
  transaction (verrou partagé avec le writer) met `wrapped_key` à `NULL`,
  renseigne `destroyed_at` et `key_ref`, et passe le texte chaud du sujet à
  `[EFFACÉ]`. Les objets WORM, leurs hash, Merkle et la chaîne de garde ne
  bougent pas. Tout lot ultérieur pour ce sujet est chiffré avec une clé
  jetable jamais conservée et son texte chaud naît `[EFFACÉ]`. La preuve
  d'effacement (date, pseudonyme, référence de clé) est dans le journal
  d'audit ; `GET /privacy/status/{subject_id}` ne répond que
  `{"erased": bool}`.
- **Recherche forensique** : rôle `investigator`, dossier non vide et motif de
  20 à 300 caractères obligatoires, sinon `403` audité avec le motif du refus
  (`role|case|reason|approval|export`). Résultat masqué par défaut ; contenu
  déchiffré uniquement avec les deux approbations. La requête n'est jamais
  journalisée en clair (seul son SHA-256 et sa longueur). **Limite d'export
  documentée : 100 résultats par page, 1000 au total** (`offset+limit > 1000`
  → `403`), au-delà des wildcards refusés.

## Nos choix techniques

- **Un writer unique + verrou consultatif partagé** plutôt que des écritures
  concurrentes : la chaîne de garde est sérialisée par construction
  (`UNIQUE(previous_hash)` en dernier rempart), le commit groupé amortit les
  transactions sous charge, et l'effacement partage le même verrou pour
  qu'aucun lot préparé avant l'effacement ne dépose de texte chaud ensuite.
  Alternative écartée : plusieurs workers — ils imposeraient un protocole de
  réservation de tête de chaîne et des courses de clés entre processus.
- **Outbox de réplication en base + spool fsyncé**, plutôt que des écritures
  MinIO synchrones dans la réponse `202` : le lot est durable (Hot + outbox)
  avant l'accusé, les copies N1/N2/N3 suivent en moins de 5 s en régime
  nominal, et une panne N2 ne produit aucun `5xx` d'ingestion. Le spool
  survit au redémarrage du conteneur API ; la réplication sait aussi relire
  une copie déjà présente sur un autre nœud si le spool a disparu.
- **Hash attendu d'intégrité en base** (`archive_objects.sha256`), jamais lu
  sur N1 ni dans un manifeste voisin : modifier un objet N1 et son hash
  affiché ne trompe pas le scanner, qui répare depuis le corps vérifié sur
  N2. Les métriques déclarées par l'API sont réconciliées depuis la vérité
  terrain en base au démarrage (y compris `logs_received` reconstruit à
  partir des acceptés + `rejections.n_events`), pour que les comparaisons
  API/base des tableaux D et G restent exactes après redémarrage. En
  contrepartie, `hk_audit_entries_total` n'est volontairement pas
  pré-initialisé : créer des séries à zéro absentes de la base fausserait la
  lecture experte du tableau G.
- **Journal d'audit vérifiable sans interprétation SQL** : chaque ligne
  stocke son contenu canonique exact (`audit_log.content`) et
  `current_hash = SHA256(previous_hash_ascii + content_utf8)`, chaîne
  sérialisée par verrou consultatif dédié. Le jury peut donc recalculer la
  chaîne octet pour octet.

## Limites connues

- La recherche forensique lit la table chaude `events` (rétention 24 h du
  socle) : passé ce délai, les preuves restent dans les archives mais la
  recherche par identifiant n'expose plus le texte masqué. C'est un choix de
  minimisation assumé, cohérent avec la rétention imposée.
- Un seul processus API : la simplicité de la chaîne de garde et du keyring
  mémoire se paie par un plafond de débit lié au CPU d'un cœur (le nettoyage
  et Merkle sont les postes dominants, optimisés par des chemins rapides
  sûrs). Le pic de difficulté PoW protège le service au-delà de
  20 000 événements/s, mais la charge normale suppose un hôte capable
  d'encaisser le traitement Python de 15 000 événements/s.
- Le scanner d'intégrité relit en priorité les 400 objets N1 les plus
  récents, le reliquat jamais vérifié, et les incidents ouverts : un objet
  ancien déjà vérifié puis altéré serait détecté au prochain passage qui le
  inclut, pas instantanément.
- Si le volume spool et les trois copies MinIO d'un lot `pending`
  disparaissaient simultanément avant toute réplication réussie, ce lot ne
  pourrait pas être reconstruit (les données brutes ne sont volontairement
  conservées nulle part). En régime nominal, la réplication aboutit en
  quelques secondes.
- Les métriques sans vérité terrain en base (rédaction de secrets,
  validations PoW, écritures de réplication) repartent à zéro à chaque
  redémarrage du processus ; seules celles comparées à la base par les
  tableaux de bord sont réconciliées.

## Outils d'assistance et licences

- Code d'application écrit pour ce rendu, à partir du socle fourni
  (`hklib.py`, schéma 001, compose, dashboards et exporteurs de
  l'organisation, réutilisés tels quels sauf ajouts identifiés).
- Bibliothèques Python ajoutées ou utilisées, toutes fournies en roues Linux
  dans `vendor/wheels/` et installées hors ligne : FastAPI, uvicorn
  (licence BSD), psycopg et psycopg-pool (LGPL), client MinIO (Apache-2.0),
  `cryptography` (Apache-2.0/BSD), prometheus-client (Apache-2.0), ainsi que
  leurs dépendances transitives présentes dans le dossier `vendor/`.
- Un assistant de programmation (IA) a été utilisé comme outil d'assistance
  pour l'implémentation, les revues de code et la rédaction de cette
  documentation ; aucune donnée du kit n'a été envoyée à un service externe
  et la solution ne dépend d'aucun réseau au build comme à l'exécution.
