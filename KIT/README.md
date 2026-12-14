# Les outils du kit

Toutes les commandes se lancent depuis `Phase 1 HK_2026/`. Aucun outil ne modifie le kit.

| Dossier | Ce que c'est | Commande type |
|---|---|---|
| `socle/` | le modèle de votre dossier d'équipe, prêt à démarrer (voir SUJET.md, partie 1) | copié par `scripts/creer-equipe.py` |
| `scripts/` | installation, contrôles et remise | voir ci-dessous |
| `generator-dev/` | générateur de lots signés avec la clé DEV publique | voir ci-dessous |
| `sample-corpus/` | 8 lots d'exemple (bons et mauvais) ; résultat attendu dans `manifest.json` | `hk2026_generator.py send --file KIT/sample-corpus/04-invalid-signature-batch.json` |
| `test-vectors/` | résultats attendus de la canonicalisation, ECDSA, PoW, Merkle, chaîne de garde | utilisés par `api/tests/test_hklib.py` |
| `contracts/` | schémas JSON des lots, événements, `/health`, `/storage/status`, preuve forensique, la liste des 14 métriques obligatoires (`metrics-required.txt`) et des 15 métriques de tableau de bord (`metrics-dashboard.txt`) | à lire, ou à charger dans vos tests |
| `validator-public/` | contrôle de votre dossier et de votre API en marche | voir ci-dessous |
| `offline-images/` | liste figée des 9 images Docker et outil de chargement hors ligne | voir ci-dessous |

## scripts/

```bash
python KIT/scripts/verify-kit.py                    # votre copie du kit est intacte ?
python KIT/scripts/doctor.py                        # Python, Docker, Compose, CPU, RAM, disque
python KIT/scripts/creer-equipe.py --team aurora    # crée ../HK2026_aurora avec un .env local prêt
python KIT/scripts/preflight-submission.py ../HK2026_aurora --stage start   # ou --stage final avant la remise
python KIT/scripts/remettre.py ../HK2026_aurora     # archive ZIP propre + empreinte SHA-256
```

`preflight-submission.py --stage final` échoue tant qu'il reste un `TODO` ou un point non coché dans `PREUVES.md`.

## generator-dev/

Nécessite `python -m pip install -r KIT/generator-dev/requirements.txt` (bibliothèque `cryptography`).

```bash
python KIT/generator-dev/hk2026_generator.py setup-keys                         # une fois : clé DEV publique
python KIT/generator-dev/hk2026_generator.py generate --count 500 --output lot.json
python KIT/generator-dev/hk2026_generator.py generate --scenario secret_leak --output fuite.json
python KIT/generator-dev/hk2026_generator.py verify --file lot.json             # hash, signature, PoW
python KIT/generator-dev/hk2026_generator.py send --file lot.json               # vers http://localhost:19443/ingest/batch
python KIT/generator-dev/hk2026_generator.py load --rate 15000 --duration 60    # charge, mesure p50/p95/p99 côté client
```

Scénarios : `normal`, `ddos`, `brute_force`, `sqli`, `secret_leak`, `mixed`. Options utiles : `--created-at` (tester la fraîcheur), `--difficulty 6|8`, `--seed`. Pour dépasser 20 000 événements/s, lancez plusieurs `load` en parallèle.

La clé DEV est **publique** : elle sert seulement à développer. Le jury utilise une autre clé, injectée par `HK_GENERATOR_PUBLIC_KEY_B64` et `HK_GENERATOR_KEY_FINGERPRINT`.

## validator-public/

```bash
python KIT/validator-public/validate.py --self-test                                # les ressources du kit sont cohérentes
python KIT/validator-public/validate.py --submission ../HK2026_aurora              # structure, compose, labels, ports, secrets
python KIT/validator-public/validate.py --submission ../HK2026_aurora --base-url http://localhost:19443
```

Le validateur public contrôle la **forme**. Il ne remplace pas les épreuves du jury.

## offline-images/

Les 9 images (Python 3.12, TimescaleDB, MinIO, Prometheus, Grafana, et les exporteurs de mesures cAdvisor, node-exporter, postgres-exporter, blackbox-exporter qui alimentent les tableaux de bord des épreuves) sont figées par empreinte dans `images.lock.json`. L'organisation fournit le dossier d'images sur place ⚙️ :

```bash
python KIT/offline-images/bundle_tool.py verify --bundle <dossier>   # vérifie sans charger
python KIT/offline-images/bundle_tool.py load --bundle <dossier>     # vérifie puis charge dans Docker
```

Avec une bonne connexion, vous pouvez aussi le fabriquer vous-même (quelques Gio) : `python KIT/offline-images/bundle_tool.py prepare`. Licences des images : `IMAGE_LICENSES.txt`.

## Ajouter une bibliothèque Python à votre API

Le build se fait sans Internet : chaque bibliothèque doit être présente en roue Linux dans `vendor/wheels/` de votre dossier d'équipe.

```bash
cd ../HK2026_aurora
python -m pip download -d vendor/wheels --only-binary=:all: --implementation cp --python-version 3.12 \
  --platform manylinux2014_x86_64 --platform manylinux_2_28_x86_64 "nom-du-paquet==version"
```

Puis ajoutez `nom-du-paquet==version` à `api/requirements.txt` et reconstruisez : `docker compose up -d --build api`.
