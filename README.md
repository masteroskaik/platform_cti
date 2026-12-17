<h1 align="center">Plateforme CTI</h1>

<p align="center">
  <strong>Transformer le bruit des menaces publiques en décisions de sécurité priorisées, expliquées et traçables.</strong>
</p>

<p align="center">
  <a href="https://github.com/TON_COMPTE/cti-platform/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/TON_COMPTE/cti-platform/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="Python" src="https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white">
  <img alt="FastAPI" src="https://img.shields.io/badge/FastAPI-backend-009688?logo=fastapi&logoColor=white">
  <img alt="React" src="https://img.shields.io/badge/React-frontend-61DAFB?logo=react&logoColor=black">
  <img alt="PostgreSQL" src="https://img.shields.io/badge/PostgreSQL-pgvector-4169E1?logo=postgresql&logoColor=white">
  <img alt="STIX" src="https://img.shields.io/badge/STIX-2.1-informational">
  <img alt="Tests" src="https://img.shields.io/badge/tests-80%20pass%C3%A9s-brightgreen">
</p>

<p align="center">
  <img src="docs/images/dashboard.png" alt="Tableau de bord de la plateforme CTI" width="900">
</p>

---

## Pourquoi ce projet ?

Chaque jour, des centaines de vulnérabilités et des milliers d'indicateurs malveillants sont publiés. Une équipe de sécurité ne peut ni tout lire, ni savoir ce qui concerne **réellement** son système d'information.

Cette plateforme réalise la chaîne complète du renseignement sur les menaces (*Cyber Threat Intelligence*) : elle **collecte** huit sources publiques, **relie** ce qu'elle trouve à vos actifs et à vos journaux, **calcule un score que l'on peut expliquer ligne par ligne**, déclenche des **alertes accompagnées d'actions recommandées**, puis diffuse le résultat vers les outils existants (STIX, TAXII, TheHive).

Trois principes la guident :

| Principe | Ce que cela change concrètement |
|---|---|
| **Explicabilité** | Chaque score est décomposé en six critères justifiés ; chaque relation a un statut (*confirmée* ou *supposée*) et une phrase de justification. |
| **Prudence** | L'assistant IA refuse de répondre sans éléments ; les actions sensibles (blocage, isolement) exigent toujours une validation humaine. |
| **Sobriété** | Quatre services gratuits suffisent à la faire tourner ; la configuration tient dans un fichier de variables. |

## Fonctionnalités

**Collecte et qualification**
- 8 connecteurs, planifiés toutes les 6 heures ou lancés à la demande, avec historique, quotas par source et reprise sur erreur.
- Normalisation, validation et déduplication des indicateurs ; rétention automatique ; enrichissement DNS, géolocalisation et réputation AbuseIPDB.

**Analyse**
- Corrélation entre indicateurs, vulnérabilités, actifs et journaux internes, rattachée à la matrice **MITRE ATT&CK**.
- **Score de risque explicable** (0 à 100) et alertes configurables avec recommandations : corriger, bloquer, investiguer, isoler.

**Exploration**
- Tableau de bord, **graphe de menaces** (liens confirmés en trait plein, supposés en pointillés), matrice ATT&CK, **chasse aux menaces** par texte, sens et filtres, investigations enregistrables.
- **Assistant IA** qui répond uniquement à partir de la base, cite ses sources et dont les citations sont vérifiées par le serveur.

**Interopérabilité et sortie**
- Export et import **STIX 2.1**, interface **TAXII 2.1** en lecture seule, envoi d'alertes à **TheHive**, rapports **PDF et Word** avec traçabilité des sources.

### Sources de données

| Source | Apporte | Clé d'API |
|---|---|---|
| CISA KEV | Vulnérabilités activement exploitées | Non |
| NVD (NIST) | Description, score CVSS, produits concernés | Recommandée |
| ThreatFox | Indicateurs liés à des familles de malwares | Oui (gratuite) |
| URLhaus | URL de distribution de programmes malveillants | Oui (la même qu'abuse.ch) |
| AbuseIPDB | Adresses IP les plus signalées, réputation d'une IP | Oui (gratuite) |
| AlienVault OTX | Indicateurs des *pulses* auxquels votre compte est abonné | Oui (gratuite) |
| Flux MISP du CIRCL | Événements MISP publics | Non |
| MITRE ATT&CK | Tactiques, techniques, groupes, logiciels | Non |

Une source dont la clé est absente est **ignorée sans bloquer les autres**.

## Comment ça marche

<p align="center"><img src="docs/images/pipeline.png" alt="Pipeline de traitement" width="820"></p>

1. **Collecter** : GitHub Actions interroge les sources et écrit dans PostgreSQL.
2. **Normaliser** : formes « défangées » corrigées, adresses privées rejetées, doublons écartés.
3. **Corréler** : un indicateur vu dans vos journaux, une CVE présente sur un de vos actifs, chaque lien est justifié.
4. **Évaluer** : le score classe ce qui compte pour *votre* système d'information.
5. **Alerter et diffuser** : alerte, rapport, export STIX, TheHive.

## Un score que l'on peut expliquer

Le score est la somme de six critères pondérés. Chacun est affiché avec sa valeur et une phrase de justification.

| Critère | Poids | Idée |
|---|---:|---|
| Fiabilité de la source | 15 | Une source reconnue pèse plus qu'une source communautaire |
| Confiance dans l'information | 15 | Confiance annoncée par la source ou disponibilité d'une analyse CVSS |
| Gravité technique | 20 | CVSS pour une vulnérabilité ; type de menace pour un indicateur |
| Fraîcheur | 15 | Décroissance exponentielle : une information vieillit |
| Menace avérée | 20 | Exploitation active (KEV), famille de malware connue |
| Pertinence pour le SI | 15 | Lien avec un actif, pondéré par sa criticité et son exposition |

Seuils : **critique ≥ 80**, élevé ≥ 60, moyen ≥ 40, faible en dessous.

<p align="center"><img src="docs/images/alerte.png" alt="Détail d'une alerte avec score expliqué" width="720"></p>

## Un assistant qui n'invente pas

L'assistant lit d'abord les entités citées dans la question (CVE, technique ATT&CK, adresse, domaine) directement en base, puis complète par une recherche hybride (texte intégral et sémantique). **Sans extrait pertinent, il refuse de répondre sans même appeler le modèle.** Sinon, le modèle reçoit les extraits comme des données et non comme des instructions, et le serveur vérifie que chaque référence citée figure bien dans ces extraits : toute référence inventée est retirée et signalée.

<p align="center"><img src="docs/images/assistant.png" alt="Parcours d'une question dans l'assistant IA" width="760"></p>

Un jeu de **19 questions de référence** (réponses sourcées, refus attendus, tentative d'injection) permet de mesurer sa fiabilité : `python -m app.rag.evaluate`.

## Aperçu

<table>
  <tr>
    <td width="50%"><img src="docs/images/graphe.png" alt="Graphe de menaces"><br><sub><b>Graphe de menaces</b> : trait plein = confirmé, pointillé = supposé.</sub></td>
    <td width="50%"><img src="docs/images/mitre.png" alt="Matrice MITRE ATT&CK"><br><sub><b>Matrice MITRE ATT&amp;CK</b> avec les techniques observées dans vos données.</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/images/chasse.png" alt="Chasse aux menaces"><br><sub><b>Chasse aux menaces</b> : recherche multicritère, texte et sémantique.</sub></td>
    <td width="50%"><img src="docs/images/indicateur.png" alt="Fiche d'un indicateur"><br><sub><b>Fiche d'un indicateur</b> : score, relations justifiées, enrichissement.</sub></td>
  </tr>
</table>

<sub>Captures réalisées avec le jeu de démonstration intégré.</sub>

## Architecture

<p align="center"><img src="docs/images/architecture.png" alt="Architecture de déploiement" width="860"></p>

| Couche | Technologie |
|---|---|
| Frontend | React (Vite), interface en français, thème clair et sombre |
| Backend | FastAPI (Python 3.12), validation Pydantic, psycopg 3 |
| Base de données | PostgreSQL avec `pgvector` (recherche sémantique) et `pg_trgm` |
| IA | LangChain, Groq pour la génération, Mistral ou Cohere pour les embeddings |
| Échanges | STIX 2.1 (`stix2`), TAXII 2.1, TheHive 5 |
| Rapports | ReportLab (PDF), python-docx (Word) |
| Hébergement | Vercel, Render, Neon, GitHub Actions : tous disponibles gratuitement |

## Démarrage rapide (local)

Prérequis : Docker, Node.js 22 (ou 20.19 minimum), Python 3.

```bash
git clone https://github.com/masteroskaik/CTI.git
cd cti-platform
cp .env.example .env
```

Dans `.env`, renseignez au minimum `JWT_SECRET`, `ADMIN_EMAIL`, `ADMIN_PASSWORD` et, pour tester les quatre rôles, `DEMO_PASSWORD`.
Pour générer le secret :

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Puis :

```bash
docker compose up --build                        # base + API sur http://localhost:8000
cd frontend && cp .env.example .env && npm install && npm run dev   # interface sur http://localhost:5173
```

Connectez-vous, ouvrez **Actifs et journaux**, cliquez sur **Charger** (jeu de démonstration) puis **Lancer l'analyse** : alertes, graphe et scores apparaissent immédiatement. Les clés d'API sont facultatives au démarrage : sans elles, la source concernée est simplement ignorée.

Comptes de démonstration (créés si `DEMO_PASSWORD` est défini) : `admin.demo@cti.local`, `cti.demo@cti.local`, `soc.demo@cti.local`, `rssi.demo@cti.local`.

## Déploiement

Le guide pas à pas (GitHub, Neon, Render, Vercel, premières collectes, validation du backend) se trouve dans **[`docs/deploiement.md`](docs/deploiement.md)**.

| Service | Rôle |
|---|---|
| **Neon** | Base PostgreSQL avec pgvector |
| **Render** | Backend FastAPI (conteneur Docker, `render.yaml`) |
| **Vercel** | Frontend React |
| **GitHub Actions** | Collecte planifiée, analyse, intégration continue, sauvegarde hebdomadaire |

## Configuration

Toute la configuration passe par des variables d'environnement (modèle commenté dans [`.env.example`](.env.example)). Les principales :

| Variable | Rôle | Obligatoire |
|---|---|---|
| `JWT_SECRET` | Signature des connexions (32 caractères minimum) | Oui |
| `DATABASE_URL` | Adresse de la base PostgreSQL | Oui |
| `CORS_ORIGINS` | Origines autorisées à appeler l'API | Oui |
| `ADMIN_EMAIL`, `ADMIN_PASSWORD` | Premier administrateur | Oui en production |
| `NVD_API_KEY`, `ABUSECH_AUTH_KEY`, `ABUSEIPDB_API_KEY`, `OTX_API_KEY` | Sources de données | Selon la source |
| `GROQ_API_KEY`, `MISTRAL_API_KEY` | Assistant IA et recherche sémantique | Pour l'assistant |
| `THEHIVE_URL`, `THEHIVE_API_KEY` | Intégration TheHive | Pour l'intégration SOC |

## Qualité et sécurité

- **80 tests automatisés** exécutés à chaque modification par l'intégration continue, sur une vraie base PostgreSQL.
- **Contrôle d'accès par rôles**, vérifié par une matrice de tests (chaque point d'accès, chaque rôle, et sans jeton).
- **Journal d'audit** : connexions, accès refusés, collectes, imports, exports, rapports, questions à l'assistant.
- Mots de passe hachés avec **Argon2**, jetons à durée limitée, blocage des tentatives répétées (par compte et par adresse IP).
- Audit des dépendances (`pip-audit`, `npm audit`) sans vulnérabilité connue ; analyse statique du code avec `bandit`.
- Démarrage refusé si le secret de signature est absent ou trop faible ; documentation interactive désactivée en production par défaut.


### Droits par rôle

| Fonction | Admin | Analyste CTI | Analyste SOC | RSSI |
|---|:--:|:--:|:--:|:--:|
| Consulter tableau de bord, alertes, vulnérabilités, indicateurs, graphe, assistant | ✔ | ✔ | ✔ | ✔ |
| Rapports | ✔ | ✔ | ✔ | ✔ |
| Lancer une collecte, qualifier un indicateur, importer du STIX | ✔ | ✔ | | |
| Importer actifs et journaux, envoyer une alerte à TheHive | ✔ | | ✔ | |
| Lancer l'analyse, traiter les alertes | ✔ | ✔ | ✔ | |
| Exporter en STIX, accéder à TAXII | ✔ | ✔ | ✔ | |
| Sources, règles d'alerte, utilisateurs, journal d'audit | ✔ | | | |

## Limites connues et pistes d'évolution

- Les connecteurs sont couverts par des tests avec des réponses simulées conformes à la documentation des services ; leur comportement dépend ensuite des quotas et des clés de chaque fournisseur.
- L'hébergement gratuit met le serveur en veille après une période d'inactivité : la première requête peut prendre environ une minute.
- Pas de double authentification ; limitation de débit conservée en mémoire (une seule instance).
- TAXII est en lecture seule ; les plages de versions de NVD ne sont pas encore interprétées pour confirmer les correspondances logicielles.
- **Pistes** : reclassement des extraits de l'assistant, flux MISP supplémentaires, intégration de journaux Wazuh, publication TAXII, authentification à deux facteurs.

## Structure du dépôt

```
backend/
  app/              API, scoring, corrélation, alertes, STIX/TAXII, rapports
  app/collectors/   les 8 connecteurs et leur exécuteur
  app/rag/          assistant IA : récupération hybride, garde-fous, évaluation
  migrations/       schéma SQL versionné
  eval/             19 questions de référence de l'assistant
  tests/            80 tests Pytest
frontend/           application React (Vite)
infra/              TheHive 5 pour la démonstration
scripts/            sauvegarde et restauration
docs/               images/
.github/workflows/  ci.yml, collect.yml, backup.yml
render.yaml         déploiement du backend
```
## Contexte

Projet de fin d'études réalisé à l'**École Nationale d'Informatique (ENI)**.
Auteur : RAZAFIMAHATRATRA Livanirina Bernardin · Encadreur :  · Année universitaire : 2025/2026


