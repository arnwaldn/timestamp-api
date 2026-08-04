# Timestamp API - Preuve d'Anteriorite B2B

> API professionnelle de certification d'anteriorite par horodatage cryptographique.
> Signature Ed25519, chainage des preuves, base append-only.
> Le document ne quitte jamais le poste du client : seule son empreinte SHA-256 est transmise.

[![CI](https://github.com/arnwaldn/timestamp-api/actions/workflows/ci.yml/badge.svg)](https://github.com/arnwaldn/timestamp-api/actions/workflows/ci.yml)
[![Python 3.12+](https://img.shields.io/badge/python-3.12+-blue.svg)](https://www.python.org/downloads/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115+-green.svg)](https://fastapi.tiangolo.com/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

## Fonctionnalites

- **Horodatage cryptographique** - Preuve d'anteriorite avec timestamp UTC precis
- **Signature Ed25519** - Algorithme deterministe, sans vulnerabilite RNG
- **Hash chain** - Chaine de preuves inviolable (proof_chain_hash)
- **Base append-only** - Triggers PostgreSQL empechant UPDATE/DELETE
- **Attestations JSON signees** - Stockage S3/MinIO avec URL permanente
- **Verification publique** - Endpoint `/verify` sans authentification
- **Facturation prepayee** - 0.05€ par evenement, solde en temps reel
- **Rate limiting** - Protection contre abus (SlowAPI)
- **API REST documentee** - OpenAPI/Swagger automatique

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                        DOCKER COMPOSE                           │
│  ┌──────────┐    ┌──────────────┐    ┌──────────┐              │
│  │ FastAPI  │───▶│ PostgreSQL   │    │  MinIO   │              │
│  │  :8000   │    │    :5432     │    │  :9000   │              │
│  └──────────┘    └──────────────┘    └──────────┘              │
└─────────────────────────────────────────────────────────────────┘
```

## Installation

### Prerequis

- Docker & Docker Compose
- Python 3.12+ (pour developpement local)
- Make (optionnel, pour commandes simplifiees)

### Demarrage rapide

```bash
# Cloner le projet
git clone <repository-url>
cd timestamp-api

# Copier la configuration
cp .env.example .env

# Generer les cles Ed25519 (IMPORTANT: a faire une seule fois)
python -c "from app.crypto import Ed25519Signer; priv, pub = Ed25519Signer.generate_keypair(); print('Privee:', priv); print('Publique:', pub)"
# Copier la cle privee dans ED25519_PRIVATE_KEY_B64 du .env
# (raccourci equivalent : make generate-keys)

# Demarrer les services
docker-compose up -d

# Appliquer les migrations
docker-compose exec api alembic upgrade head

# Verifier le statut
curl http://localhost:8000/health
```

### Developpement local

```bash
# Installer les dependances
pip install -e ".[dev]"

# Demarrer PostgreSQL et MinIO
docker-compose -f docker-compose.dev.yml up -d

# Appliquer les migrations
alembic upgrade head

# Lancer l'API
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

## Configuration

Variables d'environnement (`.env`):

| Variable | Description | Defaut |
|----------|-------------|--------|
| `DATABASE_URL` | URL PostgreSQL | `postgresql+asyncpg://...` |
| `ED25519_PRIVATE_KEY_B64` | Cle privee base64 (32 bytes) | **Obligatoire** |
| `ED25519_KEY_ID` | Identifiant de la cle | `key-2025-01` |
| `S3_ENDPOINT_URL` | URL MinIO/S3 | `http://minio:9000` |
| `S3_ACCESS_KEY` | Cle d'acces S3 | `minioadmin` |
| `S3_SECRET_KEY` | Cle secrete S3 | `minioadmin` |
| `S3_BUCKET_NAME` | Bucket attestations | `attestations` |
| `RATE_LIMIT_PER_MINUTE` | Requetes/minute | `60` |

## API Reference

### Endpoints publics (sans authentification)

#### GET /health
Verification de sante du service.

```bash
curl http://localhost:8000/health
```

```json
{
  "status": "healthy",
  "version": "1.0.0",
  "timestamp": "2025-01-02T12:00:00.000000Z"
}
```

#### GET /api/v1/status
Statut operationnel avec cle publique.

```bash
curl http://localhost:8000/api/v1/status
```

```json
{
  "status": "operational",
  "version": "1.0.0",
  "public_key": "base64_public_key...",
  "key_id": "key-2025-01",
  "algorithm": "Ed25519"
}
```

#### POST /api/v1/verify
Verification d'une preuve (endpoint public).

```bash
curl -X POST http://localhost:8000/api/v1/verify \
  -H "Content-Type: application/json" \
  -d '{
    "proof_id": "550e8400-e29b-41d4-a716-446655440000",
    "input_hash": "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
  }'
```

```json
{
  "valid": true,
  "message": "Proof verified successfully",
  "proof_id": "550e8400-e29b-41d4-a716-446655440000",
  "timestamp_utc": "2025-01-02T12:00:00.000000Z",
  "event_type": "CREATION",
  "chain_verified": true,
  "signature_verified": true
}
```

#### GET /api/v1/verify/{proof_id}/{input_hash}
Verification par URL (pratique pour liens partageables).

```bash
curl "http://localhost:8000/api/v1/verify/550e8400-e29b-41d4-a716-446655440000/b94d27b9934d3e08..."
```

### Endpoints authentifies (X-API-Key requis)

#### POST /api/v1/proofs
Creer une nouvelle preuve d'anteriorite.

```bash
curl -X POST http://localhost:8000/api/v1/proofs \
  -H "Content-Type: application/json" \
  -H "X-API-Key: your_api_key_here" \
  -d '{
    "input_hash": "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9",
    "event_type": "CREATION",
    "metadata": {"document_name": "contrat-v1.pdf"}
  }'
```

```json
{
  "id": "550e8400-e29b-41d4-a716-446655440000",
  "input_hash": "b94d27b9934d3e08...",
  "timestamp_utc": "2025-01-02T12:00:00.000000Z",
  "event_type": "CREATION",
  "proof_chain_hash": "abc123...",
  "attestation_url": "https://s3.example.com/attestations/550e8400.json"
}
```

#### GET /api/v1/proofs
Lister les preuves du client.

```bash
curl http://localhost:8000/api/v1/proofs \
  -H "X-API-Key: your_api_key_here"
```

#### GET /api/v1/proofs/{proof_id}
Recuperer une preuve specifique.

```bash
curl http://localhost:8000/api/v1/proofs/550e8400-e29b-41d4-a716-446655440000 \
  -H "X-API-Key: your_api_key_here"
```

#### GET /api/v1/proofs/{proof_id}/attestation
Telecharger l'attestation JSON signee.

```bash
curl http://localhost:8000/api/v1/proofs/550e8400.../attestation \
  -H "X-API-Key: your_api_key_here"
```

#### GET /api/v1/client/me
Informations du client authentifie.

```bash
curl http://localhost:8000/api/v1/client/me \
  -H "X-API-Key: your_api_key_here"
```

#### GET /api/v1/client/balance
Solde et estimations.

```bash
curl http://localhost:8000/api/v1/client/balance \
  -H "X-API-Key: your_api_key_here"
```

```json
{
  "prepaid_balance_euros": 100.00,
  "price_per_event_euros": 0.05,
  "estimated_remaining_events": 2000
}
```

## Format Attestation JSON

Chaque preuve genere une attestation JSON signee:

```json
{
  "version": "1.0",
  "proof_id": "550e8400-e29b-41d4-a716-446655440000",
  "client_id": "123e4567-e89b-12d3-a456-426614174000",
  "input_hash": "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9",
  "timestamp_utc": "2025-01-02T12:00:00.000000Z",
  "event_type": "CREATION",
  "api_version": "v1",
  "proof_chain_hash": "abc123def456...",
  "previous_proof_id": null,
  "signature": {
    "algorithm": "Ed25519",
    "key_id": "key-2025-01",
    "value": "base64_signature_value..."
  }
}
```

## Verification de Signature (Client)

Pour verifier une attestation cote client:

### Python

```python
import base64
import json
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

def verify_attestation(attestation: dict, public_key_b64: str) -> bool:
    """Verify an attestation signature."""
    # Extract signature
    signature_info = attestation.pop("signature")
    signature = base64.b64decode(signature_info["value"])

    # Canonical JSON
    canonical = json.dumps(attestation, sort_keys=True, separators=(",", ":"))

    # Verify
    public_key = Ed25519PublicKey.from_public_bytes(
        base64.b64decode(public_key_b64)
    )
    try:
        public_key.verify(signature, canonical.encode())
        return True
    except Exception:
        return False

# Usage
public_key = "..."  # From /api/v1/status
attestation = json.load(open("attestation.json"))
is_valid = verify_attestation(attestation, public_key)
```

### JavaScript/Node.js

```javascript
const crypto = require('crypto');

function verifyAttestation(attestation, publicKeyB64) {
  const signature = Buffer.from(attestation.signature.value, 'base64');
  delete attestation.signature;

  const canonical = JSON.stringify(attestation, Object.keys(attestation).sort());

  const publicKey = crypto.createPublicKey({
    key: Buffer.from(publicKeyB64, 'base64'),
    format: 'raw',
    type: 'ed25519'
  });

  return crypto.verify(null, Buffer.from(canonical), publicKey, signature);
}
```

## Hash de Document

Le client doit calculer le hash SHA-256 du document avant envoi:

### Python

```python
import hashlib

def hash_document(file_path: str) -> str:
    """Compute SHA-256 hash of a file."""
    sha256 = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            sha256.update(chunk)
    return sha256.hexdigest()

# Usage
document_hash = hash_document("contrat.pdf")
print(document_hash)  # 64 caracteres hexadecimaux
```

### Bash

```bash
sha256sum contrat.pdf | cut -d' ' -f1
```

### JavaScript

```javascript
const crypto = require('crypto');
const fs = require('fs');

function hashDocument(filePath) {
  const hash = crypto.createHash('sha256');
  const stream = fs.createReadStream(filePath);
  return new Promise((resolve) => {
    stream.on('data', (data) => hash.update(data));
    stream.on('end', () => resolve(hash.digest('hex')));
  });
}
```

## Tests

```bash
# Tous les tests
pytest

# Avec couverture
pytest --cov=app --cov-report=html

# Tests specifiques
pytest tests/test_crypto.py -v
pytest tests/test_api.py -v
pytest tests/test_services.py -v
```

## Deploiement Production

### Docker Compose

```bash
# Build image production
docker build -t timestamp-api:latest .

# Demarrer en production
docker-compose -f docker-compose.yml up -d
```

### Checklist Pre-Production

- [ ] Generer nouvelle paire de cles Ed25519
- [ ] Configurer `ED25519_PRIVATE_KEY_B64` (garder secrete!)
- [ ] Publier la cle publique sur `/api/v1/status`
- [ ] Configurer PostgreSQL avec backups
- [ ] Configurer MinIO/S3 avec retention
- [ ] Activer HTTPS (reverse proxy)
- [ ] Configurer rate limiting adapte
- [ ] Monitorer `/health` endpoint

## Securite

- **Pas de stockage de documents** - Seuls les hash SHA-256 sont conserves
- **API Keys hashees** - PBKDF2-SHA256 avec salt unique
- **Ed25519 deterministe** - Pas de vulnerabilite liee au RNG
- **Base append-only** - Impossible de modifier ou supprimer les preuves
- **Logs structures** - Sans donnees personnelles (PII)
- **Rate limiting** - Protection contre abus

## Portee juridique de la preuve

Cette section est volontairement explicite : sur un service qui se vend sur la
confiance, une allegation excessive se retourne au premier interlocuteur averti.

**Ce que l'attestation etablit :**

- Qu'une empreinte SHA-256 donnee a ete presentee au service a une date UTC donnee.
- Que cette empreinte n'a pas ete modifiee depuis, la signature Ed25519 et le
  chainage des preuves rendant toute alteration detectable.
- Que la preuve s'inscrit dans une chaine ordonnee et dans une base ou les
  declencheurs PostgreSQL interdisent `UPDATE` et `DELETE`.

**Ce que l'attestation n'etablit pas :**

- **Ce n'est pas un horodatage qualifie eIDAS** ni un jeton RFC 3161 : la preuve
  est auto-signee par l'exploitant du service, non par un tiers de confiance
  qualifie inscrit sur une liste de confiance europeenne.
- **Ce n'est pas un archivage a valeur probatoire NF Z42-013.**
- Elle ne dit rien de la paternite du document, ni de son contenu, que le
  service ne recoit jamais.
- Elle vaut ce que vaut la protection de la cle privee de signature : la
  rotation et la conservation de cette cle relevent de l'exploitant.

En droit francais, la preuve est libre entre professionnels (art. L110-3 du Code
de commerce) et une attestation technique de ce type a un poids reel dans un
faisceau d'indices. Elle ne se substitue pas a un horodatage qualifie lorsque la
loi ou le contrat en exige un.

Ce depot ne revendique aucune certification. En particulier, **aucune conformite
ISO 27001 n'est affirmee** : cette norme certifie le systeme de management de la
securite d'une organisation, pas un logiciel.

## Qualite

L'integration continue (`.github/workflows/ci.yml`) execute a chaque `push` et
chaque pull request :

| Etape | Outil | Portee |
|-------|-------|--------|
| Lint | ruff | 9 familles de regles sur `app` et `tests` |
| Formatage | black | verification stricte, ligne a 100 |
| Typage | mypy | mode `strict`, sans erreur |
| Tests | pytest | 45 tests, SQLite en memoire, rapport de couverture |

```bash
make lint    # ruff + mypy
make format  # ruff --fix + black
make test    # pytest avec couverture
```

## Tarification

| Evenement | Prix |
|-----------|------|
| Creation de preuve (`CREATION`) | 0.05€ |
| Verification publique | Gratuit |

`CREATION` est aujourd'hui le seul type d'evenement facturable expose par
`EventType` (`app/models.py`). Les types complementaires envisages (renouvellement,
transfert) ne sont pas implementes.

Le tarif de 0.05 EUR par evenement est la valeur par defaut du modele de
donnees, fournie a titre d'exemple d'implementation d'une facturation prepayee.
Ce depot est un projet de demonstration technique : il n'y a pas de service
heberge derriere, et donc pas d'offre commerciale attachee a ce tarif.

## Licence

Licence MIT - voir [LICENSE](LICENSE).

Copyright (c) 2026 Arnaud Porcel.

## Auteur

Arnaud Porcel - developpeur freelance full-stack.
Questions, remarques et signalements : [ouvrir une issue](https://github.com/arnwaldn/timestamp-api/issues).
