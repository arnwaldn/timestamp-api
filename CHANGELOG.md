# Changelog

Toutes les evolutions notables de ce projet sont consignees ici.

Le format suit [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/)
et le versionnage suit [SemVer](https://semver.org/lang/fr/).

## [Non publie]

### Ajoute

- Integration continue GitHub Actions : ruff, black, mypy en mode strict,
  pytest avec rapport de couverture.
- Fichier `CHANGELOG.md`.
- Declaration de la dependance `click`, utilisee par le module d'administration
  en ligne de commande (`app/cli.py`) : une installation propre ne cassait plus
  la commande.
- Point d'entree `timestamp-api-cli` et metadonnees de projet (URLs du depot).
- Section « Portee juridique de la preuve » dans le README : ce que
  l'attestation prouve, et ce qu'elle ne prouve pas.

### Modifie

- Titulaire du copyright nomme dans le fichier `LICENSE`.
- Paternite du projet corrigee dans `pyproject.toml`.
- README : chemin d'import de la generation de cles corrige
  (`app.crypto` et non `app.core.crypto`), et nom de la variable
  d'environnement corrige (`ED25519_PRIVATE_KEY_B64`).
- Code mis en conformite avec l'outillage deja configure : ruff sans
  avertissement, formatage black, mypy en mode strict sans erreur.

### Retire

- Mention « conforme ISO 27001 » du README. ISO 27001 certifie une
  organisation, pas un logiciel : l'affirmation n'avait aucun fondement.

## [1.0.0] - 2026-01-03

### Ajoute

- Service REST d'horodatage : creation de preuves a partir d'une empreinte
  SHA-256, sans jamais recevoir le document.
- Signature Ed25519 deterministe des attestations, verification publique
  sans authentification.
- Chainage des preuves (`proof_chain_hash`) et base PostgreSQL rendue
  append-only par declencheurs.
- Attestations JSON signees publiees sur stockage S3/MinIO.
- Facturation prepayee, cles API hachees en PBKDF2-SHA256, limitation de debit.
- Migration Alembic initiale, Dockerfile, docker-compose (dev et production),
  Makefile, 45 tests.
