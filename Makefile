.PHONY: help install dev test lint format migrate up down logs shell clean

# Default target
help:
	@echo "Timestamp API - Available commands:"
	@echo ""
	@echo "  make install    - Install dependencies"
	@echo "  make dev        - Start development environment"
	@echo "  make test       - Run tests"
	@echo "  make lint       - Run linters"
	@echo "  make format     - Format code"
	@echo "  make migrate    - Run database migrations"
	@echo "  make up         - Start Docker containers"
	@echo "  make down       - Stop Docker containers"
	@echo "  make logs       - View container logs"
	@echo "  make shell      - Open API container shell"
	@echo "  make clean      - Remove build artifacts"

# Install dependencies locally
install:
	pip install uv
	uv venv
	uv pip install -e ".[dev]"

# Start development server locally
dev:
	uvicorn app.main:app --reload --host 0.0.0.0 --port 8000

# Run tests
test:
	pytest --cov=app --cov-report=term-missing --cov-report=html

# Run tests with verbose output
test-v:
	pytest -v --tb=long

# Run linters
lint:
	ruff check app tests
	mypy app

# Format code
format:
	ruff check --fix app tests
	black app tests

# Run database migrations
migrate:
	alembic upgrade head

# Create new migration
migration:
	@read -p "Migration message: " msg; \
	alembic revision --autogenerate -m "$$msg"

# Start Docker environment
up:
	docker-compose up -d

# Start with build
up-build:
	docker-compose up -d --build

# Start development environment
up-dev:
	docker-compose -f docker-compose.yml -f docker-compose.dev.yml up -d

# Stop Docker environment
down:
	docker-compose down

# Stop and remove volumes
down-v:
	docker-compose down -v

# View logs
logs:
	docker-compose logs -f

# View API logs only
logs-api:
	docker-compose logs -f api

# Open shell in API container
shell:
	docker-compose exec api /bin/bash

# Open Python shell in API container
shell-py:
	docker-compose exec api python

# Open PostgreSQL shell
shell-db:
	docker-compose exec postgres psql -U timestamp_user -d timestamp_db

# Clean build artifacts
clean:
	find . -type d -name "__pycache__" -exec rm -rf {} +
	find . -type d -name ".pytest_cache" -exec rm -rf {} +
	find . -type d -name ".ruff_cache" -exec rm -rf {} +
	find . -type d -name ".mypy_cache" -exec rm -rf {} +
	find . -type d -name "htmlcov" -exec rm -rf {} +
	find . -type f -name "*.pyc" -delete
	find . -type f -name ".coverage" -delete

# Generate Ed25519 key pair
generate-keys:
	python -c "from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey; import base64; k=Ed25519PrivateKey.generate(); print('Private:', base64.b64encode(k.private_bytes_raw()).decode()); print('Public:', base64.b64encode(k.public_key().public_bytes_raw()).decode())"
