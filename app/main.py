"""FastAPI application factory and configuration."""

import logging
import sys
import uuid
from collections.abc import AsyncGenerator, Awaitable, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Any

from fastapi import FastAPI, Request, Response, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address

from app.core import get_settings
from app.endpoints import client_router, proofs_router, status_router, verify_router
from app.models import HealthResponse

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    stream=sys.stdout,
)
logger = logging.getLogger(__name__)

settings = get_settings()


# =============================================================================
# Rate Limiter Configuration
# =============================================================================


def get_client_identifier(request: Request) -> str:
    """Get client identifier for rate limiting.

    Uses API key if authenticated, otherwise falls back to IP address.
    """
    if hasattr(request.state, "client"):
        return str(request.state.client.id)
    return get_remote_address(request)


limiter = Limiter(key_func=get_client_identifier)


# =============================================================================
# Lifespan Context Manager
# =============================================================================


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncGenerator[None, None]:
    """Application lifespan handler for startup/shutdown events."""
    # Startup
    logger.info(f"Starting {settings.app_name} v{settings.app_version}")
    logger.info(f"Debug mode: {settings.debug}")
    logger.info(f"Log level: {settings.log_level}")

    yield

    # Shutdown
    logger.info("Shutting down application")


# =============================================================================
# Application Factory
# =============================================================================


def create_app() -> FastAPI:
    """Create and configure the FastAPI application."""
    app = FastAPI(
        title=settings.app_name,
        description="""
## API d'Horodatage B2B - Preuve d'Antériorité

Cette API permet de créer des preuves d'antériorité horodatées pour vos documents.

### Fonctionnement

1. **Calculez le hash SHA-256** de votre document localement
2. **Envoyez le hash** à notre API (le document ne quitte jamais votre système)
3. **Recevez une attestation signée** avec horodatage et signature Ed25519
4. **Vérifiez** n'importe quelle preuve via l'endpoint public /verify

### Sécurité

- Signatures Ed25519 (non-répudiation cryptographique)
- Base de données append-only (aucune modification possible)
- Chaînage des preuves (intégrité de la chaîne)
- Aucun stockage de documents (uniquement les hashes)

### Tarification

- **0.05€ par horodatage** (déduction du solde prépayé)
        """,
        version=settings.app_version,
        docs_url="/docs",
        redoc_url="/redoc",
        openapi_url="/openapi.json",
        lifespan=lifespan,
    )

    # -------------------------------------------------------------------------
    # Middleware
    # -------------------------------------------------------------------------

    # CORS
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins_list,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # Rate limiting
    app.state.limiter = limiter
    app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)  # type: ignore[arg-type]

    # Request ID middleware
    @app.middleware("http")
    async def add_request_id(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        """Add request ID to each request for tracing."""
        request_id = str(uuid.uuid4())[:8]
        request.state.request_id = request_id

        response = await call_next(request)
        response.headers["X-Request-ID"] = request_id
        return response

    # -------------------------------------------------------------------------
    # Exception Handlers
    # -------------------------------------------------------------------------

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        """Handle validation errors with structured response."""
        # Sanitize errors to ensure JSON serializable
        # The ctx field may contain non-serializable objects like ValueError
        sanitized_errors = []
        for err in exc.errors():
            sanitized_err: dict[str, Any] = {}
            for key, value in err.items():
                if key == "ctx" and isinstance(value, dict):
                    # Sanitize context values
                    sanitized_err[key] = {
                        k: (
                            str(v)
                            if not isinstance(v, (str, int, float, bool, type(None), list, dict))
                            else v
                        )
                        for k, v in value.items()
                    }
                elif not isinstance(value, (str, int, float, bool, type(None), list, dict, tuple)):
                    sanitized_err[key] = str(value)
                else:
                    sanitized_err[key] = value
            sanitized_errors.append(sanitized_err)

        return JSONResponse(
            status_code=422,  # Unprocessable Content
            content={
                "error": "validation_error",
                "detail": sanitized_errors,
                "request_id": getattr(request.state, "request_id", None),
            },
        )

    @app.exception_handler(Exception)
    async def generic_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        """Handle unexpected errors."""
        logger.exception(f"Unhandled exception: {exc}")
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={
                "error": "internal_error",
                "detail": "An unexpected error occurred",
                "request_id": getattr(request.state, "request_id", None),
            },
        )

    # -------------------------------------------------------------------------
    # Routes
    # -------------------------------------------------------------------------

    # Health check (before API router for simpler path)
    @app.get(
        "/health",
        response_model=HealthResponse,
        tags=["Health"],
        summary="Health check",
        description="Check if the API is running.",
    )
    async def health_check() -> HealthResponse:
        """Health check endpoint."""
        return HealthResponse(
            status="healthy",
            version=settings.app_version,
            timestamp=datetime.now(UTC),
        )

    # API v1 routers
    app.include_router(proofs_router, prefix="/api/v1", tags=["Proofs"])
    app.include_router(client_router, prefix="/api/v1", tags=["Clients"])
    app.include_router(verify_router, prefix="/api/v1", tags=["Verify"])
    app.include_router(status_router, prefix="/api/v1", tags=["Status"])

    return app


# Create application instance
app = create_app()
