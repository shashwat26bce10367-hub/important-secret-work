import logging
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.routes import agents, audit, datashadow, gateway, health, policies, resources
from app.config import Settings, get_settings
from app.database import Base, SessionLocal, engine
from app.seed import seed_demo_data

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("trustfabric.legacy_python")

LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


def assert_legacy_python_isolation(settings: Settings) -> None:
    """
    Stage 1 Security Isolation Guard.
    The authoritative TRUSTFABRIC NEXUS security gateway is the Node.js Express
    runtime (root server.ts). This legacy Python FastAPI codebase is preserved
    only as a Phases 1-3 reference artifact and MUST NEVER run in production
    or bind to public network interfaces.
    """
    trust_env = (settings.trustfabric_env or "").strip().lower()
    node_env = os.getenv("NODE_ENV", "").strip().lower()
    if trust_env == "production" or node_env == "production":
        raise RuntimeError(
            "TRUSTFABRIC legacy Python backend is isolated and forbidden in production. "
            "Use the authoritative Node.js Express security gateway (server.ts)."
        )

    bind_host = (settings.trustfabric_legacy_bind_host or "127.0.0.1").strip().lower()
    if bind_host not in LOOPBACK_HOSTS:
        raise RuntimeError(
            f"TRUSTFABRIC legacy Python backend may only bind to loopback ({sorted(LOOPBACK_HOSTS)}), "
            f"refusing host '{bind_host}'."
        )

    running_under_pytest = bool(os.getenv("PYTEST_CURRENT_TEST"))
    if not running_under_pytest and not settings.trustfabric_legacy_python_opt_in:
        raise RuntimeError(
            "TRUSTFABRIC legacy Python backend is isolated by default. "
            "Set TRUSTFABRIC_LEGACY_PYTHON_OPT_IN=true only for local offline reference inspection."
        )


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    assert_legacy_python_isolation(settings)
    logger.warning(
        "Starting ISOLATED LEGACY Python backend (non-authoritative, local-only, env=%s)...",
        settings.trustfabric_env,
    )
    Base.metadata.create_all(bind=engine)
    if settings.trustfabric_seed_demo_data:
        db = SessionLocal()
        try:
            seed_demo_data(db)
        finally:
            db.close()
    yield
    logger.info("Shutting down isolated legacy Python backend...")


def create_app() -> FastAPI:
    settings = get_settings()
    docs_enabled = settings.trustfabric_legacy_python_opt_in and settings.trustfabric_env.lower() != "production"
    app = FastAPI(
        title=f"{settings.trustfabric_app_name} [LEGACY ISOLATED PYTHON REFERENCE]",
        description="Isolated Phases 1-3 reference prototype. Authoritative production gateway is root Express server.ts.",
        version=settings.trustfabric_api_version,
        docs_url="/docs" if docs_enabled else None,
        redoc_url="/redoc" if docs_enabled else None,
        openapi_url="/openapi.json" if docs_enabled else None,
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Admin-Key", "X-Agent-Credential"],
    )

    @app.middleware("http")
    async def tag_legacy_non_authoritative(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-TrustFabric-Backend"] = "legacy-isolated-non-authoritative"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    @app.middleware("http")
    async def limit_request_size(request: Request, call_next):
        content_length = request.headers.get("content-length")
        if content_length:
            try:
                if int(content_length) > settings.trustfabric_max_request_bytes:
                    return JSONResponse(
                        status_code=413,
                        content={"detail": "Request payload exceeds maximum allowed size."},
                    )
            except ValueError:
                return JSONResponse(
                    status_code=400,
                    content={"detail": "Invalid Content-Length header."},
                )
        return await call_next(request)

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception):
        logger.error("Unhandled legacy backend error on %s %s (%s)", request.method, request.url.path, type(exc).__name__)
        return JSONResponse(
            status_code=500,
            content={"detail": "Internal security gateway error."},
        )

    prefix = "/api/v1"
    app.include_router(health.router, prefix=prefix)
    app.include_router(gateway.router, prefix=prefix)
    app.include_router(agents.router, prefix=prefix)
    app.include_router(resources.router, prefix=prefix)
    app.include_router(policies.router, prefix=prefix)
    app.include_router(datashadow.router, prefix=prefix)
    app.include_router(audit.router, prefix=prefix)

    return app


app = create_app()

if __name__ == "__main__":
    import uvicorn

    cfg = get_settings()
    assert_legacy_python_isolation(cfg)
    uvicorn.run(app, host="127.0.0.1", port=8000)
