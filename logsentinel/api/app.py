"""FastAPI application factory and static frontend mount for LogSentinel."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from logsentinel import APP_NAME, __version__
from logsentinel.api.routes import router
from logsentinel.config import Settings, load_config
from logsentinel.storage import Database

logger = logging.getLogger("logsentinel.api")

DEFAULT_WEB_DIR = Path(__file__).resolve().parent.parent / "web"


def create_app(
    settings: Settings | None = None,
    *,
    db: Database | None = None,
    web_dir: Path | None = None,
) -> FastAPI:
    """Create and configure the LogSentinel FastAPI application."""
    cfg = settings or load_config()
    owns_db = db is None
    database = db or Database(cfg.storage.db_path)

    @asynccontextmanager
    async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
        try:
            yield
        finally:
            if owns_db:
                database.close()

    app = FastAPI(
        title=APP_NAME,
        version=__version__,
        description="Local security log analyzer API (OpenSSH auth & web access logs).",
        lifespan=_lifespan,
    )
    app.state.settings = cfg
    app.state.db = database

    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.api.cors_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type", "Last-Event-ID"],
    )

    @app.exception_handler(Exception)
    async def _unhandled_exception_handler(
        _request: Request,
        exc: Exception,
    ) -> JSONResponse:
        logger.exception("Unhandled API exception: %s", exc)
        return JSONResponse(
            status_code=500,
            content={"detail": "Internal server error"},
        )

    app.include_router(router)

    static_dir = web_dir or DEFAULT_WEB_DIR
    if static_dir.is_dir() and (static_dir / "index.html").is_file():
        app.mount(
            "/",
            StaticFiles(directory=str(static_dir), html=True),
            name="web",
        )
    else:

        @app.get("/", include_in_schema=False)
        def _root_placeholder() -> dict[str, str]:
            return {
                "service": APP_NAME,
                "version": __version__,
                "status": "ok",
                "docs": "/docs",
            }

    return app


def __getattr__(name: str) -> Any:
    if name == "app":
        return create_app()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
