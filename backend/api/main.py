"""Main FastAPI application entry point for the CTI Detection Engineering Demonstrator."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from pathlib import Path
from typing import AsyncGenerator, Optional

from fastapi import FastAPI, HTTPException
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.responses import HTMLResponse, Response
from fastapi.staticfiles import StaticFiles
from sqlalchemy import Engine
from sqlalchemy.orm import Session, sessionmaker

from backend.api.errors import (
    AppAPIException,
    app_api_exception_handler,
    http_exception_handler,
    unhandled_exception_handler,
    validation_exception_handler,
)
from backend.api.routes import api_router
from backend.application.seed import AuthoritativeSeedLoader
from backend.persistence.database import get_session, init_db

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """Application lifespan: initialize database schema and project seed cases."""
    engine: Optional[Engine] = getattr(app.state, "engine", None)
    session_factory: Optional[sessionmaker[Session]] = getattr(app.state, "session_factory", None)
    seed_on_startup: bool = getattr(app.state, "seed_on_startup", True)

    logger.info("Initializing database schema...")
    init_db(engine=engine)

    if seed_on_startup:
        logger.info("Projecting authoritative frozen cases...")
        if session_factory is not None:
            session = session_factory()
            try:
                loader = AuthoritativeSeedLoader(session)
                loader.seed_all()
            finally:
                session.close()
        else:
            with get_session(engine=engine) as session:
                loader = AuthoritativeSeedLoader(session)
                loader.seed_all()

    logger.info("FastAPI demonstrator initialized successfully.")
    yield


def create_app(
    engine: Optional[Engine] = None,
    session_factory: Optional[sessionmaker[Session]] = None,
    seed_on_startup: bool = True,
) -> FastAPI:
    """Application factory for the CTI Detection Engineering Demonstrator.

    Allows injecting custom database engine and session factory for tests to
    strictly guarantee database isolation from the default data/app.db.
    """
    app = FastAPI(
        title="Grounded CTI Detection Engineering Demonstrator",
        description="Thesis research demonstrator for AI-assisted detection engineering. No production-readiness claim.",
        version="0.1.0",
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url="/api/v1/openapi.json",
    )

    static_dir = Path(__file__).resolve().parent / "static"
    app.mount(
        "/static",
        StaticFiles(directory=str(static_dir)),
        name="static",
    )

    @app.get("/docs", include_in_schema=False)
    async def custom_swagger_ui_html() -> HTMLResponse:
        return get_swagger_ui_html(
            openapi_url="/api/v1/openapi.json",
            title="Grounded CTI Detection Engineering Demonstrator - API Docs",
            swagger_js_url="/static/swagger-ui-bundle.js",
            swagger_css_url="/static/swagger-ui.css",
            swagger_favicon_url="/static/favicon.png",
        )

    app.state.engine = engine
    app.state.session_factory = session_factory
    app.state.seed_on_startup = seed_on_startup

    # CORS Middleware (strict Vite development configuration)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[
            "http://localhost:5173",
            "http://127.0.0.1:5173",
            "http://localhost:4173",
            "http://127.0.0.1:4173",
        ],
        allow_credentials=True,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Content-Type", "Accept"],
    )

    # Exception Handlers
    app.add_exception_handler(AppAPIException, app_api_exception_handler)
    app.add_exception_handler(RequestValidationError, validation_exception_handler)
    app.add_exception_handler(HTTPException, http_exception_handler)
    app.add_exception_handler(Exception, unhandled_exception_handler)

    # Include All Domain Routers under /api/v1
    app.include_router(api_router)

    @app.get("/favicon.ico", include_in_schema=False)
    def favicon() -> Response:
        svg = (
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">'
            '<rect width="32" height="32" rx="8" fill="#4F67D8"/>'
            '<path d="M16 5L7 9v6c0 5.5 3.8 10.7 9 12 5.2-1.3 9-6.5 9-12V9l-9-4z" fill="#fff" opacity="0.95"/>'
            '<path d="M12.5 16l2.5 2.5 5-5" stroke="#4F67D8" stroke-width="2.4" fill="none" stroke-linecap="round" stroke-linejoin="round"/>'
            "</svg>"
        )
        return Response(content=svg, media_type="image/svg+xml")

    return app


app = create_app()
