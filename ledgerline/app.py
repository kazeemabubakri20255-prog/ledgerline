"""Application factory, error handling (API8) and the flag checker."""

from __future__ import annotations

import traceback
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from . import __version__
from .config import Settings, from_env
from .db import Database
from .flags import CHALLENGES, flag, which
from .graphql_api import AttemptLimiter
from .graphql_api import router as graphql_router
from .routes import business, core

WEB_DIR = Path(__file__).parent / "web"
# The wallet page itself isn't a challenge, so it gets a strict policy in both modes.
WALLET_CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; "
    "form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
)


class FlagCheck(BaseModel):
    flag: str


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or from_env()
    vulnerable = settings.vulnerable
    app = FastAPI(
        title="Ledgerline",
        version=__version__,
        description="A deliberately vulnerable wallet API for learning the OWASP API Security Top 10 (2023). "
        f"Running in **{settings.mode}** mode. Never expose it to a network you don't control.",
        # API8: interactive docs for every endpoint, including internal ones, are part of the misconfiguration.
        docs_url="/docs",
        redoc_url=None,
    )
    app.state.settings = settings
    app.state.db = Database(settings)
    app.state.fetch_transport = None
    app.state.voucher_limiter = AttemptLimiter()

    if vulnerable:
        # API8: any origin may call the API with the user's credentials.
        app.add_middleware(
            CORSMiddleware, allow_origin_regex=".*", allow_credentials=True, allow_methods=["*"], allow_headers=["*"]
        )

    @app.middleware("http")
    async def wallet_headers(request: Request, call_next):
        response = await call_next(request)
        if request.url.path.startswith("/app"):
            response.headers["Content-Security-Policy"] = WALLET_CSP
            response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    @app.exception_handler(Exception)
    async def unhandled(request: Request, exc: Exception) -> JSONResponse:
        if vulnerable:
            # API8: stack traces and configuration in error responses.
            return JSONResponse(
                status_code=500,
                content={
                    "error": repr(exc),
                    "path": request.url.path,
                    "traceback": traceback.format_exception(exc),
                    "debug": {"mode": settings.mode, "database": ":memory:", "build": flag(settings.flag_seed, "API8")},
                },
            )
        return JSONResponse(status_code=500, content={"error": "Something went wrong. It has been logged."})

    @app.get("/", tags=["lab"])
    def index() -> dict:
        return {
            "name": "Ledgerline",
            "version": __version__,
            "mode": settings.mode,
            "docs": "/docs",
            "wallet": "/app/",
            "graphql": "/graphql",
            "challenges": "/api/v2/lab/challenges",
        }

    @app.get("/api/v2/lab/challenges", tags=["lab"])
    def challenges() -> list[dict]:
        return [{"id": k, "name": v} for k, v in CHALLENGES.items()]

    @app.post("/api/v2/lab/flags", tags=["lab"])
    def check_flag(body: FlagCheck) -> dict:
        challenge = which(settings.flag_seed, body.flag)
        return {"correct": challenge is not None, "challenge": challenge}

    app.include_router(core.router)
    app.include_router(business.router)
    app.include_router(graphql_router)
    app.mount("/app", StaticFiles(directory=WEB_DIR, html=True), name="wallet")
    return app
