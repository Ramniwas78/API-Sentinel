"""API-Sentinel FastAPI Backend Application (Port 8010, localhost only)."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
import uvicorn

from backend.database import DEFAULT_DB_PATH, init_db
from backend.routers import dashboard, ingest, settings


def create_backend_app(db_path: Optional[Path | str] = None) -> FastAPI:
    resolved_db = Path(db_path) if db_path else DEFAULT_DB_PATH
    init_db(resolved_db)

    backend_app = FastAPI(
        title="API-Sentinel Security Engine",
        version="1.0.0",
        description="Runtime BOLA, BFLA, Shadow API, and Behavioral Detection Backend",
    )
    backend_app.state.db_path = resolved_db

    backend_app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://127.0.0.1:5173", "http://localhost:5173"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    backend_app.include_router(ingest.router)
    backend_app.include_router(dashboard.router)
    backend_app.include_router(settings.router)
    return backend_app


app = create_backend_app()

if __name__ == "__main__":
    uvicorn.run("backend.main:app", host="127.0.0.1", port=8010, reload=False)
