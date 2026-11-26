"""FastAPI application entry point."""

from __future__ import annotations

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pathlib import Path

from .routes import router
from ..config import REPORTS_DIR


def create_app() -> FastAPI:
    app = FastAPI(
        title="FLUORIDEX",
        description="Bluetooth Fluoride Stack Security Assessment API",
        version="1.0.0",
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://localhost:5173", "http://localhost:3000", "http://127.0.0.1:5173"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    app.include_router(router, prefix="/api")

    # Serve report files. Deliberately NOT mounted at "/reports" -- that
    # path is the dashboard's own Reports *page* (see Layout.jsx); mounting
    # the file server there would shadow the page on every direct load or
    # refresh, the same bug the SPA fallback below exists to avoid.
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    app.mount("/report-files", StaticFiles(directory=str(REPORTS_DIR)), name="report_files")

    # Serve the frontend build, with SPA fallback.
    #
    # A plain `StaticFiles(html=True)` mount only serves index.html for the
    # root path; it 404s on a deep client-side route like /assessment/<id>
    # (StaticFiles looks for a literal file at that path and doesn't find
    # one). React Router only ever rewrites that path in the browser *after*
    # index.html has loaded and run — so the very first request for it, from
    # a refresh, a bookmark, or a shared link, goes straight to the server
    # and 404s before React ever gets a chance to handle it client-side.
    # The catch-all below serves the real file when one exists (JS/CSS/SVG
    # assets) and falls back to index.html for everything else, so React
    # Router sees every route on first load too.
    frontend_dist = Path(__file__).resolve().parent.parent.parent / "frontend" / "dist"
    if frontend_dist.is_dir():
        @app.get("/{full_path:path}", include_in_schema=False)
        async def spa(full_path: str):
            # /api and /report-files are reserved backend prefixes. A
            # request under one of them that didn't match a real route (or
            # a real report file) is a genuine 404, not a frontend route —
            # it must not get swallowed into the SPA fallback below.
            if full_path == "api" or full_path.startswith("api/") or \
               full_path == "report-files" or full_path.startswith("report-files/"):
                raise HTTPException(404, "Not Found")

            candidate = (frontend_dist / full_path).resolve()
            if (
                full_path
                and frontend_dist.resolve() in candidate.parents
                and candidate.is_file()
            ):
                return FileResponse(candidate)
            index = frontend_dist / "index.html"
            if not index.is_file():
                raise HTTPException(404, "frontend build not found")
            return FileResponse(index)

    return app


app = create_app()
