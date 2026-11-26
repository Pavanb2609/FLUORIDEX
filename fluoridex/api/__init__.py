"""FastAPI backend for the FLUORIDEX dashboard."""

from .main import app, create_app

__all__ = ["app", "create_app"]