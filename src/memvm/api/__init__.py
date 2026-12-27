"""MemVM FastAPI /v1 HTTP service package."""

from __future__ import annotations

from memvm.api.app import create_app

__all__ = ["create_app"]
