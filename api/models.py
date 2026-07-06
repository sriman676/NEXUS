"""Shared API models (docs/API.md §8)."""
from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel


class ErrorResponse(BaseModel):
    error: str
    detail: str
    timestamp: datetime


class PaginatedResponse(BaseModel):
    items: list
    total: int
    limit: int
    offset: int
