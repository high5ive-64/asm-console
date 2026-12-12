"""Request and response helpers shared by app.py and the api_* route modules.

They live here, below both, so the route modules don't import app.py (which imports them): no cycle."""
from __future__ import annotations

from pydantic import BaseModel, ValidationError
from starlette.requests import Request
from starlette.responses import JSONResponse

MAX_BODY = 2 * 1024 * 1024


def err(status: int, detail: str, **extra) -> JSONResponse:
    return JSONResponse({"error": detail, **extra}, status_code=status)


async def body(request: Request, model: type[BaseModel]) -> BaseModel:
    raw = await request.body()
    if len(raw) > MAX_BODY:
        raise ValueError("request too large")
    return model.model_validate_json(raw or b"{}")


def validation_response(exc: ValidationError) -> JSONResponse:
    issues = [{"field": ".".join(str(p) for p in e["loc"]), "message": e["msg"]} for e in exc.errors()]
    return err(422, "validation failed", issues=issues)
