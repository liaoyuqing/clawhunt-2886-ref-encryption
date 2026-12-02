"""FastAPI application entrypoint."""
from __future__ import annotations

from fastapi import FastAPI

from app.api.ref import router as ref_router

app = FastAPI(title="CedarWorks Ref Encryption Service", version="1.0.0")
app.include_router(ref_router)


@app.get("/healthz")
def healthz():
    return {"status": "ok"}
