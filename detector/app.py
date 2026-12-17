"""Detector service (docs/API.md section 1). Run: uvicorn app:app --host 0.0.0.0 --port 8081"""
from __future__ import annotations

import logging
import os
import threading
import time
from contextlib import asynccontextmanager
from typing import Literal, Optional

from fastapi import FastAPI, HTTPException, Response
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Histogram, generate_latest
from pydantic import BaseModel, Field

from engine import Engine
from engine.ml import Classifier

logging.basicConfig(level=os.environ.get("DETECTOR_LOG_LEVEL", "INFO"))
MAX_CHARS = int(os.environ.get("DETECTOR_MAX_CHARS", "500000"))

SCANS = Counter("detector_scans_total", "Scans by kind and verdict", ["kind", "verdict"])
SCAN_SECONDS = Histogram("detector_scan_seconds", "Scan latency in seconds",
                         buckets=(0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5))

classifier = Classifier(os.environ["DETECTOR_MODEL"]) if os.environ.get("DETECTOR_MODEL") else None
engine = Engine(ml=classifier)


def _safe_load() -> None:
    try:
        classifier.load()
    except Exception:
        pass  # /readyz reports the error


@asynccontextmanager
async def lifespan(_app):
    if classifier:
        threading.Thread(target=_safe_load, daemon=True).start()
    yield


app = FastAPI(title="agent-guardrail-gateway detector", version="1.0", lifespan=lifespan)


class ScanRequest(BaseModel):
    kind: Literal["prompt", "output", "tool_args", "tool_result", "tool_description"]
    text: str
    agent: Optional[str] = Field(default=None, max_length=256)


@app.post("/v1/scan")
def scan(req: ScanRequest) -> dict:
    if len(req.text) > MAX_CHARS:
        raise HTTPException(status_code=413, detail=f"text longer than {MAX_CHARS} characters")
    t0 = time.perf_counter()
    res = engine.scan(req.kind, req.text, req.agent)
    SCAN_SECONDS.observe(time.perf_counter() - t0)
    SCANS.labels(req.kind, res.verdict).inc()
    return res.as_dict()


@app.get("/healthz")
def healthz() -> dict:
    return {"ok": True}


@app.get("/readyz")
def readyz(response: Response) -> dict:
    if classifier and not classifier.ready:
        response.status_code = 503
        return {"ok": False, "model": classifier.model_id, "error": classifier.error or "loading"}
    return {"ok": True, "model": engine.model}


@app.get("/metrics")
def metrics() -> Response:
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)
