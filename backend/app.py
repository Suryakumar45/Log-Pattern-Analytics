#!/usr/bin/env python3
"""FastAPI backend for the Cybersecurity Log Pattern Analyzer.

Local-first: analysis history is stored in SQLite so the demo works
offline. Supabase (Postgres/Auth/Realtime) can be added later as an
optional cloud sync layer via SUPABASE_URL / SUPABASE_SERVICE_ROLE_KEY
environment variables - the core analysis never depends on it.
"""

from __future__ import annotations

import asyncio
import json
import os
import sqlite3
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, File, HTTPException, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from log_analyzer import Config, analyse  # noqa: E402

SAMPLE_LOG = ROOT / "sample_logs" / "sample.log"
LIVE_LOG = Path(os.environ.get("LIVE_LOG", ROOT / "logs" / "access.log"))
DB_PATH = Path(os.environ.get("ANALYZER_DB", ROOT / "data" / "analyzer.db"))
MAX_UPLOAD_BYTES = 5 * 1024 * 1024  # 5 MB

app = FastAPI(title="Cybersecurity Log Pattern Analyzer API", version="2.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://127.0.0.1:3000",
                   "http://localhost:5173", "http://127.0.0.1:5173"],
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)


def _db() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        """CREATE TABLE IF NOT EXISTS analysis_runs (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               created_at TEXT NOT NULL,
               source TEXT NOT NULL,
               total_events INTEGER NOT NULL,
               detections INTEGER NOT NULL,
               report_json TEXT NOT NULL
           )"""
    )
    return conn


def _save_run(source: str, report: dict) -> int:
    with _db() as conn:
        cur = conn.execute(
            "INSERT INTO analysis_runs (created_at, source, total_events,"
            " detections, report_json) VALUES (?, ?, ?, ?, ?)",
            (datetime.now(timezone.utc).isoformat(), source,
             report["total_events"], len(report["detections"]),
             json.dumps(report)),
        )
        return int(cur.lastrowid)


def _analyse_and_save(source: str, path: Path) -> dict:
    report = analyse(path, Config())
    report["run_id"] = _save_run(source, report)
    report["source"] = source
    return report


@app.get("/api/health")
def health() -> dict:
    return {
        "status": "ok",
        "live_log": str(LIVE_LOG),
        "live_log_exists": LIVE_LOG.is_file(),
        "supabase_configured": bool(os.environ.get("SUPABASE_URL")),
        "storage": "sqlite-local (supabase optional sync later)",
    }


@app.get("/api/analyze/sample")
def analyze_sample() -> dict:
    if not SAMPLE_LOG.is_file():
        raise HTTPException(404, "Sample log not found")
    return _analyse_and_save("sample", SAMPLE_LOG)


@app.get("/api/live")
def analyze_live() -> dict:
    """Analyse the demo site's access.log as it exists right now."""
    if not LIVE_LOG.is_file():
        return {"source": "live", "total_events": 0, "skipped_lines": 0,
                "unique_ips": 0, "status_counts": {}, "detections": [],
                "threat_scores": {},
                "note": "No live log yet - start the demo site and send traffic."}
    return _analyse_and_save("live", LIVE_LOG)


@app.post("/api/analyze/upload")
async def analyze_upload(file: UploadFile = File(...)) -> dict:
    data = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(data) > MAX_UPLOAD_BYTES:
        raise HTTPException(413, "Log file too large (max 5 MB)")
    if not data.strip():
        raise HTTPException(400, "Log file is empty")
    suffix = Path(file.filename or "upload.log").suffix or ".log"
    with tempfile.NamedTemporaryFile("wb", suffix=suffix, delete=False) as tmp:
        tmp.write(data)
        tmp_path = Path(tmp.name)
    try:
        return _analyse_and_save(f"upload:{Path(file.filename or 'log').name}",
                                 tmp_path)
    finally:
        tmp_path.unlink(missing_ok=True)


@app.get("/api/history")
def history(limit: int = 20) -> list[dict]:
    with _db() as conn:
        rows = conn.execute(
            "SELECT id, created_at, source, total_events, detections"
            " FROM analysis_runs ORDER BY id DESC LIMIT ?",
            (max(1, min(limit, 100)),),
        ).fetchall()
    return [{"id": r[0], "created_at": r[1], "source": r[2],
             "total_events": r[3], "detections": r[4]} for r in rows]


@app.websocket("/ws/live")
async def ws_live(websocket: WebSocket) -> None:
    """Push a fresh live report whenever access.log changes."""
    await websocket.accept()
    last_signature: tuple[int, int] | None = None
    try:
        while True:
            if LIVE_LOG.is_file():
                stat = LIVE_LOG.stat()
                signature = (stat.st_size, stat.st_mtime_ns)
                if signature != last_signature:
                    last_signature = signature
                    await websocket.send_json(analyse(LIVE_LOG, Config()))
            elif last_signature is not None:
                last_signature = None
                await websocket.send_json({"detections": [], "total_events": 0,
                                           "threat_scores": {}})
            await asyncio.sleep(1)
    except WebSocketDisconnect:
        return


# --- Hosted single-service mode: serve built frontend if present ---
_FRONTEND_DIST = ROOT / "frontend" / "dist"
if _FRONTEND_DIST.is_dir():
    from fastapi.responses import FileResponse
    from fastapi.staticfiles import StaticFiles

    app.mount("/assets", StaticFiles(directory=_FRONTEND_DIST / "assets"), name="assets")

    @app.get("/", include_in_schema=False)
    def _index() -> FileResponse:
        return FileResponse(_FRONTEND_DIST / "index.html")
