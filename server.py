"""FastAPI server for Disk Sentinel (127.0.0.1 only, read-only, blocks cross-site requests)."""

from __future__ import annotations

import threading
from datetime import datetime
from pathlib import Path
from typing import Any

import uvicorn
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

import db
import scanner

HOST = "127.0.0.1"
PORT = 8787
ALLOWED_HOSTS = {f"127.0.0.1:{PORT}", f"localhost:{PORT}"}
ALLOWED_ORIGINS = (f"http://127.0.0.1:{PORT}", f"http://localhost:{PORT}")
STATIC_DIR = Path(__file__).resolve().parent / "static"

app = FastAPI(title="Disk Sentinel", docs_url=None, redoc_url=None, openapi_url=None)
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

_scan_lock = threading.Lock()
_scan_state: dict[str, Any] = {
    "running": False,
    "progress": 0,
    "message": "Idle",
    "last_error": None,
}


@app.middleware("http")
async def localhost_security_middleware(request: Request, call_next):
    host = request.headers.get("host", "")
    if host not in ALLOWED_HOSTS:
        return JSONResponse({"detail": "Forbidden host"}, status_code=403)

    sec_fetch_site = request.headers.get("sec-fetch-site", "").lower()
    if sec_fetch_site == "cross-site":
        return JSONResponse({"detail": "Cross-site requests blocked"}, status_code=403)

    origin = request.headers.get("origin")
    if origin and not origin.startswith(ALLOWED_ORIGINS):
        return JSONResponse({"detail": "Forbidden origin"}, status_code=403)

    referer = request.headers.get("referer")
    if referer and not referer.startswith(ALLOWED_ORIGINS):
        return JSONResponse({"detail": "Forbidden referer"}, status_code=403)

    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'"
    )
    return response


@app.on_event("startup")
def on_startup() -> None:
    db.init_db()


def _estimate_growth_and_alerts(
    latest: dict[str, Any] | None, history: list[dict[str, Any]]
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    alerts: list[dict[str, Any]] = []
    forecast: dict[str, Any] = {
        "days_until_full": None,
        "daily_growth_bytes": None,
        "status": "Need at least 2 scans over time to estimate growth rate.",
    }

    if latest:
        fs = latest["filesystem"]
        pct = fs.get("used_pct", 0.0)
        avail_gb = fs["df_avail"] / (1024**3)
        if pct >= 92.0 or avail_gb < 15.0:
            alerts.append(
                {
                    "level": "critical",
                    "title": f"Critical Low Space: {pct}% used ({avail_gb:.1f} GiB free)",
                    "detail": "Btrfs performance and package updates degrade when free space drops below ~10 GiB.",
                }
            )
        elif pct >= 85.0:
            alerts.append(
                {
                    "level": "warning",
                    "title": f"Low Space Warning: {pct}% used ({avail_gb:.1f} GiB free)",
                    "detail": "Consider pruning caches or old Snapper snapshots.",
                }
            )

    if len(history) >= 2:
        pts: list[tuple[float, float]] = []
        t0 = datetime.fromisoformat(history[0]["scanned_at"]).timestamp()
        for h in history[-30:]:
            ts = datetime.fromisoformat(h["scanned_at"]).timestamp()
            days = (ts - t0) / 86400.0
            pts.append((days, float(h["df_used"])))

        span_days = pts[-1][0] - pts[0][0]
        if span_days >= (1.0 / 24.0):  # at least 1 hour of history for meaningful rate
            n = len(pts)
            mx = sum(p[0] for p in pts) / n
            my = sum(p[1] for p in pts) / n
            denom = sum((p[0] - mx) ** 2 for p in pts)
            if denom > 0:
                slope = sum((p[0] - mx) * (p[1] - my) for p in pts) / denom
                forecast["daily_growth_bytes"] = int(slope)
                if slope > 1024 * 1024:  # > 1 MB/day positive growth
                    avail = history[-1]["df_avail"]
                    days_left = round(avail / slope, 1)
                    forecast["days_until_full"] = days_left
                    forecast["status"] = f"Growing at ~{slope / (1024**3):.2f} GiB/day"
                    if slope > 2 * (1024**3) or days_left <= 14:
                        alerts.append(
                            {
                                "level": "warning" if days_left > 7 else "critical",
                                "title": f"Fast Growth Alert: ~{days_left} days until full",
                                "detail": f"Estimated growth rate is {slope / (1024**3):.2f} GiB/day.",
                            }
                        )
                else:
                    forecast["status"] = "Usage is stable or shrinking."
        else:
            forecast["status"] = "Scans are too close together (< 1 hour apart) to project days until full."

    return forecast, alerts


def _run_scan_bg() -> None:
    def on_progress(pct: int, msg: str) -> None:
        _scan_state["progress"] = pct
        _scan_state["message"] = msg

    try:
        result = scanner.run_full_scan(progress_cb=on_progress)
        db.save_scan(result)
        _scan_state["last_error"] = None
    except Exception as exc:
        _scan_state["last_error"] = str(exc)
        _scan_state["message"] = f"Scan failed: {exc}"
    finally:
        with _scan_lock:
            _scan_state["running"] = False


@app.get("/")
def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/api/dashboard")
def get_dashboard() -> dict[str, Any]:
    latest = db.get_latest_scan()
    history = db.get_history()
    forecast, alerts = _estimate_growth_and_alerts(latest, history)
    return {
        "latest": latest,
        "history": history,
        "forecast": forecast,
        "alerts": alerts,
        "max_history": db.MAX_HISTORY,
        "scan_state": dict(_scan_state),
    }


@app.post("/api/scan")
def trigger_scan() -> dict[str, Any]:
    with _scan_lock:
        if _scan_state["running"]:
            return {"started": False, "reason": "Scan already running"}
        _scan_state["running"] = True
        _scan_state["progress"] = 1
        _scan_state["message"] = "Starting scan..."
        _scan_state["last_error"] = None

    t = threading.Thread(target=_run_scan_bg, daemon=True)
    t.start()
    return {"started": True}


@app.get("/api/scan/status")
def get_scan_status() -> dict[str, Any]:
    return dict(_scan_state)


@app.get("/api/compare")
def compare(a: int = Query(...), b: int = Query(...)) -> dict[str, Any]:
    diff = db.compare_scans(a, b)
    if not diff:
        raise HTTPException(status_code=404, detail="Scan ID not found")
    return diff


if __name__ == "__main__":
    uvicorn.run(app, host=HOST, port=PORT, log_level="warning")
