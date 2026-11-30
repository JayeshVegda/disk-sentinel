"""SQLite storage (WAL mode) for Disk Sentinel scan history and comparisons."""

from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path
from typing import Any

DB_PATH = Path(__file__).resolve().parent / "disk_sentinel.db"
MAX_HISTORY = 90


def get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    return conn


def init_db() -> None:
    with get_conn() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scanned_at TEXT NOT NULL,
                duration_sec REAL NOT NULL,
                df_total INTEGER NOT NULL,
                df_used INTEGER NOT NULL,
                df_avail INTEGER NOT NULL,
                btrfs_data_used INTEGER NOT NULL DEFAULT 0,
                btrfs_meta_used INTEGER NOT NULL DEFAULT 0,
                du_measured INTEGER NOT NULL,
                unmeasured_gap INTEGER NOT NULL,
                payload_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS scan_items (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                path TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                category TEXT NOT NULL,
                item_type TEXT NOT NULL,
                FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_scan_items_scan_id ON scan_items(scan_id);
            CREATE INDEX IF NOT EXISTS idx_scans_scanned_at ON scans(scanned_at);
            """
        )


def save_scan(result: dict[str, Any]) -> int:
    """Persist a completed scan and enforce MAX_HISTORY cap."""
    fs = result["filesystem"]
    payload = json.dumps(result, separators=(",", ":"))
    with get_conn() as conn:
        cur = conn.execute(
            """
            INSERT INTO scans (
                scanned_at, duration_sec, df_total, df_used, df_avail,
                btrfs_data_used, btrfs_meta_used, du_measured, unmeasured_gap, payload_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                result["scanned_at"],
                result["duration_sec"],
                fs["df_total"],
                fs["df_used"],
                fs["df_avail"],
                fs.get("btrfs_data_used", 0),
                fs.get("btrfs_meta_used", 0),
                fs["du_measured"],
                fs["unmeasured_gap"],
                payload,
            ),
        )
        scan_id = int(cur.lastrowid)

        items = result.get("largest_items", [])
        conn.executemany(
            """
            INSERT INTO scan_items (scan_id, path, size_bytes, category, item_type)
            VALUES (?, ?, ?, ?, ?)
            """,
            [
                (scan_id, it["path"], it["size_bytes"], it["category"], it["type"])
                for it in items
            ],
        )

        # Enforce history limit (keep newest MAX_HISTORY scans)
        conn.execute(
            """
            DELETE FROM scans
            WHERE id NOT IN (
                SELECT id FROM scans ORDER BY id DESC LIMIT ?
            )
            """,
            (MAX_HISTORY,),
        )
    return scan_id


def get_latest_scan() -> dict[str, Any] | None:
    with get_conn() as conn:
        row = conn.execute(
            "SELECT id, payload_json FROM scans ORDER BY id DESC LIMIT 1"
        ).fetchone()
        if not row:
            return None
        data = json.loads(row["payload_json"])
        data["scan_id"] = row["id"]
        return data


def get_history(limit: int = MAX_HISTORY) -> list[dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute(
            """
            SELECT id, scanned_at, duration_sec, df_total, df_used, df_avail,
                   btrfs_data_used, btrfs_meta_used, du_measured, unmeasured_gap
            FROM scans
            ORDER BY id ASC
            LIMIT ?
            """,
            (min(limit, MAX_HISTORY),),
        ).fetchall()
        return [dict(r) for r in rows]


def compare_scans(scan_a_id: int, scan_b_id: int) -> dict[str, Any] | None:
    with get_conn() as conn:
        row_a = conn.execute(
            "SELECT id, scanned_at, df_used, df_avail, du_measured FROM scans WHERE id = ?",
            (scan_a_id,),
        ).fetchone()
        row_b = conn.execute(
            "SELECT id, scanned_at, df_used, df_avail, du_measured FROM scans WHERE id = ?",
            (scan_b_id,),
        ).fetchone()
        if not row_a or not row_b:
            return None

        items_a = {
            r["path"]: r["size_bytes"]
            for r in conn.execute(
                "SELECT path, size_bytes FROM scan_items WHERE scan_id = ?", (scan_a_id,)
            ).fetchall()
        }
        items_b = {
            r["path"]: (r["size_bytes"], r["category"], r["item_type"])
            for r in conn.execute(
                "SELECT path, size_bytes, category, item_type FROM scan_items WHERE scan_id = ?",
                (scan_b_id,),
            ).fetchall()
        }

    diffs = []
    all_paths = set(items_a.keys()) | set(items_b.keys())
    for p in all_paths:
        old_sz = items_a.get(p, 0)
        new_sz, cat, itype = items_b.get(p, (0, "Removed", "dir"))
        delta = new_sz - old_sz
        if delta != 0:
            diffs.append(
                {
                    "path": p,
                    "old_bytes": old_sz,
                    "new_bytes": new_sz,
                    "delta_bytes": delta,
                    "category": cat,
                    "type": itype,
                }
            )
    diffs.sort(key=lambda x: abs(x["delta_bytes"]), reverse=True)
    return {
        "scan_a": dict(row_a),
        "scan_b": dict(row_b),
        "df_used_delta": row_b["df_used"] - row_a["df_used"],
        "du_measured_delta": row_b["du_measured"] - row_a["du_measured"],
        "changes": diffs[:50],
    }
