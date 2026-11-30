"""Headless CLI scanner for Disk Sentinel (used for initial scan or optional systemd timer)."""

from __future__ import annotations

import db
import scanner


def main() -> None:
    db.init_db()
    result = scanner.run_full_scan()
    scan_id = db.save_scan(result)
    fs = result["filesystem"]
    print(
        f"Scan #{scan_id} saved ({result['duration_sec']}s): "
        f"df_used={fs['df_used']}B, du_measured={fs['du_measured']}B, "
        f"gap={fs['unmeasured_gap']}B"
    )


if __name__ == "__main__":
    main()
