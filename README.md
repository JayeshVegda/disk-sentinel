# Disk Sentinel — Read-Only Btrfs & Linux Storage Dashboard

![Python](https://img.shields.io/badge/Python-3.11%2B-blue?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.110%2B-009688?logo=fastapi&logoColor=white)
![Btrfs](https://img.shields.io/badge/Filesystem-Btrfs%20%26%20Linux-1793D1?logo=archlinux&logoColor=white)
![SQLite](https://img.shields.io/badge/Storage-SQLite%20WAL-003B57?logo=sqlite&logoColor=white)

**Disk Sentinel** is a fast, strictly **read-only**, local-only storage analytics dashboard built for **Arch Linux + Btrfs** workstations. It reconciles `df` and `btrfs filesystem usage` against per-subvolume scans—explaining the exact `df` vs `du` gap without double-counting Btrfs subvolumes or ever exposing delete/move endpoints.

![Disk Sentinel Dashboard](assets/dashboard.png)

---

## Why Disk Sentinel?

Standard disk analyzers (`ncdu`, `baobab`, `du`) often misreport Btrfs usage due to subvolumes, snapshots, and mount boundaries, or require `sudo` for full visibility. Disk Sentinel runs **rootless**, tracks **90-scan historical growth** in SQLite (`WAL` mode), projects **days until disk full**, and gives evidence-backed cleanup recommendations.

---

## Key Features

- **Accurate Btrfs Accounting**: Reconciles `df` and `btrfs filesystem usage` against per-subvolume scans without double-counting or crossing into `/proc`, `/sys`, `/tmp`, `/mnt/*`, or NTFS mounts.
- **Strictly Read-Only & Local-Only**: Binds only to `127.0.0.1:8787`, blocks cross-origin/cross-site requests, disables Swagger/OpenAPI endpoints, and has **zero** destructive endpoints.
- **Privacy-First Masking**: Individual filenames inside `~/Downloads`, `~/Documents`, `~/Media`, `~/Pictures`, and `~/Videos` are automatically masked as `[private file]`.
- **Interactive Dark UI**: Drill-down treemap, category breakdown, searchable largest items, scan comparison diff, and days-until-full projection.
- **Automated History**: Stores up to 90 scans in SQLite (`WAL` mode) with an optional `systemd` user timer for 6-hour background scans.

---

## Quick-Start Tutorial

### 1. Clone & Install
```bash
git clone https://github.com/JayeshVegda/disk-sentinel.git
cd disk-sentinel
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Run the Dashboard
```bash
python server.py
```
Open **[http://127.0.0.1:8787](http://127.0.0.1:8787)** and trigger your first scan from the UI (or via CLI):
```bash
python scan_cli.py
```

### 3. (Optional) Enable 6-Hour Background Scans via Systemd
```bash
cp systemd/disk-sentinel-scan.{service,timer} ~/.config/systemd/user/
# Update WorkingDirectory/ExecStart paths in the service file if needed
systemctl --user daemon-reload
systemctl --user enable --now disk-sentinel-scan.timer
```

---

## Limitations & Unmeasured Gap
- Runs rootless (no `sudo`), so root-owned paths like `/.snapshots` and `/root` are not traversed and are cleanly accounted for in the **Unmeasured Gap** (`df_used - du_measured`).
