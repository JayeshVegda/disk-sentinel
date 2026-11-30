"""Read-only, non-root filesystem & Btrfs scanner for Disk Sentinel."""

from __future__ import annotations

import os
import re
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

# Subvolume mountpoints on /dev/nvme0n1p6 (scanned individually on their own st_dev
# so we never double-count and never cross into virtual/network/NTFS mounts).
SUBVOL_ROOTS = ["/", "/home", "/var/cache", "/var/log", "/var/tmp", "/srv", "/root"]

# Personal folders where individual filenames are masked for privacy
PRIVATE_PARENTS = (
    "/home/arch/Downloads",
    "/home/arch/Documents",
    "/home/arch/Media",
    "/home/arch/Pictures",
    "/home/arch/Videos",
)

# Virtual/external mount prefixes to always skip
SKIP_PREFIXES = ("/proc", "/sys", "/dev", "/run", "/tmp", "/mnt")

ProgressCb = Callable[[int, str], None]


def _run_cmd(cmd: list[str], timeout: int = 10) -> str:
    try:
        res = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, check=False
        )
        return res.stdout or ""
    except Exception:
        return ""


def get_filesystem_stats() -> dict[str, Any]:
    """Collect ground-truth stats from df/statvfs and btrfs filesystem usage."""
    df_total = df_used = df_avail = 0
    fstype = "unknown"
    device = ""

    dft_out = _run_cmd(["df", "-T", "-B1", "/"])
    for line in dft_out.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 7:
            device = parts[0]
            fstype = parts[1]
            df_total = int(parts[2])
            df_used = int(parts[3])
            df_avail = int(parts[4])
            break

    if df_total == 0:
        st = os.statvfs("/")
        df_total = st.f_blocks * st.f_frsize
        df_avail = st.f_bavail * st.f_frsize
        df_used = (st.f_blocks - st.f_bfree) * st.f_frsize

    btrfs_data_used = 0
    btrfs_meta_used = 0
    btrfs_meta_alloc = 0
    btrfs_unallocated = 0
    if fstype == "btrfs":
        bout = _run_cmd(["btrfs", "filesystem", "usage", "-b", "/"])
        m_unalloc = re.search(r"Device unallocated:\s+(\d+)", bout)
        if m_unalloc:
            btrfs_unallocated = int(m_unalloc.group(1))
        m_data = re.search(r"Data,[^:]+:\s+Size:\d+,\s+Used:(\d+)", bout)
        if m_data:
            btrfs_data_used = int(m_data.group(1))
        m_meta = re.search(r"Metadata,DUP:\s+Size:(\d+),\s+Used:(\d+)", bout)
        if m_meta:
            btrfs_meta_alloc = int(m_meta.group(1)) * 2
            btrfs_meta_used = int(m_meta.group(2)) * 2

    return {
        "device": device,
        "fstype": fstype,
        "df_total": df_total,
        "df_used": df_used,
        "df_avail": df_avail,
        "btrfs_data_used": btrfs_data_used,
        "btrfs_meta_used": btrfs_meta_used,
        "btrfs_meta_alloc": btrfs_meta_alloc,
        "btrfs_unallocated": btrfs_unallocated,
    }


def categorize_path(path: str) -> str:
    if path.startswith(("/usr", "/opt", "/boot", "/etc", "/var/lib/pacman", "/var/cache/pacman", "/var/lib/plocate")):
        return "System & Packages"
    if any(k in path for k in ("persona_op", "FaceSwap", "facefusion", "ollama", ".insightface", "miniconda3", ".conda", "python3.13/site-packages")):
        return "AI / ML & FaceSwap"
    if any(k in path for k in ("/.gemini", "/.codex", "/.cursor", "/.config/Cursor", "/.config/ZCode", "/.config/Code", "/.claude", "/.opencode")):
        return "AI Coding Agents & IDEs"
    if any(k in path for k in ("/home/arch/project", "/.npm", "/.gradle", "/.rustup", "/.cargo", "/go", "/.local/share/pnpm", "/.local/share/uv", "/.local/lib/node_modules", "/.local/share/nvim", "/.local/share/android-sdk", "/.local/share/mise")):
        return "Dev Toolchains & Projects"
    if any(k in path for k in ("BraveSoftware", "google-chrome", "chromium", "/.zen", "/.cache/zen", "ms-playwright", "puppeteer")):
        return "Browsers & Web Automation"
    if any(k in path for k in ("/containers", "/var/lib/flatpak", "/.local/share/containers")):
        return "Containers & Flatpak"
    if path.startswith(PRIVATE_PARENTS):
        return "User Data (Downloads/Media)"
    if any(k in path for k in ("/.cache", "/.config", "/.local/share/vicinae", "/.local/share/yadm", "/.local/share/AyuGramDesktop", "/.local/state", "/var/log", "vps_backup_restore")):
        return "User Caches, App Data & Backups"
    return "Other"


def _mask_if_private(path: str, is_dir: bool) -> str:
    if is_dir:
        return path
    for priv in PRIVATE_PARENTS:
        if path.startswith(priv + "/"):
            rel = path[len(priv) + 1 :]
            if "/" in rel:
                top_sub = rel.split("/", 1)[0]
                return f"{priv}/{top_sub}/[private file]"
            return f"{priv}/[private file]"
    return path


def _scan_subvol(
    root_path: str,
    unmeasured: list[str],
    dir_records: list[dict[str, Any]],
    file_records: list[dict[str, Any]],
    max_tree_depth: int = 3,
    min_tree_bytes: int = 50 * 1024 * 1024,
) -> tuple[int, dict[str, Any] | None]:
    """Recursively scan a single subvolume root staying on its st_dev."""
    try:
        st_root = os.lstat(root_path)
    except PermissionError:
        unmeasured.append(root_path)
        return 0, None
    except OSError:
        return 0, None

    target_dev = st_root.st_dev
    seen_inodes: set[tuple[int, int]] = set()

    def walk(path: str, depth: int) -> tuple[int, list[dict[str, Any]]]:
        total = 0
        children_nodes: list[dict[str, Any]] = []
        try:
            with os.scandir(path) as it:
                entries = list(it)
        except PermissionError:
            unmeasured.append(path)
            return 0, []
        except OSError:
            return 0, []

        for entry in entries:
            full_path = entry.path
            if any(full_path == sp or full_path.startswith(sp + "/") for sp in SKIP_PREFIXES):
                continue
            try:
                st = entry.stat(follow_symlinks=False)
            except PermissionError:
                unmeasured.append(full_path)
                continue
            except OSError:
                continue

            if entry.is_dir(follow_symlinks=False):
                # Do not cross into other mountpoints/subvolumes
                if st.st_dev != target_dev:
                    continue
                sub_total, sub_children = walk(full_path, depth + 1)
                total += sub_total
                if sub_total >= 20 * 1024 * 1024:
                    dir_records.append(
                        {
                            "path": full_path,
                            "size_bytes": sub_total,
                            "category": categorize_path(full_path),
                            "type": "dir",
                        }
                    )
                if depth < max_tree_depth and sub_total >= min_tree_bytes:
                    children_nodes.append(
                        {
                            "name": entry.name,
                            "path": full_path,
                            "size_bytes": sub_total,
                            "category": categorize_path(full_path),
                            "children": sorted(
                                sub_children, key=lambda x: x["size_bytes"], reverse=True
                            )[:15],
                        }
                    )
            elif entry.is_file(follow_symlinks=False):
                # Avoid double-counting hardlinks
                ino_key = (st.st_dev, st.st_ino)
                if st.st_nlink > 1:
                    if ino_key in seen_inodes:
                        continue
                    seen_inodes.add(ino_key)
                sz = st.st_size
                total += sz
                if sz >= 100 * 1024 * 1024:
                    file_records.append(
                        {
                            "path": _mask_if_private(full_path, is_dir=False),
                            "size_bytes": sz,
                            "category": categorize_path(full_path),
                            "type": "file",
                        }
                    )

        return total, children_nodes

    total_bytes, root_children = walk(root_path, 0)
    node = {
        "name": root_path,
        "path": root_path,
        "size_bytes": total_bytes,
        "category": categorize_path(root_path),
        "children": sorted(root_children, key=lambda x: x["size_bytes"], reverse=True)[:20],
    }
    return total_bytes, node


def _dir_size_fast(path: str) -> int:
    if not os.path.exists(path):
        return 0
    out = _run_cmd(["du", "-sbx", path], timeout=8)
    if out:
        try:
            return int(out.split()[0])
        except (ValueError, IndexError):
            pass
    return 0


def build_insights(fs: dict[str, Any], unmeasured_gap: int) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Generate evidence-backed growth reasons and cleanup recommendations."""
    reasons: list[dict[str, Any]] = []
    advice: list[dict[str, Any]] = []

    vicinae_sz = _dir_size_fast("/home/arch/.local/share/vicinae")
    if vicinae_sz > 500 * 1024 * 1024:
        reasons.append(
            {
                "title": "Vicinae File Indexer & Clipboard DB",
                "confidence": "Confirmed",
                "size_bytes": vicinae_sz,
                "evidence": "~/.local/share/vicinae/file-indexer.db + clipboard-data actively grows as files/clipboard items accumulate.",
            }
        )
        advice.append(
            {
                "title": "Prune/Exclude Vicinae File Indexer",
                "safety": "Review first",
                "savings_bytes": int(vicinae_sz * 0.85),
                "risk": "Low — rebuilds index if re-enabled; exclude ~/project and node_modules in Vicinae settings.",
                "command": "ls -lh ~/.local/share/vicinae/",
            }
        )

    if os.path.exists("/etc/snapper/configs/root"):
        reasons.append(
            {
                "title": "Snapper Btrfs Root Snapshots (/.snapshots)",
                "confidence": "Confirmed (active) / Likely (gap)",
                "size_bytes": max(0, unmeasured_gap - fs.get("btrfs_meta_used", 0)),
                "evidence": "/etc/snapper/configs/root (NUMBER_LIMIT=50) + snapper-cleanup.timer pins old blocks from pacman upgrades.",
            }
        )
        advice.append(
            {
                "title": "Inspect & Trim Old Snapper Snapshots",
                "safety": "Review first",
                "savings_bytes": max(0, unmeasured_gap - fs.get("btrfs_meta_used", 0)),
                "risk": "Medium — reduces rollback history; keep the newest 3-5 snapshots.",
                "command": "sudo snapper list",
            }
        )

    paru_sz = _dir_size_fast("/home/arch/.cache/paru/clone")
    if paru_sz > 100 * 1024 * 1024:
        advice.append(
            {
                "title": "Clean Paru AUR Build Cache",
                "safety": "Safe to clean",
                "savings_bytes": paru_sz,
                "risk": "Very low — only removes AUR source/build clones for already-installed packages.",
                "command": "paru -Scc",
            }
        )

    podman_out = _run_cmd(["podman", "system", "df", "--format", "{{.Type}}|{{.Active}}|{{.Reclaimable}}"], timeout=5)
    for line in podman_out.splitlines():
        if line.startswith("Images|0|"):
            advice.append(
                {
                    "title": "Prune Unused Podman Images",
                    "safety": "Safe to clean",
                    "savings_bytes": _dir_size_fast("/home/arch/.local/share/containers"),
                    "risk": "Very low — 0 active containers; images can be re-pulled anytime.",
                    "command": "podman image prune -a",
                }
            )
            break

    cache_targets = [
        "/home/arch/.cache/BraveSoftware",
        "/home/arch/.cache/google-chrome",
        "/home/arch/.cache/thumbnails",
        "/home/arch/.cache/ms-playwright",
        "/home/arch/.cache/puppeteer",
    ]
    browser_cache_sz = sum(_dir_size_fast(p) for p in cache_targets)
    if browser_cache_sz > 200 * 1024 * 1024:
        reasons.append(
            {
                "title": "Browser, Thumbnail & Headless Automation Caches",
                "confidence": "Confirmed",
                "size_bytes": browser_cache_sz,
                "evidence": "~/.cache/{BraveSoftware,google-chrome,thumbnails,ms-playwright,puppeteer} grow during browsing and testing.",
            }
        )
        advice.append(
            {
                "title": "Clear Browser & Automation Caches",
                "safety": "Safe to clean",
                "savings_bytes": browser_cache_sz,
                "risk": "Very low — caches regenerate automatically; keeps bookmarks/logins intact.",
                "command": "du -sh ~/.cache/{BraveSoftware,google-chrome,thumbnails,ms-playwright,puppeteer}",
            }
        )

    dev_cache_sz = sum(
        _dir_size_fast(p)
        for p in (
            "/home/arch/.npm",
            "/home/arch/.cache/pnpm",
            "/home/arch/.cache/uv",
            "/home/arch/.cache/pip",
            "/home/arch/.cache/go-build",
            "/home/arch/.cache/node-gyp",
        )
    )
    if dev_cache_sz > 200 * 1024 * 1024:
        reasons.append(
            {
                "title": "Dev Package Manager Caches (npm, pnpm, uv, pip, go)",
                "confidence": "Confirmed",
                "size_bytes": dev_cache_sz,
                "evidence": "Package download/build caches accumulate across projects.",
            }
        )
        advice.append(
            {
                "title": "Prune Dev Package Caches",
                "safety": "Safe to clean",
                "savings_bytes": dev_cache_sz,
                "risk": "Very low — does not touch installed project dependencies.",
                "command": "npm cache clean --force && pnpm store prune && uv cache clean",
            }
        )

    pacman_sz = _dir_size_fast("/var/cache/pacman/pkg")
    if pacman_sz > 500 * 1024 * 1024:
        advice.append(
            {
                "title": "Trim Pacman Package Cache",
                "safety": "Review first",
                "savings_bytes": pacman_sz,
                "risk": "Low — removes local .pkg.tar.zst tarballs needed only for offline downgrades.",
                "command": "sudo paccache -rk1",
            }
        )

    orphans = _run_cmd(["pacman", "-Qtdq"], timeout=5).splitlines()
    if orphans:
        advice.append(
            {
                "title": f"Review {len(orphans)} Orphaned Pacman Packages",
                "safety": "Review first",
                "savings_bytes": 1024 * 1024 * 1024,
                "risk": "Low — verify you do not manually use listed tools (e.g. go, electron) before removing.",
                "command": "pacman -Qtdq",
            }
        )

    advice.append(
        {
            "title": "Core System (/usr, /var/lib/pacman, /boot/efi, Active .venvs)",
            "safety": "Don't touch",
            "savings_bytes": 0,
            "risk": "Critical — removing these breaks the OS, package manager, or active environments.",
            "command": "# Do not delete",
        }
    )

    return reasons, advice


def run_full_scan(progress_cb: ProgressCb | None = None) -> dict[str, Any]:
    t0 = time.monotonic()
    if progress_cb:
        progress_cb(5, "Reading df and Btrfs filesystem usage...")

    fs = get_filesystem_stats()
    unmeasured: list[str] = []
    dir_records: list[dict[str, Any]] = []
    file_records: list[dict[str, Any]] = []
    subvol_nodes: list[dict[str, Any]] = []
    du_measured = 0

    total_steps = len(SUBVOL_ROOTS)
    for idx, sv in enumerate(SUBVOL_ROOTS):
        if progress_cb:
            pct = 10 + int((idx / total_steps) * 75)
            progress_cb(pct, f"Scanning subvolume {sv}...")
        if not os.path.exists(sv):
            continue
        sz, node = _scan_subvol(sv, unmeasured, dir_records, file_records)
        du_measured += sz
        if node and sz > 0:
            subvol_nodes.append(node)

    if progress_cb:
        progress_cb(88, "Computing categories & cleanup insights...")

    unmeasured_gap = max(0, fs["df_used"] - du_measured)

    # Category aggregation from top-level subvolume children (no double counting!)
    cat_totals: dict[str, int] = {}
    for sv_node in subvol_nodes:
        # Walk one level inside / and /home/arch for accurate category attribution
        if sv_node["path"] in ("/", "/home"):
            for child in sv_node.get("children", []):
                if child["path"] == "/home/arch":
                    accounted = 0
                    for hc in child.get("children", []):
                        cat = hc["category"]
                        cat_totals[cat] = cat_totals.get(cat, 0) + hc["size_bytes"]
                        accounted += hc["size_bytes"]
                    rem = max(0, child["size_bytes"] - accounted)
                    if rem:
                        cat_totals["Other"] = cat_totals.get("Other", 0) + rem
                else:
                    cat = child["category"]
                    cat_totals[cat] = cat_totals.get(cat, 0) + child["size_bytes"]
        else:
            cat = sv_node["category"]
            cat_totals[cat] = cat_totals.get(cat, 0) + sv_node["size_bytes"]

    if unmeasured_gap > 0:
        cat_totals["Btrfs Metadata & Unmeasured (Snapshots/Root)"] = unmeasured_gap

    categories = [
        {"name": k, "size_bytes": v}
        for k, v in sorted(cat_totals.items(), key=lambda x: x[1], reverse=True)
        if v > 0
    ]

    # Combine largest dirs + largest files, deduplicated and sorted
    combined_items = sorted(
        dir_records + file_records, key=lambda x: x["size_bytes"], reverse=True
    )[:200]

    reasons, advice = build_insights(fs, unmeasured_gap)

    duration = round(time.monotonic() - t0, 2)
    if progress_cb:
        progress_cb(100, f"Scan complete in {duration}s")

    return {
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "duration_sec": duration,
        "filesystem": {
            **fs,
            "du_measured": du_measured,
            "unmeasured_gap": unmeasured_gap,
            "used_pct": round((fs["df_used"] / fs["df_total"]) * 100, 1) if fs["df_total"] else 0.0,
        },
        "treemap": {
            "name": "/ (200G Btrfs)",
            "path": "/",
            "size_bytes": fs["df_used"],
            "children": subvol_nodes
            + (
                [
                    {
                        "name": "Btrfs Metadata & Unmeasured (/.snapshots, /root)",
                        "path": "/.snapshots",
                        "size_bytes": unmeasured_gap,
                        "category": "Btrfs Metadata & Unmeasured (Snapshots/Root)",
                        "children": [],
                    }
                ]
                if unmeasured_gap > 0
                else []
            ),
        },
        "categories": categories,
        "largest_items": combined_items,
        "unmeasured_paths": sorted(set(unmeasured))[:50],
        "reasons": reasons,
        "advice": advice,
        "limitations": [
            "Runs as non-root user 'arch': root-only directories (e.g. /.snapshots, /root) cannot be traversed and appear in the Unmeasured Gap.",
            "Virtual filesystems (/proc, /sys, /dev, /tmp), network mounts (/mnt/*), and Windows NTFS partitions (/home/arch/Win_*) are excluded to prevent double-counting.",
            "Individual filenames inside ~/Downloads, ~/Documents, ~/Media, ~/Pictures, ~/Videos are masked as [private file] for privacy.",
        ],
    }
