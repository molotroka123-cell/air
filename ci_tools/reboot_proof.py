#!/usr/bin/env python3
"""
Bossman Air v4.0 — Real OS Reboot Proof & Recovery Evidence Harness (Section 7).
================================================================================
Records real OS boot ID, PID, timestamps, duplicate process count, and verified control task hash.
NEVER fakes a reboot! Status becomes REAL_DEVICE_VERIFIED ONLY when >= 3 distinct real OS boot IDs
each complete registration + verified compute + zero duplicate processes.
"""
from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any

import psutil

from bossman_air.service_install import get_os_boot_id


def count_worker_processes() -> list[int]:
    pids = []
    for p in psutil.process_iter(["pid", "cmdline"]):
        try:
            cmd = " ".join(p.info.get("cmdline") or [])
            if "bossman_air" in cmd and "worker" in cmd:
                pids.append(int(p.info["pid"]))
        except Exception:
            continue
    return pids


def record_boot_checkpoint(
    evidence_file: Path,
    device_id: str,
    task_id: str,
    result_hash: str,
    verified: bool,
) -> dict[str, Any]:
    evidence_file.parent.mkdir(parents=True, exist_ok=True)
    history: list[dict[str, Any]] = []
    if evidence_file.is_file():
        history = json.loads(evidence_file.read_text(encoding="utf-8"))

    boot_id = get_os_boot_id()
    worker_pids = count_worker_processes()
    entry = {
        "recorded_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "device_id": device_id,
        "os_boot_id": boot_id,
        "harness_pid": os.getpid(),
        "active_worker_pids": worker_pids,
        "duplicate_processes_detected": len(worker_pids) > 1,
        "task_id": task_id,
        "result_hash": result_hash,
        "verified": bool(verified),
    }
    history.append(entry)
    evidence_file.write_text(json.dumps(history, indent=2), encoding="utf-8")

    distinct_verified_boots = {
        e["os_boot_id"]
        for e in history
        if e["device_id"] == device_id and e["verified"] and not e["duplicate_processes_detected"] and e["os_boot_id"] != "unknown_boot_id"
    }
    status = "REAL_DEVICE_VERIFIED" if len(distinct_verified_boots) >= 3 else "REAL_DEVICE_TEST_PENDING"
    return {
        "device_id": device_id,
        "status": status,
        "distinct_verified_boots": len(distinct_verified_boots),
        "required_distinct_boots": 3,
        "latest_entry": entry,
    }
