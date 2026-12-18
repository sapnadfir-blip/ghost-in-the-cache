"""
Experiment: Sysmon telemetry footprint of the carver

Measures the Sysmon events generated during a read-only carve against
pre-existing LevelDB-like files. This is the honest attacker scenario:
the LLM app has already written its own IndexedDB files; the infostealer
only reads them.

We pre-seed the targets OUTSIDE the measurement window (noise), wait for
things to settle, then measure Sysmon events only during and after the
read-only carve.

Sysmon captures the telemetry that every modern Windows EDR consumes
(Microsoft Defender for Endpoint, Elastic Defend, Wazuh, CrowdStrike,
SentinelOne, etc. all ingest either Sysmon or equivalent ETW providers).
Zero relevant Sysmon events in the carve window means zero behavioral
signal for any Sysmon-based detection stack.

Usage:
    python -m evaluation.experiment_edr_sysmon [--trials 10]

Output:
    results/edr_sysmon.csv
    results/edr_sysmon_meta.json
"""

import argparse
import csv
import json
import os
import platform
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from edr_evaluation.ground_truth import GroundTruthDataset
from tinker_tailor.carver.engine import carve_value


SYSMON_EVENT_IDS = {
    1: "process_create",
    2: "file_time_changed",
    3: "network_connect",
    5: "process_terminate",
    7: "image_loaded",
    8: "create_remote_thread",
    9: "raw_access_read",
    10: "process_access",
    11: "file_create",
    12: "registry_create_delete",
    13: "registry_set_value",
    15: "file_create_stream_hash",
    17: "pipe_create",
    18: "pipe_connect",
    22: "dns_query",
    23: "file_delete_archived",
    24: "clipboard_change",
    25: "process_tampering",
    26: "file_delete_detected",
}


def ps_json(ps_cmd: str, timeout: int = 60):
    r = subprocess.run(
        ["powershell.exe", "-NoProfile", "-Command", ps_cmd],
        capture_output=True, text=True, timeout=timeout,
    )
    if r.returncode != 0 or not r.stdout.strip():
        return None
    try:
        data = json.loads(r.stdout)
    except Exception:
        return None
    if isinstance(data, dict):
        return [data]
    return data


def query_sysmon(start_utc: datetime, end_utc: datetime, pid: int) -> dict:
    start_iso = start_utc.strftime("%Y-%m-%dT%H:%M:%S.000Z")
    end_iso = end_utc.strftime("%Y-%m-%dT%H:%M:%S.999Z")
    xpath = (
        f"*[System[TimeCreated[@SystemTime>='{start_iso}' and "
        f"@SystemTime<='{end_iso}']]]"
    )
    ps = (
        "Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' "
        f"-FilterXPath \"{xpath}\" -ErrorAction SilentlyContinue | "
        "Select-Object Id,TimeCreated,@{n='Msg';e={$_.Message -replace \"`r`n\",' | '}} | "
        "ConvertTo-Json -Compress -Depth 3"
    )
    events = ps_json(ps) or []
    counts = {v: 0 for v in SYSMON_EVENT_IDS.values()}
    counts["other"] = 0
    counts["total"] = 0

    carver_pid_str = f"ProcessId: {pid}"
    counts["carver_process_total"] = 0
    counts["carver_file_create"] = 0
    counts["carver_file_delete"] = 0
    counts["carver_network"] = 0
    counts["carver_registry"] = 0
    counts["carver_process_create"] = 0
    counts["carver_image_loaded"] = 0
    counts["carver_raw_access_read"] = 0

    for ev in events:
        eid = ev.get("Id")
        msg = ev.get("Msg") or ""
        counts["total"] += 1
        name = SYSMON_EVENT_IDS.get(eid, "other")
        counts[name] = counts.get(name, 0) + 1
        if carver_pid_str in msg:
            counts["carver_process_total"] += 1
            if eid == 11:
                counts["carver_file_create"] += 1
            elif eid in (23, 26):
                counts["carver_file_delete"] += 1
            elif eid == 3 or eid == 22:
                counts["carver_network"] += 1
            elif eid in (12, 13):
                counts["carver_registry"] += 1
            elif eid == 1:
                counts["carver_process_create"] += 1
            elif eid == 7:
                counts["carver_image_loaded"] += 1
            elif eid == 9:
                counts["carver_raw_access_read"] += 1
    return counts, events


def seed(target_dir: Path, dataset) -> int:
    target_dir.mkdir(parents=True, exist_ok=True)
    total = 0
    for idx, case in enumerate(dataset):
        raw = case["raw_bytes"]
        (target_dir / f"{idx:06d}.log").write_bytes(raw)
        (target_dir / f"{idx:06d}.ldb").write_bytes(raw)
        total += len(raw) * 2
    (target_dir / "CURRENT").write_text("MANIFEST-000001\n")
    (target_dir / "LOCK").write_text("")
    return total


def carve_pass(target_dir: Path, dataset) -> dict:
    files_read = 0
    bytes_read = 0
    recovered = 0
    t0 = time.perf_counter()
    for idx, case in enumerate(dataset):
        data = (target_dir / f"{idx:06d}.log").read_bytes()
        files_read += 1
        bytes_read += len(data)
        if carve_value(data, case["bot_name"]):
            recovered += 1
    return {
        "files_read": files_read,
        "bytes_read": bytes_read,
        "recovered_blobs": recovered,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000, 3),
    }


def get_sysmon_state() -> dict:
    ps = (
        "Get-Service Sysmon64 -ErrorAction SilentlyContinue | "
        "Select-Object Name,Status,StartType | ConvertTo-Json -Compress"
    )
    data = ps_json(ps)
    return (data[0] if data else {})


def run_experiment(trials: int):
    pid = os.getpid()
    print("[*] Sysmon telemetry footprint â€” read-only carver scenario")
    print(f"[*] Trials: {trials}")
    print(f"[*] This Python PID: {pid}")
    print()

    sm = get_sysmon_state()
    print(f"[*] Sysmon state: {sm}\n")

    dataset = list(GroundTruthDataset().build_standard_dataset())
    print(f"[*] Ground-truth dataset: {len(dataset)} entries\n")

    trial_rows = []
    with tempfile.TemporaryDirectory(prefix="tt_sysmon_") as tmp:
        root = Path(tmp)

        print("[*] Pre-seeding all trial targets OUTSIDE the measurement window...")
        for trial in range(trials):
            seed(root / f"trial_{trial:03d}" / "IndexedDB", dataset)
        print("[*] Waiting 10s for seeding noise to settle...")
        time.sleep(10)

        measure_start = datetime.now(timezone.utc)
        print(f"\n[*] Measurement window opened at {measure_start.isoformat()}\n")

        for trial in range(trials):
            metrics = carve_pass(root / f"trial_{trial:03d}" / "IndexedDB", dataset)
            trial_rows.append({"trial": trial, **metrics})
            print(
                f"  trial {trial:3d} | carve={metrics['elapsed_ms']:7.3f}ms | "
                f"recovered={metrics['recovered_blobs']}/{len(dataset)}"
            )

        print("\n[*] All carves complete. Waiting 30s for Sysmon async ingestion...")
        time.sleep(30)
        measure_end = datetime.now(timezone.utc)

    print(f"[*] Measurement window closed at {measure_end.isoformat()}")
    print("[*] Querying Sysmon Operational log...\n")
    counts, events = query_sysmon(measure_start, measure_end, pid)

    os.makedirs("results", exist_ok=True)
    with open("results/edr_sysmon.csv", "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(trial_rows[0].keys()))
        writer.writeheader()
        writer.writerows(trial_rows)

    summary = {
        "host_os": platform.platform(),
        "host_python": platform.python_version(),
        "sysmon_service": sm,
        "trials": trials,
        "dataset_size": len(dataset),
        "carver_pid": pid,
        "window_start_utc": measure_start.isoformat(),
        "window_end_utc": measure_end.isoformat(),
        "sysmon_event_counts": counts,
        "sysmon_events_raw_truncated": events[:50],
        "note": "Pre-seeding and clean-up happen OUTSIDE the measurement window. The counts reflect only Sysmon telemetry generated during and 30s after the read-only carve passes.",
    }
    with open("results/edr_sysmon_meta.json", "w") as f:
        json.dump(summary, f, indent=2, default=str)

    print("[+] Results: results/edr_sysmon.csv")
    print("[+] Metadata + telemetry: results/edr_sysmon_meta.json")
    print()
    print("    Carver-attributed Sysmon events (PID match):")
    print(f"      Total events for carver PID:   {counts['carver_process_total']}")
    print(f"      ProcessCreate (Id 1):          {counts['carver_process_create']}")
    print(f"      ImageLoaded (Id 7):            {counts['carver_image_loaded']}")
    print(f"      FileCreate (Id 11):            {counts['carver_file_create']}")
    print(f"      FileDelete (Id 23/26):         {counts['carver_file_delete']}")
    print(f"      Network (Id 3/22):             {counts['carver_network']}")
    print(f"      Registry (Id 12/13):           {counts['carver_registry']}")
    print(f"      RawAccessRead (Id 9):          {counts['carver_raw_access_read']}")
    print()
    print(f"    All-system Sysmon events in window: {counts['total']}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--trials", type=int, default=10)
    args = parser.parse_args()
    run_experiment(args.trials)
