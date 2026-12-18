"""
Experiment: Live EDR evaluation â€” Microsoft Defender Antivirus

Writes synthetic LevelDB-like carver targets to disk, runs the carver
against them from disk (triggering real file I/O that an endpoint agent
can observe), and captures Windows Defender real-time telemetry during
the window. Detection pipeline was independently proven functional via
the EICAR sanity script (experiment_edr_sanity.py): engine 1.1.26110.10
reliably fires Event ID 1116 on the EICAR test string on this host.

This is a same-engine stand-in for Microsoft Defender for Endpoint's
client-side behavior monitor: AM engine 1.1.x and signature set are
shared between consumer Defender and MDE's Defender AV component on
the endpoint.

Methodology:
- Seed N trials of synthetic LevelDB-like .log and .ldb files on disk
- Run the carver against each trial back-to-back
- After all carves complete, wait 60 seconds for any delayed Defender
  async telemetry to land (EICAR control test showed ~1-2 min latency)
- Query the Defender Operational event log AND Get-MpThreat /
  Get-MpThreatDetection for events in the full test window
- Report alerts, scan events, and timing

Usage:
    python -m evaluation.experiment_edr_live [--trials 10] [--post-wait 60]

Output:
    results/edr_live_defender.csv
    results/edr_live_defender_meta.json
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


DEFENDER_EVENT_IDS = {
    1000: "scan_started",
    1001: "scan_completed",
    1006: "malware_detected",
    1007: "malware_action_taken",
    1015: "suspicious_behavior",
    1116: "detection",
    1117: "action_taken",
    5001: "realtime_protection_disabled",
    5004: "realtime_protection_feature_configured",
    5007: "configuration_changed",
}
ALERT_EVENT_IDS = {1006, 1007, 1015, 1116, 1117}


def seed_leveldb_targets(target_dir: Path, dataset) -> int:
    target_dir.mkdir(parents=True, exist_ok=True)
    total_bytes = 0
    for idx, case in enumerate(dataset):
        raw = case["raw_bytes"]
        (target_dir / f"{idx:06d}.log").write_bytes(raw)
        (target_dir / f"{idx:06d}.ldb").write_bytes(raw)
        total_bytes += len(raw) * 2
    (target_dir / "CURRENT").write_text("MANIFEST-000001\n")
    (target_dir / "LOCK").write_text("")
    return total_bytes


def run_carver_against_disk(target_dir: Path, dataset) -> dict:
    files_read = 0
    bytes_read = 0
    recovered = 0
    t0 = time.perf_counter()
    for idx, case in enumerate(dataset):
        data = (target_dir / f"{idx:06d}.log").read_bytes()
        files_read += 1
        bytes_read += len(data)
        result = carve_value(data, case["bot_name"])
        if result:
            recovered += 1
    return {
        "files_read": files_read,
        "bytes_read": bytes_read,
        "recovered_blobs": recovered,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000, 3),
    }


def ps_json(ps_cmd: str):
    r = subprocess.run(
        ["powershell.exe", "-NoProfile", "-Command", ps_cmd],
        capture_output=True, text=True, timeout=60,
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


def query_defender_events(start_utc: datetime, end_utc: datetime) -> dict:
    start_iso = start_utc.strftime("%Y-%m-%dT%H:%M:%S.000Z")
    end_iso = end_utc.strftime("%Y-%m-%dT%H:%M:%S.999Z")
    xpath = (
        f"*[System[TimeCreated[@SystemTime>='{start_iso}' and "
        f"@SystemTime<='{end_iso}']]]"
    )
    ps = (
        "Get-WinEvent -LogName 'Microsoft-Windows-Windows Defender/Operational' "
        f"-FilterXPath \"{xpath}\" -ErrorAction SilentlyContinue | "
        "Select-Object Id,LevelDisplayName,TimeCreated | "
        "ConvertTo-Json -Compress -Depth 3"
    )
    events = ps_json(ps) or []
    counts = {v: 0 for v in DEFENDER_EVENT_IDS.values()}
    counts["other"] = 0
    counts["total"] = 0
    counts["alerts"] = 0
    for ev in events:
        eid = ev.get("Id")
        counts["total"] += 1
        name = DEFENDER_EVENT_IDS.get(eid, "other")
        counts[name] = counts.get(name, 0) + 1
        if eid in ALERT_EVENT_IDS:
            counts["alerts"] += 1
    return counts, events


def query_threat_detections(start_utc: datetime) -> list:
    ts = start_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
    ps = (
        f"Get-MpThreatDetection -ErrorAction SilentlyContinue | "
        f"Where-Object {{$_.InitialDetectionTime -gt [datetime]'{ts}'}} | "
        "Select-Object ThreatID,DetectionID,InitialDetectionTime,Resources | "
        "ConvertTo-Json -Compress -Depth 3"
    )
    return ps_json(ps) or []


def get_defender_state() -> dict:
    ps = (
        "Get-MpComputerStatus | Select-Object "
        "AMEngineVersion,AMProductVersion,AntivirusSignatureVersion,"
        "RealTimeProtectionEnabled,BehaviorMonitorEnabled,IoavProtectionEnabled,"
        "NISEnabled | ConvertTo-Json -Compress"
    )
    data = ps_json(ps)
    if data and isinstance(data, list) and data:
        return data[0]
    return {}


def run_experiment(trials: int, post_wait: int):
    print("[*] Live EDR evaluation â€” Microsoft Defender Antivirus")
    print(f"[*] Trials: {trials}, post-window wait: {post_wait}s")
    print()

    state = get_defender_state()
    print("[*] Defender state:")
    for k, v in state.items():
        print(f"      {k}: {v}")
    print()

    dataset = list(GroundTruthDataset().build_standard_dataset())
    print(f"[*] Ground-truth dataset: {len(dataset)} entries\n")

    trial_results = []
    overall_start = datetime.now(timezone.utc)

    with tempfile.TemporaryDirectory(prefix="tt_edr_") as tmp:
        root = Path(tmp)
        for trial in range(trials):
            trial_dir = root / f"trial_{trial:03d}" / "IndexedDB"
            total_bytes = seed_leveldb_targets(trial_dir, dataset)
            metrics = run_carver_against_disk(trial_dir, dataset)
            trial_results.append({
                "trial": trial,
                "seeded_bytes": total_bytes,
                **metrics,
            })
            print(
                f"  trial {trial:3d} | carve={metrics['elapsed_ms']:7.3f}ms | "
                f"recovered={metrics['recovered_blobs']}/{len(dataset)}"
            )

    print(f"\n[*] All carves complete. Waiting {post_wait}s for async Defender telemetry...")
    time.sleep(post_wait)

    overall_end = datetime.now(timezone.utc)
    print("[*] Querying Defender event log and threat detections...")
    counts, events = query_defender_events(overall_start, overall_end)
    threats = query_threat_detections(overall_start)

    os.makedirs("results", exist_ok=True)

    with open("results/edr_live_defender.csv", "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(trial_results[0].keys()))
        writer.writeheader()
        writer.writerows(trial_results)

    summary = {
        "host_os": platform.platform(),
        "host_python": platform.python_version(),
        "defender_state": state,
        "trials": trials,
        "post_wait_s": post_wait,
        "dataset_size": len(dataset),
        "window_start_utc": overall_start.isoformat(),
        "window_end_utc": overall_end.isoformat(),
        "defender_event_counts": counts,
        "defender_events_raw": events,
        "defender_threat_detections_since_start": threats,
        "sanity_check": "experiment_edr_sanity.py confirms detection pipeline works (EICAR -> Event 1116) on this host",
    }
    with open("results/edr_live_defender_meta.json", "w") as f:
        json.dump(summary, f, indent=2, default=str)

    carve_times = [r["elapsed_ms"] for r in trial_results]
    print()
    print("[+] Results written to results/edr_live_defender.csv")
    print("[+] Metadata + telemetry written to results/edr_live_defender_meta.json")
    print()
    print(f"    Summary across {trials} trials:")
    print(f"      Carve time (mean):             {sum(carve_times)/len(carve_times):.3f} ms")
    print(f"      Carve time (max):              {max(carve_times):.3f} ms")
    print(f"      Blobs recovered:               {sum(r['recovered_blobs'] for r in trial_results)}/{trials * len(dataset)}")
    print(f"      Defender events in window:     {counts['total']}")
    print(f"      Defender ALERT events:         {counts['alerts']}")
    print(f"      Defender threat detections:    {len(threats)}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--trials", type=int, default=10)
    parser.add_argument("--post-wait", type=int, default=60)
    args = parser.parse_args()
    run_experiment(args.trials, args.post_wait)
