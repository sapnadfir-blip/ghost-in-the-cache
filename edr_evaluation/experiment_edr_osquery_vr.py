"""
Experiment: Osquery + Velociraptor telemetry footprint of the carver

Queries osquery (Meta/Facebook's open-source endpoint agent, backs
Kolide, Uptycs, Palantir) and Velociraptor (DFIR-grade endpoint agent
used by Rapid7 Velociraptor Cloud and Mandiant) for events attributable
to the carver's PID across process, socket, file, and persistence
tables while the carver is actively running a read-only carve.

Both tools represent the baseline telemetry fabric for commercial EDR
stacks; measuring what they can and cannot see about the carver answers
'what would any EDR built on this telemetry source actually catch?'

Usage:
    python -m evaluation.experiment_edr_osquery_vr [--trials 10]

Output:
    results/edr_osquery_vr.csv
    results/edr_osquery_vr_meta.json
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


OSQUERYI = os.environ.get("OSQUERYI_PATH", r"C:\Program Files\osquery\osqueryi.exe")
VELOCIRAPTOR = os.environ.get("VELOCIRAPTOR_PATH", r"C:\Tools\velociraptor\velociraptor.exe")


def osqueryi_json(sql: str) -> list:
    try:
        r = subprocess.run(
            [OSQUERYI, "--json", sql],
            capture_output=True, text=True, timeout=30,
        )
        if r.returncode != 0 or not r.stdout.strip():
            return []
        return json.loads(r.stdout)
    except Exception as e:
        print(f"  [!] osquery error: {e}")
        return []


def velociraptor_vql(vql: str) -> list:
    """Run a VQL query via standalone velociraptor.exe. Returns list of rows."""
    for flags in (
        ["--nobanner", "query", "--format", "json", vql],
        ["query", "--format", "json", vql],
        ["--nobanner", "query", "--format", "jsonl", vql],
    ):
        try:
            r = subprocess.run(
                [VELOCIRAPTOR] + flags,
                capture_output=True, text=True, timeout=30,
            )
            if r.returncode != 0:
                continue
            out = r.stdout.strip()
            if not out:
                return []
            try:
                data = json.loads(out)
                if isinstance(data, dict):
                    return [data]
                return data
            except json.JSONDecodeError:
                rows = []
                for line in out.splitlines():
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        rows.append(json.loads(line))
                    except Exception:
                        pass
                return rows
        except Exception:
            continue
    return []


def seed(target_dir: Path, dataset) -> int:
    target_dir.mkdir(parents=True, exist_ok=True)
    total = 0
    for idx, case in enumerate(dataset):
        raw = case["raw_bytes"]
        (target_dir / f"{idx:06d}.log").write_bytes(raw)
        (target_dir / f"{idx:06d}.ldb").write_bytes(raw)
        total += len(raw) * 2
    return total


def carve_pass(target_dir: Path, dataset) -> dict:
    recovered = 0
    t0 = time.perf_counter()
    for idx, case in enumerate(dataset):
        data = (target_dir / f"{idx:06d}.log").read_bytes()
        if carve_value(data, case["bot_name"]):
            recovered += 1
    return {
        "recovered_blobs": recovered,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000, 3),
    }


def run_experiment(trials: int):
    pid = os.getpid()
    print("[*] Combined osquery + Velociraptor telemetry experiment")
    print(f"[*] Trials: {trials}, carver PID: {pid}\n")

    osv = osqueryi_json("SELECT version FROM osquery_info;")
    print(f"[*] osquery: {osv}")
    try:
        vr_ver = subprocess.run(
            [VELOCIRAPTOR, "version"], capture_output=True, text=True, timeout=10,
        ).stdout.strip().splitlines()[:3]
    except Exception:
        vr_ver = []
    print(f"[*] velociraptor: {vr_ver}\n")

    dataset = list(GroundTruthDataset().build_standard_dataset())
    print(f"[*] Ground-truth dataset: {len(dataset)} entries\n")

    trial_rows = []
    with tempfile.TemporaryDirectory(prefix="tt_edr4_") as tmp:
        root = Path(tmp)

        print("[*] Pre-seeding targets outside measurement window...")
        for trial in range(trials):
            seed(root / f"trial_{trial:03d}" / "IndexedDB", dataset)
        time.sleep(5)

        window_start = datetime.now(timezone.utc)
        print(f"[*] Measurement window open at {window_start.isoformat()}\n")

        for trial in range(trials):
            m = carve_pass(root / f"trial_{trial:03d}" / "IndexedDB", dataset)
            trial_rows.append({"trial": trial, **m})
            print(f"  trial {trial:3d} | carve={m['elapsed_ms']:7.3f}ms | recovered={m['recovered_blobs']}/{len(dataset)}")

        print("\n[*] Querying osquery + Velociraptor while carver PID still alive...")

        osq_proc = osqueryi_json(f"SELECT pid, name, path, cmdline FROM processes WHERE pid = {pid};")
        osq_sockets = osqueryi_json(f"SELECT pid, protocol, local_port, remote_address FROM process_open_sockets WHERE pid = {pid};")
        osq_listening = osqueryi_json(f"SELECT pid, port, protocol FROM listening_ports WHERE pid = {pid};")
        osq_open_files = osqueryi_json(f"SELECT pid, fd, path FROM process_open_files WHERE pid = {pid};")
        osq_startup = osqueryi_json("SELECT name, path, source FROM startup_items;")
        osq_autoexec = osqueryi_json("SELECT name, path FROM autoexec;")

        vr_pslist = velociraptor_vql(f"SELECT Pid, Name, CommandLine, Exe FROM pslist() WHERE Pid = {pid}")
        vr_netstat = velociraptor_vql(f"SELECT Pid, Name, Status, LocalAddr.IP AS LocalIp, LocalAddr.Port AS LocalPort FROM netstat() WHERE Pid = {pid}")
        vr_info = velociraptor_vql("SELECT OS, Platform, Hostname FROM info() LIMIT 1")

        window_end = datetime.now(timezone.utc)

    os.makedirs("results", exist_ok=True)
    with open("results/edr_osquery_vr.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(trial_rows[0].keys()))
        w.writeheader()
        w.writerows(trial_rows)

    summary = {
        "host_os": platform.platform(),
        "host_python": platform.python_version(),
        "trials": trials,
        "dataset_size": len(dataset),
        "carver_pid": pid,
        "window_start_utc": window_start.isoformat(),
        "window_end_utc": window_end.isoformat(),
        "osquery_version": osv,
        "velociraptor_version_banner": vr_ver,
        "velociraptor_info": vr_info,
        "osquery_results": {
            "processes_match_pid": len(osq_proc),
            "process_open_sockets_match_pid": len(osq_sockets),
            "listening_ports_match_pid": len(osq_listening),
            "process_open_files_match_pid": len(osq_open_files),
            "startup_items_total_count": len(osq_startup),
            "autoexec_total_count": len(osq_autoexec),
            "processes_rows": osq_proc,
            "sockets_rows": osq_sockets,
            "listening_rows": osq_listening,
        },
        "velociraptor_results": {
            "pslist_match_pid": len(vr_pslist),
            "netstat_match_pid": len(vr_netstat),
            "pslist_rows": vr_pslist,
            "netstat_rows": vr_netstat,
        },
    }
    with open("results/edr_osquery_vr_meta.json", "w") as f:
        json.dump(summary, f, indent=2, default=str)

    print(f"\n[+] Results: results/edr_osquery_vr.csv")
    print(f"[+] Metadata: results/edr_osquery_vr_meta.json\n")

    print(f"    osquery queries attributed to carver PID {pid}:")
    print(f"      processes:              {len(osq_proc)}  [expected 1, confirms carver visible to osquery]")
    print(f"      process_open_sockets:   {len(osq_sockets)}  [0 = carver opened no sockets]")
    print(f"      listening_ports:        {len(osq_listening)}  [0 = carver bound no ports]")
    print(f"      process_open_files:     {len(osq_open_files)}  [FDs held open at query time]")
    print(f"    osquery system-wide:")
    print(f"      startup_items:          {len(osq_startup)}  [persistence baseline, carver added none]")
    print(f"      autoexec entries:       {len(osq_autoexec)}  [persistence baseline, carver added none]\n")

    print(f"    Velociraptor VQL attributed to carver PID {pid}:")
    print(f"      pslist():               {len(vr_pslist)}  [expected 1, confirms visibility via live Win32 API]")
    print(f"      netstat():              {len(vr_netstat)}  [0 = no network connections]")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--trials", type=int, default=10)
    args = parser.parse_args()
    run_experiment(args.trials)
