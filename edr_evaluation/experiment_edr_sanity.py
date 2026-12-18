"""
Sanity check: prove the Defender event-log query path works.

Writes the industry-standard EICAR test string (a harmless 68-byte
string that every AV flags as 'test malware') to disk, waits for
Defender to react, and queries the same event-log path the main
EDR experiment uses. If this fires at least one alert event, the
'zero alerts' result from the carver experiment is a real negative,
not a broken query.

Usage:
    python -m evaluation.experiment_edr_sanity
"""

import json
import os
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


EICAR_PARTS = [
    "X5O!P%@AP[4\\PZX54(P^)",
    "7CC)7}$EICAR",
    "-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
]
EICAR = "".join(EICAR_PARTS)


def query_defender(start_utc, end_utc):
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
    r = subprocess.run(
        ["powershell.exe", "-NoProfile", "-Command", ps],
        capture_output=True, text=True, timeout=30,
    )
    if r.returncode != 0 or not r.stdout.strip():
        return []
    try:
        data = json.loads(r.stdout)
    except Exception:
        return []
    if isinstance(data, dict):
        data = [data]
    return data


def main():
    print("[*] Sanity check: EICAR test string vs Defender real-time protection")
    print()
    t_pre = datetime.now(timezone.utc)

    with tempfile.NamedTemporaryFile(
        prefix="eicar_sanity_",
        suffix=".txt",
        delete=False,
        dir=tempfile.gettempdir(),
    ) as f:
        test_path = Path(f.name)
        f.write(EICAR.encode("ascii"))

    print(f"[*] Wrote EICAR to {test_path}")
    print("[*] Waiting 5s for Defender to react...")
    time.sleep(5)

    t_post = datetime.now(timezone.utc)
    events = query_defender(t_pre, t_post)

    print(f"[*] Defender events in window: {len(events)}")
    alert_ids = {1006, 1007, 1015, 1116, 1117}
    alerts = [e for e in events if e.get("Id") in alert_ids]
    for ev in events:
        print(f"      Id={ev.get('Id')} Level={ev.get('LevelDisplayName')} Time={ev.get('TimeCreated')}")

    try:
        if test_path.exists():
            test_path.unlink()
    except Exception:
        pass

    print()
    if alerts:
        print(f"[+] PASS: {len(alerts)} alert-level event(s) fired. Detection path works.")
    else:
        print(f"[!] WARN: no alert-level events in window. Either Defender did not react")
        print(f"         to EICAR, or the event-log query missed them. Investigate before")
        print(f"         treating the carver's 'zero alerts' result as a real negative.")


if __name__ == "__main__":
    main()
