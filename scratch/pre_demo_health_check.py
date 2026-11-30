"""SafeContain AI 2.0 Pre-Demonstration Fast Health Checker.

A lightweight, zero-latency pre-flight check that presenters can run
30 seconds before going on stage or presenting to judges.
"""

import sys
import os
import json
import urllib.request
import urllib.error
import time

LOCAL_HEALTH = "http://127.0.0.1:8000/api/v1/health"
RENDER_HEALTH = "https://safecontain-ai-5hzz.onrender.com/api/v1/health"

def check_url(url, label, timeout=5):
    start = time.time()
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "SafeContain-PreDemo/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            elapsed = time.time() - start
            data = json.loads(resp.read().decode())
            status = data.get("status")
            neo4j = data.get("neo4j_connected")
            nodes = data.get("node_count", 0)
            print(f"  [+] {label.ljust(22)}: HTTP {resp.status} in {elapsed:.2f}s | Status: {status} | Neo4j Aura: {'ONLINE' if neo4j else 'OFFLINE'} | Nodes: {nodes}")
            return True
    except Exception as e:
        elapsed = time.time() - start
        print(f"  [-] {label.ljust(22)}: FAILED in {elapsed:.2f}s | Error: {e}")
        return False

def main():
    print("=" * 70)
    print(" SAFECONTAIN AI 2.0 — PRE-DEMO HEALTH CHECK (FAST SANITY PROBE)")
    print("=" * 70)
    loc_ok = check_url(LOCAL_HEALTH, "Local Backend", timeout=4)
    ren_ok = check_url(RENDER_HEALTH, "Render Cloud", timeout=12)
    print("=" * 70)
    if loc_ok and ren_ok:
        print(" READY TO PRESENT: Both Local and Cloud environments are 100% HEALTHY.")
        sys.exit(0)
    elif loc_ok:
        print(" CAUTION: Local backend is HEALTHY, but Render cloud may be cold-starting.")
        print("          Proceed with local demonstration (http://127.0.0.1:5173 / 8000).")
        sys.exit(0)
    else:
        print(" CRITICAL: Local backend is unreachable. Start via 'python -m uvicorn backend.app.main:app'.")
        sys.exit(1)

if __name__ == "__main__":
    main()
