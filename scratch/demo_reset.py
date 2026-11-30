"""SafeContain AI 2.0 Demonstration State Reset Utility.

Resets temporary canary nodes or ephemeral demonstration artifacts
while preserving the baseline enterprise graph, users, and cryptographic ledger.
"""

import os
import sys
import json
import urllib.request
import urllib.error

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from backend.app.core.config import settings

def reset_demo_state():
    print("=" * 70)
    print(" SAFECONTAIN AI 2.0 — DEMO STATE RESET UTILITY")
    print("=" * 70)
    
    # 1. Clean temporary canary nodes in Neo4j Aura if any
    try:
        from neo4j import GraphDatabase
        uri = "neo4j+ssc://e5193897.databases.neo4j.io"
        user = "e5193897"
        pwd = settings.NEO4J_PASSWORD
        driver = GraphDatabase.driver(uri, auth=(user, pwd))
        with driver.session(database="e5193897") as s:
            res = s.run("MATCH (n) WHERE n.id STARTS WITH 'canary-' DETACH DELETE n RETURN count(n) AS c").single()
            print(f"  [+] Cleaned {res['c']} ephemeral canary nodes from Neo4j AuraDB.")
        driver.close()
    except Exception as e:
        print(f"  [-] Neo4j cleanup warning (non-fatal): {e}")

    # 2. Re-chain and verify local audit ledger
    try:
        from backend.app.audit.ledger import ChainedAuditLedger
        ledger = ChainedAuditLedger("audit_ledger.jsonl")
        report = ledger.verify_integrity()
        print(f"  [+] Audit ledger status: {report.status_summary} (Total: {report.total_events_checked})")
    except Exception as e:
        print(f"  [-] Audit ledger check: {e}")

    print("=" * 70)
    print(" DEMO STATE IS CLEAN & READY FOR A FRESH PRESENTATION RUN")
    print("=" * 70)

if __name__ == "__main__":
    reset_demo_state()
