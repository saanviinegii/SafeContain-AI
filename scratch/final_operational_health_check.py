"""SafeContain AI 2.0 Final Operational Health Check Suite.

Executes comprehensive verification across all 11 core subsystems:
1. Frontend & Backend Availability (Local & Render Live Cloud)
2. Neo4j Aura Cloud Read/Write Connectivity (Live Cypher queries on e5193897)
3. Authentication & RBAC (Admin, Analyst, Viewer, Escalation Guard)
4. Windows Endpoint Connector (conn-win-local-host)
5. Telemetry Ingestion (Real PROCESS_SPAWN event from local host)
6. Dynamic Graph Synchronization (Asset Discovery & Cytoscape Topology Feed)
7. AI Inference & TreeSHAP Attributions
8. Multi-Hop Attack Path Analysis
9. Google OR-Tools CP-SAT Containment Optimization
10. Business Continuity Twin & Simulation
11. Cryptographic Audit Ledger & Merkle Tree Verification
"""

import os
import sys
import json
import time
import socket
import urllib.request
import urllib.error

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from backend.app.security.auth import create_access_token
from backend.app.core.config import settings

LOCAL_BASE = "http://127.0.0.1:8000/api/v1"
RENDER_BASE = "https://safecontain-ai-5hzz.onrender.com/api/v1"
ADMIN_TOKEN = create_access_token({"sub": "admin", "role": "admin"})
ANALYST_TOKEN = create_access_token({"sub": "analyst", "role": "analyst"})
VIEWER_TOKEN = create_access_token({"sub": "viewer", "role": "viewer"})

def make_req(base_url, path, method="GET", data=None, token=ADMIN_TOKEN, timeout=20):
    url = f"{base_url}{path}"
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    
    body = json.dumps(data).encode("utf-8") if data is not None else None
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode()
            try:
                return resp.status, json.loads(raw)
            except Exception:
                return resp.status, raw
    except urllib.error.HTTPError as e:
        raw = e.read().decode()
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, raw
    except Exception as e:
        return 500, str(e)

def run_suite():
    results = {}
    print("=" * 80)
    print("SAFECONTAIN AI 2.0 — FINAL OPERATIONAL HEALTH CHECK")
    print("=" * 80)

    # 1. Frontend & Backend Availability
    print("\n[1] Checking Frontend & Backend Availability...")
    code, res = make_req(LOCAL_BASE, "/health", timeout=5)
    print(f"  - Local Backend (/api/v1/health): HTTP {code} ({res.get('status') if isinstance(res, dict) else res})")
    results["local_backend"] = {"status": "PASS" if code == 200 else "FAIL", "code": code, "details": res if isinstance(res, dict) else {}}

    fe_code = 500
    try:
        with urllib.request.urlopen("http://127.0.0.1:8000/", timeout=5) as r:
            fe_code = r.status
    except Exception:
        fe_code = 500
    print(f"  - Local Frontend UI (Static Mount): HTTP {fe_code}")
    results["local_frontend"] = {"status": "PASS" if fe_code == 200 else "FAIL", "code": fe_code}

    print("  - Probing Render Cloud Deployment (https://safecontain-ai-5hzz.onrender.com)...")
    r_code, r_res = make_req(RENDER_BASE, "/health", timeout=30)
    r_pass = (r_code == 200 and isinstance(r_res, dict) and r_res.get("status") == "HEALTHY")
    print(f"  - Render Cloud Backend (/api/v1/health): HTTP {r_code} (Status: {r_res.get('status') if isinstance(r_res, dict) else r_res})")
    results["render_backend"] = {"status": "PASS" if r_pass else "FAIL", "code": r_code, "details": r_res if isinstance(r_res, dict) else {}}

    # 2. Neo4j Aura Read/Write Connectivity
    print("\n[2] Checking Neo4j Aura Read/Write Connectivity...")
    try:
        # Check API status
        n_code, n_res = make_req(LOCAL_BASE, "/graph/neo4j/status")
        api_neo4j_pass = (n_code == 200 and n_res.get("connected") is True)
        
        # Direct Cypher Canary Probe
        from neo4j import GraphDatabase
        uri = "neo4j+ssc://e5193897.databases.neo4j.io"
        user = "e5193897"
        pwd = settings.NEO4J_PASSWORD
        driver = GraphDatabase.driver(uri, auth=(user, pwd))
        with driver.session(database="e5193897") as s:
            cnt = s.run("MATCH (n:AssetNode) RETURN count(n) AS cnt").single()["cnt"]
            canary_id = f"canary-probe-{int(time.time())}"
            s.run("CREATE (n:AssetNode {id: $id, name: 'Demo Canary', criticality: 0.5})", id=canary_id)
            read_name = s.run("MATCH (n:AssetNode {id: $id}) RETURN n.name AS name", id=canary_id).single()["name"]
            assert read_name == "Demo Canary"
            s.run("MATCH (n:AssetNode {id: $id}) DETACH DELETE n", id=canary_id)
        driver.close()
        
        print(f"  - Neo4j AuraDB: PASS (Database: e5193897, Persistent Nodes: {cnt}, Canary Read/Write/Delete Verified)")
        results["neo4j_aura"] = {"status": "PASS", "database": "e5193897", "node_count": cnt, "canary_verified": True}
    except Exception as e:
        print(f"  - Neo4j AuraDB: FAIL ({e})")
        results["neo4j_aura"] = {"status": "FAIL", "error": str(e)}

    # 3. Authentication & RBAC
    print("\n[3] Checking Authentication & RBAC...")
    l_code, l_res = make_req(LOCAL_BASE, "/auth/login", method="POST", data={"username": "admin", "password": "SafeContain#AuraSecure2026!"}, token=None)
    admin_login_pass = (l_code == 200 and "access_token" in l_res)
    print(f"  - Admin Login: {'PASS' if admin_login_pass else 'FAIL'} (HTTP {l_code})")

    v_code, v_res = make_req(LOCAL_BASE, "/auth/users", token=VIEWER_TOKEN)
    rbac_pass = (v_code == 403)
    print(f"  - RBAC Viewer Guardrail (Expected 403): {'PASS' if rbac_pass else 'FAIL'} (HTTP {v_code})")
    results["auth_rbac"] = {"status": "PASS" if (admin_login_pass and rbac_pass) else "FAIL", "login_code": l_code, "rbac_code": v_code}

    # 4. Windows Endpoint Connector
    print("\n[4] Checking Windows Endpoint Connector...")
    # Register / Ensure connector exists
    conn_payload = {
        "id": "conn-win-local-host",
        "name": f"Local Host (Saanvi)",
        "device_type": "ENDPOINT_WINDOWS",
        "protocol": "AGENT_REST",
        "host": "10.40.200.107",
        "port": 8000,
        "is_enabled": True,
        "authorized_scope": ["10.40.200.107/32", "127.0.0.1/32"]
    }
    make_req(LOCAL_BASE, "/infrastructure/connectors", method="POST", data=conn_payload)
    c_code, c_res = make_req(LOCAL_BASE, "/infrastructure/connectors/conn-win-local-host")
    conn_pass = (c_code == 200 and c_res.get("config", {}).get("device_type") == "ENDPOINT_WINDOWS")
    print(f"  - Endpoint Connector (conn-win-local-host): {'PASS' if conn_pass else 'FAIL'} (HTTP {c_code}, State: {c_res.get('runtime', {}).get('connection_state')})")
    results["windows_connector"] = {"status": "PASS" if conn_pass else "FAIL", "code": c_code, "state": c_res.get("runtime", {}).get("connection_state")}

    # 5. Telemetry Ingestion
    print("\n[5] Checking Telemetry Ingestion...")
    evt_id = f"evt-health-check-{int(time.time())}"
    tel_payload = {
        "connector_id": "conn-win-local-host",
        "events": [{
            "event_id": evt_id,
            "event_type": "PROCESS_SPAWN",
            "source_ip": "10.40.200.107",
            "destination_ip": "10.0.0.1",
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "raw_payload": {
                "process_name": "cmd.exe",
                "pid": os.getpid(),
                "parent_process": "python.exe",
                "command_line": "health_check_probe"
            }
        }]
    }
    t_code, t_res = make_req(LOCAL_BASE, "/infrastructure/telemetry/ingest", method="POST", data=tel_payload)
    tel_pass = (t_code == 200)
    print(f"  - Telemetry Ingest: {'PASS' if tel_pass else 'FAIL'} (HTTP {t_code})")
    results["telemetry_ingest"] = {"status": "PASS" if tel_pass else "FAIL", "code": t_code}

    # 6. Dynamic Graph Synchronization (Topology Feed)
    print("\n[6] Checking Dynamic Graph Synchronization...")
    top_code, top_res = make_req(LOCAL_BASE, "/graph/topology?dataset_id=all")
    nodes = top_res.get("nodes", []) if isinstance(top_res, dict) else []
    edges = top_res.get("edges", []) if isinstance(top_res, dict) else []
    live_nodes = [n for n in nodes if n.get("provenance") == "LIVE_TELEMETRY" or "10.40.200.107" in str(n)]
    top_pass = (top_code == 200 and len(nodes) > 0)
    print(f"  - Cytoscape Topology Feed: {'PASS' if top_pass else 'FAIL'} (Total Nodes: {len(nodes)}, Edges: {len(edges)}, Live Telemetry Nodes: {len(live_nodes)})")
    results["dynamic_graph"] = {"status": "PASS" if top_pass else "FAIL", "total_nodes": len(nodes), "total_edges": len(edges), "live_telemetry_nodes": len(live_nodes)}

    # 7. AI Inference & TreeSHAP
    print("\n[7] Checking AI Inference & TreeSHAP...")
    exp_code, exp_res = make_req(LOCAL_BASE, "/ml/explain", method="POST", data={"top_n": 3})
    exp_items = exp_res.get("explanations", exp_res) if isinstance(exp_res, dict) else exp_res
    shap_pass = (exp_code == 200 and len(exp_items) > 0)
    print(f"  - TreeSHAP Attributions: {'PASS' if shap_pass else 'FAIL'} (Generated: {len(exp_items)} asset explanations)")
    results["ai_shap"] = {"status": "PASS" if shap_pass else "FAIL", "explanations_count": len(exp_items)}

    # 8. Attack-Path Analysis
    print("\n[8] Checking Attack-Path Analysis...")
    ap_code, ap_res = make_req(LOCAL_BASE, "/graph/attack-paths")
    paths = ap_res if isinstance(ap_res, list) else []
    ap_pass = (ap_code == 200 and len(paths) > 0)
    print(f"  - Multi-Hop Attack Paths: {'PASS' if ap_pass else 'FAIL'} (Discovered Paths: {len(paths)})")
    results["attack_paths"] = {"status": "PASS" if ap_pass else "FAIL", "paths_count": len(paths)}

    # 9. Google OR-Tools CP-SAT Optimization
    print("\n[9] Checking Google OR-Tools CP-SAT Optimization...")
    opt_code, opt_res = make_req(LOCAL_BASE, "/planning/optimize", method="POST", data={
        "strategy": "CONSTRAINT_CPSAT",
        "budget_limit": 15000.0,
        "disruption_budget": 25000.0
    })
    strats = opt_res.get("strategies", {}) if isinstance(opt_res, dict) else {}
    cpsat_plan = strats.get("CONSTRAINT_CPSAT", {})
    cpsat_pass = (opt_code == 200 and "actions" in cpsat_plan and cpsat_plan.get("actions"))
    print(f"  - CP-SAT Solver: {'PASS' if cpsat_pass else 'FAIL'} (Actions: {len(cpsat_plan.get('actions', []))}, Objective: {cpsat_plan.get('objective_score')})")
    results["cpsat_optimization"] = {"status": "PASS" if cpsat_pass else "FAIL", "actions_count": len(cpsat_plan.get("actions", [])), "risk_reduction": cpsat_plan.get("predicted_risk_reduction")}

    # 10. Business Continuity Twin & Simulation
    print("\n[10] Checking Business Continuity Twin & Simulation...")
    sim_code, sim_res = make_req(LOCAL_BASE, "/simulation/run", method="POST", data={
        "strategy": "CONSTRAINT_CPSAT",
        "budget_limit": 15000.0
    })
    sim_pass = (sim_code == 200 and "residual_risk_score" in sim_res)
    print(f"  - Business Twin Sandbox Simulation: {'PASS' if sim_pass else 'FAIL'} (Initial Risk: {sim_res.get('initial_risk_score')}, Residual Risk: {sim_res.get('residual_risk_score')})")
    results["business_twin_simulation"] = {"status": "PASS" if sim_pass else "FAIL", "details": sim_res if isinstance(sim_res, dict) else {}}

    # 11. Cryptographic Audit Ledger & Merkle Verification
    print("\n[11] Checking Cryptographic Audit Ledger & Merkle Verification...")
    aud_code, aud_res = make_req(LOCAL_BASE, "/audit/verify")
    is_valid = aud_res.get("is_valid", False) if isinstance(aud_res, dict) else False
    records_cnt = aud_res.get("total_events_checked", 0) if isinstance(aud_res, dict) else 0
    aud_pass = (aud_code == 200 and is_valid is True)
    print(f"  - Cryptographic Audit Chain & Merkle: {'PASS' if aud_pass else 'FAIL'} (Total Records: {records_cnt}, Integrity Valid: {is_valid})")
    results["audit_merkle"] = {"status": "PASS" if aud_pass else "FAIL", "records_checked": records_cnt, "is_valid": is_valid}

    # Summary
    print("\n" + "=" * 80)
    print("OPERATIONAL HEALTH CHECK SUMMARY")
    print("=" * 80)
    all_passed = all(v.get("status") == "PASS" for v in results.values())
    for k, v in results.items():
        print(f"  {k.ljust(26)}: {v.get('status')}")
    print("=" * 80)
    print(f"OVERALL HEALTH STATUS: {'ALL CHECKS PASSED' if all_passed else 'DEGRADED'}")
    print("=" * 80)

    with open("scratch/operational_health_results.json", "w") as fp:
        json.dump({"timestamp": time.time(), "overall": "PASS" if all_passed else "FAIL", "results": results}, fp, indent=2)
    print("Saved results to scratch/operational_health_results.json")
    return all_passed

if __name__ == "__main__":
    run_suite()
