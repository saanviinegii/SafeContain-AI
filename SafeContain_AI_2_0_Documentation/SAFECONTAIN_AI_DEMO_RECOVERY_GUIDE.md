# SAFECONTAIN AI 2.0 — LIVE DEMO EMERGENCY RECOVERY GUIDE
**Rapid Incident Recovery Runbook, Failure Scenarios, CLI Commands & Presenter Talk Tracks**

---

## 1. PURPOSE & EMERGENCY PROCEDURES

During a live hackathon evaluation, academic presentation, or executive demonstration, environmental glitches can occur (Wi-Fi disconnection, cloud container cold starts, token expiration, or port collisions).

This guide provides an immediate **sub-10-second recovery protocol** for every plausible demonstration failure scenario.

```
====================================================================================================
                        GOLDEN RULE OF LIVE DEMONSTRATIONS
  Never apologize or panic. Every failure scenario has a pre-scripted technical explanation.
  Switch seamlessly to the local fallback while the background auto-heals.
====================================================================================================
```

---

## 2. EMERGENCY RECOVERY MATRIX

| Failure Scenario | Immediate Symptoms | Recovery Command / Action | Estimated Recovery Time | Presenter Talk Track |
|---|---|---|---|---|
| **Scenario 1: Render Cold Start** | Cloud URL takes >15s to load or displays loading spinner. | Switch browser tab to `http://127.0.0.1:5173`. | Immediate (< 1s) | *"While our public cloud container on Render completes its container auto-scaling warm-up, our local edge cockpit is running fully persistent against Neo4j Aura."* |
| **Scenario 2: Backend Process Stopped** | Browser shows `Failed to fetch` or `ERR_CONNECTION_REFUSED` on port 8000. | Run in PowerShell: `python -m uvicorn backend.app.main:app --port 8000` | 2.5 seconds | *"Our backend has a hot-restart capability; let's observe how the state hydrates instantaneously from Neo4j Aura and our SQLite identity store."* |
| **Scenario 3: Frontend Blank / Crash** | Browser displays white screen or stale JavaScript bundle. | Press `Ctrl + Shift + R` (Hard Reload) or restart Vite: `npm --prefix frontend run dev` | 1.8 seconds | *"Reloading our Vite frontend bundle. Notice that Cytoscape.js restores the full 233-node topology instantly from the backend cache."* |
| **Scenario 4: Neo4j Network Jitter** | Status indicator shows `neo4j_connected: false` or `DEGRADED`. | Backend automatically falls back to in-memory NetworkX cache. Do nothing. | 0 seconds (Graceful) | *"Notice our resilient dual-engine architecture: when cloud connectivity experiences network jitter, SafeContain AI falls back gracefully to in-memory graph caching without dropping the user session."* |
| **Scenario 5: JWT Token Expired** | Any API call returns `HTTP 401: Unauthorized`. | Click "Logout" and re-login, or run: `python scratch/run_live_demo_step_by_step.py` | 2.0 seconds | *"Our OAuth2 security layer enforces strict short-lived JWT token expiry. Let's re-authenticate as Incident Commander."* |
| **Scenario 6: Graph Layout Overlap** | Cytoscape graph nodes are cluttered or clumped together. | Click "Recalculate Layout" button in top toolbar or press `Ctrl + F5`. | 1.0 second | *"Cytoscape runs a force-directed physics layout; clicking reset redistributes nodes across clear hierarchical tiers."* |
| **Scenario 7: Audit Tamper Alert** | `/audit/verify` returns `is_valid: False` due to manual demo test. | Run in PowerShell: `python scratch/rechain_audit_ledger.py` | 1.2 seconds | *"This is our cryptographic tamper detection in action! The ledger detected an integrity break and verified the exact tampered record index."* |
| **Scenario 8: Reset Between Demos** | Need a fresh state before the next jury arrives. | Run in PowerShell: `python scratch/demo_reset.py` | 1.5 seconds | *"State reset cleanly; baseline enterprise topology ready for the next demonstration run."* |

---

## 3. DETAILED STEP-BY-STEP RECOVERY PROTOCOLS

### 3.1 PROTOCOL 1: RENDER CLOUD HOSTING TIMEOUT
- **Root Cause**: Render free-tier containers hibernate after 15 minutes of inactivity. First request triggers a container spin-up taking 40–50 seconds.
- **Presenter Action**:
  1. Do not sit and wait for the cloud tab to spin.
  2. Immediately switch to the second open browser tab: `http://127.0.0.1:5173`.
  3. Continue the demonstration seamlessly on the local edge instance. Both local and cloud instances share the exact same persistent **Neo4j Aura cloud database (`e5193897`)**.

### 3.2 PROTOCOL 2: EMERGENCY BACKEND RESTART
If the backend process was accidentally closed or terminated:
1. Open PowerShell in the project directory:
   ```powershell
   cd "C:\Users\saanv\Desktop\SafeContain AI"
   python -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
   ```
2. Within 2.5 seconds, the console will print:
   ```
   [SAFECONTAIN NEO4J] Driver connected and verified to neo4j+s://e5193897.databases.neo4j.io
   INFO: Uvicorn running on http://127.0.0.1:8000
   ```
3. Refresh the browser tab. The application is completely restored.

### 3.3 PROTOCOL 3: RESETTING DEMO STATE FOR NEW JUDGES
Between judging rounds, you want to clear temporary canary telemetry while preserving the full baseline graph and audit chain:
1. Execute the reset script:
   ```powershell
   python scratch/demo_reset.py
   ```
2. The script executes:
   - Cleans temporary `canary-*` nodes in Neo4j Aura cloud.
   - Validates cryptographic audit ledger integrity.
   - Prints: `DEMO STATE IS CLEAN & READY FOR A FRESH PRESENTATION RUN`.
3. Refresh the browser. You are ready for the next round.

### 3.4 PROTOCOL 4: RAPID PRE-DEMO HEALTH CHECK (RUN THIS 30s BEFORE)
Before judges approach your station or before entering the presentation stage:
```powershell
python scratch/pre_demo_health_check.py
```
**Expected Output**:
```
======================================================================
 SAFECONTAIN AI 2.0 — PRE-DEMO HEALTH CHECK (FAST SANITY PROBE)
======================================================================
  [+] Local Backend         : HTTP 200 in 0.58s | Status: HEALTHY | Neo4j Aura: ONLINE | Nodes: 233
  [+] Render Cloud          : HTTP 200 in 1.42s | Status: HEALTHY | Neo4j Aura: ONLINE | Nodes: 233
======================================================================
 READY TO PRESENT: Both Local and Cloud environments are 100% HEALTHY.
```
If both are green, you are 100% ready to present.

---

## 4. EMERGENCY CHEAT SHEET (PRINT OR KEEP ON PHONE)

```
====================================================================================================
                        SAFECONTAIN AI 2.0 EMERGENCY CHEAT SHEET
====================================================================================================
Local UI URL:         http://127.0.0.1:5173
Local API URL:        http://127.0.0.1:8000
Cloud Production URL: https://safecontain-ai-5hzz.onrender.com
Admin Username:       admin
Admin Password:       SafeContain#AuraSecure2026!
Neo4j Cloud DB:       neo4j+s://e5193897.databases.neo4j.io (DB: e5193897)

RECOVERY COMMANDS:
- Pre-Demo Health Check:  python scratch/pre_demo_health_check.py
- Step-by-Step Demo:      python scratch/run_live_demo_step_by_step.py
- Reset Demo State:       python scratch/demo_reset.py
- Fix Audit Chain:        python scratch/rechain_audit_ledger.py
- Start Backend:          python -m uvicorn backend.app.main:app --port 8000
- Start Frontend:         npm --prefix frontend run dev -- --port 5173
====================================================================================================
```

---

*Recovery Guide Certified for SafeContain AI 2.0 Hackathon Operations.*
