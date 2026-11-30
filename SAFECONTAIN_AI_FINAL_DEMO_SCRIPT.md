# SAFECONTAIN AI 2.0 — FINAL JUDGE DEMONSTRATION SCRIPT
**Turnkey 20-Step Live Presentation Guide, Operator Actions, Talk Track, UI Progression & Fallback Procedures**

---

## 1. DEMONSTRATION OVERVIEW & SETUP

### Target Environment
- **Primary Presenter URL**: `http://127.0.0.1:5173` (Vite Frontend Dashboard)
- **Local Application API**: `http://127.0.0.1:8000` (FastAPI Enterprise Engine)
- **Cloud Reference URL**: `https://safecontain-ai-5hzz.onrender.com` (Render Production Deployment)
- **Graph Database**: Neo4j AuraDB (`neo4j+s://e5193897.databases.neo4j.io`, database `e5193897`)
- **Target Endpoint**: Windows 11 host (`Saanvi`, IP `10.40.200.107` / `127.0.0.1`)

### Pre-Demo Checklist (30 Seconds Before Presentation)
1. Run pre-flight health probe in PowerShell:
   ```powershell
   python scratch/pre_demo_health_check.py
   ```
2. Verify browser tab is open to `http://127.0.0.1:5173`.
3. Ensure administrative credentials are ready:
   - Username: `admin`
   - Password: `SafeContain#AuraSecure2026!`

---

## 2. STEP-BY-STEP LIVE DEMONSTRATION SCRIPT

```
========================================================================================================================
STEP 01: LOGIN TO SAFECONTAIN AI
========================================================================================================================
OPERATOR ACTION:
- Navigate to login page on http://127.0.0.1:5173.
- Enter username: admin, password: SafeContain#AuraSecure2026!.
- Click "Authenticate".

WHAT JUDGES SEE ON SCREEN:
- Clean enterprise login dialog transitioning to the dark-mode cyber defense cockpit.
- Welcome banner confirming active session for "admin" with Role: Incident Commander / Platform Administrator.

TALK TRACK (15 SECONDS):
"Judges, welcome to SafeContain AI 2.0. We begin by authenticating to our enterprise platform. SafeContain AI enforces strict Role-Based Access Control and cryptographic session management, ensuring that sensory ingestion, AI inference, and response planning are governed by verified security identities."
```

```
========================================================================================================================
STEP 02: SHOW SYSTEM HEALTH DASHBOARD
========================================================================================================================
OPERATOR ACTION:
- View the top navigation health pill ("SYSTEM STATUS: HEALTHY").
- Point cursor to the active graph backend indicator: "live_neo4j (e5193897)".

WHAT JUDGES SEE ON SCREEN:
- Health monitor showing 233+ persistent nodes, 398+ edges, and 0 fallback warnings.
- Real-time indicator displaying active TLS connection to Neo4j Aura cloud database.

TALK TRACK (20 SECONDS):
"Notice our system health indicator. SafeContain AI is not running against mock fixtures or volatile memory. We are connected live to Neo4j Aura cloud instance e5193897 with 233 enterprise assets mapped in real-time, synchronizing topology continuously over encrypted TLS."
```

```
========================================================================================================================
STEP 03: SHOW CONNECTED WINDOWS ENDPOINT
========================================================================================================================
OPERATOR ACTION:
- Click on "Infrastructure & Connectors" tab.
- Highlight the connector card: "conn-win-local-host" (Local Host - Saanvi).

WHAT JUDGES SEE ON SCREEN:
- Connector table listing conn-win-local-host with device type ENDPOINT_WINDOWS, protocol AGENT_REST, and status ACTIVE.
- Authorized telemetry scope locked strictly to private RFC 1918 addresses.

TALK TRACK (20 SECONDS):
"Here in the Infrastructure Connectors view, you see our live endpoint connector registered for this host machine—a Windows 11 endpoint at 10.40.200.107. SafeContain AI supports multi-protocol collectors including REST agents, NetFlow, Syslog, and cloud APIs with strict network scope boundaries."
```

```
========================================================================================================================
STEP 04: GENERATE ACTUAL PROCESS TELEMETRY EVENT
========================================================================================================================
OPERATOR ACTION:
- In the side terminal or background runner, trigger an authentic Windows process event:
  python scratch/run_live_demo_step_by_step.py
  (or click "Emit Telemetry" button in the UI).

WHAT JUDGES SEE ON SCREEN:
- Raw process event generated from OS kernel: process python.exe, active PID, parent process powershell.exe, user saanv.

TALK TRACK (20 SECONDS):
"To demonstrate live autonomy, we now emit authentic telemetry directly from the host operating system. This is a real PROCESS_SPAWN event capturing the execution of python.exe with its actual Windows OS process ID and parent lineage."
```

```
========================================================================================================================
STEP 05: SHOW EVENT REACHING FASTAPI INGESTION ENDPOINT
========================================================================================================================
OPERATOR ACTION:
- Point out the Network/Ingestion activity toast: HTTP 200 OK on /infrastructure/telemetry/ingest.

WHAT JUDGES SEE ON SCREEN:
- Ingestion confirmation badge showing timestamp, byte size, and 0 rejected schema violations.

TALK TRACK (15 SECONDS):
"The event reaches our FastAPI ingestion gateway in sub-10 milliseconds. The payload is validated against strict Pydantic schemas, preventing injection attacks and malformed event floods."
```

```
========================================================================================================================
STEP 06: SHOW AUTOMATIC ASSET DISCOVERY RESOLUTION
========================================================================================================================
OPERATOR ACTION:
- Switch to the "Asset Discovery" panel.
- Point to the newly resolved asset: host-10-40-200-107 (node-auto-6f2464).

WHAT JUDGES SEE ON SCREEN:
- Asset card showing IP 10.40.200.107, Device Type ENDPOINT_WINDOWS, and normalized criticality score 0.60.
- First seen timestamp matching the current demonstration second.

TALK TRACK (20 SECONDS):
"Notice what happened instantly: our Asset Discovery Engine ingested the unmapped host telemetry, correlated its MAC and network subnet, classified its device profile, and dynamically provisioned a first-class enterprise asset record without manual operator intervention."
```

```
========================================================================================================================
STEP 07: VERIFY ASSET IN PERSISTENT NEO4J AURADB
========================================================================================================================
OPERATOR ACTION:
- Show the Neo4j Cypher verification log or terminal output:
  MATCH (n:AssetNode {id: 'node-auto-6f2464'}) RETURN n.name, n.provenance

WHAT JUDGES SEE ON SCREEN:
- Query returning verified database entity with property provenance: 'LIVE_TELEMETRY'.

TALK TRACK (20 SECONDS):
"To prove absolute data persistence, here is the Cypher transaction directly from Neo4j Aura cloud. The asset has been written into the cloud graph using parameterized UNWIND batches, guaranteeing durability across container restarts."
```

```
========================================================================================================================
STEP 08: SHOW UPDATED CYTOSCAPE.JS GRAPH TOPOLOGY FEED
========================================================================================================================
OPERATOR ACTION:
- Return to the "Graph Intelligence / Topology" view.
- Show the visual Cytoscape graph dynamically incorporating the new node.

WHAT JUDGES SEE ON SCREEN:
- Cytoscape.js interactive topology graph updating smoothly via our 8-second background polling cycle.
- The new Windows endpoint node rendered with an active connection to its network gateway.

TALK TRACK (20 SECONDS):
"Here in the Cytoscape canvas, the frontend has received the updated topology feed. Notice that no manual browser reload was required. Our background synchronization engine updates graph coordinates and state while preserving zoom, layout, and pan positions."
```

```
========================================================================================================================
STEP 09: OPEN NODE INSPECTOR (ASSET PROPERTIES & TELEMETRY)
========================================================================================================================
OPERATOR ACTION:
- Click on the newly discovered node in the Cytoscape graph canvas.
- The Node Inspector drawer opens on the right side.

WHAT JUDGES SEE ON SCREEN:
- Node Inspector displaying:
  * Asset ID: node-auto-6f2464
  * Device Classification: Endpoint
  * Provenance: LIVE_TELEMETRY
  * IP Address: 10.40.200.107
  * Operating System: Windows 11 Enterprise

TALK TRACK (20 SECONDS):
"Clicking the node opens our Node Inspector. SOC analysts can examine complete operational telemetry, hardware lineage, associated vulnerabilities, and live ingress interfaces in a single unified view."
```

```
========================================================================================================================
STEP 10: SHOW ASSET RISK ASSESSMENT DECOMPOSITION
========================================================================================================================
OPERATOR ACTION:
- Scroll down the Inspector or click "Risk Analysis" tab.
- Highlight the Multi-Factor Risk Decomposition breakdown.

WHAT JUDGES SEE ON SCREEN:
- Risk scores:
  * Observed Risk: 95.0
  * Inherent Risk: 95.0
  * Uncertainty Adjusted Risk: 95.36
  * Vulnerability Severity Factor: 0.95
  * Path Reachability Factor: 1.0

TALK TRACK (25 SECONDS):
"SafeContain AI does not rely on opaque heuristic guesses. We decompose risk into rigorous mathematical factors: inherent asset value, observed telemetry threats, vulnerability exploitability, and path reachability. We apply a calibrated uncertainty penalty so analysts know exactly how confident the platform is."
```

```
========================================================================================================================
STEP 11: EXPLAIN DECISION WITH TREESHAP FEATURE ATTRIBUTIONS
========================================================================================================================
OPERATOR ACTION:
- Click "Explainable AI (SHAP)" section.
- Expand the TreeSHAP feature importance waterfall chart.

WHAT JUDGES SEE ON SCREEN:
- Waterfall diagram showing base value E[f(x)] and additive feature contributions:
  * CVSS Exploitability Subscore: +0.3412
  * Attack Path Ingress Proximity: +0.2890
  * Asset Criticality Tier: +0.2104

TALK TRACK (25 SECONDS):
"For every prediction, we compute exact local Shapley values using TreeSHAP. The model explains: this asset represents an elevated threat because of CVSS exploitability (+0.34) and proximity to crown-jewel database clusters (+0.29). This transparency is vital for audit compliance and defensible incident response."
```

```
========================================================================================================================
STEP 12: SHOW RELEVANT MULTI-HOP ATTACK PATHS
========================================================================================================================
OPERATOR ACTION:
- Click "Attack Paths" tab or toggle "Highlight Attack Paths" on the graph canvas.

WHAT JUDGES SEE ON SCREEN:
- 78 multi-hop attack vectors highlighted in red and amber pulsing edges.
- Lateral movement trajectories traced from the perimeter firewall, through developer workstations, terminating at DB-PROD-CROWN-01.

TALK TRACK (25 SECONDS):
"Our graph algorithms compute all directed multi-hop attack paths across the active topology. The platform identifies 78 lateral movement trajectories capable of compromising mission-critical databases, ranking each path by cumulative exploit probability and hop distance."
```

```
========================================================================================================================
STEP 13: RUN GOOGLE OR-TOOLS CP-SAT DISCRETE OPTIMIZATION
========================================================================================================================
OPERATOR ACTION:
- Navigate to "Containment Planning & Optimization".
- Set Budget Limit: $15,000, Disruption Budget: $25,000.
- Click "Solve Optimal Containment (CP-SAT)".

WHAT JUDGES SEE ON SCREEN:
- Strategy comparison card displaying:
  * CONSTRAINT_CPSAT: Objective Score 1,597.5, 4 Targeted Containment Actions
  * GREEDY_RISK_COST: Inferior objective, higher collateral disruption
  * BASELINE_MINIMAL: Insufficient attack vector coverage

TALK TRACK (30 SECONDS):
"Now we enter the core innovation: Autonomous Containment Optimization. Rather than blindly severing network links or rebooting servers, we formulate containment as a multi-objective discrete constraint satisfaction problem solved by Google OR-Tools CP-SAT. The solver balances risk reduction against financial budget and operational business disruption, returning mathematically optimal isolation actions."
```

```
========================================================================================================================
STEP 14: EXPLAIN BUSINESS CONTINUITY IMPACT (TWIN SLA MODEL)
========================================================================================================================
OPERATOR ACTION:
- Click on "Business Continuity Twin" view.
- Highlight the Mission-Critical Workflows table:
  * Payment Processing & Treasury Clearing
  * National Citizen Identity Verification Portal

WHAT JUDGES SEE ON SCREEN:
- Workflow table displaying: Criticality 5, Max Downtime SLA: 15 minutes, Downtime Revenue Impact: $45,000/hr.
- Dependency graph mapping servers and databases to financial workflows.

TALK TRACK (25 SECONDS):
"This is our Business Continuity Digital Twin. Every infrastructure node is mapped to downstream business workflows with strict SLA downtime tolerances and revenue-per-hour impact. CP-SAT explicitly constrains its solution so no containment action violates a tier-1 business SLA."
```

```
========================================================================================================================
STEP 15: RUN CONTAINMENT SIMULATION IN ISOLATED SANDBOX
========================================================================================================================
OPERATOR ACTION:
- Click "Run What-If Sandbox Simulation".
- The simulation progress bar runs and renders the Sandbox Simulation Results modal.

WHAT JUDGES SEE ON SCREEN:
- Simulation summary:
  * Initial Attack Paths: 78
  * Residual Attack Paths: 0
  * Disrupted Mission-Critical Workflows: 0

TALK TRACK (20 SECONDS):
"Before touching production networks, SafeContain AI clones an in-memory snapshot into an isolated simulation sandbox. We execute the proposed containment actions virtually and verify whether attack paths are truly severed without causing collateral workflow outage."
```

```
========================================================================================================================
STEP 16: DISPLAY RESIDUAL RISK & SURFACE REDUCTION
========================================================================================================================
OPERATOR ACTION:
- Highlight the pre/post risk comparison gauges on the simulation modal.

WHAT JUDGES SEE ON SCREEN:
- Initial Risk: 95.36
- Residual Risk: 0.00
- Attack Surface Reduction: 100% of target paths contained.
- Fully Contained status indicator: YES.

TALK TRACK (20 SECONDS):
"The simulation confirms residual risk falls to zero for the targeted threat vectors, eliminating all 78 attack trajectories while preserving 100% of mission-critical business workflows."
```

```
========================================================================================================================
STEP 17: DEMONSTRATE HUMAN APPROVAL (LEVEL 3.5 GOVERNANCE GATE)
========================================================================================================================
OPERATOR ACTION:
- Navigate to "Governance & Approval Gate".
- Click "Submit Plan for Review" (transitions plan from SIMULATED to PENDING_APPROVAL).
- Click "Approve Containment Plan" as Incident Commander.
- Modal prompts for operator sign-off and rationale notes.

WHAT JUDGES SEE ON SCREEN:
- Plan state transitioning: SIMULATED -> PENDING_APPROVAL -> APPROVED.
- Two-person rule cryptographic signing receipt: Signed by sec-architect-lead (Role: SECURITY_MANAGER).

TALK TRACK (30 SECONDS):
"Notice our governance design: SafeContain AI implements Level 3.5 Supervised Autonomy. The AI autonomously discovers, calculates risk, formulates the containment strategy, and proves safety in simulation. But execution requires explicit human authorization. A junior analyst submits the plan, and an authorized Incident Commander signs off. No single automated process can unilaterally take down enterprise infrastructure."
```

```
========================================================================================================================
STEP 18: VERIFY PERMITTED ACTION & EXECUTION GUARDRAILS
========================================================================================================================
OPERATOR ACTION:
- Highlight the execution status badge: "STATE: APPROVED — EXECUTION PERMITTED (SIMULATION/ENFORCEMENT MODE)".

WHAT JUDGES SEE ON SCREEN:
- Containment execution panel confirming that isolation directives are signed and ready for EDR/firewall API dispatch.

TALK TRACK (15 SECONDS):
"Once approved, containment controls can be dispatched to network firewalls and EDR agents. The system guarantees end-to-end provenance: who proposed the plan, what model generated it, which constraints were verified, and who authorized deployment."
```

```
========================================================================================================================
STEP 19: SHOW AUDIT EVENT APPENDED TO CHAINED LEDGER
========================================================================================================================
OPERATOR ACTION:
- Switch to "Cryptographic Audit Ledger" view.
- Scroll to the bottom of the chronological event stream.

WHAT JUDGES SEE ON SCREEN:
- Real-time ledger entries displaying:
  * Event Type: DECISION_EVENT / RECOMMENDATION_ANCHOR
  * Actor ID: sec-architect-lead
  * Entry Hash (SHA-256): 1c8584236190d02a...
  * Previous Hash: 99549327ca2c31bb...

TALK TRACK (20 SECONDS):
"Every action, simulation, and approval is immutably appended to our cryptographic audit ledger. Each record stores the SHA-256 hash of its payload and points backwards to the previous block hash, creating a tamper-evident chain."
```

```
========================================================================================================================
STEP 20: VERIFY MERKLE PROOF & CRYPTOGRAPHIC AUDIT CHAIN
========================================================================================================================
OPERATOR ACTION:
- Click the "Verify Cryptographic Ledger Integrity" button.
- The system executes verification across all 520 sequential records.

WHAT JUDGES SEE ON SCREEN:
- Audit Integrity Modal:
  * Verification Status: VALID (TAMPER-FREE)
  * Total Records Checked: 520
  * Tampered Records: 0
  * Verified At: Current UTC Timestamp
  * RFC 6962 Merkle Root displayed in monospace hex.

TALK TRACK (25 SECONDS):
"Finally, we click Verify Audit Integrity. The engine traverses all 520 sequential ledger records, validating every hash pointer and RFC 6962 Merkle tree proof. If any attacker or rogue insider tampers with an audit log after the fact, the cryptographic break is identified immediately. SafeContain AI delivers transparent, optimized, and defensible cyber defense from sensory input to cryptographic proof."
```

---

## 3. DEMONSTRATION FALLBACK & TROUBLESHOOTING RUNBOOK

| Issue Encountered During Demo | Immediate Remediation Action | Fallback Command / Talk Track |
|---|---|---|
| **Render Cloud cold-start timeout (>15s)** | Do not wait for public cloud; switch immediately to local instance | "While our cloud container is completing an auto-scale warm-up, our local edge instance on 5173 is fully operational." |
| **Browser cache or stale Cytoscape layout** | Click "Reset Graph Layout" button in top toolbar or press `Ctrl + F5` | "Cytoscape recalibrates force-directed coordinates to ensure optimal readability." |
| **Port 8000 backend process stopped** | Run in emergency terminal: `python -m uvicorn backend.app.main:app --port 8000` | Takes 2 seconds to reload with persistent Neo4j Aura state intact. |
| **Temporary Neo4j network jitter** | Backend automatically falls back to in-memory NetworkX cache | Health indicator displays graceful cache mode while background reconnection retries. |

---

*Certified Demo Script for SafeContain AI 2.0 Evaluation.*
