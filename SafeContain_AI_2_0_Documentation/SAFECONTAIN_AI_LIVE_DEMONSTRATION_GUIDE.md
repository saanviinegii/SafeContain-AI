# SafeContain AI 2.0 — Live Demonstration & Evaluator Presentation Guide
## 20-Step End-to-End Operational Walkthrough for Hackathon Judges & Security Architects

**Document Classification:** Technical Demonstration Guide & Evaluation Protocol  
**Release:** SafeContain AI 2.0 (Autonomous Cyber Defense)  
**Authors:** Senior Full-Stack Engineer, Lead AI/ML Research Scientist, DevSecOps Lead  

---

## 1. Demonstration Environment & Data Provenance Standards

SafeContain AI 2.0 strictly distinguishes three data tiers during live demonstrations:
- **Green Tier (Real Live Telemetry):** Direct observations from active connectors (Windows/Linux endpoints, pfSense firewall, VyOS router).
- **Blue Tier (Algorithmic Projections):** Mathematical computations derived in real-time by Google OR-Tools CP-SAT, NetworkX Yen's K-Shortest Paths, and TreeSHAP.
- **Gold Tier (Cryptographic Reality):** SHA-256 block hashes, RFC 6962 binary Merkle inclusion proofs, and EVM Sepolia anchor receipts.

---

## 2. The 20-Step Demonstration Script

### Step 1: Application Initialization
1. Navigate to `http://localhost:5173`.
2. Observe the enterprise navbar: `Operation Sovereign Gateway`, `Neo4j AuraDB Active` (green pill), `admin ADMIN`.
3. Notice that the backend is running live on `http://127.0.0.1:8000` with 9 registered subrouters.

### Step 2 to 4: Infrastructure Connectors
4. Navigate to **Integrations & Data Connectors** in the left sidebar.
5. Highlight the active connector matrix:
   - `conn-win-corp01` (Windows 11 Workstation — `AGENT_REST` on 8443)
   - `conn-linux-srv01` (Ubuntu Production Server — `SYSLOG_RFC5424` on 514)
   - `conn-pfsense-fw01` (pfSense Perimeter Firewall — `SYSLOG_RFC5424` on 514)
   - `conn-vyos-gw01` (VyOS Core Router — `NETFLOW_V9` on 2055)
   - `conn-arista-sw01` (Arista Switch — `SNMP_V3` on 161)
   - `conn-splunk-siem` & `conn-crowdstrike-edr`.

### Step 5 to 7: Telemetry Ingestion & Asset Discovery
6. Click **+ Ingest EDR Telemetry** or invoke `POST /api/v1/infrastructure/telemetry/ingest`.
7. Navigate to **Live Telemetry & Health**.
8. Show the live **EPS Meter** (Events per Second), total events count, and sub-millisecond collection latency.
9. Navigate to **Asset Inventory**: show that newly observed hosts have been resolved via the Multi-Key 4-Tier Identity Resolution Hierarchy without duplicating existing DHCP nodes.

### Step 8 to 11: Dynamic Cytoscape Graph & Node Inspector
10. Navigate to **Network Topology Explorer**.
11. Observe the live Cytoscape.js canvas:
    - Crown Jewels (Amber Gold Diamonds: `node-db-fin01`)
    - Firewalls (Burnt Orange Shield Diamonds: `node-fw-01`)
    - Core Routers (Cyan Octagons: `node-rtr-01`)
    - Servers & Endpoints (Navy Barrels & Slate Rectangles).
12. Click on `node-srv-linux01`: the right-hand **Node Inspector** opens displaying verified IP (`10.0.2.10`), MAC, OS, Owner, and Last Seen timestamp.

### Step 12 to 15: Autonomous Security Testing & AI Risk
13. Navigate to **Autonomous Security Testing**.
14. Click **Launch Assessment** (`POST /api/v1/security-testing/launch`).
15. Inspect the confirmed findings table:
    - `CVE-2024-21626` (runc container breakout, CVSS 8.6, Critical)
    - `CVE-2023-48795` (SSH Terrapin sequence reset, CVSS 5.9, Medium).
16. Return to **Topology Explorer**: notice that `node-srv-linux01` now displays a red border (`🚨`) and a red `[:HAS_VULNERABILITY]` edge to the CVE node.
17. Navigate to **Decision Explainer (TreeSHAP)**: examine the closed-form Shapley decomposition explaining why the vulnerability escalated compromise likelihood to $P = 0.86$.

### Step 16 to 18: CP-SAT Optimization & Simulation Sandbox
18. Navigate to **Containment Optimization**.
19. Click **Run CP-SAT Solver**:
    - The solver converges in $< 200$ ms.
    - Inspect the comparison table: CP-SAT vs. Greedy vs. Baseline.
    - Emphasize that CP-SAT achieves 88% risk reduction while **100% preserving Business Continuity Twin SLAs**.
20. Navigate to **Simulation Sandbox**: view the before/after graph diff with candidate blocked edges rendered in faded dashed gray. Residual risk drops to $R = 0.08$.

### Step 19 to 20: Level 3.5 Approval & Cryptographic Audit
21. Navigate to **Approval Center**: demonstrate the **Level 3.5 Supervised Autonomy safeguard**. The disruptive firewall isolation cannot execute without authenticated human sign-off.
22. Click **Approve & Execute Action**: the action is dispatched and verified.
23. Navigate to **Audit Ledger Explorer & Blockchain Proofs**:
    - Show the newly minted SHA-256 audit block with its parent hash link.
    - Click **Verify Merkle Proof**: show the mathematical $O(\log N)$ inclusion proof validating zero historical tampering.
