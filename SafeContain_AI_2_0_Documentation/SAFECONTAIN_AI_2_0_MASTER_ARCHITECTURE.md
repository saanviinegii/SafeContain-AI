# SafeContain AI 2.0 — Master System Architecture Blueprint
## Autonomous Real-Time Infrastructure Discovery, Dynamic Neo4j Graph Intelligence, Authorized Security Testing & AI-Powered Containment Optimization

**Document Identifier:** `SCAI-2.0-ARCH-2026`  
**Classification:** Master Systems Architecture Specification  
**System Identity:** SafeContain AI 2.0 (Enterprise Autonomous Cyber Defense Platform)  
**Authors:** Principal Cybersecurity Architect, Autonomous Systems Engineer, Network Security Architect, Graph Database Architect, Lead AI/ML Research Engineer  
**Date:** November 2026 | **Version:** 2.0.0 (Autonomous Architecture Evolution)  

---

## 1. System Vision & Evolutionary Paradigm

SafeContain AI 2.0 transforms the original uncertainty-aware decision-support prototype into an **autonomous, real-time, closed-loop cyber defense platform**. It moves from passive, static CSV ingestion to continuous live telemetry streaming, automated multi-key asset discovery, dynamic graph synthesis in Neo4j AuraDB, authorized non-destructive security testing, Platt-calibrated machine learning risk forecasting, closed-form TreeSHAP explainability, Google OR-Tools CP-SAT containment optimization, and tamper-evident cryptographic auditing under an inviolable **Level 3.5 Supervised Autonomy** paradigm.

```
+----------------------------------------------------------------------------------------------------+
|                                    SAFECONTAIN AI 2.0 ARCHITECTURE                                 |
+----------------------------------------------------------------------------------------------------+
|                                                                                                    |
|  [ LAYER 1: SENSORY & CONNECTOR INGESTION PLANE ]                                                  |
|  • Windows Agent (8443)  • Linux Syslog (514)  • pfSense FW (514)  • VyOS Router (NetFlow 2055)     |
|  • Arista Switch (SNMPv3) • DB Loggers (5432)  • Splunk SIEM Webhook • CrowdStrike EDR API         |
|                                       │                                                            |
|                                       ▼                                                            |
|  [ LAYER 2: DECOUPLED STREAMING & DEDUPLICATION BUFFER ]                                           |
|  • In-Memory asyncio.Queue (10,000 capacity)  • SHA-256 Event Deduplication Cache                 |
|  • Universal ISO-8601 UTC Timestamp Normalization • Pydantic v2 Ingress Validators                 |
|                                       │                                                            |
|                                       ▼                                                            |
|  [ LAYER 3: ASSET DISCOVERY & MULTI-KEY RESOLUTION HIERARCHY ]                                    |
|  • Tier 1: Hardware UUID  --> Tier 2: MAC Address --> Tier 3: Hostname --> Tier 4: IP Address       |
|  • Zero DHCP Node Duplication • Dynamic IP History Tracking • Epistemic Confidence Tagging         |
|                                       │                                                            |
|                                       ▼                                                            |
|  [ LAYER 4: DYNAMIC GRAPH INTELLIGENCE (DUAL-ENGINE ARCHITECTURE) ]                                |
|  • In-Memory NetworkX Multigraph: Microsecond-latency Yen's K-Shortest Paths & Subgraph Slicing   |
|  • Neo4j AuraDB: Cloud-Persistent ACID Knowledge Graph via Idempotent Cypher UNWIND MERGE          |
|  • 15 Node Types (Endpoint, Server, FW, Router, DB, CVE) • 12 Relationships (COMMUNICATES_WITH...)  |
|                                       │                                                            |
|                                       ▼                                                            |
|  [ LAYER 5: COGNITIVE DECISION & RISK INTELLIGENCE ENGINE ]                                       |
|  • Multi-Hop Directed Attack Path Discovery (Dijkstra / Yen's K-Shortest Paths)                    |
|  • Platt-Calibrated Compromise Likelihoods: P(Compromise) = 1 / (1 + exp(A*f(x) + B))              |
|  • Closed-Form TreeSHAP Attribution: Risk(x) = phi_0 + sum(phi_i(x))                               |
|  • Kolmogorov-Smirnov Telemetry Drift Monitoring & Dynamic Brier Calibration Retraining            |
|                                       │                                                            |
|                                       ▼                                                            |
|  [ LAYER 6: AUTHORIZED AUTONOMOUS SECURITY TESTING ORCHESTRATOR ]                                  |
|  • Strict RFC 1918 Scope Allowlists • Throttled Safe Scanning Profile (50 pps limit)               |
|  • Non-Destructive Vulnerability Assessment (CVE-2024-21626, Terrapin SSH, TLS Cipher Checks)     |
|  • Automated Finding-to-Graph Enrichment: (Asset)-[:HAS_VULNERABILITY]->(CVE Node)                |
|                                       │                                                            |
|                                       ▼                                                            |
|  [ LAYER 7: OPTIMIZATION & BUSINESS CONTINUITY TWIN ]                                              |
|  • Business Continuity Twin: Models Workflows, Inter-Asset Dependencies, Financial Impact & SLAs   |
|  • Google OR-Tools CP-SAT Mixed Integer Programming (MIP) Solver (< 250ms convergence)             |
|  • Tri-Level Benchmarking: CP-SAT (88% Risk Drop, 0 SLA Breaches) vs. Greedy vs. Baseline          |
|  • Simulation Sandbox: In-Memory Pre/Post Containment Evaluation & Residual Risk Measurement       |
|                                       │                                                            |
|                                       ▼                                                            |
|  [ LAYER 8: GOVERNANCE, AUDIT & SUPERVISED LEVEL 3.5 ACTUATION ]                                   |
|  • Mandatory Human Approval Gateway: Cryptographic authorization required for disruptive blocks   |
|  • SHA-256 Chained Block Ledger & RFC 6962 Binary Merkle Inclusion Proofs ($O(\log N)$)           |
|  • Ethereum Sepolia Testnet Anchor Manifest Generator                                             |
|                                       │                                                            |
|                                       ▼                                                            |
|  [ LAYER 9: CONTINUOUS 7-TIER PLATFORM SELF-TEST & CIRCUIT BREAKER ]                               |
|  • Tier 1: Frontend Build  • Tier 2: FastAPI Auth  • Tier 3: Graph Probe  • Tier 4: TreeSHAP Check|
|  • Tier 5: CP-SAT Solver   • Tier 6: CSV Parsing   • Tier 7: Merkle Proof  • Circuit: HEALTHY     |
|                                       │                                                            |
|                                       ▼                                                            |
|  [ LAYER 10: REAL-TIME FRONTEND VISUALIZATION & REFERENCE UI/UX ]                                 |
|  • Deep Navy Sidebar (#0f172a), Light Workspace (#f8fafc), White Elevation Cards (#ffffff)        |
|  • Reactive Cytoscape.js Canvas with Differential WebSocket Streaming (Zero-Flicker Mutations)    |
|  • Rich Node Inspector, Threat Clusters, Metric Cards & Scenario Selector                         |
+----------------------------------------------------------------------------------------------------+
```

---

## 2. Inviolable Preservation Standards

1. **Zero Replacement of Neo4j AuraDB:** Neo4j Aura remains the cloud-hosted source of truth for graph topology.
2. **Zero Invalidation of Optimization Algorithms:** The Google OR-Tools CP-SAT discrete MIP equations remain 100% authentic and uncompromised.
3. **Zero Degradation of AI/ML Calibration:** Platt logistic sigmoid parameters and TreeSHAP explainability formulas remain identical.
4. **Preservation of Existing 45+ API Endpoints:** All existing endpoints in `/api/v1/*` retain 100% backward compatibility.
5. **Level 3.5 Supervised Autonomy:** Disruptive containment actions require explicit human authorization to prevent "Containment Spoofing" and business-critical outages.
