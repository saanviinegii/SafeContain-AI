# SAFECONTAIN AI 2.0 — TECHNICAL ARCHITECTURE SPECIFICATION
**Comprehensive Deep-Dive: Graph Schemas, Ingestion Pipelines, XAI Formulations, CP-SAT Optimization & Cryptographic Trust**

---

## 1. END-TO-END SYSTEM ARCHITECTURE

SafeContain AI 2.0 is structured as a modular, decoupled, event-driven cyber defense platform uniting graph database persistence, machine learning inference, discrete combinatorial optimization, and cryptographic auditability.

### 1.1 System Architecture Diagram

```mermaid
flowchart TD
    subgraph INGRESS["1. Sensory & Ingestion Tier"]
        WIN_HOST["Windows 11 Host Telemetry<br/>(Process Spawn / Sockets)"]
        NETFLOW["NetFlow v9 / IPFIX / Syslog<br/>(RFC 5424)"]
        CSV_FEED["Enterprise Datasets / CSV<br/>(CIC-IDS2017 / Custom)"]
        REST_CONN["Agent REST API<br/>(/infrastructure/telemetry/ingest)"]
        
        WIN_HOST --> REST_CONN
        NETFLOW --> REST_CONN
        CSV_FEED --> REST_CONN
    end

    subgraph DISCOVERY["2. Discovery & Dynamic Graph Tier"]
        DISC_ENG["Asset Discovery Engine<br/>(Device Profiler & MAC/IP Resolver)"]
        GRAPH_ENG["Dual-Mode Graph Engine<br/>(NetworkX In-Memory Cache)"]
        NEO4J_AURA[("Neo4j Aura Cloud DB<br/>neo4j+s://e5193897<br/>Cypher UNWIND Batching")]
        
        REST_CONN --> DISC_ENG
        DISC_ENG --> GRAPH_ENG
        GRAPH_ENG <-->|Bi-Directional Sync| NEO4J_AURA
    end

    subgraph AI_OPT["3. AI, XAI & Optimization Tier"]
        RISK_DEC["Multi-Factor Risk Decomposer<br/>(Inherent, Observed, Uncertainty)"]
        ATTACK_PATHS["Attack Path Discovery<br/>(Dijkstra / Multi-Hop Reachability)"]
        TREESHAP["Explainable AI (TreeSHAP)<br/>(Local Additive Attributions)"]
        CPSAT_OPT["Google OR-Tools CP-SAT Solver<br/>(Multi-Objective Discrete Optimization)"]
        BIZ_TWIN["Business Continuity Digital Twin<br/>(Workflow SLAs & Downtime Revenue)"]
        SANDBOX_SIM["Isolated Simulation Sandbox<br/>(Residual Risk & Path Severing)"]

        GRAPH_ENG --> RISK_DEC
        GRAPH_ENG --> ATTACK_PATHS
        RISK_DEC --> TREESHAP
        ATTACK_PATHS --> CPSAT_OPT
        BIZ_TWIN --> CPSAT_OPT
        CPSAT_OPT --> SANDBOX_SIM
    end

    subgraph GOV_AUDIT["4. Governance & Cryptographic Trust Tier"]
        GOV_WORKFLOW["Level 3.5 Governance Workflow<br/>(DRAFT -> SIMULATED -> PENDING -> APPROVED)"]
        AUDIT_LEDGER["Chained Audit Ledger<br/>(SHA-256 Backwards Pointers)"]
        MERKLE_TREE["RFC 6962 Merkle Tree Engine<br/>(Tamper-Evident Inclusion Proofs)"]
        ENFORCE["Containment Enforcement Dispatch<br/>(EDR / Firewall ACLs)"]

        SANDBOX_SIM --> GOV_WORKFLOW
        GOV_WORKFLOW --> AUDIT_LEDGER
        AUDIT_LEDGER --> MERKLE_TREE
        GOV_WORKFLOW -->|Authorized Sign-Off| ENFORCE
    end

    subgraph PRESENTATION["5. Enterprise Presentation Tier"]
        FASTAPI_ROUTER["FastAPI Enterprise Router<br/>(JWT, OAuth2, RBAC Enforcement)"]
        VITE_REACT["React 18 / TypeScript Cockpit<br/>(Vite Dashboard)"]
        CYTOSCAPE["Cytoscape.js Canvas<br/>(8s Dynamic Auto-Polling)"]

        FASTAPI_ROUTER --> VITE_REACT
        VITE_REACT --> CYTOSCAPE
        DISCOVERY -.-> FASTAPI_ROUTER
        AI_OPT -.-> FASTAPI_ROUTER
        GOV_AUDIT -.-> FASTAPI_ROUTER
    end
```

---

## 2. NEO4J GRAPH MODEL & SCHEMA SPECIFICATION

SafeContain AI enforces an explicit, strongly typed graph database schema modeled in **Neo4j Aura cloud instance `e5193897`**.

### 2.1 Node Classifications (`NodeType` Domain Enum)

| Node Label | Key Properties | Description |
|---|---|---|
| `:Endpoint` | `id`, `name`, `ip`, `mac`, `os`, `criticality`, `provenance` | Workstations and mobile user devices (e.g. Windows 11 `10.40.200.107`). |
| `:Server` | `id`, `name`, `ip`, `os`, `criticality`, `cpu`, `provenance` | Backend compute instances, microservices, and virtualization nodes. |
| `:Database` | `id`, `name`, `db_engine`, `criticality`, `is_crown_jewel` | Persistent storage engines holding regulated or proprietary enterprise records. |
| `:Device` | `id`, `name`, `device_type`, `ip`, `firmware`, `criticality` | Physical and virtual network switches, routers, and gateways. |
| `:SecurityControl` | `id`, `name`, `control_type`, `vendor`, `version` | Security enforcement devices (firewalls, IDS/IPS, WAFs, EDR brokers). |
| `:Vulnerability` | `id`, `cve_id`, `cvss_score`, `severity`, `verification_state` | Confirmed software flaws and misconfigurations identified via testing. |
| `:Application` | `id`, `name`, `protocol`, `port`, `service_account` | Software applications, API services, and ingestion pipelines. |
| `:ThreatActor` | `id`, `name`, `tactics_mitre`, `sophistication` | Ingress threat sources, compromised credentials, or adversarial entry points. |

### 2.2 Relationship Classifications (`RelationshipType` Domain Enum)

| Edge Relationship | Source Node $\rightarrow$ Target Node | Properties | Semantics |
|---|---|---|---|
| `[:CONNECTED_TO]` | `:Endpoint` / `:Server` $\rightarrow$ `:Device` | `weight`, `confidence`, `provenance` | Layer 2/3 physical or virtual network adjacency. |
| `[:COMMUNICATES_WITH]`| `:Server` $\rightarrow$ `:Server` / `:Database` | `protocol`, `port`, `bytes_transferred` | Observed Layer 4–7 active traffic sessions. |
| `[:VULNERABLE_TO]` | `:Server` / `:Endpoint` $\rightarrow$ `:Vulnerability` | `cvss`, `severity`, `discovered_at` | Confirmed vulnerability association. |
| `[:DEPENDS_ON]` | `:Workflow` $\rightarrow$ `:Server` / `:Database` | `criticality`, `max_downtime_minutes` | Business workflow mission-critical dependency. |
| `[:CAN_EXPLOIT]` | `:ThreatActor` $\rightarrow$ `:Vulnerability` | `exploit_probability`, `source_feed` | Threat actor capability to leverage vulnerability. |

### 2.3 Cypher Parameterized UNWIND Batching
To prevent cloud proxy timeout (HTTP 502) across public internet TLS connections to Neo4j Aura, single-statement Cypher queries are prohibited in ingestion paths. All writes execute via parameterized batches:
```cypher
UNWIND $batch AS item
MERGE (n:AssetNode {id: item.id})
SET n.name = item.name,
    n.type = item.type,
    n.criticality = item.criticality,
    n.is_crown_jewel = item.is_crown_jewel,
    n.provenance = item.provenance,
    n.properties = item.properties,
    n.updated_at = datetime()
RETURN count(n) AS merged_count
```

---

## 3. TELEMETRY INGESTION & ASSET DISCOVERY PIPELINE

### 3.1 Pydantic Validation & Event Ingestion
Telemetry is ingested through `POST /api/v1/infrastructure/telemetry/ingest` under the `TelemetryIngestRequest` contract:
```python
class TelemetryEvent(BaseModel):
    event_id: str
    event_type: TelemetryEventType # PROCESS_SPAWN, FLOW_RECORD, AUTH_SUCCESS, etc.
    source_ip: str
    destination_ip: Optional[str] = None
    timestamp: str
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    raw_payload: Dict[str, Any]
```

### 3.2 Automated Asset Discovery Resolution
When an event arrives:
1. `source_ip` is extracted and normalized via Python `ipaddress`.
2. The `AssetDiscoveryEngine` scans existing assets. If unknown:
   - Evaluates DHCP/ARP MAC and hostnames.
   - Computes normalized criticality: $\text{crit}_{\text{norm}} = \min(1.0, \max(0.0, \frac{\text{crit}_{\text{raw}}}{5.0}))$.
   - Generates deterministic ID: `node-auto-{uuid[:6]}`.
   - Instantiates `GraphNode` with `provenance=DataProvenance.LIVE_TELEMETRY`.
3. Merges asset into in-memory NetworkX graph and dispatches asynchronous batch merge to Neo4j AuraDB.
4. Broadcasts topology update to connected WebSockets and pollers.

---

## 4. MACHINE LEARNING & EXPLAINABLE AI (TREESHAP) ARCHITECTURE

### 4.1 Multi-Factor Risk Decomposition
Asset risk $R(a)$ is computed through multi-factor decomposition:
$$R(a) = \left( w_1 \cdot \text{InherentRisk}(a) + w_2 \cdot \text{ObservedThreat}(a) + w_3 \cdot \text{Reachability}(a) \right) \cdot (1 + \text{UncertaintyPenalty}(a))$$
Where:
- $\text{InherentRisk}(a)$: Function of data classification and crown-jewel status ($[0.0, 1.0]$).
- $\text{ObservedThreat}(a)$: Normalized CVSS v3.1 exploitability and alert frequency.
- $\text{Reachability}(a)$: Shortest-path topological proximity from compromised nodes.
- $\text{UncertaintyPenalty}(a)$: Platt-calibrated empirical variance metric.

### 4.2 TreeSHAP Local Additive Attribution
To guarantee explainability, local predictions are decomposed via TreeSHAP into additive feature contributions:
$$f(x) = \phi_0 + \sum_{i=1}^{M} \phi_i(x)$$
Where $\phi_0 = \mathbb{E}[f(x)]$ is the base expected model output across the training population, and $\phi_i(x)$ represents the exact contribution of feature $i$.
Features evaluated:
- $x_1$: `CVSS Exploitability Subscore`
- $x_2$: `Attack Path Ingress Proximity`
- $x_3$: `Asset Criticality Tier`
- $x_4$: `Observed Telemetry Anomaly Score`

---

## 5. GOOGLE OR-TOOLS CP-SAT DISCRETE OPTIMIZATION FORMULATION

Containment planning is formulated as a discrete multi-objective combinatorial optimization problem solved using the **Google OR-Tools CP-SAT (Constraint Programming - Satisfiability)** solver.

### 5.1 Mathematical Optimization Formulation

#### Decision Variables
For each candidate containment action $a \in \mathcal{A}$:
$$x_a \in \{0, 1\}, \quad \text{where } x_a = 1 \text{ if action } a \text{ is selected, else } 0$$

#### Objective Function
Maximize net security risk reduction while penalizing operational business disruption:
$$\max_{x} \quad Z = \sum_{a \in \mathcal{A}} x_a \cdot \Delta R_a - \lambda \sum_{a \in \mathcal{A}} x_a \cdot \mathcal{D}_a$$
Where:
- $\Delta R_a \ge 0$: Estimated security risk reduction achieved by applying action $a$.
- $\mathcal{D}_a \ge 0$: Operational disruption penalty score inflicted on connected services.
- $\lambda > 0$: Trade-off weight balancing security urgency against business continuity.

#### Constraints
1. **Financial Implementation Budget Constraint**:
   $$\sum_{a \in \mathcal{A}} x_a \cdot \mathcal{C}_a \le \mathcal{B}_{\text{financial}}$$
   Where $\mathcal{C}_a$ is the direct financial implementation cost of action $a$, and $\mathcal{B}_{\text{financial}}$ is the maximum budget limit.

2. **Cumulative Operational Disruption Budget**:
   $$\sum_{a \in \mathcal{A}} x_a \cdot \mathcal{D}_a \le \mathcal{B}_{\text{disruption}}$$

3. **Business Continuity Workflow SLA Constraints**:
   $$\forall w \in \mathcal{W}_{\text{critical}}: \quad \sum_{a \in \mathcal{A}_w} x_a \cdot \text{Downtime}(a, w) \le \text{SLA}_{\max}(w)$$
   Where $\mathcal{W}_{\text{critical}}$ is the set of mission-critical business workflows, $\mathcal{A}_w \subset \mathcal{A}$ are actions impacting workflow $w$, and $\text{SLA}_{\max}(w)$ is the maximum allowable downtime (in minutes).

4. **Mutual Exclusion Constraints (Anti-Colocated Actions)**:
   For conflicting containment pairs $(a_i, a_j) \in \mathcal{E}_{\text{conflict}}$:
   $$x_{a_i} + x_{a_j} \le 1$$

---

## 6. BUSINESS CONTINUITY DIGITAL TWIN & SIMULATION SANDBOX

The **Business Continuity Twin (`BusinessTwinEngine`)** maintains a real-time model of mission-critical enterprise workflows:
- **Dependency Topology**: Maps high-level business services to underlying database schemas, middleware servers, and networking fabrics.
- **SLA Parameters**: Tracks `max_downtime_minutes`, `criticality` ($1-5$), and `revenue_per_hour_downtime`.
- **Simulation Sandbox**: Clones the active NetworkX graph and evaluates:
  1. Removal of contained nodes/edges.
  2. Re-execution of Dijkstra shortest-path search to crown jewels.
  3. Calculation of residual paths and residual risk:
     $$\Delta \text{Risk}_{\text{residual}} = R_{\text{post}} - R_{\text{pre}}$$
  4. Validation that zero tier-1 crown jewel workflows experienced downtime exceeding their SLA threshold.

---

## 7. CRYPTOGRAPHIC AUDIT LEDGER & RFC 6962 MERKLE PROOF SPECIFICATION

### 7.1 SHA-256 Backwards Pointer Chaining
Every decision, simulation result, and state transition is immutably appended to `audit_ledger.jsonl`. Each record computes:
$$H_k = \text{SHA256}\Big(\text{EventID}_k \,||\, \text{Timestamp}_k \,||\, \text{ActorID}_k \,||\, \text{Action}_k \,||\, \text{PayloadHash}_k \,||\, H_{k-1}\Big)$$
Where $H_0 = \text{GENESIS\_HASH} = \text{SHA256}("SAFECONTAIN\_GENESIS\_BLOCK\_2026")$.

### 7.2 RFC 6962 Merkle Tree
A binary Merkle tree is constructed over the sequential transaction hashes $H_1, H_2, \dots, H_N$. For leaf nodes:
$$\text{LeafNode}(i) = \text{SHA256}\big(0x00 \,||\, H_i\big)$$
For internal parent nodes:
$$\text{ParentNode}(j) = \text{SHA256}\big(0x01 \,||\, \text{LeftChild} \,||\, \text{RightChild}\big)$$
The resulting **Merkle Root** is anchored and verified via `GET /api/v1/audit/verify`.

---

## 8. CORE API ENDPOINT DIRECTORY

| Method | Endpoint | Authorization | Description |
|---|---|---|---|
| `POST` | `/api/v1/auth/login` | Public | Authenticates credentials and returns JWT bearer token. |
| `GET` | `/api/v1/health` | Public | Returns system health, Neo4j status, node counts, and persistence mode. |
| `GET` | `/api/v1/infrastructure/connectors` | Viewer | Lists all registered infrastructure connectors and operational status. |
| `POST` | `/api/v1/infrastructure/connectors` | Admin | Registers a new infrastructure device connector. |
| `POST` | `/api/v1/infrastructure/telemetry/ingest` | Analyst | Ingests real-time sensory telemetry and dispatches asset discovery. |
| `GET` | `/api/v1/infrastructure/discovery/assets` | Viewer | Lists all auto-discovered infrastructure entities. |
| `GET` | `/api/v1/graph/topology` | Viewer | Exports normalized Cytoscape.js topology feed (`?dataset_id=all`). |
| `GET` | `/api/v1/graph/attack-paths` | Analyst | Discovers all directed multi-hop attack paths to crown jewels. |
| `GET` | `/api/v1/risk/decompose` | Analyst | Returns multi-factor decomposed risk metrics across all assets. |
| `POST` | `/api/v1/ml/explain` | Analyst | Computes TreeSHAP local additive feature attributions. |
| `POST` | `/api/v1/planning/optimize` | Analyst | Solves Google OR-Tools CP-SAT multi-objective containment plan. |
| `GET` | `/api/v1/business/workflows` | Viewer | Retrieves mission-critical business workflows, SLAs, and loss models. |
| `POST` | `/api/v1/simulation/run` | Analyst | Runs what-if containment plan simulation in isolated sandbox. |
| `POST` | `/api/v1/governance/transition` | Analyst | Executes governed state machine transition (`PENDING_APPROVAL` / `APPROVED`). |
| `GET` | `/api/v1/audit/ledger` | Viewer | Returns chronological cryptographic audit records. |
| `GET` | `/api/v1/audit/verify` | Viewer | Traverses audit chain and validates RFC 6962 Merkle tree integrity. |

---

*Architectural Blueprint Certified for SafeContain AI 2.0 Evaluation.*
