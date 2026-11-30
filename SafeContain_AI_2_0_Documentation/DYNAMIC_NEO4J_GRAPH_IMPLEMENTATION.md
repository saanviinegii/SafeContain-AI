# SafeContain AI 2.0 — Dynamic Neo4j Graph Creation Implementation
## Idempotent Cypher MERGE, Graph Schema Synchronization, Dual-Engine Architecture & Evidence Decay

**Document Classification:** Technical Architecture & Implementation Guide  
**Release:** SafeContain AI 2.0 (Autonomous Cyber Defense)  
**Authors:** Graph Database Architect, Principal Cybersecurity Engineer  
**Module Location:** `backend/app/graph/engine.py`, `backend/app/connectors/discovery.py`  

---

## 1. Dual-Engine Architecture: Neo4j Aura + NetworkX

SafeContain AI 2.0 enforces a **Dual-Engine Architecture**:
- **Neo4j AuraDB (Persistent Knowledge Graph):** Cloud-hosted ACID-compliant graph database storing historical asset topology, compliance provenance, and relationships across restart cycles.
- **NetworkX In-Memory Multigraph (`nx.MultiDiGraph`):** Microsecond-latency in-memory cache enabling rapid Dijkstra/Yen shortest-path computations, subgraph extraction, and CP-SAT constraint generation without incurring cloud network latency.

```
       Streaming Telemetry Event
                   │
                   ▼
       [Asset Discovery Engine]
                   │
         ┌─────────┴─────────┐
         ▼                   ▼
  [In-Memory NetworkX]   [Neo4j AuraDB]
  • Sub-millisecond      • ACID Persistence
  • Graph Algorithms     • Cypher MERGE
  • CP-SAT Generation    • Audit Integrity
```

---

## 2. Graph Schema & Relationship Types

### Supported Node Labels:
`Endpoint`, `Server`, `Switch`, `Router`, `Firewall`, `NetworkInterface`, `Subnet`, `User`, `Application`, `Database`, `Service`, `Vulnerability`, `Alert`, `CriticalAsset`.

### Supported Relationship Types:
- `CONNECTED_TO`: Physical or layer-2 link between an endpoint and switch port.
- `COMMUNICATES_WITH`: Observed bidirectional IP traffic flow between two assets.
- `CONNECTS_TO_SUBNET`: Association between an interface and an IPv4/IPv6 CIDR.
- `ROUTES_TO`: Routing next-hop relationship on routers and gateways.
- `PROTECTED_BY`: Stateful firewall inspection protecting a host or subnet.
- `RUNS_SERVICE`: Association between a host and a listening TCP/UDP daemon.
- `AUTHENTICATES_TO`: Identity relationship between user/service account and domain.
- `HAS_ACCESS_TO`: Privilege permission granting authorization to a resource.
- `DEPENDS_ON`: Business continuity dependency between application workflows and databases.
- `HAS_VULNERABILITY`: Finding edge linking an asset to a verified CVE.
- `EXPOSED_TO`: Security boundary relationship indicating WAN or untrusted exposure.

---

## 3. Idempotent Cypher MERGE Implementation

To eliminate race conditions and avoid duplicate records, updates execute using parameterized batch Cypher statements:

```cypher
// Dynamic Node Upsert
MERGE (n:Endpoint {id: $id})
ON CREATE SET 
    n.name = $name,
    n.type = $type,
    n.criticality = $criticality,
    n.provenance = $provenance,
    n.first_seen = timestamp(),
    n.last_seen = timestamp(),
    n.is_online = true
ON MATCH SET 
    n.last_seen = timestamp(),
    n.is_online = true
SET n += $dynamic_properties;

// Dynamic Communication Edge Upsert
MATCH (src {id: $source_id}), (dst {id: $target_id})
MERGE (src)-[r:COMMUNICATES_WITH {dst_port: $port, protocol: $protocol}]->(dst)
ON CREATE SET 
    r.id = $edge_id,
    r.evidence_status = "CONFIRMED",
    r.confidence = $confidence,
    r.flow_count = 1,
    r.bytes = $bytes,
    r.first_seen = timestamp(),
    r.last_seen = timestamp(),
    r.is_active = true
ON MATCH SET 
    r.flow_count = r.flow_count + 1,
    r.bytes = r.bytes + $bytes,
    r.last_seen = timestamp(),
    r.is_active = true;
```

---

## 4. Stale Edge Decay & Pruning Policy

To prevent ephemeral port sweeps from cluttering the attack graph indefinitely:
1. **Heartbeat Refresh:** Every incoming flow updates the edge `last_seen` timestamp.
2. **Soft Deactivation:** A scheduled maintenance task flags edges with `last_seen < (now - 3600 seconds)` as `is_active = false`.
3. **Hard Pruning:** Inactive edges older than 30 days are archived into the cryptographic audit ledger and purged from the active operational graph.
