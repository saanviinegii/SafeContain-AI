# SafeContain AI 2.0 — Live AI/ML and Attack-Path Integration
## Dynamic Attack Graph Traversal, Platt Calibration, TreeSHAP Explainability & Risk Recalculation

**Document Classification:** Technical Architecture & Implementation Guide  
**Release:** SafeContain AI 2.0 (Autonomous Cyber Defense)  
**Authors:** Lead AI/ML Research Engineer, Principal Cybersecurity Architect  
**Module Location:** `backend/app/adaptive/`, `backend/app/risk/`, `backend/app/graph/`  

---

## 1. Overview & Preservation Standards

SafeContain AI 2.0 seamlessly binds incoming real-time infrastructure discoveries and vulnerability findings to the existing mathematical intelligence engines:
- **Zero Retraining on Unvalidated Noise:** Production models (Logistic Regression, Platt calibration) are never retrained automatically on unvalidated raw packets. Only confirmed security events trigger scoring adjustments.
- **Dynamic Attack Path Traversal:** NetworkX Yen's K-Shortest Paths algorithm dynamically discovers multi-hop attack routes from compromised endpoints to crown jewels as new communication edges appear in Neo4j.
- **Platt-Calibrated Likelihoods:** Raw node compromise scores are mapped to well-calibrated probabilities via the learned logistic sigmoid:
  $$P(\text{Compromise} \mid x) = \frac{1}{1 + \exp(A \cdot f(x) + B)}$$
- **Closed-Form TreeSHAP Explainability:** Every risk score surfaces exact Shapley feature attributions, explaining whether exposure, CVSS score, or topological centrality drove the escalation.

---

## 2. Event-Triggered Intelligence Recalculation Flow

```
New Vulnerability / Flow Ingested
               │
               ▼
   [Dynamic Neo4j Graph Update]
   • (Host)-[:HAS_VULNERABILITY]->(CVE)
   • (Src)-[:COMMUNICATES_WITH]->(Dst)
               │
               ▼
[Attack Path Discovery (NetworkX)]
• Traverses directed graph to identify paths to Crown Jewels
               │
               ▼
    [Decomposed Risk Engine]
    • Multiplies Threat Likelihood × Vulnerability × Criticality
               │
               ▼
   [Platt Sigmoid Calibration]
   • Transforms raw score to verified empirical probability
               │
               ▼
   [TreeSHAP Feature Attribution]
   • Generates closed-form explanation factors
               │
               ▼
[Feed Forward to CP-SAT Optimizer]
```

---

## 3. Epistemic Confidence & Data Provenance

To guarantee explainability for SOC analysts, all predictions and risk scores maintain strict data provenance tags:
- `CONFIRMED`: Backed by direct wire telemetry (NetFlow or Syslog deny record).
- `INFERRED`: Derived from topological graph reachability or subnet configuration.
- `SUSPECTED`: Preliminary anomaly flagged by ML early-warning signals awaiting confirmation.
