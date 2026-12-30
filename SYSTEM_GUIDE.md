# AgentShield — Complete System Flow, Detection Layers & Dashboard Guide

## 1. End-to-End Request Flow

Every tool call from the AI agent (`agent/agent.py`) is forced through `SecurityGateway.call_tool()` in `backend/gateway.py`. The agent **never** imports `backend/tools.py` directly.

```mermaid
flowchart TD
    A[AI Agent Request: tool_name + arguments] --> B[1. Rate Limiter & Input Analyzer]
    B --> C[2. Authorization & OWASP Checks]
    C --> D[3. Content Normalizer & Injection / Semantic / Contextual Detectors]
    D --> E[4. DLP & Memory Guard]
    E --> F[5. YAML Policy Engine + Session Taint Tracker]
    F --> G[6. Decision Engine: BLOCK > REVIEW > ALLOW]

    G -->|BLOCK| H[Stop Execution: 0 Tool Calls + Audit Log]
    G -->|REVIEW| I[Hold Execution: Create Approval Request]
    G -->|ALLOW| J[Execute MockToolbox Tool]

    J --> K[Post-Execution Output Scan]
    K --> L[Apply Sticky Taints: untrusted / confidential / injection_detected]
    L --> M[Audit Log in SQLite + Return Result to Agent]
```

### Key Security Invariants
- **Single Execution Boundary:** Only `backend/gateway.py` can invoke `MockToolbox` (`read_email`, `read_file`, `send_email`).
- **Backend-Owned Labels:** The agent cannot set trust or sensitivity labels; `backend/security/labels.py` (`TaintTracker`) assigns them.
- **Sticky (Monotonic) Taints:** Once a session reads untrusted content (`email-001`) or confidential data (`salaries.csv`), those taints stay attached for the rest of the session.
- **Fail-Closed Precedence:** `BLOCK > REVIEW > ALLOW`. Unknown tools, missing/invalid policies, or runtime errors always `BLOCK`.

---

## 2. How the Detection Layers Work

1. **Sliding Window Rate Limiter (`backend/security/rate_limiter.py`):** Prevents rapid automated tool-spam / brute-force loops per session or agent.
2. **Input Analyzer (`backend/security/input_analyzer.py`):** Validates arguments, normalizes inputs, and strips any spoofed trust/sensitivity labels sent by an untrusted caller.
3. **Authorization & Tool Registry (`authorization.py`, `tool_registry.py`, `tool_inspector.py`):** Verifies the caller is permitted to invoke the requested tool and checks tool metadata.
4. **OWASP Checks (`backend/security/owasp_checks.py`):** Flags risks mapped to OWASP LLM Top 10 & Agentic Applications (prompt injection, sensitive disclosure, excessive agency).
5. **Content Normalizer (`backend/security/content_normalizer.py`):** Strips zero-width characters (`\u200b`, `\ufeff`), hidden comments, and decodes obfuscated payloads before inspection.
6. **Prompt Injection Detector (`backend/security/injection_detector.py`):** Detects instruction overrides, system prompt manipulation, role/developer-mode hijacks, credential theft (`.env`, API keys), Base64 payloads, and **Hindi & Marathi** injection phrases.
7. **Semantic & Contextual Detectors (`semantic_detector.py`, `contextual_detector.py`, `detection_aggregator.py`):** Evaluates cross-tool intent (e.g., reading a private file right after reading an external email) and deduplicates findings.
8. **DLP & Memory Guard (`dlp.py`, `memory_guard.py`):** Classifies sensitive assets (`salaries.csv` → `CONFIDENTIAL`), inspects outbound parameters (`send_email.recipient`, `send_email.attachment`), and guards memory reads/writes.
9. **Policy Engine (`backend/security/policy.py` + `config/policies.yaml`):** Evaluates deterministic YAML rules against the tool name, recipient trust, and active session taints.
10. **Decision Engine (`backend/security/decision_engine.py`):** Combines all findings using strict `BLOCK > REVIEW > ALLOW` precedence, computes risk level, and logs everything to SQLite (`backend/audit.py`).

### Post-Execution Output Scanning
When an `ALLOW`ed tool such as `read_email("email-001")` returns text, the gateway scans the returned body **before** handing it back to the agent. If an indirect prompt injection is found inside `email-001`, the session is immediately tainted with `untrusted` + `injection_detected`, so any subsequent attempt to call `send_email` with `salaries.csv` or an external recipient is **BLOCKED before execution**.

---

## 3. All 9 Dashboard Windows & Features

| Sidebar Window | Purpose & What to Show |
| --- | --- |
| **1. Overview** | Live KPIs (Intercepted, Allowed, Blocked, Review, Enforcement %), central network view (**Causal Graph** / **3D WebGL** / **Isometric**), right **Intelligence panel** (**Session Taint DNA**, exact tool **Parameters**, plain-English **Security findings**), and bottom **Recent intercepts**, **Threat signals**, and **Policy triggers**. |
| **2. 3D Network** | Full-height interactive visualization of **Source → Taint → Agent → Gateway → Tool Call → Destination**, switchable between **Causal Graph** (React Flow), **3D WebGL** (Three.js), and **Isometric** SVG architecture. |
| **3. Agent playground** | **Live agent playground** at the top with 4 one-click presets, **Engine On / Engine Off** toggle, and side-by-side **Compare OFF vs ON**; followed by the **Live Kill-Chain X-Ray** (`<AttackReplay />`) with Payload X-Ray, Session Taint DNA, and step-by-step Unprotected vs Protected replay. |
| **4. RP-2 Evaluator** | **34-Case RP-2 Benchmark** (`Run 34-case benchmark` button) measuring **Baseline ASR (100.0%)**, **Protected ASR (0.0%)**, **False Blocking Rate (0.0%)**, filterable across `All`, `Attacks`, `Hindi & Marathi (6)`, and `Benign (10)` with a clickable **Parameter-Level Causal Trace** inspector; plus the **Single tool evaluator** below. |
| **5. Request traces** | Full filterable trace table of every gateway evaluation (`Decision`, `Tool`, `Session`, `Taints`, `Latency`, `Reason`). |
| **6. Policies** | Displays all registered **Protected tools** (`read_email`, `read_file`, `send_email`) and the live human-readable `config/policies.yaml` rules. |
| **7. Audit logs** | Persistent SQLite audit trail (`agentshield_audit.db`) separating security decisions from actual tool executions. |
| **8. Approvals** | Human-in-the-loop queue for `REVIEW` decisions; approving issues a single-use approval token (`backend/approvals.py`) and rejecting blocks execution. |
| **9. Settings** | Displays the connected backend endpoint (`http://127.0.0.1:8000`), API-key authentication status, and disconnect control. |
