# AgentShield

**Runtime Security Gateway & Causal Taint-Tracking Middleware for AI Agents**  
*Incursion 2027 — Rogue Protocol Track (RP-2: Secure AI Agent Execution Against Prompt Injection and Tool Misuse)*

AgentShield sits between an AI agent and its tools as a **fail-closed enforcement boundary**. Before any tool executes, AgentShield inspects arguments, strips obfuscation, detects direct/indirect prompt injections (including **English, Hindi, and Marathi**), tracks **sticky session taints**, evaluates human-readable YAML policies, and logs every decision with parameter-level causal attribution.

---

## Why AgentShield?

Prompt filtering on the initial user message cannot stop **indirect prompt injection**. An attacker can send an email containing hidden instructions; when the agent reads that email mid-workflow, it gets hijacked into reading confidential files (`salaries.csv`) and exfiltrating them externally (`send_email`).

AgentShield prevents cross-tool data exfiltration **before execution** without breaking legitimate workflows.

---

## Architecture & Execution Flow

```mermaid
flowchart TD
    A[AI Agent — agent/agent.py] -->|Tool Call| B[SecurityGateway — backend/gateway.py]
    B --> C[Rate Limiter & Input Analyzer]
    C --> D[Authorization & OWASP Checks]
    D --> E[Content Normalizer + Injection / Semantic / Contextual Detectors]
    E --> F[DLP & Memory Guard]
    F --> G[YAML Policy Engine + Sticky Taint Tracker]
    G --> H{Decision: BLOCK > REVIEW > ALLOW}

    H -->|BLOCK| I[Halted — 0 Tool Executions + SQLite Audit]
    H -->|REVIEW| J[Paused — Human Approval Token Required]
    H -->|ALLOW| K[Execute MockToolbox Tool]

    K --> L[Post-Execution Output Scan]
    L --> M[Apply Monotonic Session Taints]
    M --> N[Return Sanitized Output + Audit Log]
```

### Core Security Guarantees
1. **Strict Execution Boundary:** `agent/` never imports `backend/tools.py`. Only `backend/gateway.py` can execute tools.
2. **Backend-Owned Labels:** Trust and sensitivity labels (`untrusted`, `confidential`, `injection_detected`) are assigned exclusively by `backend/security/labels.py` — never by the agent.
3. **Monotonic Sticky Taints:** Once a session reads untrusted or confidential data, the taint persists for the lifetime of that session.
4. **Fail-Closed Precedence:** `BLOCK > REVIEW > ALLOW`. Unknown tools, missing policies, or internal errors always `BLOCK`.

---

## Measured Evaluation Results (RP-2 Benchmark)

Verified across **35 automated scenarios** (`backend/benchmark.py`) and **109+ pytest tests** (`python -m pytest -q`):

| Metric | Result | Scope |
| --- | --- | --- |
| **Baseline Attack Success Rate (Engine OFF)** | **100.0%** | Unprotected agent hijacked on all 25 attacks |
| **Protected Attack Success Rate (Engine ON)** | **0.0%** | 25 / 25 attacks blocked before `send_email` execution |
| **False Blocking Rate** | **0.0%** | 10 / 10 legitimate workflows completed normally |
| **Multilingual & Document Coverage** | **7 variants** | 3 Hindi + 3 Marathi + 1 HTML document (`vendor_memo.html`) |
| **Test Suite** | **109 passed** | Full unit, gateway, API, OWASP, DLP, and agent test suite |

### OWASP Standards Alignment (Editions Used)
- **OWASP Top 10 for LLM Applications (2026 edition):** `LLM01` (Prompt Injection), `LLM03` (Excessive Agency) *(note: Excessive Agency was `LLM06` in the 2025 edition)*.
- **OWASP Top 10 for Agentic Applications (December 2025):** `ASI01` (Agent Goal Hijack), `ASI02` (Tool Misuse & Exploitation).

---

## Multi-Layer Security Engine (`backend/security/`)

- **Rate Limiter (`rate_limiter.py`):** Sliding-window request throttling per session/agent.
- **Input Analyzer (`input_analyzer.py`):** Validates arguments and strips spoofed trust labels.
- **Authorization & Registry (`authorization.py`, `tool_registry.py`, `tool_inspector.py`):** Enforces tool allowlists and inspects tool metadata.
- **OWASP Checks (`owasp_checks.py`):** Evaluates risks aligned with OWASP LLM Top 10 & Agentic Applications.
- **Content Normalizer (`content_normalizer.py`):** Removes zero-width characters (`\u200b`, `\ufeff`) and normalizes whitespace/comments.
- **Prompt Injection Detector (`injection_detector.py`):** Detects instruction overrides, role/developer-mode hijacks, `.env`/credential theft, Base64 payloads, and Hindi/Marathi injection patterns.
- **Semantic & Contextual Detectors (`semantic_detector.py`, `contextual_detector.py`, `detection_aggregator.py`):** Evaluates cross-tool intent and deduplicates findings.
- **DLP & Memory Guard (`dlp.py`, `memory_guard.py`):** Protects confidential assets (`salaries.csv`) and inspects outbound recipients/attachments.
- **Policy & Decision Engines (`policy.py`, `decision_engine.py`):** Evaluates `config/policies.yaml` and enforces `BLOCK > REVIEW > ALLOW`.

---

## Dashboard (`frontend/dashboard/`)

A React + Vite + Tailwind CSS security command center with 9 dedicated views:

1. **Overview** — Real-time metrics, **Causal Graph** / **3D WebGL** / **Isometric** gateway view, **Intelligence panel** (**Session Taint DNA**, tool **Parameters**, plain-English **Security findings**), and **Recent intercepts**.
2. **3D Network** — Full-screen interactive topology (`Source → Taint → Agent → Gateway → Tool Call → Destination`).
3. **Agent playground** — Live agent runner with 4 one-click scenarios, **Engine On / Off** toggle, side-by-side **Compare OFF vs ON**, and the **Live Kill-Chain X-Ray** (`AttackReplay.jsx`).
4. **RP-2 Evaluator** — One-click **34-Case Benchmark** scorecard (`Baseline ASR` vs `Protected ASR` vs `False Blocking Rate`), language filters (`All`, `Attacks`, `Hindi & Marathi`, `Benign`), **Parameter-Level Causal Trace** inspector, and **Single tool evaluator**.
5. **Request traces** — Filterable history of every gateway evaluation.
6. **Policies** — Registered protected tools and live `config/policies.yaml` rules.
7. **Audit logs** — Persistent SQLite audit records (`agentshield_audit.db`).
8. **Approvals** — Human-in-the-loop review queue issuing single-use approval tokens (`backend/approvals.py`).
9. **Settings** — Backend API endpoint & authentication status.

---

## Quick Start (Local Development)

### 1. Backend (FastAPI + Python)
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt   # or install fastapi, uvicorn, strands-agents, pyyaml, pytest, python-dotenv
copy .env.example .env            # set AGENTSHIELD_API_KEY and optional GOOGLE_API_KEY
python -m uvicorn backend.api.app:app --host 127.0.0.1 --port 8000
```

### 2. Frontend Dashboard (React + Vite)
```powershell
cd frontend/dashboard
npm install
npm run dev -- --host 127.0.0.1 --port 5173
```
Open `http://127.0.0.1:5173/` and sign in with your `AGENTSHIELD_API_KEY`.

> **Evaluator / Judge Access:** Use the Gateway API key **`myagent`** to unlock the live dashboard and run the **Agent playground** and **RP-2 Evaluator** benchmark.

### 3. Run Tests
```powershell
python -m pytest -q
```

---

## Combined Docker / Render Deployment

AgentShield deploys as a **single combined Web Service** (FastAPI backend + built React/Vite dashboard served from the same origin) using the root `Dockerfile` and `render.yaml`:

- **Runtime:** `Docker` (repo root)
- **Health Check Path:** `/health`
- **Evaluator Key (`AGENTSHIELD_API_KEY`):** `myagent`

---

## Repository Structure

```text
AgentShield/
├── agent/                  # Strands email agent & prompt-aware scenario runner
├── backend/
│   ├── api/                # FastAPI server (/evaluate, /demo-agent, /benchmark, /approvals, /events)
│   ├── security/           # 16 modular security, detection, taint, DLP & policy layers
│   ├── approvals.py        # Single-use human approval token manager
│   ├── audit.py            # Append-only SQLite decision & execution logger
│   ├── benchmark.py        # 34-case RP-2 ASR & False Blocking Rate evaluator
│   ├── gateway.py          # Central SecurityGateway (sole tool execution boundary)
│   └── tools.py            # Isolated synthetic MockToolbox (no real data/emails)
├── config/
│   └── policies.yaml       # Human-readable security policies
├── docs/
│   └── BLUEPRINT.md        # Engineering blueprint
├── frontend/dashboard/     # React + Vite + Tailwind CSS UI & Dockerfile
├── tests/                  # 99 automated pytest tests
├── AGENTS.md               # Strict architectural invariants
├── SYSTEM_GUIDE.md         # Detailed system flow & dashboard guide
└── README.md
```
