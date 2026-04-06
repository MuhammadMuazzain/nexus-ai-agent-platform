# Production AI Agent Platform

> A **custom agent stack** built for organizations that need intelligence embedded in real workflows—not a thin wrapper around a single chat completion. This codebase is the backend service from a **client-style engagement**: connect models to **structured and unstructured data**, keep **context and memory** explicit, expose **stable REST APIs**, and run safely in a **cloud-ready** environment with **observability and security** treated as first-class concerns.

Development was done **Cursor-first** (project rules under `.cursor/rules/`) so the architecture, prompts, and security boundaries stay consistent as the system evolves.

---

## Why this exists (problem shape)

Typical requirements behind a build like this:

- **Custom agent behavior** — orchestration with tools, retries, and state, not a one-shot prompt.
- **Data integration** — SQL-backed app state, optional vector/RAG paths, and room to plug in more connectors without rewriting the core graph.
- **Operational reality** — auth, rate limits, auditability, and metrics matter as soon as you leave a demo.
- **Iteration speed** — prompt and graph changes ship through code review; conventions are documented for anyone using AI-assisted IDEs on the team.

This repository is the **FastAPI + LangGraph** service layer that sits at the center of that picture. Optional workflow/RAG UIs (e.g. **Dify**, run separately) can attach via API; the core product logic lives here.

---

## What you get in this repo

| Area | What’s implemented |
|------|---------------------|
| **Agents** | LangGraph graph, tools, system prompts, streaming and non-streaming chat (`src/agent/`). |
| **Data** | PostgreSQL via SQLModel, sessions and users, checkpoint-friendly design (`src/data/`). |
| **APIs** | Versioned REST routes, JWT sessions, health and metrics hooks (`src/interface/`, `src/main.py`). |
| **RAG / retrieval** | LangChain-oriented hooks and tooling; extend toward your vector store or an external RAG service. |
| **Memory** | Thread-scoped state, PostgreSQL checkpoints, optional long-term memory (Mem0) where configured. |
| **Security** | Dedicated `security/` package: prompt-injection + PII handling, RBAC, audit hashes, IP rate limits, pipeline guard (`tests/security/`). |
| **Observability** | Prometheus + Grafana assets in-repo; metrics wired in the app stack. |
| **Deployment** | Docker / Compose patterns, env-driven config, AWS-style assumptions (ALB, RDS, optional Redis). |

---

## Architecture (four layers)

1. **Experience & automation** — Any UI or workflow engine (including a separately hosted Dify) talks to this API. Webhooks and server-driven flows are natural extension points.
2. **Agent core** — LangGraph + LangChain in `src/agent/`: graph compilation, tool binding, prompt loading.
3. **Data & platform** — PostgreSQL, pooling, optional Redis for shared rate limiting, vector/RAG as you add them.
4. **Guardrails** — `security/` middleware and policies before traffic hits model code or ingestion paths.

---

## Tech stack (at a glance)

- **Language & frameworks:** Python, FastAPI, SQLModel, LangChain, LangGraph  
- **LLMs:** OpenAI-compatible configuration (see `src/config/settings.py`)  
- **Databases:** PostgreSQL; SQL + document/RAG patterns as you extend tools  
- **APIs:** REST; webhooks documented at integration level in your deployment  
- **Cloud:** Container-friendly; Compose for local/full stack; production assumes secrets and DB outside the image  
- **Observability:** Prometheus client metrics; Grafana provisioning under `grafana/`  
- **Tooling:** Cursor rules for async agents, auditing, and security-sensitive changes  

---

## Capabilities (mapped to how teams actually work)

1. **Agent architecture** — Graph-based orchestration with explicit state and tool use (`src/agent/workflow.py`).  
2. **Dataset-facing behavior** — Tools and loaders are the extension surface for warehouses, APIs, and retrieval (`src/agent/tools/`).  
3. **Context and decisions** — Checkpoints and memory configuration so the agent isn’t stateless-by-accident.  
4. **Workflows and automation** — HTTP API as the contract; external schedulers or workflow products integrate without forking the runtime.  
5. **Prompts** — Versioned under `src/agent/prompts/`; changes are reviewable and testable.  
6. **APIs and persistence** — Auth, sessions, and models colocated with the agent service.  
7. **Performance & cost awareness** — Pooling, metrics, and patterns suitable for tuning latency and spend in production.  
8. **Security posture** — Not bolted on: middleware, RBAC, audit trail (hashed inputs), threat counters, ingestion guard.

**Security routes (examples):** `GET /api/v1/security/health` (public), `GET /api/v1/security/audit-trail` (privileged), `GET /api/v1/security/threats` (admin).

---

## Getting started

### Prerequisites

- Python **3.10+** (`pyproject.toml`)  
- **PostgreSQL** for app data and checkpoints  
- Optional: **Redis** for distributed rate limiting (`REDIS_URL`)  
- **Docker** (optional) for full stack with metrics  

### Environment (minimum)

| Variable | Role |
|----------|------|
| `JWT_SECRET` or `JWT_SECRET_KEY` | JWT signing |
| `POSTGRES_*` / `DATABASE_URL` | Database (audit uses `DATABASE_URL` when set) |
| `REDIS_URL` | Optional Redis-backed limits |
| `OPENAI_API_KEY` | Model calls |

Copy from `.env.example` and adjust—never commit real secrets.

### Install & run

```bash
git clone <repository-url>
cd <project-folder>
python -m venv .venv
.venv\Scripts\activate          # Windows
# source .venv/bin/activate     # Linux/macOS
pip install -e ".[test]"
python -m spacy download en_core_web_lg
uvicorn src.main:app --reload
```

On startup, audit tables and security middleware initialize as described in `src/main.py`. Chat routes expect JWTs that carry role claims from your auth flow.

---

## Cursor & conventions

Rules live in **`.cursor/rules/project.mdc`**: async agent code, `log_agent_action()` for sensitive actions, `require_role()` on new endpoints, `@secure_pipeline` for ingestion, and explicit threat-model notes when changing security behavior.

---

## Deployment notes

- **Docker:** Build from `Dockerfile`; run `uvicorn src.main:app` behind your process manager or orchestrator.  
- **Kubernetes:** Standard Deployment + Service; inject secrets via your cluster’s mechanism.  
- **AWS (typical):** ALB → containers, RDS for Postgres, ElastiCache for Redis if needed.  
- **Metrics:** Scrape Prometheus; import Grafana dashboards from `grafana/`.

---

## Security (summary)

User input is treated as **untrusted** until middleware passes. Prompt-injection patterns are blocked; PII is handled with Presidio-style redaction on JSON bodies; RBAC gates admin surfaces; audit logs store **hashes**, not raw prompts; rate limits and optional Redis reduce abuse. Ingestion paths can be wrapped with `@secure_pipeline` to enforce size/type and safer SQL habits.

Use TLS at the edge, strong JWT secrets, and network isolation between API, DB, and cache.

---

## Testing

```bash
pytest
pytest tests/security/ -v
```

Security tests use mocks where appropriate; set `JWT_SECRET` and `DATABASE_URL` for deeper integration runs (see `tests/conftest.py`).

---

## Proposal / interview prep

If you’re using this repo in an application, **`docs/APPLICATION.md`** has a compact mapping from this stack to common “AI agent platform” role descriptions—adapt the wording to your own experience.

---

## Contributing

1. Follow `.cursor/rules/project.mdc` and `pyproject.toml` tooling (Ruff, etc.).  
2. Add tests for new behavior—especially under `tests/security/` when touching guardrails.  
3. Keep secrets out of git; use `.env` locally (gitignored).
