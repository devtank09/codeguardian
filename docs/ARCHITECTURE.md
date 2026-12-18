# CodeGuardian AI — Architecture (Source of Truth)

> Derived from `codeguardian_AI_project_document.pdf` (v1.0, 14 Dec 2026) and
> `codeguardian_AI_project_document_v2.pdf` (v1.1, 16 Dec 2026: monitoring and observability).
> Mentor decision (17 Dec 2026): observability uses **Prometheus + Grafana in separate containers**
> (instead of Azure Monitor / Application Insights), and the whole application is deployed on **one
> Azure VM** with docker compose (instead of Container Apps).
> If code and this document disagree, fix the code or update this document in the same change.

## 1. Purpose

An agentic code-review system that (A) scans a whole repository and produces a validated
HTML/PDF/JSON report, and (B) acts as a **gate on every GitHub Pull Request**: the PR is
approved only when no blocking findings exist.

**Design principle:** deterministic tools find evidence; the LLM explains, prioritises and
validates. The LLM never invents a file path, line number or CVE. **Code, not the LLM, makes the
gate decision.**

## 2. Logical architecture

```
 GitHub PR webhook ─┐                         ┌──────────── MCP servers (tools) ───────────┐
 CLI / API scan ────┼─► Orchestrator (FastAPI │ repo-mcp     clone/list/read/search/hash   │
                    │   + LangGraph + checkpt)│ analysis-mcp bandit/semgrep/pip-audit/     │
                    │        │ A2A            │              gitleaks/ruff/builtin rules   │
                    │        ▼                │ github-mcp   PR files/diff/checks/review   │
                    │  scanner-agent ─────────┤ report-mcp   save/get/list reports         │
                    │  validator-agent        └────────────────────────────────────────────┘
                    │  report-agent                 Azure OpenAI (chat + embeddings)
                    │  report-validator-agent       Azure AI Search (RAG) | local KB fallback
                    │  pr-gate-agent                Cosmos DB + Blob     | local JSON fallback
```

Every external dependency has a **local fallback** so the full system runs and is testable
offline (no Azure credentials): heuristic LLM-free mode, local keyword RAG, file-based memory,
in-process agent calls instead of A2A, dry-run GitHub client.

## 3. Repository layout

```
codeguardian/
├── CLAUDE.md                     context file for AI assistants (rules + conventions)
├── docs/ARCHITECTURE.md          this file (source of truth)
├── docs/MAF_vs_LangGraph.md      Phase 11B comparison
├── requirements.txt              all Python dependencies
├── .env.example                  every configuration key (Appendix B)
├── docker-compose.yml            local multi-service run (Phase 9)
├── common/                       shared library
│   ├── models.py                 Finding schema + report/state models (§4.2)
│   ├── config.py                 settings loader (env / .env / Key Vault refs)
│   ├── logging_utils.py          structured JSON logging (service, scan_id) + correlation id
│   ├── metrics.py                Prometheus metrics (§7.3), HTTP middleware, LLM callback
│   ├── llm.py                    Azure OpenAI via LangChain (optional, managed identity)
│   └── a2a.py                    minimal A2A server/client (agent card + message/send)
├── mcp_servers/
│   ├── repo_mcp/                 tools.py (pure functions) + server.py (FastMCP)
│   ├── analysis_mcp/             tools.py, builtin_rules.py, normalize.py, server.py
│   ├── github_mcp/               tools.py (REST client, dry-run) + server.py
│   └── report_mcp/               tools.py + server.py
├── rag/
│   ├── knowledge/*.md            OWASP, CWE, Python guide, org standards, remediation
│   ├── ingest.py                 chunk + embed + upload to Azure AI Search
│   └── retriever.py              retrieve(query, language, k) + LangChain tool
├── memory/store.py               findings history, feedback, runs, overrides
├── agents/
│   ├── scanner/agent.py          Repo Scanner Agent
│   ├── validator/agent.py        Code Validation Agent
│   ├── report/agent.py           Report Generator Agent (+ templates/report.html.j2)
│   ├── report_validator/agent.py Report Validation Agent (mechanical + LLM judgement)
│   └── pr_gate/{policy.py,agent.py} PR Gate Agent (deterministic policy §4.4)
├── orchestrator/
│   ├── graph.py                  LangGraph workflow (§4.8)
│   ├── workflow.py               agent invocation (local or A2A)
│   └── main.py                   FastAPI: /scans, /webhooks/github, /feedback, /overrides
│   └── static/                   Web UI (index.html, app.js, app.css) served at /
├── services/<agent>/main.py      A2A service wrappers (one container per agent)
├── deploy/                       Dockerfiles; vm/ = Azure VM scripts (current); deploy.sh = Container Apps (alternative)
├── monitoring/                   Prometheus config, alert rules, Grafana provisioning + 5 dashboards, elk/ (Filebeat,
│                                 Logstash pipeline, ES/Kibana setup + saved objects),
│                                 runbook.md, error_catalogue.md (see monitoring/README.md)
├── test_repo/                    seeded vulnerable repository + ground_truth.json
├── eval/evaluate.py              precision / recall / F1
├── tests/                        pytest suite
└── cli.py                        `python cli.py scan <path>` / `evaluate`
```

## 4. Agents

| Agent | Input → Output | Tools |
|---|---|---|
| Orchestrator | scan request / PR event → report link / gate decision | LangGraph, checkpointer, A2A client |
| Repo Scanner | file list or diff → candidate findings | repo-mcp, analysis-mcp, RAG, LLM (optional) |
| Code Validation | candidates → validated findings (confidence, final severity) | repo-mcp, RAG, memory (false positives) |
| Report Generator | validated findings → report draft (HTML, PDF, JSON) | Jinja2 templates, reportlab, report-mcp |
| Report Validation | report draft → `approved` or defect list | repo-mcp existence checks; LLM judgement; Foundry optional |
| PR Gate | validated PR findings → APPROVE / BLOCK + reasons | github-mcp, deterministic policy |

## 5. Finding schema (§4.2)

`id, category{vulnerability,bug,code_smell,error}, severity{critical,major,minor,info}, title,
file_path, start_line, end_line, evidence, explanation, rule_id, cwe, owasp, suggested_fix,
confidence, validated` plus system fields: `tool, fingerprint, status{new,existing,fixed},
references`.

Fingerprint = sha256(rule_id | file_path | normalised evidence) — stable across line moves.

## 6. Gate policy (§4.4) — `agents/pr_gate/policy.py`

| Condition (validated findings) | Decision |
|---|---|
| scan failed / timed out / report validation failed | BLOCK (fail closed) |
| any critical/major vulnerability, bug or error | BLOCK |
| only minor findings or code smells | APPROVE_WITH_WARNINGS |
| no findings | APPROVE |
| recorded reviewer override | APPROVE (override stored) |

## 7. LangGraph workflow (§4.8) — `orchestrator/graph.py`

State: `scan_id, repo, ref, mode, file_inventory, candidate_findings (reducer: add),
validated_findings, suppressed_findings, report_draft, report_status, report_defects,
retry_count, decision, errors, report_paths`.

```
START → prepare_repo → [fan-out scan per file group (Send)] → validate_findings
      → build_report → validate_report ─┬─ approved & full → publish → END
                                        ├─ approved & pr   → decide_pr ─┬─ approve → publish
                                        │                               └─ block → human_review (interrupt) → publish
                                        ├─ defects & retry<2 → build_report
                                        └─ else → fail → END (fail closed)
```
Checkpointer: `MemorySaver` (SQLite saver when available) — thread id = scan_id.

## 8. Memory (§4.5)

| Type | Local fallback | Azure |
|---|---|---|
| Short-term | LangGraph checkpointer | durable checkpointer |
| Findings history | `.data/memory/findings_<repo>.json` | Cosmos `findings` (pk repository) |
| Feedback (FP / accepted risk / fixed) | `.data/memory/feedback_<repo>.json` | Cosmos `feedback` |
| Runs + overrides | `.data/memory/runs.json` | Cosmos `runs` |

## 9. RAG (§4.6)

Markdown knowledge files with front-matter metadata (`source, topic, language, cwe_id, owasp_id,
mandatory`). `retriever.retrieve()` uses Azure AI Search hybrid (keyword + vector, k=4–6) when
configured, otherwise a local BM25 index. Citations are added to each finding's `references`.

## 10. Protocols

* **MCP:** each `mcp_servers/*/server.py` exposes the functions in `tools.py` over
  streamable HTTP with FastMCP. Agents call the same functions in-process by default.
* **Distributed workspace:** agents in separate containers receive `source`/`ref` with every task and
  lazily clone the sandbox via `repo_tools.ensure_repo` (docker-compose shares a volume instead).
* **A2A:** each agent service publishes `/.well-known/agent.json` (name, description, skills,
  url, auth) and accepts JSON-RPC `message/send` at `POST /a2a`. Calls carry `X-Correlation-Id`
  = scan_id and a shared internal bearer token (`A2A_TOKEN`).

## 11. Security controls (§9)

Repository content is untrusted data (prompt-injection-safe prompts, deterministic gate);
evidence existence checks; path-traversal rejection in repo-mcp; HMAC webhook verification
with delivery-id dedupe; secrets masked in reports; never execute scanned code; token/file
budgets; non-root containers; only orchestrator has external ingress.
Web UI: API key held in sessionStorage only; data rendered as text only; strict CSP + X-Frame-Options DENY
on `/` and `/ui/*`; `report.html` served with `CSP: sandbox` and displayed in a sandboxed iframe.

### Web UI
`orchestrator/static/{index.html,app.js,app.css}` — vanilla JS single page served by the orchestrator at `/`
(static assets under `/ui`). It only calls the public API (`/scans`, `/feedback`, `/scans/{id}/override`,
report endpoints) — no extra backend. `POST /scans` records the run as `queued` before responding so the
UI (and any client) can poll `GET /scans/{id}` immediately. A blocked PR-mode scan is always
`awaiting_review` (matches `route_after_publish`), with or without a GitHub PR attached.

## 12. Deployment (current: single Azure VM)

`docker-compose.yml` runs every container on one Ubuntu 24.04 VM (16 GB recommended): orchestrator (publishes 8000),
5 agent services (A2A, internal), Prometheus (127.0.0.1:9090), Grafana (3000), cAdvisor, node-exporter, and ELK:
Elasticsearch (127.0.0.1:9200), Logstash, Kibana (5601), Filebeat, and Jaeger (127.0.0.1:16686) for traces.
Managed Azure services: Azure OpenAI/Foundry, AI Search, Cosmos DB (NoSQL, serverless), Storage (Blob).
The NSG opens 22/8000/3000/5601 to the operator's IP only. Secrets live in `/opt/codeguardian/.env` (chmod 600,
generated from Azure by `deploy/vm/create_azure_resources.sh`, never in images or git).
Scripts: `deploy/vm/create_azure_resources.sh`, `deploy/vm/deploy_to_vm.sh`. Guide: `docs/DEPLOY_AZURE_VM.md`.
Alternative (original spec): Azure Container Apps via `deploy/deploy.sh`.

## 13. Observability (§7, Prometheus + Grafana)

* **Metrics**: `common/metrics.py` defines the §7.3 catalogue (Prometheus names: `.` becomes `_`, so
  `cg.scans.total` is `cg_scans_total`). Each service serves `/metrics` on the internal port `METRICS_PORT`
  (9464 in compose, never published; 0 = off). The public API returns 404 for `/metrics`.
  - workflow: `orchestrator/graph.py` times every LangGraph node (`cg_step_duration_ms{agent,step}`) and records
    scans (`ok`/`failed`/`timeout`), duration, findings, report validation, gate decisions
    (`approve`/`warn`/`block`/`override`/`fail_closed`), time to decision and error codes.
  - LLM: a LangChain callback on the chat model records tokens, latency, calls and error codes per agent
    (`metrics.current_agent` context variable, set per workflow step and per A2A request).
  - tools (`analysis_mcp.run_all`), RAG (`rag.retriever.retrieve`), webhook outcomes, feedback, A2A retries,
    and HTTP requests by route template.
  - Labels come only from fixed sets: never scan ids, repositories, file paths, prompts or secrets.
    Zero series are pre-created so `increase()` counts the first event.
* **Logs (ELK)**: one JSON object per line (`ts, level, service, event, scan_id`); `SERVICE_NAME` per container;
  docker log rotation 3×10 MB. Filebeat (app containers only) → Logstash (parse to `cg.*` fields, drop health checks,
  **redact credential-looking values**) → Elasticsearch 8 (security on, index `codeguardian-logs-YYYY.MM.dd`,
  7-day ILM, explicit mapping) → Kibana (`CodeGuardian - Logs` dashboard + saved searches) and Grafana log panels
  (read-only `grafana_reader` user). `elk-setup` one-shot container creates users, roles, retention, template and
  Kibana objects (`monitoring/elk/`).
* **Errors**: §7.9 taxonomy codes in `cg_errors_total{code}` (`metrics.classify_error`); catalogue in
  `monitoring/error_catalogue.md`.
* **Prometheus**: scrapes each service (job = service name), cAdvisor and node-exporter every 15 s;
  15-day retention; 11 alert rules (§7.7) in `monitoring/alerts/codeguardian.yml`.
* **Grafana**: provisioned datasource and the five §7.6 dashboards (generated by
  `monitoring/grafana/build_dashboards.py`); admin login from `.env`, no anonymous access or sign-up.
* **Runbook and drill**: `monitoring/runbook.md` (one entry per alert + the four fault-injection scenarios).
* **Traces (§7.5)**: `common/tracing.py` (OpenTelemetry SDK, 100% sampling, OTLP/HTTP → Jaeger when
  `OTEL_EXPORTER_OTLP_ENDPOINT` is set). One W3C trace per request/scan: root `scan.run`, `workflow.node.<name>` per LangGraph
  step (the parent context is stored in state as `trace_carrier`, so fan-out threads stay in the trace), `agent.<skill>` in each
  A2A service (`traceparent` header from `call_agent` + FastAPI/httpx auto-instrumentation), `tool.call`, `rag.retrieve`,
  outgoing HTTP. Failed steps are marked ERROR with `cg.error_code`. The trace id is in every log line (`trace_id`/`span_id` →
  ES `trace.id`/`span.id`), in the `X-Trace-Id` response header, and in the run record (`trace_id`, `error_codes`,
  `review_trace_id`). Grafana links ES log lines → Jaeger traces and back.
* Not included (optional): Alertmanager or Grafana contact points for notifications; persistent trace storage.
