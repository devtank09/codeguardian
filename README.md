# CodeGuardian AI

An agentic code-review, vulnerability-scanning and pull-request security gate. It runs on Azure, and it also runs fully offline for development and tests.

* **Source of truth:** [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)
* **Context for AI assistants:** [`CLAUDE.md`](CLAUDE.md)
* **MAF vs LangGraph and Foundry setup:** [`docs/MAF_vs_LangGraph.md`](docs/MAF_vs_LangGraph.md)

```
PR webhook / API / CLI -> Orchestrator (FastAPI + LangGraph, SQLite checkpoints)
   -A2A-> scanner-agent -> validator-agent -> report-agent -> report-validator-agent -> pr-gate-agent
   tools via MCP: repo-mcp | analysis-mcp | github-mcp | report-mcp
   Azure OpenAI (optional) | Azure AI Search RAG (local BM25 fallback) | Cosmos/Blob (local JSON fallback)
```

![CodeGuardian AI architecture](docs/architecture.png)

Architecture diagram: `docs/architecture.png` (source `docs/architecture.svg`); details in `docs/ARCHITECTURE.md`.

## Quick start (local, offline)
```powershell
python -m venv .venv; .venv\Scripts\activate
pip install -r requirements.txt
pytest                                   # 51 tests: unit, tool, agent, workflow, API, A2A, security, UI, metrics
python cli.py scan test_repo             # reports -> .data/reports/<scan_id>/report.{html,pdf,json}
python cli.py evaluate                   # precision / recall vs test_repo/ground_truth.json
uvicorn orchestrator.main:app --host 127.0.0.1 --port 8000
```
Open **http://127.0.0.1:8000/** for the web UI (API docs at `/docs`).

To enable the LLM, RAG on Azure, Cosmos and Blob, copy `.env.example` to `.env` and fill in the endpoints.
In Azure use managed identity (leave the `*_KEY` / connection-string values empty); for local development
the keys `AZURE_OPENAI_API_KEY`, `AZURE_SEARCH_API_KEY`, `COSMOS_KEY` and `BLOB_CONNECTION_STRING` are supported.
`.env` is git-ignored. Run `python -m rag.ingest` once to create and fill the search index.

## Web UI (`orchestrator/static/`)
A dependency-free single page served by the orchestrator at `/` with three views:
- **Dashboard**: stat tiles (scans, open critical findings from the latest full scan per repository, blocked PRs,
  change vs the previous full scan, report approval rate), findings-per-scan chart stacked by severity,
  needs-attention list, findings by category, riskiest files, recent scans. Every chart has hover/keyboard
  tooltips and a "Show data table" view; severity colours are a validated single-hue ordinal ramp (light and dark).
- **Scans**: all runs with status / mode / text filters. **New scan**: form with sample presets.
- **Scan detail**: live progress (auto-refresh while queued/running), gate decision
  (APPROVE / APPROVE WITH WARNINGS / BLOCK / report-only), severity tiles, category and riskiest-file charts
- findings table with severity / category / text filters; expand for evidence (secrets masked),
  explanation, suggested fix, CWE / OWASP, knowledge-base sources and validation note
- per-finding feedback (false positive / accepted risk / fixed) used by the next scan
- reviewer override panel for blocked PR scans (name + mandatory reason)
- HTML report in a sandboxed frame; PDF / JSON / HTML downloads; report-validation record

Security: the API key is entered in the UI and kept in `sessionStorage` only (cleared when the tab closes);
all data is rendered as text (no `innerHTML`); strict CSP on the UI (`script-src 'self'`, `frame-ancestors 'none'`);
the HTML report is served with `CSP: sandbox` and shown in an `<iframe sandbox>`.

## API
| Method | Path | Purpose |
|---|---|---|
| POST | `/scans` (`?wait=true`) | `{repo, ref, mode, files?, pr?}` starts a scan |
| GET | `/` | Web UI |
| GET | `/scans` · `/scans/{id}` · `/scans/{id}/report.{html,json,pdf}` | Scan list, run status (`queued`, `running`, `completed`, `awaiting_review`, `failed`) and reports |
| POST | `/feedback` | Marks a finding fingerprint as `false_positive`, `accepted_risk` or `fixed` |
| POST | `/scans/{id}/override` | Human override of a blocked PR. Needs `{user, reason}`; the override is recorded |
| POST | `/webhooks/github` | Signed (HMAC SHA-256) PR webhook for `opened`, `synchronize` and `reopened` |

If `API_KEY` is set, every endpoint except the webhook and `/health` needs an `X-API-Key` header.

## Multi-service (A2A) and MCP
```bash
docker compose up --build                        # orchestrator + 5 agent services; A2A only
python -m mcp_servers.repo_mcp.server            # MCP streamable HTTP on :8101 (analysis :8102, github :8103)
```
Each agent publishes `/.well-known/agent.json` and accepts JSON-RPC `message/send` at `/a2a`. Calls need a bearer `A2A_TOKEN` and carry `X-Correlation-Id`.

## Monitoring (Prometheus + Grafana) and logs (ELK)
`docker compose up -d --build` also starts **Prometheus**, **Grafana**, cAdvisor and node-exporter. Each service
serves Prometheus metrics on an internal port (9464) that is never published. Grafana (`:3000`, admin password
from `.env`) has five provisioned dashboards: Platform Health, Agent Performance, LLM Usage and Cost, PR Gate and
Quality, and Errors and Logs. The 11 alert rules follow §7.7.
**ELK** handles logs: Filebeat ships the app containers' JSON logs to Logstash, which parses them and masks
secrets. Elasticsearch keeps them for 7 days, and you search them in **Kibana** (`:5601`, user `elastic` /
`ELASTIC_PASSWORD`, dashboard *CodeGuardian - Logs*) or in Grafana's log panels.
**Traces:** every request and scan has one OpenTelemetry trace id. It appears in every log line, the `X-Trace-Id`
header and the scan record, and it's shown on the scan page. Spans go to **Jaeger** (`127.0.0.1:16686`), and Grafana
links log lines to traces. See [how to trace an error](monitoring/README.md#how-to-trace-an-error-with-its-trace-id). See [`monitoring/README.md`](monitoring/README.md),
the [runbook](monitoring/runbook.md) and the [error catalogue](monitoring/error_catalogue.md).

### Run the full stack locally (Docker Desktop)
```bash
# .env must have the Azure values, API_KEY, A2A_TOKEN and GRAFANA_ADMIN_PASSWORD
ORCHESTRATOR_BIND=127.0.0.1 GRAFANA_BIND=127.0.0.1 KIBANA_BIND=127.0.0.1 docker compose up -d --build   # localhost only
docker compose ps -a                 # 16 services (elk-setup exits 0 after setup)
docker compose logs -f orchestrator  # JSON logs
docker compose down                  # stop (named volumes keep data)
```
Web UI at http://127.0.0.1:8000, Grafana at http://127.0.0.1:3000, Kibana at http://127.0.0.1:5601, Prometheus at http://127.0.0.1:9090, Jaeger at http://127.0.0.1:16686.
`test_repo/` is mounted read-only, so the UI sample presets work inside the containers.

## Deploy to an Azure VM (current)
Two scripts deploy everything to one Ubuntu VM: `deploy/vm/create_azure_resources.sh` creates the resources and
writes `.env.vm`, and `deploy/vm/deploy_to_vm.sh` copies the code, runs `docker compose up` and loads the RAG
index. See [`docs/DEPLOY_AZURE_VM.md`](docs/DEPLOY_AZURE_VM.md) for the resource list, steps, checks and cost tips.

## Deploy to Azure Container Apps (alternative)
`deploy/deploy.sh` sets up the whole environment: the resource group, ACR, Log Analytics, the Container Apps environment, Azure OpenAI deployments, AI Search, Cosmos DB, Storage, Key Vault, a managed identity with least-privilege roles, image builds through `az acr build`, and the Container Apps. Only the orchestrator has external ingress. The script finishes by loading the RAG index. Afterwards, point the GitHub webhook at `https://<orchestrator>/webhooks/github` and make the **CodeGuardian AI** check a required status check in branch protection.

## Gate policy (deterministic, `agents/pr_gate/policy.py`)
| Condition | Decision |
|---|---|
| Any critical or major vulnerability, bug or error | **BLOCK** |
| Only minor findings or code smells | APPROVE_WITH_WARNINGS |
| No findings | APPROVE |
| Scan error, timeout or report-validation failure | **BLOCK** (fails closed) |
| Recorded reviewer override | APPROVE (audited) |

## Evaluation (seeded `test_repo`, 28 defects)
Recall 1.00 (vulnerabilities 1.00), precision 1.00, F1 1.00, in deterministic mode.
Caveat: the built-in rules were written alongside this seeded repository, so these scores show the pipeline works end to end. They are not a measure of how well it generalises. Before you quote metrics, re-measure on an independent vulnerable project (for example a deliberately vulnerable app you own) and compare prompt and RAG variants with `python cli.py evaluate`.
