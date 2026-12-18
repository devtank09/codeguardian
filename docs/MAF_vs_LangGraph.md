# Microsoft Agent Framework vs LangGraph — CodeGuardian comparison (Phase 11B)

| Dimension | LangGraph (`orchestrator/graph.py`) | Microsoft Agent Framework (`agents/pr_gate/maf_agent.py`) |
|---|---|---|
| Lines of code | ~330 for the full governed workflow (9 nodes, fan-out, retries, HITL) | ~40 for the PR gate agent; a full workflow needs MAF Workflows (executors + edges) |
| State handling | Typed `ScanState` with reducers (`operator.add` merges parallel scan results) | Thread/conversation state per agent; workflow state passed between executors |
| Human-in-the-loop | `interrupt()` in `human_review` + `Command(resume=...)` from `POST /scans/{id}/override` | Request/response (approval) messages in workflows |
| Checkpointing | `SqliteSaver` (thread id = scan_id); survives restarts | Workflow checkpoint storage (file / Cosmos) |
| Parallelism | `Send` fan-out per directory group | Concurrent orchestration / fan-out edges |
| Observability | Our JSON logs + correlation id; LangSmith optional | Native OpenTelemetry → Application Insights / Foundry tracing |
| Deployment | Any container (we run it in the orchestrator app) | Any container, or hosted as a Foundry agent (agent as a service) |
| Fit | Best for deterministic, auditable control flow with LLM steps | Best when agents are hosted/managed in Azure AI Foundry |

**Decision:** LangGraph remains the orchestrator because the gate must be deterministic, auditable
and fail-closed with explicit routing. MAF/Foundry is used where "agent as a service" adds value:
the Report Validation Agent can be delegated to a Foundry-hosted agent
(`FOUNDRY_PROJECT_ENDPOINT` + `FOUNDRY_REPORT_VALIDATOR_AGENT_ID`, see
`agents/report_validator/agent.py::_foundry_validate`), and the MAF PR-gate variant only wraps the
deterministic policy as a tool.

## Foundry setup (Phase 11A)
1. Create an Azure AI Foundry project linked to the Azure OpenAI resource.
2. Create agent `report-validator`; paste the checklist from `agents/report_validator/agent.py::CHECKLIST`
   as instructions, plus: "Reply APPROVED if no defects, else one line per defect starting with the finding id".
3. Attach the repo-mcp server (`python -m mcp_servers.repo_mcp.server`, exposed via internal ingress) as an MCP tool.
4. Set the two env vars above on the orchestrator / report-validator app. The local validator remains the fallback.
