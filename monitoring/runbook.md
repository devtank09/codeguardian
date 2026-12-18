# Runbook (§7.11)

All commands run on the VM in `/opt/codeguardian`. Dashboards: Grafana `http://<vm-ip>:3000`.
Logs: Kibana `http://<vm-ip>:5601` → **CodeGuardian - Logs**. Filter with `cg.scan_id : "scan-…"`,
`cg.service : scanner-agent` or `cg.level : ERROR`. The `docker compose logs <service>` commands below work too.
**Trace an error:** take the `trace_id` from the failed scan (web UI or `GET /scans/{id}`), search `trace.id : "<id>"` in Kibana,
and open the trace in Grafana (Explore → Jaeger traces). The red span is the step that failed. See `README.md#how-to-trace-an-error-with-its-trace-id`.
Alerts: Prometheus `/alerts` (via `ssh -L 9090:localhost:9090 azureuser@<vm-ip>`) and the
**Firing alerts** panel on *1. Platform Health*. Error codes are explained in `error_catalogue.md`.

| Severity | Meaning | Respond |
|---|---|---|
| sev1 | System unusable | Immediately |
| sev2 | Users affected / security signal | Within the hour |
| sev3 | Degraded / cost risk | Next working day |

## ServiceDown
**Means:** a service's metrics endpoint has been unreachable for 1 minute (container stopped or crashed).
**Confirm:** `docker compose ps`. In Prometheus, **Status → Targets** shows the target as DOWN.
**Mitigate:** `docker compose up -d <service>`. If it keeps crashing: `docker compose logs --tail 100 <service>`.
Then re-run any PR checks that failed closed while it was down.
**Escalate to:** service owner.

## HighFailureRate
**Means:** more than 5% of HTTP requests to one service returned 5xx for 5 minutes.
**Confirm:** *5. Errors and Logs → 5xx by route* shows which route. Look for ERROR logs:
`docker compose logs --since 15m <service> | grep '"level": "ERROR"'`.
**Mitigate:** if it started after a deployment, redeploy the previous code (`deploy_to_vm.sh` from the last good copy),
or restart: `docker compose restart <service>`.
**Escalate to:** service owner.

## ContainerInstability
**Means:** a container restarted more than 3 times in 15 minutes.
**Confirm:** *1. Platform Health → Container restarts / memory*. A memory graph that climbs before each restart means
out of memory. `docker compose ps` shows the restart count.
**Mitigate:** fix the crash cause (logs). For out of memory, lower `LLM_MAX_FILES` / `MAX_FILES` or resize the VM.
**Escalate to:** platform owner.

## ScansFailing
**Means:** more than 3 scans failed or timed out in 30 minutes.
**Confirm:** *5. Errors and Logs → Errors by code*. The web UI **Scans** page (status: failed) shows each error message.
**Mitigate:** depends on the code. For A2A_UNREACHABLE, start the agent. For SCAN_TIMEOUT, see ScanDurationDegraded.
For REPO_ERROR, check the repository URL or access.
**Escalate to:** service owner.

## ScanDurationDegraded
**Means:** p95 scan duration has been above the 10-minute budget for 15 minutes.
**Confirm:** *2. Agent Performance → Slowest steps* (usually `validator · validate_findings` or `scanner · scan`),
plus *3. LLM → Model latency*.
**Mitigate:** if model latency is high, check Azure OpenAI quota and throttling. Large repositories: lower `LLM_MAX_FILES`.
**Escalate to:** tech lead.

## GateFailClosedSpike
**Means:** more than 2 PRs were blocked because a scan failed (not because of findings) in 30 minutes.
**Confirm:** *5. Errors and Logs → Errors by code* and the failed runs in the web UI.
**Mitigate:** fix the failing dependency, then re-run the affected PR checks (push an empty commit or re-run from GitHub).
**Escalate to:** service owner.

## ErrorSpike
**Means:** classified errors are more than 3 times the 24-hour baseline.
**Confirm:** *5. Errors and Logs → Errors by code / by service*.
**Mitigate:** follow the entry for the dominant code in `error_catalogue.md`.
**Escalate to:** service owner.

## LLMThrottling
**Means:** more than 10% of LLM calls got HTTP 429 for 10 minutes.
**Confirm:** *3. LLM Usage and Cost → LLM errors by code / 429 rate*. In the Foundry portal, check the deployment quota (TPM).
**Mitigate:** raise the deployment's TPM capacity, lower `LLM_MAX_FILES`, and avoid running many scans at once.
**Escalate to:** platform owner.

## LLMErrors
**Means:** LLM calls are failing for a reason other than throttling. `not_found` means a wrong deployment name,
`auth` a wrong key. Scans still finish, but without LLM validation.
**Confirm:** *3. LLM → LLM errors by code*, and `docker compose logs --since 15m | grep -i "LLM"`.
**Mitigate:** correct `AZURE_OPENAI_CHAT_DEPLOYMENT` / `AZURE_OPENAI_API_KEY` in `.env`, then `docker compose up -d`.
**Escalate to:** platform owner.

## TokenBudgetExceeded
**Means:** more than 2M tokens in 24 hours, or more than 300k tokens per scan on average.
**Confirm:** *3. LLM Usage and Cost → Tokens by agent* shows which agent.
**Mitigate:** lower `LLM_MAX_FILES` and `MAX_FILE_BYTES`, and look for report rebuild loops (*2. Agent Performance → Report rebuilds*).
**Escalate to:** tech lead.

## WebhookBadSignatures
**Means:** more than 5 webhook deliveries with a wrong HMAC signature in 10 minutes. This is a security signal.
**Confirm:** compare GitHub **Settings → Webhooks → Recent deliveries** with *5. Errors and Logs → Webhook events*.
No scans were started for these requests.
**Mitigate:** if GitHub's own deliveries fail, the secret differs: set the same `GITHUB_WEBHOOK_SECRET` in both places.
If the requests are not from GitHub, rotate the secret and restrict port 8000 in the NSG to GitHub's hook IP ranges.
**Escalate to:** security contact.

## Cost budget (Azure)
Create a budget on the resource group in the portal (**Cost Management → Budgets**) with alerts at 80% and 100%.
Deallocate the VM when you're not using it: `az vm deallocate -g rg-codeguardian -n vm-codeguardian`.

---

# Incident drill (§7.11)

Record for each scenario: start time, when the alert fired, time to diagnose, fix, and recovery time.
Take screenshots of the alert, the dashboard and the logs.

| # | Inject | Expected signal | Recover |
|---|---|---|---|
| 1 | `docker compose stop scanner-agent`, then start 2 scans | ServiceDown (1 min), scans fail with A2A_UNREACHABLE, PRs fail closed, ScansFailing | `docker compose start scanner-agent`, re-run the PR checks |
| 2 | Set `AZURE_OPENAI_CHAT_DEPLOYMENT=wrong-name` in `.env`, `docker compose up -d`, run a scan | `cg_llm_errors_total{code="not_found"}` rises, LLMErrors and ErrorSpike fire | Restore the name, `docker compose up -d` |
| 3 | Send 10 webhooks with a wrong signature (command below) | WebhookBadSignatures, `bad_signature` counter, no scans started | Nothing to fix; confirm all 10 were rejected (401) |
| 4 | Set `SCAN_TIME_BUDGET_SECONDS=5`, `docker compose up -d`, run a scan | SCAN_TIMEOUT errors, fail-closed decisions, `cg_scans_total{status="timeout"}` | Restore 600, compare dashboards before and after |

Scenario 3 command (from your PC):

```bash
for i in $(seq 10); do curl -s -o /dev/null -w "%{http_code}\n" -X POST http://<vm-ip>:8000/webhooks/github \
  -H "X-GitHub-Event: pull_request" -H "X-Hub-Signature-256: sha256=wrong" -d '{}'; done
```

Write the post-incident review with: timeline, root cause, detection gap (did an alert fire within 5 minutes?),
and improvements to alerts or dashboards.
