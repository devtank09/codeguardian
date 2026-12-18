# Error catalogue (§7.9)

Counted in `cg_errors_total{code=...}` and shown on *5. Errors and Logs*. Any error that stops a scan makes the
gate fail closed (BLOCK).

| Code | Meaning | Likely cause | Retry? | Action |
|---|---|---|---|---|
| `SCAN_TIMEOUT` | Scan exceeded `SCAN_TIME_BUDGET_SECONDS` | Large repo, slow model, many LLM validations | No, fail closed | Lower `LLM_MAX_FILES`, check model latency, raise the budget only with evidence |
| `VALIDATION_FAILED` | Report still had defects after `REPORT_MAX_RETRIES` rebuilds | LLM wording the validator rejects, or report data mismatch | Rebuild up to the limit | Check the run's errors in the web UI; check report validator rules |
| `A2A_UNREACHABLE` | An agent service could not be called or rejected the token | Container down, wrong agent URL, `A2A_TOKEN` mismatch | Once, then fail closed | `docker compose ps`; start the agent; same `A2A_TOKEN` everywhere |
| `LLM_RATE_LIMIT` | Azure OpenAI returned 429 | Deployment TPM quota too low | Yes, with backoff (SDK) | Raise capacity; reduce parallel scans |
| `LLM_TIMEOUT` | Model call timed out (120 s) | Overloaded model, very long input | Yes | Check model latency; lower file limits |
| `LLM_CONTENT_FILTER` | Azure content filter blocked a prompt or answer | Code text matched a filter category | No | The finding keeps its deterministic evidence; review the filter policy |
| `LLM_ERROR` | Any other LLM failure | Service error | Yes | Check Azure status and logs |
| `CONFIG_ERROR` | Missing or wrong configuration (for example, wrong deployment name or key) | `.env` mistake | No | Fix `.env`, `docker compose up -d` |
| `TOOL_ERROR` | An analyser (bandit, semgrep, ruff, gitleaks) crashed | Tool bug, unexpected file | No (the other tools still run) | `docker compose logs scanner-agent` |
| `TOOL_TIMEOUT` | An analyser exceeded its 300 s limit | Very large files | No | Lower `MAX_FILE_BYTES` |
| `GITHUB_API_ERROR` | GitHub API call failed | Rate limit, missing permission, bad token | Yes for 5xx and rate limits | Check the token scopes (checks: write, pull requests: write) |
| `WEBHOOK_BAD_SIGNATURE` | Webhook HMAC signature did not match | Wrong secret or tampered request | No | See runbook: WebhookBadSignatures |
| `REPO_ERROR` | Repository could not be cloned or found | Wrong URL/path, private repo without access | No | Check the repository value and access |
| `INTERNAL_ERROR` | Unclassified failure | Bug | No | Logs for the scan: `docker compose logs \| grep <scan_id>` |
