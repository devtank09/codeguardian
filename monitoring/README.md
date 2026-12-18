# Monitoring and observability (project document §7: Prometheus + Grafana for metrics, ELK for logs)

The mentor's version of §7 replaces Azure Monitor / Application Insights with **Prometheus and
Grafana in their own containers**, next to the app on the same Azure VM.

```
 app containers (orchestrator + 5 agents)          monitoring containers
 ┌──────────────────────────────┐   scrape 15s   ┌────────────┐  PromQL  ┌──────────┐
 │ :8000  API / A2A (public*)   │◄───────────────│ Prometheus │◄─────────│ Grafana  │ :3000
 │ :9464  /metrics (internal)   │                │  + alerts  │          │ 5 boards │
 └──────────────────────────────┘                └─────▲──────┘          └──────────┘
 cAdvisor (container CPU/mem/restarts) ────────────────┤
 node-exporter (VM CPU/mem/disk) ──────────────────────┘    * only the orchestrator publishes 8000
```

| Signal | How | Where |
|---|---|---|
| Metrics | `prometheus_client` in every service (`common/metrics.py`), §7.3 names with `_` instead of `.` | Prometheus → Grafana |
| Platform metrics | cAdvisor (containers), node-exporter (VM) | Platform Health dashboard |
| Structured logs | One JSON object per line: `ts, level, service, event, scan_id` (`common/logging_utils.py`) | **ELK**: Filebeat → Logstash → Elasticsearch → Kibana (+ Grafana log panels) |
| Errors | Error taxonomy codes (§7.9) counted in `cg_errors_total{code}` | Errors and Logs dashboard |
| Alerts | Prometheus rules (§7.7) in `alerts/codeguardian.yml` | Prometheus `/alerts`, Platform Health "Firing alerts" |

## Logs: the ELK stack

```
 app containers ──stdout JSON──► Docker json-file logs ──► Filebeat ──► Logstash ──► Elasticsearch ──► Kibana :5601
 (orchestrator + 5 agents)        (rotated 3×10 MB)        (read-only)  parse,       7-day retention   └► Grafana log panels
                                                                        redact
```

| Container | Role |
|---|---|
| `filebeat` | Reads the app containers' Docker logs (read-only). Ships only `orchestrator` and `*-agent`, not the monitoring containers |
| `logstash` | Parses the JSON lines into `cg.level`, `cg.service`, `cg.scan_id`, `cg.logger`, `message` and `cg.exception`. Parses uvicorn access lines into `http.method`, `url.path` and `http.status`, and drops health checks. **Masks anything that looks like a credential** (`api_key=`, `token=`, `password=`, `Bearer …`, GitHub tokens) before storing |
| `elasticsearch` | Single node with security on. Index `codeguardian-logs-YYYY.MM.dd`, explicit mapping, **ILM deletes after 7 days**. Bound to 127.0.0.1:9200 only |
| `kibana` | Login as `elastic` / `ELASTIC_PASSWORD`. **Dashboards → CodeGuardian - Logs**, plus saved searches: errors and warnings, security events, scan lifecycle, all logs |
| `elk-setup` | One-shot job that sets the `kibana_system` password, creates least-privilege users `logstash_writer` (write to `codeguardian-logs-*` only) and `grafana_reader` (read only), the retention policy, the index template and the Kibana saved objects |

Follow one scan in Kibana by typing `cg.scan_id : "scan-…"` in the query bar. In Grafana, open *5. Errors and Logs*, then **Log filters (+)** and set `cg.scan_id` = the scan id.
Errors only: `cg.level : (ERROR or CRITICAL)`.

Secrets (all in `.env`, generated, never committed): `ELASTIC_PASSWORD`, `KIBANA_SYSTEM_PASSWORD`, `LOGSTASH_WRITER_PASSWORD`,
`GRAFANA_ES_PASSWORD`, `KIBANA_ENCRYPTION_KEY`.

## Traces: trace id across logs, services and steps (OpenTelemetry + Jaeger)

Every API request, scan and PR run gets one **W3C trace id** (32 hex characters, `common/tracing.py`):

| Where the trace id appears | Field |
|---|---|
| Every JSON log line from every service | `trace_id`, `span_id`; in Elasticsearch: `trace.id`, `span.id` |
| Every HTTP response from the API and the agents | `X-Trace-Id` header |
| The run record (`GET /scans/{id}`, web UI scan page with a **Copy** button) | `trace_id` (plus `error_codes` when it failed) |
| Jaeger (spans) | the trace itself |

The orchestrator creates the root span `scan.run`. Each LangGraph step adds a `workflow.node.<name>` span, including the
parallel scan threads. A2A calls send the W3C `traceparent` header, so every agent continues the same trace
(`agent.<skill>`). Analysis tools (`tool.call`), RAG (`rag.retrieve`) and outgoing HTTP (Azure OpenAI, GitHub) are child
spans. A failed step is marked **ERROR**, with an `error` event and the `cg.error_code` attribute. Span attributes carry only
ids, names, counts and codes, never source code, prompts or secrets. Sampling is 100% (project setting).

### How to trace an error with its trace id

1. **Get the trace id.** It's on the web UI scan page (Trace ID → Copy) or in `GET /scans/{id}` → `trace_id`. For any failed
   request, it's in the `X-Trace-Id` response header. For an error log line, it's the line's `trace.id` field.
2. **All logs of that request, from every service:** in Kibana, run Discover → *CodeGuardian - trace lookup* and search
   `trace.id : "<id>"`. In Grafana, open Explore → *Elasticsearch logs* and query `trace.id:"<id>"`.
3. **Where it failed and how long each step took:** in Grafana, open a log line on *5. Errors and Logs* and click the **trace.id**
   link to open the trace in Jaeger. Or use Explore → *Jaeger traces* → TraceID. The failing span is red; its `error` event
   holds the message and code. From a span, the **Logs for this span** link jumps back to Elasticsearch.
4. Jaeger UI: `http://127.0.0.1:16686`, search by trace id (on the VM: `ssh -L 16686:localhost:16686 ...`).

Jaeger keeps traces in memory (lost on restart). The logs keep `trace.id` for 7 days.

## Files

| Path | What |
|---|---|
| `prometheus/prometheus.yml` | Scrape jobs: one per service (job name = service), cAdvisor, node-exporter |
| `alerts/codeguardian.yml` | 11 alert rules with severities and runbook links |
| `grafana/provisioning/` | Prometheus datasource + dashboard provider (loaded on Grafana start) |
| `grafana/dashboards/*.json` | The five §7.6 dashboards (generated) |
| `grafana/build_dashboards.py` | Dashboard source. Edit this, then run it to regenerate the JSON |
| `elk/filebeat/filebeat.yml` | Which container logs are shipped |
| `elk/logstash/pipeline/codeguardian.conf` | Parsing, redaction, output index |
| `elk/setup.sh` | Users/roles, retention, index template, Kibana import |
| `elk/kibana/saved_objects.ndjson` | Kibana data view, 4 saved searches, "CodeGuardian - Logs" dashboard |
| `runbook.md` | What to do for each alert (+ incident drill) |
| `error_catalogue.md` | Error codes: meaning, cause, action |

## Metrics (§7.3)

| Metric | Type | Labels |
|---|---|---|
| `cg_scans_total` | counter | mode (full, pr), status (ok, failed, timeout) |
| `cg_scans_in_progress` | gauge | mode |
| `cg_scan_duration_ms` | histogram | mode |
| `cg_step_duration_ms` | histogram | agent, step |
| `cg_findings_total` | counter | severity, category |
| `cg_finding_changes_total` | counter | status (new, existing, fixed) |
| `cg_validator_rejected_total` | counter | reason (no_evidence, policy, not_real, mitigated) |
| `cg_report_validation_total` | counter | result (approved, defects) |
| `cg_pr_decisions_total` | counter | decision (approve, warn, block, override, fail_closed) |
| `cg_pr_time_to_decision_ms` | histogram | none |
| `cg_llm_tokens_total` | counter | deployment, kind (prompt, completion), agent |
| `cg_llm_latency_ms` / `cg_llm_calls_total` | histogram / counter | deployment, agent (+ status) |
| `cg_llm_errors_total` | counter | code (429, timeout, content_filter, not_found, auth, other) |
| `cg_tool_calls_total` / `cg_tool_duration_ms` | counter / histogram | tool (+ status) |
| `cg_retries_total` | counter | component, error_code |
| `cg_rag_latency_ms` / `cg_rag_empty_total` | histogram / counter | index (azure, local) |
| `cg_webhook_events_total` | counter | event, outcome (accepted, bad_signature, ignored, duplicate) |
| `cg_feedback_total` | counter | type (false_positive, accepted_risk, fixed) |
| `cg_errors_total` | counter | code (§7.9 taxonomy) |
| `cg_http_requests_total` / `cg_http_request_duration_ms` | counter / histogram | method, route template, status class |

The Prometheus `job` label is the service name (orchestrator, scanner-agent, ...), so every dashboard has a
**Service** filter and a time-range picker.

## Telemetry hygiene (§7.12)

* Label values come from small fixed sets only. Scan ids, repositories, file paths, prompts, source code
  and secrets are **never** labels (`tests/test_metrics.py` checks this). Unknown webhook event names become `other`.
* `/metrics` is served on the internal port 9464, which docker-compose never publishes. The public port 8000
  returns 404 for `/metrics`.
* Prometheus is bound to `127.0.0.1` on the VM (reach it with an SSH tunnel). Grafana needs a login, with no
  anonymous access and no sign-up; the admin password comes from `.env`.
* Retention: Prometheus keeps 15 days, Elasticsearch 7 days (ILM). Container logs are rotated (3 × 10 MB per container).
* Logstash masks credential-looking values in log messages before indexing. Kibana and Grafana read logs with
  least-privilege users.

## Dashboards (§7.6)

1. **Platform Health**: services up/down, request and failure rate per service, p95 latency, status classes,
   container CPU / memory / restarts, VM CPU / memory / disk, firing alerts.
2. **Agent Performance**: scans per hour by mode and status, p50/p95 duration, slowest steps by agent,
   tool-call success rate, retries, timeouts, validator rejection rate, report rebuilds.
3. **LLM Usage and Cost**: tokens by deployment / kind / agent, estimated cost per scan and per day,
   model latency, 429 and timeout rate, RAG latency and empty-result rate, daily budget vs actual.
   Prices and the budget are dashboard variables (check your model's current Azure price).
4. **PR Gate and Quality**: PRs scanned, approve / warn / block / fail-closed / override counts, block rate,
   time to decision (SLO 5 min), findings by severity and category, new vs fixed, feedback and
   false-positive rate.
5. **Errors and Logs**: errors by code and by service, top error codes, failed scans, webhook signature
   failures, 5xx by route, plus **live log panels from Elasticsearch**: log lines by level, recent ERRORs,
   security events, and all logs filtered by service and `scan_id`.

The key "is it healthy?" tiles use the same green / amber / red thresholds on every dashboard.

## SLOs (§7.8) and where to read them

| SLO | Target | PromQL |
|---|---|---|
| Orchestrator availability | ≥ 99% / 30 d | `avg_over_time(up{job="orchestrator"}[30d])` |
| PR decided within 5 min | ≥ 95% / 30 d | `sum(increase(cg_pr_time_to_decision_ms_bucket{le="300000"}[30d])) / sum(increase(cg_pr_time_to_decision_ms_count[30d]))` |
| Scans without system error | ≥ 95% / 7 d | `sum(increase(cg_scans_total{status="ok"}[7d])) / sum(increase(cg_scans_total[7d]))` |
| Reports pass validation in ≤ 2 attempts | ≥ 98% / 7 d | `1 - sum(increase(cg_errors_total{code="VALIDATION_FAILED"}[7d])) / sum(increase(cg_scans_total[7d]))` |
| LLM calls succeed | ≥ 99% / 7 d | `sum(increase(cg_llm_calls_total{status="ok"}[7d])) / sum(increase(cg_llm_calls_total[7d]))` |

## Not included (optional extensions)

* **Alert notifications**: alerts show in Prometheus and Grafana. To get emails or Teams messages, add an
  Alertmanager container, or a Grafana contact point plus Grafana-managed alert rules.
* **Persistent traces**: Jaeger runs in memory. For long-term trace storage, point it at Elasticsearch or use Grafana Tempo.
