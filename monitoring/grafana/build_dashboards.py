"""Generate the five Grafana dashboards of project document §7.6 as provisioned JSON.

    python monitoring/grafana/build_dashboards.py      # rewrites monitoring/grafana/dashboards/*.json

Every dashboard has a time-range picker and a "service" filter (Prometheus job = service name).
Severity colours match the web UI's validated single-hue ramp for dark surfaces
(critical lightest/most prominent on Grafana's dark theme); key tiles use green / amber / red thresholds.
"""
from __future__ import annotations

import json
from pathlib import Path

OUT = Path(__file__).parent / "dashboards"
DS = {"type": "prometheus", "uid": "prometheus"}
ES = {"type": "elasticsearch", "uid": "elasticsearch-logs"}  # ELK logs (codeguardian-logs-*)
# Lucene filter shared by the log panels (Service variable). Per-scan filtering uses the ad-hoc
# "Log filters" variable (pick cg.scan_id = scan-...), which hides nothing when it is empty.
LOG_FILTER = 'cg.service:/${service:regex}/'
SVC = 'job=~"$service"'
SEVERITY_COLORS = {"critical": "#fda29b", "major": "#f04438", "minor": "#c4291f", "info": "#a01f19"}
GREEN, AMBER, RED = "green", "#EAB839", "red"


class Layout:
    """Places panels left-to-right on Grafana's 24-column grid."""

    def __init__(self):
        self.x = self.y = self.row_h = 0
        self.next_id = 1
        self.panels: list[dict] = []

    def add(self, panel: dict, w: int, h: int) -> None:
        if self.x + w > 24:
            self.x, self.y, self.row_h = 0, self.y + self.row_h, 0
        panel.update(id=self.next_id, gridPos={"x": self.x, "y": self.y, "w": w, "h": h})
        self.next_id += 1
        self.x += w
        self.row_h = max(self.row_h, h)
        self.panels.append(panel)

    def row(self, title: str) -> None:
        if self.x:
            self.x, self.y, self.row_h = 0, self.y + self.row_h, 0
        self.panels.append({"type": "row", "title": title, "id": self.next_id, "collapsed": False,
                            "gridPos": {"x": 0, "y": self.y, "w": 24, "h": 1}, "panels": []})
        self.next_id += 1
        self.y += 1


def _targets(queries):
    out = []
    for i, q in enumerate(queries):
        expr, legend = (q, "") if isinstance(q, str) else q
        out.append({"refId": chr(65 + i), "datasource": DS, "expr": expr, "legendFormat": legend or "__auto",
                    "range": True})
    return out


def _thresholds(steps):
    return {"mode": "absolute", "steps": [{"color": c, "value": v} for v, c in steps]}


def stat(title, expr, unit="short", steps=None, desc="", decimals=None, instant=True):
    fc = {"defaults": {"unit": unit, "color": {"mode": "thresholds"},
                       "thresholds": _thresholds(steps or [(None, "text")])}, "overrides": []}
    if decimals is not None:
        fc["defaults"]["decimals"] = decimals
    t = _targets([expr])
    if instant:
        t[0].update(instant=True, range=False)
    return {"type": "stat", "title": title, "description": desc, "datasource": DS, "targets": t, "fieldConfig": fc,
            "options": {"reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False},
                        "colorMode": "background" if steps else "value", "graphMode": "none",
                        "textMode": "value", "justifyMode": "center"}}


def ts(title, queries, unit="short", desc="", stack=False, bars=False, overrides=None, min0=True):
    custom = {"lineWidth": 2, "fillOpacity": 70 if bars else 10, "showPoints": "never", "spanNulls": True,
              "drawStyle": "bars" if bars else "line", "barAlignment": 0,
              "stacking": {"mode": "normal" if stack else "none", "group": "A"}}
    defaults = {"unit": unit, "custom": custom, "color": {"mode": "palette-classic"}}
    if min0:
        defaults["min"] = 0
    return {"type": "timeseries", "title": title, "description": desc, "datasource": DS,
            "targets": _targets(queries), "fieldConfig": {"defaults": defaults, "overrides": overrides or []},
            "options": {"legend": {"displayMode": "list", "placement": "bottom", "showLegend": True},
                        "tooltip": {"mode": "multi", "sort": "desc"}}}


def bars(title, queries, unit="short", desc="", overrides=None, steps=None):
    """Horizontal bar gauge: one bar per series, value at the end (instant query)."""
    t = _targets(queries)
    for x in t:
        x.update(instant=True, range=False)
    defaults = {"unit": unit, "min": 0, "color": {"mode": "fixed", "fixedColor": "#338ced"} if not steps
                else {"mode": "thresholds"}, "thresholds": _thresholds(steps or [(None, "#338ced")])}
    return {"type": "bargauge", "title": title, "description": desc, "datasource": DS, "targets": t,
            "fieldConfig": {"defaults": defaults, "overrides": overrides or []},
            "options": {"orientation": "horizontal", "displayMode": "basic", "showUnfilled": True,
                        "valueMode": "text", "namePlacement": "left", "sizing": "auto",
                        "reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False}}}


def table(title, expr, desc="", columns=None):
    t = _targets([expr])
    t[0].update(instant=True, range=False, format="table")
    transforms = [{"id": "organize", "options": {"excludeByName": {"Time": True, "__name__": True}, "renameByName": columns or {}}}]
    return {"type": "table", "title": title, "description": desc, "datasource": DS, "targets": t,
            "transformations": transforms, "fieldConfig": {"defaults": {}, "overrides": []},
            "options": {"showHeader": True, "cellHeight": "sm"}}


def text(title, md):
    return {"type": "text", "title": title, "options": {"mode": "markdown", "content": md}}


def logs(title, query, desc=""):
    """Elasticsearch logs panel (newest first)."""
    return {"type": "logs", "title": title, "description": desc, "datasource": ES,
            "targets": [{"refId": "A", "datasource": ES, "query": query, "timeField": "@timestamp",
                         "metrics": [{"id": "1", "type": "logs"}], "bucketAggs": []}],
            "options": {"showTime": True, "wrapLogMessage": True, "sortOrder": "Descending",
                        "enableLogDetails": True, "dedupStrategy": "none", "showLabels": False}}


def log_counts(title, query, desc=""):
    """Log lines per level over time (Elasticsearch count, split by cg.level)."""
    return {"type": "timeseries", "title": title, "description": desc, "datasource": ES,
            "targets": [{"refId": "A", "datasource": ES, "query": query, "timeField": "@timestamp",
                         "metrics": [{"id": "1", "type": "count"}],
                         "bucketAggs": [{"id": "2", "type": "terms", "field": "cg.level",
                                         "settings": {"size": "10", "order": "desc", "orderBy": "_count", "min_doc_count": "1"}},
                                        {"id": "3", "type": "date_histogram", "field": "@timestamp",
                                         "settings": {"interval": "auto", "min_doc_count": "0"}}]}],
            "fieldConfig": {"defaults": {"unit": "short", "min": 0, "custom": {"drawStyle": "bars", "fillOpacity": 70,
                                                                             "stacking": {"mode": "normal", "group": "A"}}},
                            "overrides": []},
            "options": {"legend": {"displayMode": "list", "placement": "bottom", "showLegend": True},
                        "tooltip": {"mode": "multi", "sort": "desc"}}}


def severity_overrides():
    return [{"matcher": {"id": "byName", "options": sev},
             "properties": [{"id": "color", "value": {"mode": "fixed", "fixedColor": c}}]}
            for sev, c in SEVERITY_COLORS.items()]


def dashboard(uid, title, layout: Layout, extra_vars=(), desc=""):
    variables = [{"name": "service", "label": "Service", "type": "query", "datasource": DS,
                  "query": {"query": 'label_values(up{job=~"orchestrator|.*-agent"}, job)', "refId": "svc"},
                  "definition": 'label_values(up{job=~"orchestrator|.*-agent"}, job)',
                  "includeAll": True, "multi": True, "allValue": ".*", "refresh": 2,
                  "current": {"selected": True, "text": ["All"], "value": ["$__all"]}}]
    variables += list(extra_vars)
    return {"uid": uid, "title": title, "description": desc, "tags": ["codeguardian"], "timezone": "browser",
            "schemaVersion": 39, "version": 1, "editable": False, "graphTooltip": 1, "refresh": "30s",
            "time": {"from": "now-24h", "to": "now"}, "templating": {"list": variables},
            "links": [{"title": "CodeGuardian dashboards", "type": "dashboards", "tags": ["codeguardian"],
                       "asDropdown": True, "includeVars": True, "keepTime": True}],
            "annotations": {"list": []}, "panels": layout.panels}


def const_var(name, label, value):
    return {"name": name, "label": label, "type": "textbox", "query": value,
            "current": {"text": value, "value": value}, "hide": 0}


# ===================================================================== 1. Platform Health
def platform_health():
    L = Layout()
    L.row("Is it healthy?")
    L.add(stat("Services up", f'count(up{{{SVC}, job=~"orchestrator|.*-agent"}} == 1) or vector(0)',
               desc="App containers whose metrics endpoint answers (orchestrator + 5 agents)."), 4, 4)
    L.add(stat("Services down", f'count(up{{{SVC}, job=~"orchestrator|.*-agent"}} == 0) or vector(0)',
               steps=[(None, GREEN), (1, RED)]), 4, 4)
    L.add(stat("Request failure rate (5m)",
               f'sum(rate(cg_http_requests_total{{{SVC},status="5xx"}}[5m])) / sum(rate(cg_http_requests_total{{{SVC}}}[5m])) or vector(0)',
               unit="percentunit", decimals=1, steps=[(None, GREEN), (0.01, AMBER), (0.05, RED)]), 4, 4)
    L.add(stat("Firing alerts", 'count(ALERTS{alertstate="firing"}) or vector(0)',
               steps=[(None, GREEN), (1, RED)]), 4, 4)
    L.add(stat("VM CPU", '1 - avg(rate(node_cpu_seconds_total{mode="idle"}[5m]))', unit="percentunit",
               decimals=0, steps=[(None, GREEN), (0.7, AMBER), (0.9, RED)]), 4, 4)
    L.add(stat("VM memory used", '1 - node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes',
               unit="percentunit", decimals=0, steps=[(None, GREEN), (0.8, AMBER), (0.92, RED)]), 4, 4)
    L.row("Requests")
    L.add(ts("Request rate by service", [(f'sum by (job) (rate(cg_http_requests_total{{{SVC}}}[5m]))', "{{job}}")],
             unit="reqps"), 8, 8)
    L.add(ts("Failure rate by service (5xx share)",
             [(f'sum by (job) (rate(cg_http_requests_total{{{SVC},status="5xx"}}[5m])) / sum by (job) (rate(cg_http_requests_total{{{SVC}}}[5m]))', "{{job}}")],
             unit="percentunit"), 8, 8)
    L.add(ts("Responses by status class", [(f'sum by (status) (rate(cg_http_requests_total{{{SVC}}}[5m]))', "{{status}}")],
             unit="reqps", stack=True), 8, 8)
    L.add(ts("p95 request latency by service",
             [(f'histogram_quantile(0.95, sum by (le, job) (rate(cg_http_request_duration_ms_bucket{{{SVC}}}[5m])))', "{{job}}")],
             unit="ms"), 12, 8)
    L.add(table("Availability (up = 1)", 'up{job=~"orchestrator|.*-agent|prometheus|grafana|cadvisor|node"}',
                columns={"job": "Service", "instance": "Target", "Value": "Up"}), 12, 8)
    L.row("Containers and VM")
    L.add(ts("Container CPU (cores)",
             [('sum by (container_label_com_docker_compose_service) (rate(container_cpu_usage_seconds_total{name=~".+"}[5m]))',
               "{{container_label_com_docker_compose_service}}")]), 8, 8)
    L.add(ts("Container memory (working set)",
             [('sum by (container_label_com_docker_compose_service) (container_memory_working_set_bytes{name=~".+"})',
               "{{container_label_com_docker_compose_service}}")], unit="bytes"), 8, 8)
    L.add(bars("Container restarts (selected range)",
               [('sum by (container_label_com_docker_compose_service) (changes(container_start_time_seconds{name=~".+"}[$__range]))',
                 "{{container_label_com_docker_compose_service}}")], steps=[(None, GREEN), (1, AMBER), (3, RED)]), 8, 8)
    L.add(ts("VM CPU / memory / disk",
             [('1 - avg(rate(node_cpu_seconds_total{mode="idle"}[5m]))', "CPU"),
              ('1 - node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes', "Memory"),
              ('1 - node_filesystem_avail_bytes{mountpoint="/"} / node_filesystem_size_bytes{mountpoint="/"}', "Disk /")],
             unit="percentunit"), 12, 8)
    L.add(table("Firing alerts", 'ALERTS{alertstate="firing"}',
                columns={"alertname": "Alert", "severity": "Severity", "job": "Service"}), 12, 8)
    return dashboard("cg-platform", "CodeGuardian · 1. Platform Health", L,
                     desc="Engineers on call: is every container up, are requests failing, is the VM healthy?")


# ===================================================================== 2. Agent Performance
def agent_performance():
    L = Layout()
    L.row("Is it healthy?")
    L.add(stat("Scans (range)", f'sum(increase(cg_scans_total{{{SVC}}}[$__range]))', decimals=0), 4, 4)
    L.add(stat("Scan success rate (range)",
               f'sum(increase(cg_scans_total{{{SVC},status="ok"}}[$__range])) / sum(increase(cg_scans_total{{{SVC}}}[$__range]))',
               unit="percentunit", decimals=0, steps=[(None, RED), (0.9, AMBER), (0.95, GREEN)]), 5, 4)
    L.add(stat("p95 scan duration (range)",
               f'histogram_quantile(0.95, sum by (le) (increase(cg_scan_duration_ms_bucket{{{SVC}}}[$__range])))',
               unit="ms", steps=[(None, GREEN), (300000, AMBER), (600000, RED)]), 5, 4)
    L.add(stat("Scans running now", f'sum(cg_scans_in_progress{{{SVC}}})', decimals=0), 5, 4)
    L.add(stat("Timeouts (range)", f'sum(increase(cg_scans_total{{{SVC},status="timeout"}}[$__range]))', decimals=0,
               steps=[(None, GREEN), (1, RED)]), 5, 4)
    L.row("Scans")
    L.add(ts("Scans per hour by mode and status",
             [(f'sum by (mode, status) (increase(cg_scans_total{{{SVC}}}[1h]))', "{{mode}} · {{status}}")],
             bars=True, stack=True), 12, 8)
    L.add(ts("Scan duration p50 / p95",
             [(f'histogram_quantile(0.5, sum by (le, mode) (rate(cg_scan_duration_ms_bucket{{{SVC}}}[1h])))', "p50 {{mode}}"),
              (f'histogram_quantile(0.95, sum by (le, mode) (rate(cg_scan_duration_ms_bucket{{{SVC}}}[1h])))', "p95 {{mode}}")],
             unit="ms"), 12, 8)
    L.row("Agents and tools")
    L.add(bars("Slowest steps (p95, range)",
               [(f'histogram_quantile(0.95, sum by (le, agent, step) (increase(cg_step_duration_ms_bucket{{{SVC}}}[$__range])))',
                 "{{agent}} · {{step}}")], unit="ms"), 12, 9)
    L.add(bars("Tool-call success rate (range)",
               [(f'sum by (tool) (increase(cg_tool_calls_total{{{SVC},status="ok"}}[$__range])) / sum by (tool) (increase(cg_tool_calls_total{{{SVC}}}[$__range]))',
                 "{{tool}}")], unit="percentunit", steps=[(None, RED), (0.9, AMBER), (0.99, GREEN)]), 12, 9)
    L.add(ts("Retries by component", [(f'sum by (component, error_code) (increase(cg_retries_total{{{SVC}}}[1h]))',
                                       "{{component}} · {{error_code}}")], bars=True, stack=True), 8, 8)
    L.add(ts("Validator rejections by reason", [(f'sum by (reason) (increase(cg_validator_rejected_total{{{SVC}}}[1h]))',
                                                 "{{reason}}")], bars=True, stack=True), 8, 8)
    L.add(stat("Validator rejection rate (range)",
               f'sum(increase(cg_validator_rejected_total{{{SVC}}}[$__range])) / (sum(increase(cg_validator_rejected_total{{{SVC}}}[$__range])) + sum(increase(cg_findings_total{{{SVC}}}[$__range])))',
               unit="percentunit", decimals=0, desc="Rejected candidates / (rejected + reported findings)."), 4, 8)
    L.add(stat("Report rebuilds (range)", f'sum(increase(cg_retries_total{{{SVC},component="report"}}[$__range]))',
               decimals=0, desc="Report regenerated after the Report Validation Agent found defects.",
               steps=[(None, GREEN), (1, AMBER), (5, RED)]), 4, 8)
    return dashboard("cg-agents", "CodeGuardian · 2. Agent Performance", L,
                     desc="Engineers and trainers: scan volume, duration, slow steps, tool health, retries.")


# ===================================================================== 3. LLM Usage and Cost
def llm_cost():
    L = Layout()
    cost = (f'(sum(increase(cg_llm_tokens_total{{{SVC},kind="prompt"}}[{{w}}])) * $price_prompt'
            f' + sum(increase(cg_llm_tokens_total{{{SVC},kind="completion"}}[{{w}}])) * $price_completion) / 1e6')
    L.row("Is it healthy?")
    L.add(stat("Tokens (range)", f'sum(increase(cg_llm_tokens_total{{{SVC}}}[$__range]))', decimals=0), 4, 4)
    L.add(stat("Estimated cost (range)", cost.replace("{w}", "$__range"), unit="currencyUSD", decimals=2), 4, 4)
    L.add(stat("Tokens per scan (range)",
               f'sum(increase(cg_llm_tokens_total{{{SVC}}}[$__range])) / sum(increase(cg_scans_total{{{SVC}}}[$__range]))',
               decimals=0, steps=[(None, GREEN), (150000, AMBER), (300000, RED)]), 4, 4)
    L.add(stat("Cost per scan (range)",
               cost.replace("{w}", "$__range") + f' / sum(increase(cg_scans_total{{{SVC}}}[$__range]))',
               unit="currencyUSD", decimals=3), 4, 4)
    L.add(stat("LLM error rate (range)",
               f'sum(increase(cg_llm_calls_total{{{SVC},status="error"}}[$__range])) / sum(increase(cg_llm_calls_total{{{SVC}}}[$__range]))',
               unit="percentunit", decimals=1, steps=[(None, GREEN), (0.01, AMBER), (0.1, RED)]), 4, 4)
    L.add(stat("Daily tokens vs budget",
               f'sum(increase(cg_llm_tokens_total{{{SVC}}}[1d])) / $daily_token_budget', unit="percentunit", decimals=0,
               steps=[(None, GREEN), (0.8, AMBER), (1, RED)], desc="Last 24 hours / daily_token_budget variable."), 4, 4)
    L.row("Tokens and cost")
    L.add(ts("Tokens per hour by deployment and kind",
             [(f'sum by (deployment, kind) (increase(cg_llm_tokens_total{{{SVC}}}[1h]))', "{{deployment}} · {{kind}}")],
             bars=True, stack=True), 12, 8)
    L.add(bars("Tokens by agent (range)", [(f'sum by (agent) (increase(cg_llm_tokens_total{{{SVC}}}[$__range]))', "{{agent}}")]),
          12, 8)
    L.add(ts("Estimated cost per day", [(cost.replace("{w}", "1d"), "USD / day")], unit="currencyUSD"), 12, 8)
    L.add(ts("Daily tokens vs budget", [(f'sum(increase(cg_llm_tokens_total{{{SVC}}}[1d]))', "actual (rolling 24h)"),
                                        ("vector($daily_token_budget)", "budget")]), 12, 8)
    L.row("Model and retrieval reliability")
    L.add(ts("Model latency p50 / p95 by agent",
             [(f'histogram_quantile(0.5, sum by (le, agent) (rate(cg_llm_latency_ms_bucket{{{SVC}}}[15m])))', "p50 {{agent}}"),
              (f'histogram_quantile(0.95, sum by (le, agent) (rate(cg_llm_latency_ms_bucket{{{SVC}}}[15m])))', "p95 {{agent}}")],
             unit="ms"), 8, 8)
    L.add(ts("LLM errors by code", [(f'sum by (code) (increase(cg_llm_errors_total{{{SVC}}}[15m]))', "{{code}}")],
             bars=True, stack=True), 8, 8)
    L.add(ts("429 and timeout rate",
             [(f'sum(rate(cg_llm_errors_total{{{SVC},code="429"}}[10m])) / sum(rate(cg_llm_calls_total{{{SVC}}}[10m]))', "429"),
              (f'sum(rate(cg_llm_errors_total{{{SVC},code="timeout"}}[10m])) / sum(rate(cg_llm_calls_total{{{SVC}}}[10m]))', "timeout")],
             unit="percentunit"), 8, 8)
    L.add(ts("RAG latency p95", [(f'histogram_quantile(0.95, sum by (le, index) (rate(cg_rag_latency_ms_bucket{{{SVC}}}[15m])))',
                                  "{{index}}")], unit="ms"), 12, 8)
    L.add(ts("RAG empty-result rate",
             [(f'sum by (index) (rate(cg_rag_empty_total{{{SVC}}}[15m])) / sum by (index) (rate(cg_rag_latency_ms_count{{{SVC}}}[15m]))',
               "{{index}}")], unit="percentunit"), 12, 8)
    return dashboard("cg-llm", "CodeGuardian · 3. LLM Usage and Cost", L, extra_vars=[
        const_var("price_prompt", "USD per 1M prompt tokens", "0.25"),
        const_var("price_completion", "USD per 1M completion tokens", "2.00"),
        const_var("daily_token_budget", "Daily token budget", "2000000")],
        desc="Tech lead and finance. Prices are editable variables: check your model's current Azure OpenAI price.")


# ===================================================================== 4. PR Gate and Quality
def pr_gate():
    L = Layout()
    dec = f'sum(increase(cg_pr_decisions_total{{{SVC},decision="{{d}}"}}[$__range]))'
    L.row("Is it healthy?")
    L.add(stat("PRs scanned (range)", f'sum(increase(cg_scans_total{{{SVC},mode="pr"}}[$__range]))', decimals=0), 4, 4)
    L.add(stat("Approved", dec.replace("{d}", "approve"), decimals=0), 3, 4)
    L.add(stat("Approved with warnings", dec.replace("{d}", "warn"), decimals=0), 3, 4)
    L.add(stat("Blocked", dec.replace("{d}", "block"), decimals=0), 3, 4)
    L.add(stat("Fail-closed", dec.replace("{d}", "fail_closed"), decimals=0, steps=[(None, GREEN), (1, AMBER), (3, RED)]),
          3, 4)
    L.add(stat("Block rate (range)",
               f'(sum(increase(cg_pr_decisions_total{{{SVC},decision=~"block|fail_closed"}}[$__range]))) / sum(increase(cg_pr_decisions_total{{{SVC},decision!="override"}}[$__range]))',
               unit="percentunit", decimals=0, steps=[(None, GREEN), (0.3, AMBER), (0.6, RED)]), 4, 4)
    L.add(stat("p95 time to decision", f'histogram_quantile(0.95, sum by (le) (increase(cg_pr_time_to_decision_ms_bucket{{{SVC}}}[$__range])))',
               unit="ms", steps=[(None, GREEN), (180000, AMBER), (300000, RED)], desc="SLO: 95% of PRs decided within 5 minutes."),
          4, 4)
    L.row("Gate")
    L.add(ts("Gate decisions per hour", [(f'sum by (decision) (increase(cg_pr_decisions_total{{{SVC}}}[1h]))', "{{decision}}")],
             bars=True, stack=True), 12, 8)
    L.add(ts("Time to decision p50 / p95",
             [(f'histogram_quantile(0.5, sum by (le) (rate(cg_pr_time_to_decision_ms_bucket{{{SVC}}}[1h])))', "p50"),
              (f'histogram_quantile(0.95, sum by (le) (rate(cg_pr_time_to_decision_ms_bucket{{{SVC}}}[1h])))', "p95")], unit="ms"),
          8, 8)
    L.add(stat("Overrides (range)", dec.replace("{d}", "override"), decimals=0,
               desc="Blocked PRs approved by a reviewer. The reason is in the run record (web UI / Cosmos DB)."), 4, 8)
    L.row("Quality")
    L.add(bars("Findings by severity (range)", [(f'sum by (severity) (increase(cg_findings_total{{{SVC}}}[$__range]))', "{{severity}}")],
               overrides=severity_overrides()), 8, 8)
    L.add(bars("Findings by category (range)", [(f'sum by (category) (increase(cg_findings_total{{{SVC}}}[$__range]))', "{{category}}")]),
          8, 8)
    L.add(bars("New vs still open vs fixed (range)", [(f'sum by (status) (increase(cg_finding_changes_total{{{SVC}}}[$__range]))', "{{status}}")]),
          8, 8)
    L.add(ts("Findings per hour by severity", [(f'sum by (severity) (increase(cg_findings_total{{{SVC}}}[1h]))', "{{severity}}")],
             bars=True, stack=True, overrides=severity_overrides()), 12, 8)
    L.add(ts("Developer feedback per hour", [(f'sum by (type) (increase(cg_feedback_total{{{SVC}}}[1h]))', "{{type}}")],
             bars=True, stack=True), 6, 8)
    L.add(stat("False-positive feedback rate (range)",
               f'sum(increase(cg_feedback_total{{{SVC},type="false_positive"}}[$__range])) / sum(increase(cg_findings_total{{{SVC}}}[$__range]))',
               unit="percentunit", decimals=1, steps=[(None, GREEN), (0.1, AMBER), (0.2, RED)],
               desc="Findings marked false positive / findings reported. Success criterion: at most 20%."), 6, 8)
    L.add(text("Top vulnerable files", "File paths are not used as metric labels (high cardinality and they can "
               "reveal code structure). See **Riskiest files** on the CodeGuardian web UI dashboard, or the scan report."), 24, 3)
    return dashboard("cg-prgate", "CodeGuardian · 4. PR Gate and Quality", L,
                     desc="Tech lead and managers: what the gate decided, how fast, and what it found.")


# ===================================================================== 5. Errors and Logs
def errors():
    L = Layout()
    L.row("Is it healthy?")
    L.add(stat("Errors (range)", f'sum(increase(cg_errors_total{{{SVC}}}[$__range]))', decimals=0,
               steps=[(None, GREEN), (1, AMBER), (10, RED)]), 6, 4)
    L.add(stat("Failed / timed-out scans (range)", f'sum(increase(cg_scans_total{{{SVC},status=~"failed|timeout"}}[$__range]))',
               decimals=0, steps=[(None, GREEN), (1, AMBER), (4, RED)]), 6, 4)
    L.add(stat("Webhook signature failures (range)",
               f'sum(increase(cg_webhook_events_total{{{SVC},outcome="bad_signature"}}[$__range]))', decimals=0,
               steps=[(None, GREEN), (1, AMBER), (6, RED)]), 6, 4)
    L.add(stat("HTTP 5xx (range)", f'sum(increase(cg_http_requests_total{{{SVC},status="5xx"}}[$__range]))', decimals=0,
               steps=[(None, GREEN), (1, AMBER), (10, RED)]), 6, 4)
    L.row("Errors")
    L.add(ts("Errors by code (§7.9 taxonomy)", [(f'sum by (code) (increase(cg_errors_total{{{SVC}}}[15m]))', "{{code}}")],
             bars=True, stack=True), 12, 9)
    L.add(ts("Errors by service", [(f'sum by (job) (increase(cg_errors_total{{{SVC}}}[15m]))', "{{job}}")], bars=True, stack=True),
          12, 9)
    L.add(table("Top error codes (range)", f'topk(10, sum by (code, job) (increase(cg_errors_total{{{SVC}}}[$__range])) > 0)',
                columns={"code": "Error code", "job": "Service", "Value": "Count"}), 8, 9)
    L.add(ts("Failed scans by mode", [(f'sum by (mode, status) (increase(cg_scans_total{{{SVC},status=~"failed|timeout"}}[1h]))',
                                       "{{mode}} · {{status}}")], bars=True, stack=True), 8, 9)
    L.add(ts("Webhook events by outcome", [(f'sum by (outcome) (increase(cg_webhook_events_total{{{SVC}}}[10m]))', "{{outcome}}")],
             bars=True, stack=True), 8, 9)
    L.add(table("5xx by route (range)", f'sum by (job, route) (increase(cg_http_requests_total{{{SVC},status="5xx"}}[$__range])) > 0',
                columns={"job": "Service", "route": "Route", "Value": "5xx"}), 12, 8)
    L.add(log_counts("Log lines by level (ELK)", LOG_FILTER), 12, 8)
    L.row("Logs (Elasticsearch via Filebeat + Logstash)")
    L.add(logs("Recent ERROR / CRITICAL logs", f"{LOG_FILTER} AND cg.level:(ERROR OR CRITICAL)",
               desc="Follow one scan: Log filters (+) at the top -> cg.scan_id = scan-.... Full search: Kibana -> CodeGuardian - Logs."), 24, 10)
    L.add(logs("Security events (webhook signatures, 401s)",
               'cg.service:/${service:regex}/ AND (message:"bad signature" OR http.status:401 OR message:"invalid A2A token")'), 12, 9)
    L.add(logs("All logs (Service + Log filters)", LOG_FILTER), 12, 9)
    return dashboard("cg-errors", "CodeGuardian · 5. Errors and Logs", L,
                     extra_vars=[{"name": "log_filters", "label": "Log filters", "type": "adhoc", "datasource": ES,
                                  "filters": [], "description": "e.g. cg.scan_id = scan-..., cg.level = ERROR"}],
                     desc="Everyone debugging: which errors, where, and the logs of one scan (ELK).")


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    for name, fn in [("1-platform-health", platform_health), ("2-agent-performance", agent_performance),
                     ("3-llm-usage-cost", llm_cost), ("4-pr-gate-quality", pr_gate), ("5-errors-logs", errors)]:
        (OUT / f"{name}.json").write_text(json.dumps(fn(), indent=2), encoding="utf-8")
        print(f"wrote {name}.json")


if __name__ == "__main__":
    main()
