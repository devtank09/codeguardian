#!/usr/bin/env bash
# One-shot ELK setup (runs in the "elk-setup" container, idempotent):
#  - kibana_system password, least-privilege users for Logstash (write) and Grafana (read)
#  - 7-day retention (ILM) + index template with explicit mappings for codeguardian-logs-*
#  - Kibana data view, saved searches and a logs dashboard
set -euo pipefail
ES=http://elasticsearch:9200; KB=http://kibana:5601
AUTH="elastic:${ELASTIC_PASSWORD}"
es() { curl -sS -f -u "$AUTH" -H 'Content-Type: application/json' "$@"; }

echo "waiting for Elasticsearch..."
until curl -s -u "$AUTH" "$ES/_cluster/health" | grep -q '"status":"\(green\|yellow\)"'; do sleep 5; done

es -X POST "$ES/_security/user/kibana_system/_password" -d "{\"password\":\"${KIBANA_SYSTEM_PASSWORD}\"}" >/dev/null
es -X PUT "$ES/_security/role/codeguardian_logs_writer" -d '{
  "cluster": ["monitor"],
  "indices": [{"names": ["codeguardian-logs-*"], "privileges": ["create_index", "create_doc", "write", "auto_configure"]}]}' >/dev/null
es -X PUT "$ES/_security/role/codeguardian_logs_reader" -d '{
  "cluster": ["monitor"],
  "indices": [{"names": ["codeguardian-logs-*"], "privileges": ["read", "view_index_metadata"]}]}' >/dev/null
es -X PUT "$ES/_security/user/logstash_writer" -d "{\"password\":\"${LOGSTASH_WRITER_PASSWORD}\",\"roles\":[\"codeguardian_logs_writer\"]}" >/dev/null
es -X PUT "$ES/_security/user/grafana_reader" -d "{\"password\":\"${GRAFANA_ES_PASSWORD}\",\"roles\":[\"codeguardian_logs_reader\"]}" >/dev/null
echo "users and roles ok"

# §7.12 retention: delete log indices after 7 days
es -X PUT "$ES/_ilm/policy/codeguardian-logs" -d '{"policy":{"phases":{
  "hot":{"actions":{}}, "delete":{"min_age":"7d","actions":{"delete":{}}}}}}' >/dev/null
es -X PUT "$ES/_index_template/codeguardian-logs" -d '{
  "index_patterns": ["codeguardian-logs-*"],
  "template": {
    "settings": {"number_of_shards": 1, "number_of_replicas": 0, "index.lifecycle.name": "codeguardian-logs"},
    "mappings": {"properties": {
      "@timestamp": {"type": "date"},
      "message": {"type": "text"},
      "cg": {"properties": {
        "level": {"type": "keyword"}, "service": {"type": "keyword"}, "logger": {"type": "keyword"},
        "scan_id": {"type": "keyword"}, "event": {"type": "text"}, "exception": {"type": "text"}}},
      "log": {"properties": {"level": {"type": "keyword"}}},
      "trace": {"properties": {"id": {"type": "keyword"}}},
      "span": {"properties": {"id": {"type": "keyword"}}},
      "http": {"properties": {"method": {"type": "keyword"}, "status": {"type": "integer"}}},
      "url": {"properties": {"path": {"type": "keyword"}}},
      "container": {"properties": {"name": {"type": "keyword"}}}}}}}' >/dev/null
echo "retention + index template ok"

echo "waiting for Kibana..."
until curl -s -u "$AUTH" "$KB/api/status" | grep -q '"level":"available"'; do sleep 5; done
curl -sS -f -u "$AUTH" -H 'kbn-xsrf: true' -X POST "$KB/api/saved_objects/_import?overwrite=true" \
  -F file=@/setup/kibana/saved_objects.ndjson > /tmp/import.json
grep -q '"success":true' /tmp/import.json || { echo "Kibana import failed:"; cat /tmp/import.json; exit 1; }
echo "Kibana saved objects ok ($(grep -o '"successCount":[0-9]*' /tmp/import.json))"
echo "ELK setup complete"
