#!/usr/bin/env bash
# Copy the code + .env.vm to the VM and (re)start every container. Safe to re-run for updates.
#   VM_IP=<public ip> ./deploy/vm/deploy_to_vm.sh
set -euo pipefail
cd "$(dirname "$0")/../.."
: "${VM_IP:?set VM_IP to the VM public IP}"
ADMIN_USER=${ADMIN_USER:-azureuser}
DEST=/opt/codeguardian
[ -f .env.vm ] || { echo ".env.vm not found - run deploy/vm/create_azure_resources.sh first"; exit 1; }

echo "== Waiting for cloud-init (Docker install) to finish on the VM"
ssh -o StrictHostKeyChecking=accept-new "$ADMIN_USER@$VM_IP" "cloud-init status --wait >/dev/null; docker --version"

echo "== Packaging code (no .env, .venv, .data, caches or PDFs)"
PKG=$(mktemp -d)/codeguardian.tgz
tar --exclude=./.venv --exclude=./.data --exclude=./.env --exclude=./.env.vm --exclude='*/__pycache__' \
    --exclude=./.ruff_cache --exclude=./.pytest_cache --exclude='*.pdf' -czf "$PKG" .
scp -q "$PKG" "$ADMIN_USER@$VM_IP:/tmp/codeguardian.tgz"
scp -q .env.vm "$ADMIN_USER@$VM_IP:/tmp/codeguardian.env"
rm -f "$PKG"

echo "== Building and starting containers on the VM (first build takes several minutes)"
ssh "$ADMIN_USER@$VM_IP" bash -s <<EOF
set -euo pipefail
mkdir -p $DEST && tar -xzf /tmp/codeguardian.tgz -C $DEST && rm /tmp/codeguardian.tgz
install -m 600 /tmp/codeguardian.env $DEST/.env && rm /tmp/codeguardian.env
cd $DEST
docker compose up -d --build
docker compose exec -T prometheus promtool check config /etc/prometheus/prometheus.yml
docker compose ps --format 'table {{.Service}}\t{{.Status}}'
EOF

echo "== Loading the RAG knowledge base into Azure AI Search"
ssh "$ADMIN_USER@$VM_IP" "cd $DEST && docker compose exec -T orchestrator python -m rag.ingest"

echo
echo "Web UI + API : http://$VM_IP:8000   (API key: API_KEY in .env.vm)"
echo "Grafana      : http://$VM_IP:3000   (admin / GRAFANA_ADMIN_PASSWORD in .env.vm)"
echo "Kibana       : http://$VM_IP:5601   (elastic / ELASTIC_PASSWORD in .env.vm) -> Dashboards -> CodeGuardian - Logs"
echo "Prometheus   : ssh -L 9090:localhost:9090 $ADMIN_USER@$VM_IP  then open http://localhost:9090"
