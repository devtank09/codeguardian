# Deploy CodeGuardian AI to one Azure VM (app + Prometheus + Grafana)

Everything runs with `docker compose` on one Ubuntu VM: the orchestrator, 5 agent services, Prometheus,
Grafana, cAdvisor, node-exporter, and the ELK stack for logs (Elasticsearch, Logstash, Kibana, Filebeat). The AI services (Azure OpenAI, AI Search, Cosmos DB, Blob) stay
managed Azure services.

```
 Your PC ──SSH 22 / HTTP 8000 / HTTP 3000 (your IP only)──► Azure VM (Ubuntu 24.04, Docker)
                                                              ├─ orchestrator :8000 ─ A2A ─ 5 agents
                                                              ├─ prometheus (127.0.0.1:9090)
                                                              ├─ grafana :3000
                                                              └─ cadvisor, node-exporter
      VM ──HTTPS──► Azure OpenAI (Foundry) · AI Search · Cosmos DB (NoSQL) · Storage (Blob)
```

## Azure resources to create

| # | Resource | Setting | Why |
|---|---|---|---|
| 1 | Resource group | `rg-codeguardian` | Holds everything; delete it to remove everything |
| 2 | Azure OpenAI / Foundry resource (AIServices, S0) | deployments `gpt-5-mini` and `text-embedding-3-small` | LLM reasoning + RAG embeddings |
| 3 | Azure AI Search | Free (or Basic if your free one is used) | RAG index `codeguardian-kb` |
| 4 | Azure Cosmos DB for NoSQL | Serverless | Memory: runs, findings history, feedback, overrides |
| 5 | Storage account (StorageV2, LRS) | public blob access off | Report files (container `reports`, created by the app) |
| 6 | Virtual machine, Ubuntu 24.04 LTS | `Standard_D4s_v5` (4 vCPU, **16 GB**) or `Standard_B4ms`; 64 GB disk. ELK needs about 3 GB, so 8 GB is too tight | Runs all containers |
| — | Created with the VM | VNet + subnet, NSG, static public IP, NIC, OS disk | Networking |
| 7 | Optional: budget on the resource group | alerts at 80% and 100% | §7.7 cost alert |

**Not needed any more** (they were for Container Apps): Container Registry, Container Apps environment,
Log Analytics, Application Insights, managed identity, Key Vault. Grafana and Prometheus run as containers,
so you don't need Azure Managed Grafana either.

Cosmos DB database/containers and the Blob container are created by the app on first use.

## Option A: scripted (recommended, repeatable)

Run from **Git Bash** on your PC in the project folder (Azure CLI is installed):

```bash
az login
az account set --subscription "<your subscription>"

# 1) Create all resources + write .env.vm (keys pulled straight from Azure, never typed or pasted)
MYIP=<your public IP> ./deploy/vm/create_azure_resources.sh
#    optional: LOC=swedencentral  VM_SIZE=Standard_B2ms  SEARCH_SKU=basic

# 2) Copy the code + .env.vm to the VM, build, start, check the Prometheus config, load the RAG index
VM_IP=<ip printed by step 1> ./deploy/vm/deploy_to_vm.sh
```

Find your public IP by searching "what is my IP" in a browser. If it changes, update the 3 NSG rules
(`allow-22-myip`, `allow-8000-myip`, `allow-3000-myip`) in the portal.

If a model deployment fails because of region or version, create it in the Foundry portal instead
(same deployment names), then re-run step 1 with the same `SUF=<suffix>` printed at the start. It reuses
the existing resources.

## Option B: portal (what the script does)

1. Create the resource group.
2. Create a Foundry / Azure OpenAI resource and deploy `gpt-5-mini` and `text-embedding-3-small`
   (deployment names = model names).
3. Create AI Search (Free), Cosmos DB for NoSQL (**Serverless**) and a Storage account (StorageV2, LRS,
   *Allow blob anonymous access* = off).
4. Create the VM: Ubuntu Server 24.04 LTS, size D2s_v5 or B2ms, SSH key authentication, 64 GB disk.
   Under **Advanced → Custom data**, paste `deploy/vm/cloud-init.yaml` (it installs Docker).
5. In the VM's **Network security group**, add inbound rules for TCP 22, 8000, 3000 and 5601 with **source = your IP**.
   Do not open 9090 or 9200.
6. Build `.env.vm` from `.env.example` with the new endpoints and keys (see the variable list below). Generate
   new random values for `API_KEY`, `A2A_TOKEN`, `GITHUB_WEBHOOK_SECRET` and `GRAFANA_ADMIN_PASSWORD`, and set
   `PUBLIC_BASE_URL=http://<vm-ip>:8000`.
7. Run `VM_IP=<vm-ip> ./deploy/vm/deploy_to_vm.sh`, or by hand:
   ```bash
   scp -r <project files> azureuser@<vm-ip>:/opt/codeguardian     # without .venv, .data, .env
   scp .env.vm azureuser@<vm-ip>:/opt/codeguardian/.env
   ssh azureuser@<vm-ip>
   cd /opt/codeguardian && chmod 600 .env
   docker compose up -d --build
   docker compose exec orchestrator python -m rag.ingest
   ```

### `.env.vm` values

| Variable | From |
|---|---|
| `AZURE_OPENAI_ENDPOINT` / `AZURE_OPENAI_API_KEY` | Foundry resource → Keys and Endpoint (endpoint **without** `/openai/v1`) |
| `AZURE_OPENAI_CHAT_DEPLOYMENT` / `AZURE_OPENAI_EMBED_DEPLOYMENT` | `gpt-5-mini` / `text-embedding-3-small` |
| `AZURE_SEARCH_ENDPOINT` / `AZURE_SEARCH_API_KEY` | Search → Overview URL / Keys → primary admin key |
| `COSMOS_ENDPOINT` / `COSMOS_KEY` | Cosmos → Keys → URI / primary key |
| `BLOB_CONNECTION_STRING` | Storage → Access keys → connection string |
| `API_KEY`, `A2A_TOKEN`, `GITHUB_WEBHOOK_SECRET`, `GRAFANA_ADMIN_PASSWORD`, `ELASTIC_PASSWORD`, `KIBANA_SYSTEM_PASSWORD`, `LOGSTASH_WRITER_PASSWORD`, `GRAFANA_ES_PASSWORD`, `KIBANA_ENCRYPTION_KEY` | New random values, one each (`python -c "import secrets;print(secrets.token_urlsafe(32))"`) |
| `PUBLIC_BASE_URL` | `http://<vm-ip>:8000` |

Leave the `*_AGENT_URL` and `METRICS_PORT` values empty: docker-compose sets them.

## Verify

| Check | How |
|---|---|
| Containers running | `ssh azureuser@<vm-ip> "cd /opt/codeguardian && docker compose ps -a"` (14 services `Up`; `elk-setup` shows `Exited (0)`, which is expected) |
| Kibana | `http://<vm-ip>:5601`, log in as `elastic` with `ELASTIC_PASSWORD`, then **Dashboards → CodeGuardian - Logs** |
| Jaeger (traces) | `ssh -L 16686:localhost:16686 azureuser@<vm-ip>`, open `http://localhost:16686`. Or use Grafana Explore → *Jaeger traces* |
| API health | `http://<vm-ip>:8000/health` returns `{"status":"ok"}` |
| Web UI | `http://<vm-ip>:8000`, then enter `API_KEY` from `.env.vm` |
| Grafana | `http://<vm-ip>:3000`, log in as `admin` with `GRAFANA_ADMIN_PASSWORD`, then **Dashboards → CodeGuardian AI** |
| Prometheus targets | `ssh -L 9090:localhost:9090 azureuser@<vm-ip>`, open `http://localhost:9090/targets`: all targets UP |
| Alert rules loaded | `http://localhost:9090/alerts` (11 rules) |
| Metrics port private | `http://<vm-ip>:9464/metrics` must **not** load from your PC |

Then generate dashboard data (§16 checkpoint: at least 10 scans and 3 PRs). Use the web UI New-scan
presets (sample repo and sample PR) and the vulpy repo, and run the incident drill in `monitoring/runbook.md`.

## Update after a code change

```bash
VM_IP=<vm-ip> ./deploy/vm/deploy_to_vm.sh     # copies code again and rebuilds only what changed
```

## Cost and clean-up

* The script sets daily **auto-shutdown at 18:30 UTC**. Start the VM with `az vm start -g rg-codeguardian -n vm-codeguardian`.
* Stop paying for compute when you're not using it: `az vm deallocate -g rg-codeguardian -n vm-codeguardian`.
* Remove everything after the project: `az group delete -n rg-codeguardian` (permanent).

## Security notes

* Only your IP can reach SSH, the API, Grafana and Kibana. Prometheus, Elasticsearch and the metrics ports aren't reachable from outside.
* `.env` on the VM is `chmod 600`, isn't in the image (Dockerfiles copy source folders only) and isn't in git.
* Traffic to 8000 and 3000 is plain HTTP. That's acceptable only because the NSG limits it to your IP.
  For a GitHub webhook, or wider access, put HTTPS in front (for example a Caddy container with the VM's
  DNS name) and open 8000/443 to GitHub's hook IP ranges only (`https://api.github.com/meta`, `hooks`).
* Hardening option: give the VM a system-assigned managed identity with the roles from `deploy/deploy.sh`
  and leave the key variables empty. The app then uses `DefaultAzureCredential`.
