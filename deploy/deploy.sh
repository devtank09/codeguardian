#!/usr/bin/env bash
# Repeatable deployment of CodeGuardian AI to Azure Container Apps (Phase 1 + Phase 12).
# Usage: RG=rg-codeguardian-dev LOC=centralindia CHAT_MODEL=gpt-4o CHAT_VERSION=2024-11-20 \
#        EMBED_MODEL=text-embedding-3-small EMBED_VERSION=1 ./deploy/deploy.sh
# Secrets: put GITHUB_WEBHOOK_SECRET, GITHUB_TOKEN and A2A_TOKEN into Key Vault before step 5.
set -euo pipefail
RG=${RG:-rg-codeguardian-dev}; LOC=${LOC:-centralindia}; SUF=${SUF:-$RANDOM}
ACR=acrcodeguard$SUF; AOAI=aoai-codeguard$SUF; SRCH=srch-codeguard$SUF; COSMOS=cosmos-codeguard$SUF
ST=stcodeguard$SUF; KV=kv-codeguard$SUF; ENV=cae-codeguardian; ID=id-codeguard
TAG=$(git rev-parse --short HEAD 2>/dev/null || echo v1)

echo "== 1. Foundation"
az group create -n $RG -l $LOC -o none
az acr create -g $RG -n $ACR --sku Basic -o none
az monitor log-analytics workspace create -g $RG -n law-codeguardian -o none
LAW_ID=$(az monitor log-analytics workspace show -g $RG -n law-codeguardian --query customerId -o tsv)
LAW_KEY=$(az monitor log-analytics workspace get-shared-keys -g $RG -n law-codeguardian --query primarySharedKey -o tsv)
az containerapp env create -g $RG -n $ENV -l $LOC --logs-workspace-id $LAW_ID --logs-workspace-key $LAW_KEY -o none

echo "== 2. Azure OpenAI, AI Search, Cosmos DB, Storage, Key Vault"
az cognitiveservices account create -g $RG -n $AOAI --kind OpenAI --sku S0 -l $LOC --custom-domain $AOAI -o none
az cognitiveservices account deployment create -g $RG -n $AOAI --deployment-name chat \
  --model-name ${CHAT_MODEL:?} --model-version ${CHAT_VERSION:?} --model-format OpenAI --sku-name Standard --sku-capacity 30 -o none
az cognitiveservices account deployment create -g $RG -n $AOAI --deployment-name embed \
  --model-name ${EMBED_MODEL:?} --model-version ${EMBED_VERSION:?} --model-format OpenAI --sku-name Standard --sku-capacity 30 -o none
az search service create -g $RG -n $SRCH --sku basic --auth-options aadOrApiKey -o none
az cosmosdb create -g $RG -n $COSMOS -o none
az storage account create -g $RG -n $ST --sku Standard_LRS --allow-blob-public-access false -o none
az keyvault create -g $RG -n $KV --enable-rbac-authorization true -o none

echo "== 3. Managed identity + least-privilege roles"
az identity create -g $RG -n $ID -o none
PID=$(az identity show -g $RG -n $ID --query principalId -o tsv)
IDENTITY_ID=$(az identity show -g $RG -n $ID --query id -o tsv)
CLIENT_ID=$(az identity show -g $RG -n $ID --query clientId -o tsv)
scope() { az resource show -g $RG -n "$1" --resource-type "$2" --query id -o tsv; }
az role assignment create --assignee-object-id $PID --assignee-principal-type ServicePrincipal --role "Cognitive Services OpenAI User" --scope $(scope $AOAI Microsoft.CognitiveServices/accounts) -o none
az role assignment create --assignee-object-id $PID --assignee-principal-type ServicePrincipal --role "Search Index Data Contributor" --scope $(scope $SRCH Microsoft.Search/searchServices) -o none
az role assignment create --assignee-object-id $PID --assignee-principal-type ServicePrincipal --role "Search Service Contributor" --scope $(scope $SRCH Microsoft.Search/searchServices) -o none
az role assignment create --assignee-object-id $PID --assignee-principal-type ServicePrincipal --role "Storage Blob Data Contributor" --scope $(scope $ST Microsoft.Storage/storageAccounts) -o none
az role assignment create --assignee-object-id $PID --assignee-principal-type ServicePrincipal --role "Key Vault Secrets User" --scope $(scope $KV Microsoft.KeyVault/vaults) -o none
az role assignment create --assignee-object-id $PID --assignee-principal-type ServicePrincipal --role AcrPull --scope $(scope $ACR Microsoft.ContainerRegistry/registries) -o none
az cosmosdb sql role assignment create -g $RG -a $COSMOS --role-definition-id 00000000-0000-0000-0000-000000000002 \
  --principal-id $PID --scope "/" -o none

AOAI_ENDPOINT=https://$AOAI.openai.azure.com/
SEARCH_ENDPOINT=https://$SRCH.search.windows.net
COSMOS_ENDPOINT=$(az cosmosdb show -g $RG -n $COSMOS --query documentEndpoint -o tsv)
BLOB_URL=https://$ST.blob.core.windows.net
az storage container create --account-name $ST -n reports --auth-mode login -o none || true

echo "== 4. Build images with ACR Tasks (tag $TAG)"
az acr build -r $ACR -t codeguardian-agent:$TAG -f deploy/Dockerfile.agent . -o none
az acr build -r $ACR -t codeguardian-analysis:$TAG -f deploy/Dockerfile.analysis . -o none

echo "== 5. Container Apps (orchestrator external, agents internal)"
KVURI=https://$KV.vault.azure.net/secrets
COMMON_ENV="AZURE_CLIENT_ID=$CLIENT_ID AZURE_OPENAI_ENDPOINT=$AOAI_ENDPOINT AZURE_OPENAI_CHAT_DEPLOYMENT=chat \
AZURE_OPENAI_EMBED_DEPLOYMENT=embed AZURE_SEARCH_ENDPOINT=$SEARCH_ENDPOINT COSMOS_ENDPOINT=$COSMOS_ENDPOINT \
BLOB_ACCOUNT_URL=$BLOB_URL A2A_TOKEN=secretref:a2a-token GITHUB_DRY_RUN=false GITHUB_TOKEN=secretref:github-token"
SECRETS="a2a-token=keyvaultref:$KVURI/a2a-token,identityref:$IDENTITY_ID github-token=keyvaultref:$KVURI/github-token,identityref:$IDENTITY_ID"

deploy_app() { # name image service ingress
  az containerapp create -g $RG -n $1 --environment $ENV --image $ACR.azurecr.io/$2:$TAG \
    --registry-server $ACR.azurecr.io --registry-identity $IDENTITY_ID --user-assigned $IDENTITY_ID \
    --target-port 8000 --ingress $4 --min-replicas 1 --max-replicas 5 --scale-rule-name http \
    --scale-rule-type http --scale-rule-http-concurrency 20 --secrets $SECRETS $5 \
    --env-vars SERVICE=$3 $COMMON_ENV ${6:-} -o none
}
deploy_app scanner-agent codeguardian-analysis services.scanner.main:app internal
deploy_app validator-agent codeguardian-agent services.validator.main:app internal
deploy_app report-agent codeguardian-agent services.report.main:app internal
deploy_app report-validator-agent codeguardian-agent services.report_validator.main:app internal
deploy_app pr-gate-agent codeguardian-agent services.pr_gate.main:app internal
fqdn() { az containerapp show -g $RG -n $1 --query properties.configuration.ingress.fqdn -o tsv; }
deploy_app orchestrator codeguardian-agent orchestrator.main:app external \
  "webhook-secret=keyvaultref:$KVURI/github-webhook-secret,identityref:$IDENTITY_ID api-key=keyvaultref:$KVURI/api-key,identityref:$IDENTITY_ID" \
  "GITHUB_WEBHOOK_SECRET=secretref:webhook-secret API_KEY=secretref:api-key \
SCANNER_AGENT_URL=https://$(fqdn scanner-agent) VALIDATOR_AGENT_URL=https://$(fqdn validator-agent) \
REPORT_AGENT_URL=https://$(fqdn report-agent) REPORT_VALIDATOR_AGENT_URL=https://$(fqdn report-validator-agent) \
PR_GATE_AGENT_URL=https://$(fqdn pr-gate-agent)"
ORCH=$(fqdn orchestrator)
az containerapp update -g $RG -n orchestrator --set-env-vars PUBLIC_BASE_URL=https://$ORCH -o none

echo "== 6. Load the RAG knowledge base"
AZURE_OPENAI_ENDPOINT=$AOAI_ENDPOINT AZURE_SEARCH_ENDPOINT=$SEARCH_ENDPOINT python -m rag.ingest

echo "Done. Webhook URL: https://$ORCH/webhooks/github"
