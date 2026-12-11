#!/usr/bin/env bash
# Gitea proof-of-concept deployment script.
# Deploys Gitea + PostgreSQL to the source cluster for backup/restore testing.
# Run AFTER setup-clusters.sh and install-velero.sh.

set -euo pipefail

KUBECONFIG_PATH="infrastructure/kubernetes/source-cluster/kubeconfig.yaml"
export KUBECONFIG="$KUBECONFIG_PATH"

echo "=== Deploying Gitea + PostgreSQL to source cluster ==="

# Add Gitea Helm repo
helm repo add gitea-charts https://dl.gitea.com/charts/
helm repo update

GITEA_ADMIN_USER="${GITEA_ADMIN_USER:-rgadmin}"
GITEA_ADMIN_PASSWORD="${GITEA_ADMIN_PASSWORD:?GITEA_ADMIN_PASSWORD must be set}"
GITEA_PG_PASSWORD="${GITEA_PG_PASSWORD:?GITEA_PG_PASSWORD must be set}"

# Deploy single-instance Gitea + PostgreSQL with local PVCs
helm upgrade --install gitea gitea-charts/gitea \
  --namespace gitea \
  --create-namespace \
  --set "gitea.admin.username=${GITEA_ADMIN_USER}" \
  --set "gitea.admin.password=${GITEA_ADMIN_PASSWORD}" \
  --set gitea.admin.email=rgadmin@recoverygate.org \
  --set postgresql-ha.enabled=false \
  --set postgresql.enabled=true \
  --set "postgresql.global.postgresql.auth.password=${GITEA_PG_PASSWORD}" \
  --set postgresql.global.postgresql.auth.database=gitea \
  --set postgresql.global.postgresql.auth.username=gitea \
  --set postgresql.primary.persistence.enabled=true \
  --set postgresql.primary.persistence.size=2Gi \
  --set valkey-cluster.enabled=false \
  --set valkey.enabled=false \
  --set persistence.enabled=true \
  --set persistence.size=2Gi \
  --set test.enabled=false \
  --wait \
  --timeout=420s

echo ""
echo "=== Waiting for Gitea to be ready ==="
kubectl rollout status deployment/gitea -n gitea --timeout=300s

echo ""
echo "=== Creating test repository via Gitea API ==="
# Wait for service to be ready
sleep 15

# Port-forward for setup (run in background)
kubectl port-forward svc/gitea-http 3001:3000 -n gitea &
PF_PID=$!
sleep 5

# Create a test repository
curl -s -X POST "http://localhost:3001/api/v1/user/repos" \
  -H "Content-Type: application/json" \
  -u "${GITEA_ADMIN_USER}:${GITEA_ADMIN_PASSWORD}" \
  -d '{"name":"test-repository","description":"RecoveryGate test repository","private":false,"auto_init":true}' \
  | python3 -m json.tool

# Kill port-forward
kill $PF_PID 2>/dev/null || true

echo ""
echo "=== Gitea deployment complete ==="
kubectl get pods -n gitea
kubectl get pvc -n gitea
