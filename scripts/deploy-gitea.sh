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

# Deploy
helm upgrade --install gitea gitea-charts/gitea \
  --namespace gitea \
  --create-namespace \
  --set gitea.admin.username=recoverygate-admin \
  --set gitea.admin.password=RecoveryGate2024! \
  --set gitea.admin.email=admin@recoverygate.local \
  --set postgresql.enabled=true \
  --set persistence.enabled=true \
  --set persistence.size=2Gi \
  --wait \
  --timeout=300s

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
  -u "recoverygate-admin:RecoveryGate2024!" \
  -d '{"name":"test-repository","description":"RecoveryGate test repository","private":false,"auto_init":true}' \
  | python3 -m json.tool

# Kill port-forward
kill $PF_PID 2>/dev/null || true

echo ""
echo "=== Gitea deployment complete ==="
kubectl get pods -n gitea
kubectl get pvc -n gitea
