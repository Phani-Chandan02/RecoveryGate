#!/usr/bin/env bash
# WordPress + MariaDB target workload deployment script for RecoveryGate source cluster.
# Run from the repository root AFTER setup-clusters.sh and install-velero.sh.
set -euo pipefail

KUBECONFIG_PATH="${KUBECONFIG_PATH:-infrastructure/kubernetes/source-cluster/kubeconfig.yaml}"
WP_ADMIN_USER="${WP_ADMIN_USER:-wpadmin}"
WP_ADMIN_PASSWORD="${WP_ADMIN_PASSWORD:?WP_ADMIN_PASSWORD must be set}"
WP_DB_USER="${WP_DB_USER:-wpuser}"
WP_DB_PASSWORD="${WP_DB_PASSWORD:?WP_DB_PASSWORD must be set}"
WP_DB_ROOT_PASSWORD="${WP_DB_ROOT_PASSWORD:?WP_DB_ROOT_PASSWORD must be set}"
WP_DB_NAME="${WP_DB_NAME:-wordpress}"

echo "=== Deploying WordPress + MariaDB to source cluster ==="
kubectl --kubeconfig "$KUBECONFIG_PATH" create namespace wordpress --dry-run=client -o yaml | \
  kubectl --kubeconfig "$KUBECONFIG_PATH" apply -f -

kubectl --kubeconfig "$KUBECONFIG_PATH" -n wordpress create secret generic wordpress-db-secret \
  --from-literal=root-password="${WP_DB_ROOT_PASSWORD}" \
  --from-literal=database="${WP_DB_NAME}" \
  --from-literal=username="${WP_DB_USER}" \
  --from-literal=password="${WP_DB_PASSWORD}" \
  --dry-run=client -o yaml | kubectl --kubeconfig "$KUBECONFIG_PATH" apply -f -

kubectl --kubeconfig "$KUBECONFIG_PATH" apply -f infrastructure/kubernetes/workloads/wordpress/wordpress-stack.yaml

echo "=== Waiting for MariaDB and WordPress Deployments ==="
kubectl --kubeconfig "$KUBECONFIG_PATH" -n wordpress rollout status deployment/mariadb --timeout=240s
kubectl --kubeconfig "$KUBECONFIG_PATH" -n wordpress rollout status deployment/wordpress --timeout=240s

echo "=== WordPress pods and PVCs ==="
kubectl --kubeconfig "$KUBECONFIG_PATH" -n wordpress get pods,pvc,svc,networkpolicy
