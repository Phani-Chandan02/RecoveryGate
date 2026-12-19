#!/usr/bin/env bash
# Controlled Calico CNI installer for a kind cluster created with disableDefaultCNI: true.
# Usage: ./install-calico.sh <path-to-kubeconfig>
set -euo pipefail

KUBECONFIG_PATH="${1:-infrastructure/recovery-environment/calico-eval-kubeconfig.yaml}"
CALICO_VERSION="${CALICO_VERSION:-v3.29.1}"

echo "=== Installing Project Calico (${CALICO_VERSION}) using ${KUBECONFIG_PATH} ==="
kubectl --kubeconfig "${KUBECONFIG_PATH}" apply -f \
  "https://raw.githubusercontent.com/projectcalico/calico/${CALICO_VERSION}/manifests/calico.yaml"

echo "=== Waiting for calico-node and calico-kube-controllers ==="
kubectl --kubeconfig "${KUBECONFIG_PATH}" -n kube-system rollout status daemonset/calico-node --timeout=240s
kubectl --kubeconfig "${KUBECONFIG_PATH}" -n kube-system rollout status deployment/calico-kube-controllers --timeout=240s
kubectl --kubeconfig "${KUBECONFIG_PATH}" get nodes -o wide
