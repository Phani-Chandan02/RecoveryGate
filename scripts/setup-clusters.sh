#!/usr/bin/env bash
# Cluster setup script — creates source and recovery kind clusters.
# Run from the repository root.
# Prerequisites: kind, kubectl, helm installed.

set -euo pipefail

echo "=== RecoveryGate — Cluster Setup ==="

echo ""
echo "--- Creating source cluster ---"
kind create cluster --config infrastructure/kubernetes/source-cluster/kind-config.yaml
echo "Source cluster ready."

echo ""
echo "--- Creating recovery cluster (Calico-ready, default CNI disabled) ---"
kind create cluster --config infrastructure/kubernetes/recovery-cluster/kind-config-calico.yaml
echo "Recovery cluster ready."

echo ""
echo "--- Saving kubeconfigs ---"
kind get kubeconfig --name recoverygate-source > infrastructure/kubernetes/source-cluster/kubeconfig.yaml
kind get kubeconfig --name recoverygate-recovery > infrastructure/recovery-environment/kubeconfig.yaml

echo ""
echo "--- Installing Calico CNI on recovery cluster ---"
bash infrastructure/kubernetes/recovery-cluster/install-calico.sh infrastructure/recovery-environment/kubeconfig.yaml

echo ""
echo "--- Configuring local PV StorageClass for Velero FS backup ---"
kubectl --kubeconfig infrastructure/kubernetes/source-cluster/kubeconfig.yaml annotate sc standard defaultVolumeType=local --overwrite
kubectl --kubeconfig infrastructure/recovery-environment/kubeconfig.yaml annotate sc standard defaultVolumeType=local --overwrite

echo ""
echo "--- Connecting MinIO to kind network (if running) ---"
docker network connect kind recoverygate-minio 2>/dev/null || true

echo ""
echo "--- Verifying clusters ---"
kubectl --kubeconfig infrastructure/kubernetes/source-cluster/kubeconfig.yaml get nodes
kubectl --kubeconfig infrastructure/recovery-environment/kubeconfig.yaml get nodes

echo ""
echo "=== Clusters ready ==="
echo "Source kubeconfig:   infrastructure/kubernetes/source-cluster/kubeconfig.yaml"
echo "Recovery kubeconfig: infrastructure/recovery-environment/kubeconfig.yaml"
echo ""
echo "IMPORTANT: These kubeconfig files contain cluster credentials."
echo "They are gitignored and must NOT be committed."
