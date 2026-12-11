#!/bin/bash
# Velero installation script for local development
# Prerequisites: kubectl configured for target cluster, MinIO reachable from cluster pods.
# Run from the repository root.
set -euo pipefail

# Inside a kind container on Docker Desktop, host.docker.internal:9000 reaches host MinIO,
# or attach MinIO to the kind Docker network and use http://recoverygate-minio:9000.
MINIO_ENDPOINT="${MINIO_ENDPOINT:-http://recoverygate-minio:9000}"
MINIO_PUBLIC_URL="${MINIO_PUBLIC_URL:-http://127.0.0.1:9000}"
MINIO_ACCESS_KEY="${MINIO_ACCESS_KEY:?MINIO_ACCESS_KEY must be set}"
MINIO_SECRET_KEY="${MINIO_SECRET_KEY:?MINIO_SECRET_KEY must be set}"
VELERO_BUCKET="${MINIO_BUCKET:-velero}"
VELERO_NAMESPACE="${VELERO_NAMESPACE:-velero}"

echo "=== Installing Velero ==="
echo "MinIO endpoint: $MINIO_ENDPOINT (publicUrl: $MINIO_PUBLIC_URL)"
echo "Bucket: $VELERO_BUCKET"

CREDS_FILE=$(mktemp)
trap 'rm -f "$CREDS_FILE"' EXIT

cat > "$CREDS_FILE" <<EOF
[default]
aws_access_key_id = ${MINIO_ACCESS_KEY}
aws_secret_access_key = ${MINIO_SECRET_KEY}
EOF

velero install \
  --provider aws \
  --plugins velero/velero-plugin-for-aws:v1.14.5 \
  --bucket "$VELERO_BUCKET" \
  --secret-file "$CREDS_FILE" \
  --backup-location-config \
    region=minio,s3ForcePathStyle=true,s3Url="$MINIO_ENDPOINT",publicUrl="$MINIO_PUBLIC_URL" \
  --namespace "$VELERO_NAMESPACE" \
  --use-volume-snapshots=false \
  --use-node-agent \
  --default-volumes-to-fs-backup

echo "=== Waiting for Velero and Node Agent to be ready ==="
kubectl rollout status deployment/velero -n "$VELERO_NAMESPACE" --timeout=180s
kubectl rollout status daemonset/node-agent -n "$VELERO_NAMESPACE" --timeout=180s

echo "=== Velero installation complete ==="
velero backup-location get
