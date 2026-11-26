# Velero installation script for local development
# Prerequisites: kubectl configured for source cluster, MinIO running.
# Run from the repository root.

#!/bin/bash
set -euo pipefail

MINIO_ENDPOINT="${MINIO_ENDPOINT:-http://localhost:9000}"
MINIO_ACCESS_KEY="${MINIO_ACCESS_KEY:-minio_admin}"
MINIO_SECRET_KEY="${MINIO_SECRET_KEY:-changeme}"
VELERO_BUCKET="${MINIO_BUCKET:-velero}"
VELERO_NAMESPACE="${VELERO_NAMESPACE:-velero}"

echo "=== Installing Velero ==="
echo "MinIO endpoint: $MINIO_ENDPOINT"
echo "Bucket: $VELERO_BUCKET"

# Create credentials file (temporary — do not commit)
cat > /tmp/credentials-velero <<EOF
[default]
aws_access_key_id = ${MINIO_ACCESS_KEY}
aws_secret_access_key = ${MINIO_SECRET_KEY}
EOF

velero install \
  --provider aws \
  --plugins velero/velero-plugin-for-aws:v1.9.0 \
  --bucket "$VELERO_BUCKET" \
  --secret-file /tmp/credentials-velero \
  --backup-location-config \
    region=minio,s3ForcePathStyle=true,s3Url="$MINIO_ENDPOINT" \
  --snapshot-location-config \
    region=minio \
  --namespace "$VELERO_NAMESPACE" \
  --use-volume-snapshots=false

echo "=== Waiting for Velero to be ready ==="
kubectl rollout status deployment/velero -n "$VELERO_NAMESPACE" --timeout=120s

echo "=== Velero installation complete ==="
velero backup-location get

# Clean up credentials file
rm -f /tmp/credentials-velero
