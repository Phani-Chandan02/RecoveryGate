# MinIO bucket creation script for local development
# Run this after MinIO is started via docker compose.

#!/bin/sh
set -e

MINIO_HOST=${MINIO_ENDPOINT:-http://localhost:9000}
ACCESS_KEY=${MINIO_ACCESS_KEY:-minio_admin}
SECRET_KEY=${MINIO_SECRET_KEY:-changeme}

echo "Configuring MinIO client..."
mc alias set local "$MINIO_HOST" "$ACCESS_KEY" "$SECRET_KEY"

echo "Creating buckets..."
mc mb --ignore-existing local/velero
mc mb --ignore-existing local/recoverygate-evidence

echo "Setting bucket policies..."
mc anonymous set download local/recoverygate-evidence

echo "MinIO setup complete."
mc ls local/
