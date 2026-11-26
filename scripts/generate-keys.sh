#!/usr/bin/env bash
# Generate Ed25519 signing keys for local development.
# Run from the repository root.
# NEVER commit the generated key files.

set -euo pipefail

KEYS_DIR="./keys"
mkdir -p "$KEYS_DIR"

echo "=== Generating Ed25519 signing keys ==="

# Evidence signing key
if [ ! -f "$KEYS_DIR/evidence_signing.key" ]; then
  openssl genpkey -algorithm Ed25519 -out "$KEYS_DIR/evidence_signing.key"
  openssl pkey -in "$KEYS_DIR/evidence_signing.key" -pubout -out "$KEYS_DIR/evidence_signing.pub"
  echo "Evidence signing key: $KEYS_DIR/evidence_signing.key"
else
  echo "Evidence signing key already exists, skipping."
fi

# Contract approval signing key (separate from evidence key)
if [ ! -f "$KEYS_DIR/contract_signing.key" ]; then
  openssl genpkey -algorithm Ed25519 -out "$KEYS_DIR/contract_signing.key"
  openssl pkey -in "$KEYS_DIR/contract_signing.key" -pubout -out "$KEYS_DIR/contract_signing.pub"
  echo "Contract signing key: $KEYS_DIR/contract_signing.key"
else
  echo "Contract signing key already exists, skipping."
fi

# HMAC fingerprint key (Add-On 4)
if [ ! -f "$KEYS_DIR/hmac_fingerprint.key" ]; then
  openssl rand -base64 32 > "$KEYS_DIR/hmac_fingerprint.key"
  echo "HMAC fingerprint key: $KEYS_DIR/hmac_fingerprint.key"
else
  echo "HMAC fingerprint key already exists, skipping."
fi

echo ""
echo "=== Key generation complete ==="
echo "IMPORTANT: Keys are stored in $KEYS_DIR/ — gitignored."
echo "Do NOT commit these files. Back them up securely."
echo ""
echo "Public keys (safe to share for verification):"
ls "$KEYS_DIR/"*.pub 2>/dev/null || echo "No public keys found."
