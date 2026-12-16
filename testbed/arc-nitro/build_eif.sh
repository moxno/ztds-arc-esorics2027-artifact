#!/usr/bin/env bash
set -euo pipefail

IMAGE_NAME="ztds-arc-nitro-site1"
EIF_NAME="ztds-arc-nitro-site1.eif"
MEASUREMENTS_NAME="arc-eif-measurements.json"

echo "Building ARC Docker image: ${IMAGE_NAME}..."

docker build \
  -t "${IMAGE_NAME}" \
  -f Dockerfile.enclave \
  .

echo "Compiling ARC EIF: ${EIF_NAME}..."

nitro-cli build-enclave \
  --docker-uri "${IMAGE_NAME}:latest" \
  --output-file "${EIF_NAME}"

echo "Calculating ARC PCR measurements..."

nitro-cli describe-eif \
  --eif-path "${EIF_NAME}" \
  > "${MEASUREMENTS_NAME}"

echo
echo "ARC enclave build complete."
echo "EIF: ${EIF_NAME}"
echo "Measurements: ${MEASUREMENTS_NAME}"
