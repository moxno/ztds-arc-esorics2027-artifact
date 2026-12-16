#!/usr/bin/env bash
set -euo pipefail

IMAGE_NAME="ztds-arc-perf-c6i"
EIF_NAME="ztds-arc-perf-c6i.eif"
MEASUREMENTS_NAME="arc-perf-eif-measurements.json"

echo "Building benchmark-only ARC performance image..."

docker build \
  -t "${IMAGE_NAME}" \
  -f Dockerfile.performance \
  .

echo "Building benchmark-only EIF..."

nitro-cli build-enclave \
  --docker-uri "${IMAGE_NAME}:latest" \
  --output-file "${EIF_NAME}"

nitro-cli describe-eif \
  --eif-path "${EIF_NAME}" \
  > "${MEASUREMENTS_NAME}"

echo "EIF: ${EIF_NAME}"
echo "Measurements: ${MEASUREMENTS_NAME}"
