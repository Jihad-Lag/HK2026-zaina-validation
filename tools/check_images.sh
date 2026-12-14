#!/usr/bin/env bash
# Check availability of the 9 pinned images inside the validation Codespace.
set -u

refs=(
  "python:3.12.11-slim"
  "timescale/timescaledb:2.18.2-pg16"
  "minio/minio:RELEASE.2025-04-22T22-12-26Z"
  "prom/prometheus:v3.5.0"
  "grafana/grafana:12.1.0"
  "gcr.io/cadvisor/cadvisor:v0.49.1"
  "prom/node-exporter:v1.8.2"
  "quay.io/prometheuscommunity/postgres-exporter:v0.15.0"
  "prom/blackbox-exporter:v0.25.0"
)

echo "=== manifest availability ==="
for ref in "${refs[@]}"; do
  if timeout 60 docker manifest inspect "$ref" >/dev/null 2>&1; then
    echo "OK      $ref"
  else
    echo "MISSING $ref"
  fi
done

echo "=== minio pinned digest (Docker Hub) ==="
if timeout 60 docker manifest inspect "minio/minio@sha256:a1ea29fa28355559ef137d71fc570e508a214ec84ff8083e39bc5428980b015e" >/dev/null 2>&1; then
  echo "OK      minio/minio@sha256:a1ea29..."
else
  echo "MISSING minio/minio@sha256:a1ea29..."
fi

echo "=== minio on quay.io ==="
TOKEN=$(curl -fsS "https://quay.io/v2/auth?service=quay.io&scope=repository:minio/minio:pull" 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin).get("token",""))' 2>/dev/null)
if [ -n "$TOKEN" ]; then
  code=$(curl -s -o /dev/null -w '%{http_code}' \
    -H "Authorization: Bearer $TOKEN" \
    -H 'Accept: application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.v2+json' \
    "https://quay.io/v2/minio/minio/manifests/RELEASE.2025-04-22T22-12-26Z")
  echo "quay_manifest_http=$code"
  code2=$(curl -s -o /dev/null -w '%{http_code}' \
    -H "Authorization: Bearer $TOKEN" \
    -H 'Accept: application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.v2+json' \
    "https://quay.io/v2/minio/minio/manifests/sha256:a1ea29fa28355559ef137d71fc570e508a214ec84ff8083e39bc5428980b015e")
  echo "quay_digest_http=$code2"
else
  echo "quay_token_failed"
fi

echo "=== bitnami legacy fallback ==="
if timeout 60 docker manifest inspect "bitnamilegacy/minio:2025.7.23-debian-12-r5" >/dev/null 2>&1; then
  echo "OK      bitnamilegacy/minio:2025.7.23-debian-12-r5"
else
  echo "MISSING bitnamilegacy/minio:2025.7.23-debian-12-r5"
fi

echo "=== disk ==="
df -h / | tail -1
