#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export HOST_UID="${HOST_UID:-$(id -u)}" HOST_GID="${HOST_GID:-$(id -g)}"
mkdir -p artifacts
export ARTIFACT_DIR="$(mktemp -d "$PWD/artifacts/dev-XXXXXXXX")"
printf 'Resultados %s\n' "$ARTIFACT_DIR"
compose=(docker compose -p privacidad-dev -f compose.dev.yml)
"${compose[@]}" config --quiet
"${compose[@]}" build mantenimiento 2>&1 | tee "$ARTIFACT_DIR/build.log"
docker image inspect verificador-mcp-dev:1.0 --format '{{.Id}}' > "$ARTIFACT_DIR/image.txt"
"${compose[@]}" run --rm --no-deps -T mantenimiento "$@" 2>&1 | tee "$ARTIFACT_DIR/run.log"
