#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
for program in docker jq timeout sha256sum; do command -v "$program" >/dev/null; done
export HOST_UID="${HOST_UID:-$(id -u)}" HOST_GID="${HOST_GID:-$(id -g)}"
run="$(cat /proc/sys/kernel/random/uuid)"
export ARTIFACT_DIR="$PWD/artifacts/lab-$run"
mkdir -p "$ARTIFACT_DIR"
printf 'Resultados %s\n' "$ARTIFACT_DIR"
compose=(docker compose -p "lab-$run" -f compose.lab.yml)
"${compose[@]}" config --quiet
trap '"${compose[@]}" down' EXIT
"${compose[@]}" build laboratorio 2>&1 | tee "$ARTIFACT_DIR/build.log"
"${compose[@]}" up --no-build -d --wait laboratorio
cid="$("${compose[@]}" ps -q laboratorio)"
image="$(docker inspect --format '{{.Image}}' "$cid")"
docker image inspect "$image" | jq -e '.[0].Config.Labels["org.opencontainers.image.version"]=="1.0"' >/dev/null
docker inspect "$cid" | jq -e '.[0] | .HostConfig.ReadonlyRootfs and .HostConfig.NetworkMode=="none" and any(.Mounts[]; .Destination=="/lab" and .RW==false) and any(.Mounts[]; .Destination=="/resultados" and .RW==true)' >/dev/null
docker exec "$cid" verificador-mcp --version | grep -Fx 'verificador-mcp 1.0'
docker exec "$cid" sh -ec 'test ! -e /opt/verificador/verificador_mcp/manifest.py && ! command -v pytest'
bash scripts/stdio.sh "$cid" | tee "$ARTIFACT_DIR/stdio.log"
docker exec "$cid" /usr/local/bin/python /runner/campaign.py --run-id "$run" --image-id "$image" 2>&1 | tee "$ARTIFACT_DIR/campaign.log"
"${compose[@]}" down
trap - EXIT
summary="$ARTIFACT_DIR/resumen-$run.json"
jq -e --arg image "$image" '.status=="passed" and .image_id==$image and (.runs|length)==12 and all(.runs[]; .status=="passed")' "$summary" >/dev/null
jq -r '.runs[] | .project_id, .individual[], .aggregate[]' "$summary" > "$ARTIFACT_DIR/ids.txt"
test "$(sort -u "$ARTIFACT_DIR/ids.txt" | wc -l)" -eq 300
while read -r id; do
  [[ "$id" =~ ^[a-f0-9-]{36}$ ]]
  folder="$ARTIFACT_DIR/$id"
  jq -e --arg id "$id" '.report_id==$id and .legal_conclusion=="not_determined"' "$folder/result.json" >/dev/null
  (cd "$folder" && jq -r 'to_entries[] | [(.value|ltrimstr("sha256:")), .key] | join("  ")' files.sha256.json | sha256sum --check --quiet)
done < "$ARTIFACT_DIR/ids.txt"
printf '%s\n' '300 informes persistentes e íntegros' | tee "$ARTIFACT_DIR/validacion-host.txt"
