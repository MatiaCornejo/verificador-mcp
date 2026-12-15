#!/usr/bin/env bash
# Genera la distribución de usuario de verificador-mcp. Ver packaging/README.md.
#
#   bash packaging/release.sh --dry-run                 ensayo completo, sin escribir el ZIP
#   bash packaging/release.sh --confirm 1.0 [--out D]   genera dist/verificador-mcp-1.0.zip y su .sha256
#   bash packaging/release.sh --assemble-only DIR       USO INTERNO: ensambla un candidato sin requisitos previos ni ZIP
#
# Requisitos previos (--dry-run y --confirm): suite completa, docs-check y laboratorio sobre la imagen de
# distribución (UID 10001) sin fallos. Solo se ejecuta en Docker; el anfitrión usa Bash, Docker, jq y coreutils.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$PWD"

usage() { sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
fail() { printf 'release: ERROR: %s\n' "$*" >&2; exit 1; }
log() { printf '\n== %s\n' "$*"; }

mode="" confirm="" out="$ROOT/dist" assemble_dir=""
while (($#)); do
  case "$1" in
    --dry-run) mode=dry ;;
    --confirm) mode=release; confirm="${2:-}"; shift ;;
    --out) out="${2:?Falta el directorio de --out}"; shift ;;
    --assemble-only) mode=assemble; assemble_dir="${2:?Falta el directorio de --assemble-only}"; shift ;;
    *) usage ;;
  esac
  shift
done
[[ -n "$mode" ]] || usage

for program in docker jq sha256sum timeout tar; do command -v "$program" >/dev/null || fail "falta $program"; done
version="$(jq -er .version packaging/allowlist.json)"
tag="$(jq -er .image packaging/allowlist.json)"
uid_image="$(jq -er .image_uid packaging/allowlist.json)"
platform="$(jq -er .platform packaging/allowlist.json)"
folder="verificador-mcp-$version"
grep -qx "version = \"$version\"" pyproject.toml || fail "pyproject.toml no declara la versión $version"
grep -q "org.opencontainers.image.version=\"$version\"" docker/Dockerfile || fail "Dockerfile no declara la versión $version"
if [[ "$mode" == release && "$confirm" != "$version" ]]; then
  fail "la generación exige la confirmación expresa --confirm $version"
fi
[[ "$(docker info --format '{{.OSType}}/{{.Architecture}}')" =~ ^linux/(x86_64|amd64)$ ]] || fail "solo se genera para $platform"
if [[ "$mode" == release ]]; then
  [[ ! -e "$out/$folder.zip" ]] || fail "ya existe $out/$folder.zip; no se sobrescribe"
fi
if [[ "$mode" == assemble ]]; then
  [[ ! -e "$assemble_dir/$folder" ]] || fail "ya existe $assemble_dir/$folder"
fi

export HOST_UID="${HOST_UID:-$(id -u)}" HOST_GID="${HOST_GID:-$(id -g)}"
run="$(cat /proc/sys/kernel/random/uuid)"
logs="$ROOT/artifacts/release-$run"
mkdir -p "$logs"
stage="$(mktemp -d "${TMPDIR:-/tmp}/verificador-release-XXXXXXXX")"
smoke_project="relsmoke-${run:0:8}"
smoke_name="verificador-mcp-smoke-${run:0:8}"
smoke_up=0
cleanup() {
  if ((smoke_up)); then
    docker compose -p "$smoke_project" -f "$stage/candidate/compose.yml" down -v >/dev/null 2>&1 || true
  fi
  rm -rf "$stage"
}
trap cleanup EXIT
printf 'Modo %s · registros en %s\n' "$mode" "$logs"

py() {
  docker run --rm --network none --read-only --tmpfs /tmp --user "$HOST_UID:$HOST_GID" \
    --mount "type=bind,src=$ROOT,dst=/input,readonly" \
    --mount "type=bind,src=$ROOT/packaging,dst=/policy,readonly" \
    --mount "type=bind,src=$stage,dst=/stage" \
    --entrypoint /usr/local/bin/python verificador-mcp-dev:1.0 "$@"
}
result_dir() { sed -n 's/^Resultados //p' "$1" | head -n1; }

if [[ "$mode" == assemble ]]; then
  log "Ensamblado interno: sin requisitos previos y sin ZIP. El resultado NO es una distribución publicable"
  docker compose -p privacidad-dev -f compose.dev.yml build mantenimiento > "$logs/build-dev.log" 2>&1 || fail "construcción de desarrollo"
  IMAGE_UID="$uid_image" IMAGE_GID="$uid_image" docker compose -p "release-build-${run:0:8}" -f compose.lab.yml build laboratorio \
    > "$logs/build-runtime.log" 2>&1 || fail "construcción runtime"
  image_id="$(docker image inspect "$tag" --format '{{.Id}}')"
  jq -n --arg id "$image_id" '{status:"not_run", mode:"assemble-only", image_id:$id, smoke:null}' > "$stage/gates.json"
else
  log "1/7 Suite completa en Docker"
  bash scripts/dev.sh test > "$logs/test.out" 2>&1 || fail "la suite tiene fallos (ver $logs/test.out)"
  suite_dir="$(result_dir "$logs/test.out")"
  log "2/7 Coherencia del material generado (docs-check)"
  bash scripts/dev.sh docs-check > "$logs/docs-check.out" 2>&1 || fail "docs-check con diferencias (ver $logs/docs-check.out)"
  docs_dir="$(result_dir "$logs/docs-check.out")"
  log "3/7 Laboratorio sobre la imagen de distribución (UID $uid_image)"
  IMAGE_UID="$uid_image" IMAGE_GID="$uid_image" bash scripts/lab.sh > "$logs/lab.out" 2>&1 || fail "laboratorio fallido (ver $logs/lab.out)"
  lab_dir="$(result_dir "$logs/lab.out")"
  test -s "$lab_dir/validacion-host.txt" || fail "el laboratorio no acreditó la persistencia"
  image_id="$(docker image inspect "$tag" --format '{{.Id}}')"
  py /policy/build_release.py gates --junit "/input/${suite_dir#"$ROOT"/}/junit.xml" \
    --lab-summary "/input/${lab_dir#"$ROOT"/}/resumen-${lab_dir##*/lab-}.json" \
    --lab-reports "$(sort -u "$lab_dir/ids.txt" | wc -l)" --image-id "$image_id" \
    --docs-artifact "${docs_dir##*/}" --docs-status consistent > "$stage/gates.json" \
    || fail "los requisitos previos no se cumplen (ver $stage/gates.json)"
  cp "$stage/gates.json" "$logs/gates.json"
fi

log "4/7 Identidad de la imagen, inventario de terceros y exportación"
[[ "$(docker image inspect "$tag" --format '{{.Os}}/{{.Architecture}}')" == "$platform" ]] || fail "plataforma distinta de $platform"
[[ "$(docker run --rm --network none --entrypoint id "$tag" -u)" == "$uid_image" ]] || fail "la imagen no usa el UID $uid_image"
docker run --rm --network none --read-only --mount "type=bind,src=$ROOT/packaging,dst=/policy,readonly" \
  --entrypoint /usr/local/bin/python "$tag" /policy/inventory.py > "$stage/inventory.json"
docker save -o "$stage/image.tar" "$tag"
config="$(tar -xOf "$stage/image.tar" manifest.json | jq -er '.[0].Config')"
[[ "sha256:${config##*/}" == "$image_id" ]] || fail "la imagen exportada no coincide con la validada"

log "5/7 Ensamblado y verificación del candidato"
py /policy/build_release.py assemble --root /input --out /stage/candidate --image-tar /stage/image.tar \
  --inventory /stage/inventory.json --gates /stage/gates.json
rm -f "$stage/image.tar"
py /policy/verify.py /stage/candidate

log "6/7 Prueba de humo con el contenido empaquetado (contenedor $smoke_name)"
[[ "$smoke_name" != verificador-mcp ]] || fail "nombre de contenedor reservado"
cand="$stage/candidate"
cp -R "$cand/demo" "$stage/smoke-demo"
docker load -i "$cand/image.tar" > "$logs/smoke-load.log"
smoke=(docker compose -p "$smoke_project" --env-file "$cand/config.example.env" -f "$cand/compose.yml")
export WORK_DIR="$stage/smoke-demo" CONTAINER_NAME="$smoke_name"
"${smoke[@]}" config --quiet
smoke_up=1
"${smoke[@]}" up -d --wait > "$logs/smoke-up.log" 2>&1 || fail "el servicio empaquetado no arranca"
docker exec "$smoke_name" verificador-mcp --version | grep -Fx "verificador-mcp $version"
docker exec "$smoke_name" verificador-cli M02 --profile /work/target.toml --scope qa --reference demo --evidence qa > "$logs/smoke-m02.json"
jq -e '.technical_result=="fail" and (.findings|index("M02.CANARY_LEAK")!=null)' "$logs/smoke-m02.json" >/dev/null || fail "M02 de la demo no dio el fallo esperado"
rid="$(jq -er '.report_id | select(test("^[a-f0-9-]{36}$"))' "$logs/smoke-m02.json")"
jq -e '.execution_status=="completed" and .legal_conclusion=="not_determined"' "$WORK_DIR/reports/$rid/result.json" >/dev/null
bash scripts/stdio.sh "$smoke_name" /work/target.toml 28 demo > "$logs/smoke-stdio.log" || fail "STDIO no expone las 28 herramientas"
"${smoke[@]}" down -v > "$logs/smoke-down.log" 2>&1
smoke_up=0
unset WORK_DIR CONTAINER_NAME
jq --arg rid "$rid" --arg name "$smoke_name" \
  '.smoke={status:"passed", container:$name, m02_report_id:$rid, m02_result:"fail", canary:"M02.CANARY_LEAK", stdio_tools:28}' \
  "$stage/gates.json" > "$stage/gates.final.json"
py /policy/build_release.py seal --candidate /stage/candidate --gates /stage/gates.final.json
py /policy/verify.py /stage/candidate
cp "$stage/candidate/release-manifest.json" "$logs/release-manifest.json"

case "$mode" in
  assemble)
    mkdir -p "$assemble_dir"
    mv "$stage/candidate" "$assemble_dir/$folder"
    log "Candidato interno en $assemble_dir/$folder (no publicable: requisitos previos no ejecutados)" ;;
  dry)
    log "7/7 Ensayo completado. No se escribe el ZIP (usa --confirm $version para generarlo)" ;;
  release)
    log "7/7 Empaquetado determinista"
    py /policy/build_release.py zip --candidate /stage/candidate --out "/stage/$folder.zip"
    mkdir -p "$out"
    mv "$stage/$folder.zip" "$out/$folder.zip"
    (cd "$out" && sha256sum "$folder.zip" > "$folder.zip.sha256")
    log "Distribución generada: $out/$folder.zip" ;;
esac
