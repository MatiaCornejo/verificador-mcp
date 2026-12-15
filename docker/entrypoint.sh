#!/bin/sh
# Prepara syft/grype y deja el contenedor encendido. Cada conexión MCP es un `docker exec -i` aparte.
# IMPORTANTE: el MCP usa stdout (stdio); todo mensaje va a stderr.
set -eu

log() { echo "[entrypoint] $*" >&2; }
fail() { log "ERROR: $*"; exit 1; }

TOOLS_DIR="${TOOLS_DIR:-/tools}"
BIN="$TOOLS_DIR/bin"
rm -f /tmp/ready
mkdir -p "$BIN" "${GRYPE_DB_CACHE_DIR:-/grype-db}" "${XDG_CACHE_HOME:-/tmp/cache}"

case "$(uname -m)" in
  x86_64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) fail "arquitectura no soportada: $(uname -m)" ;;
esac

# latest_version <nombre>: versión del último release (sin "v"), por la redirección de /releases/latest.
latest_version() {
  url="$(curl -fsSL --retry 3 -o /dev/null -w '%{url_effective}' "https://github.com/anchore/$1/releases/latest")" \
    || { log "no se pudo consultar la última versión de $1"; return 1; }
  ver="${url##*/v}"
  echo "$ver" | grep -qE '^[0-9]+\.[0-9]+\.[0-9]+$' || { log "versión inesperada para $1: $ver"; return 1; }
  echo "$ver"
}

# install_tool <nombre>: instala la última versión; verifica sha256 contra el checksums.txt del release.
install_tool() {
  name="$1"
  # Sin red: si la herramienta ya está instalada en el volumen se usa esa versión (el reporte registra su versión real);
  # si no está, no hay con qué trabajar y se falla.
  if ! ver="$(latest_version "$name")"; then
    if [ -x "$BIN/$name" ]; then
      log "AVISO: sin acceso a la red para consultar $name; se usa la versión ya instalada ($("$BIN/$name" version 2>/dev/null | grep -E '^Version:' | tr -s ' '))"
      return 0
    fi
    fail "$name no está instalado y no hay acceso a la red para instalarlo"
  fi
  if [ -x "$BIN/$name" ] && "$BIN/$name" version 2>/dev/null | grep -qE "^Version:[[:space:]]+${ver}$"; then
    log "$name $ver ya instalado"; return 0
  fi
  base="https://github.com/anchore/$name/releases/download/v${ver}"
  tgz="${name}_${ver}_linux_${ARCH}.tar.gz"
  sums="${name}_${ver}_checksums.txt"
  tmp="$(mktemp -d)"
  log "descargando $name $ver"
  curl -fsSL --retry 3 -o "$tmp/$tgz" "$base/$tgz" || fail "no se pudo descargar $tgz"
  curl -fsSL --retry 3 -o "$tmp/$sums" "$base/$sums" || fail "no se pudo descargar $sums"
  (cd "$tmp" && grep " $tgz\$" "$sums" | sha256sum -c - >&2) || fail "checksum inválido para $tgz"
  tar -xzf "$tmp/$tgz" -C "$tmp" "$name"
  install -m 0755 "$tmp/$name" "$BIN/$name"
  rm -rf "$tmp"
  log "$name $ver instalado"
}

if [ "${INSTALL_SCANNERS:-true}" = "true" ]; then
  install_tool syft
  install_tool grype
  if [ "${GRYPE_DB_UPDATE:-true}" = "true" ]; then
    log "actualizando base de vulnerabilidades de grype"
    GRYPE_DB_AUTO_UPDATE=true "$BIN/grype" db update >&2 || log "AVISO: no se pudo actualizar la base; se usa la existente"
  fi
  "$BIN/grype" db status >&2 || log "AVISO: base de grype no disponible o inválida"
  log "versiones en uso: $("$BIN/syft" version | grep -E '^Version:' | tr -s ' ') / $("$BIN/grype" version | grep -E '^Version:' | tr -s ' ')"
fi

touch /tmp/ready
log "listo"
exec "$@"
