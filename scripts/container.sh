#!/bin/sh
set -eu
test -d /input/src && test -w /out
mkdir /tmp/project
cp -R /input/. /tmp/project/
cd /tmp/project
export PYTHONPATH=/tmp/project/src
export VERIFICADOR_CATALOG="$PWD/catalogs/CATALOGO_VALIDACIONES_MCP.json"
export HOME=/tmp
action="${1:-test}"
if [ "$#" -gt 0 ]; then shift; fi
case "$action" in
  test)
    status=0
    pytest -q -ra "$@" --junitxml=/out/junit.xml || status=$?
    test -s /out/junit.xml
    python -m verificador_mcp.manifest --junit /out/junit.xml --out /out/build-manifest.json
    exit "$status" ;;
  collect) pytest --collect-only -q "$@" ;;
  contracts) pytest -q tests/contracts --junitxml=/out/contracts.xml ;;
  distribution-check) pytest -q tests/distribution --junitxml=/out/distribution.xml ;;
  validation)
    python scripts/gen_validacion.py "$@"
    cp -R docs/validacion /out/ ;;
  docs-check)
    python scripts/gen_templates.py
    python scripts/gen_tool_docs.py
    python scripts/documentar.py
    python scripts/export_rem_schemas.py
    python scripts/export_technical.py
    python scripts/build_standards_catalog.py
    python scripts/check_generated.py ;;
  examples)
    python scripts/make_examples.py
    cp -R examples/good examples/bad /out/ ;;
  demo-contexto) python scripts/demo_contexto.py ;;
  demo-credenciales) python scripts/demo_remediation.py ;;
  *) echo "Acción desconocida: $action" >&2; exit 2 ;;
esac
