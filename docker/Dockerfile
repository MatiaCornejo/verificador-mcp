FROM python:3.12-slim AS runtime
LABEL org.opencontainers.image.version="1.0" \
      org.opencontainers.image.title="verificador-mcp" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.authors="Matia Cornejo"

WORKDIR /opt/verificador
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl tar coreutils \
 && rm -rf /var/lib/apt/lists/*
COPY requirements.lock ./
RUN pip install --no-cache-dir -r requirements.lock && pip check
COPY src/verificador_mcp ./verificador_mcp
COPY catalogs ./verificador_mcp/catalogs
COPY docker/entrypoint.sh ./entrypoint.sh

ARG UID=10001
ARG GID=10001
RUN groupadd --gid ${GID} verificador && useradd --uid ${UID} --gid ${GID} --create-home verificador \
 && mkdir -p /tools/bin /grype-db /work \
 && chown -R verificador /tools /grype-db \
 && chmod -R a+rX /opt/verificador \
 && printf '%s\n' '#!/usr/local/bin/python' 'from verificador_mcp.server import main' 'main()' > /usr/local/bin/verificador-mcp \
 && printf '%s\n' '#!/usr/local/bin/python' 'from verificador_mcp.cli import main' 'raise SystemExit(main())' > /usr/local/bin/verificador-cli \
 && chmod 0555 /opt/verificador/entrypoint.sh /usr/local/bin/verificador-mcp /usr/local/bin/verificador-cli

ENV PYTHONPATH=/opt/verificador \
    PYTHONDONTWRITEBYTECODE=1 \
    VERIFICADOR_CATALOG=/opt/verificador/verificador_mcp/catalogs/CATALOGO_VALIDACIONES_MCP.json \
    TOOLS_DIR=/tools \
    GRYPE_DB_CACHE_DIR=/grype-db \
    GRYPE_DB_AUTO_UPDATE=false \
    SYFT_CHECK_FOR_APP_UPDATE=false \
    GRYPE_CHECK_FOR_APP_UPDATE=false \
    INSTALL_SCANNERS=false \
    GRYPE_DB_UPDATE=false \
    XDG_CACHE_HOME=/tmp/cache \
    PATH=/tools/bin:$PATH

USER verificador
RUN verificador-mcp --help >/dev/null && verificador-cli --help >/dev/null
ENTRYPOINT ["/opt/verificador/entrypoint.sh"]
CMD ["sleep", "infinity"]

FROM runtime AS development
USER root
RUN apt-get update && apt-get install -y --no-install-recommends openssl && rm -rf /var/lib/apt/lists/*
COPY requirements-dev.lock ./
RUN pip install --no-cache-dir -r requirements-dev.lock && pip check
USER verificador
WORKDIR /tmp
ENTRYPOINT ["/bin/sh", "/input/scripts/container.sh"]
CMD ["test"]
