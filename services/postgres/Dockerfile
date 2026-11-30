# PostgreSQL for the NexaMart labs.
# * dblink ships with the official image (contrib) and is used by the out-of-band labs.
# * pgsql-http (http_get) is optional: it is installed when the PGDG package mirror is reachable at build time,
#   otherwise the build continues and only DNS/TCP callbacks are available (shown on the academy's Environment page).
FROM postgres:16-bookworm

ARG INSTALL_PGSQL_HTTP=true
RUN if [ "$INSTALL_PGSQL_HTTP" = "true" ]; then \
      sed -i 's#http://#https://#g' /etc/apt/sources.list.d/* 2>/dev/null || true; \
      ( apt-get -o Acquire::Retries=2 -o Acquire::https::Timeout=20 update \
        && apt-get install -y --no-install-recommends postgresql-16-http \
        && echo "pgsql-http installed" ) || echo "pgsql-http not available: HTTP callbacks disabled"; \
      rm -rf /var/lib/apt/lists/*; \
    fi

COPY entrypoint-oast-dns.sh /usr/local/bin/entrypoint-oast-dns.sh
RUN chmod 0755 /usr/local/bin/entrypoint-oast-dns.sh
ENTRYPOINT ["entrypoint-oast-dns.sh"]
CMD ["postgres"]
