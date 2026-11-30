#!/bin/sh
# Send every DNS lookup made by the database server to the local collaborator, and nowhere else.
# The database never needs to resolve other names (clients connect to it, it does not connect out).
set -e
if [ -n "$OAST_DNS_IP" ]; then
  if printf 'nameserver %s\noptions ndots:0 timeout:2 attempts:1\n' "$OAST_DNS_IP" > /etc/resolv.conf 2>/dev/null; then
    echo "DNS for this container now goes to the local collaborator at $OAST_DNS_IP"
  else
    echo "warning: could not point DNS at the collaborator; out-of-band DNS labs will not register lookups"
  fi
fi
exec docker-entrypoint.sh "$@"
