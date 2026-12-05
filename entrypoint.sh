#!/bin/sh
set -e

# Optional static routes, as space-separated <prefix>=<gateway> pairs, e.g.
# STATIC_ROUTES="10.60.0.0/16=172.20.0.130"
for route in ${STATIC_ROUTES}; do
  ip route replace "${route%%=*}" via "${route#*=}"
done

# Run app replacing current shell (to preserve signal handling) and forward cmd arguments
exec /usr/local/bin/raxedge "$@"
