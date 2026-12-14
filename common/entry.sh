#!/bin/sh
# entry.sh <honeypot directory>: wait until the session server has rendered the loader, then build and serve.
set -e
# Defensive honeypots set SKIP_LOADER_WAIT=1 and boot without the offensive loader; the original
# honeypots (under --profile offensive) still wait for the session server to render it.
if [ -z "$SKIP_LOADER_WAIT" ]; then
  echo "[$1] waiting for the loader from the session server"
  while [ ! -f /hp/c2/out/.ready ]; do sleep 1; done
fi
cd "/hp/$1"
exec ./run.sh
