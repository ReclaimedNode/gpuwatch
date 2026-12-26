#!/bin/sh
# Hand /data to the unprivileged "nobody" user, then run the hub as nobody.
set -e
PORT="${GPUWATCH_PORT:-9180}"
if [ "$(id -u)" = "0" ]; then
  mkdir -p /data
  chown -hR 65534:65534 /data      # -h: a link in /data is handed over itself, never what it points at
  chmod 700 /data
  exec su-exec 65534:65534 python3 -u /app/gpuwatch.py --hub --state-dir /data --port "$PORT" "$@"
fi
exec python3 -u /app/gpuwatch.py --hub --state-dir /data --port "$PORT" "$@"
