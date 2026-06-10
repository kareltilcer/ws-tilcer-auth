#!/bin/sh
# entrypoint.sh — restore from Litestream if the DB file is absent, then run
# `litestream replicate` as a long-running sidecar that wraps the auth binary.
# Per PRD §8 the bootstrap superuser seed runs only when the users table is empty
# (auth handles that internally), so an empty DB after a fresh build can either be
# a Litestream restore (existing data preserved) or a true greenfield boot.
set -eu

LS_CONFIG=${LITESTREAM_CONFIG:-/etc/litestream.yml}

if [ -n "${LITESTREAM_BUCKET:-}" ] && [ ! -f "${AUTH_DB_PATH}" ]; then
  echo "[entrypoint] DB file missing; attempting litestream restore"
  litestream restore -if-replica-exists -config "${LS_CONFIG}" "${AUTH_DB_PATH}" || true
fi

if [ -n "${LITESTREAM_BUCKET:-}" ]; then
  echo "[entrypoint] starting litestream replicate + auth"
  exec litestream replicate -config "${LS_CONFIG}" -exec "/app/auth"
fi

echo "[entrypoint] Litestream not configured; starting auth directly"
exec /app/auth
