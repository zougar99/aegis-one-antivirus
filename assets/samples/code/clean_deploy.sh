#!/usr/bin/env bash
# Sample: an ordinary deployment script — the inspector should score this low.
set -euo pipefail
APP_DIR="/opt/aegis"
echo "Deploying Aegis One to ${APP_DIR}"
mkdir -p "${APP_DIR}"
cp -r ./dist/* "${APP_DIR}/"
systemctl restart aegis-one.service
echo "Done at $(date -Is)"
