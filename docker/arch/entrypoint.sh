#!/usr/bin/env bash
set -euo pipefail

mkdir -p /data /data/backups
exec "$@"
