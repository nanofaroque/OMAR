#!/usr/bin/env bash
# Download linux wheels on the host so the image can be built offline.
# Re-run if requirements.txt changes or you target a different architecture.
set -euo pipefail
cd "$(dirname "$0")/.."
PLATFORM="${PLATFORM:-manylinux2014_aarch64}"   # use manylinux2014_x86_64 on Intel/AMD
python3 -m pip download \
  --only-binary=:all: \
  --platform "$PLATFORM" \
  --python-version 3.12 \
  -d vendor -r requirements.txt
ls -1 vendor
