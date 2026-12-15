#!/usr/bin/env bash
# Build and install libfprint with Goodix GM168SEC driver (27c6:5750, 521d, 501d).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD="${ROOT}/build"

if ! pkg-config --exists openssl; then
  echo "Need OpenSSL development files: sudo apt install libssl-dev"
  exit 1
fi

meson setup "${BUILD}" "${ROOT}" -Ddoc=false -Dinstalled-tests=false
ninja -C "${BUILD}"

echo ""
echo "Built: ${BUILD}/libfprint/libfprint-2.so*"
echo "Install for fprintd (library path + udev): sudo ${ROOT}/scripts/install-goodix521d.sh"
echo "Then: sudo systemctl restart fprintd"
echo "Test: fprintd-list \"\$USER\""