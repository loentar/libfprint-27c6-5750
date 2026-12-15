#!/usr/bin/env bash
# Install locally built libfprint so fprintd loads it (not the distro package).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD="${ROOT}/build"
LIBDIR="/usr/local/lib/x86_64-linux-gnu"
CONF="/etc/ld.so.conf.d/99-libfprint-local.conf"

if [[ ! -f "${BUILD}/libfprint/libfprint-2.so.2.0.0" ]]; then
  echo "Build first: ${ROOT}/scripts/build-with-goodix521d.sh"
  exit 1
fi

sudo ninja -C "${BUILD}" install

if [[ ! -f "${CONF}" ]] || ! grep -q "${LIBDIR}" "${CONF}" 2>/dev/null; then
  echo "${LIBDIR}" | sudo tee "${CONF}" >/dev/null
fi
sudo ldconfig

echo ""
echo "fprintd should now load:"
ldconfig -p | grep libfprint-2.so.2 || true
echo ""
echo "Supported (5750):"
"${BUILD}/libfprint/fprint-list-supported-devices" | grep -E '5750|goodix521' || true
echo ""
echo "sudo systemctl restart fprintd"
echo "fprintd-list \"\$USER\""
echo ""
echo "Install notes: ${ROOT}/doc/goodix-5750.md"
echo "If enroll fails with factory PSK / TLS: sudo ./scripts/provision-goodix5750-psk.sh"