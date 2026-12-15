#!/usr/bin/env bash
# USB goodix-fp-dump (52xd / 5750): venv without building spidev (SPI-only).
set -euo pipefail

DUMP="${GOODIX_FP_DUMP:-/tmp/goodix-fp-dump}"

if [[ ! -f "${DUMP}/driver_52xd.py" ]]; then
  echo "Clone first:" >&2
  echo "  git clone --recurse-submodules https://github.com/goodix-fp-linux-dev/goodix-fp-dump.git ${DUMP}" >&2
  exit 1
fi

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "${DUMP}"

python3 -m venv .venv
# shellcheck source=/dev/null
source .venv/bin/activate

python3 "${ROOT}/scripts/patch-goodix-fp-dump-usb.py" "${DUMP}"

pip install -U pip wheel
pip install pyusb crcmod python-periphery pycryptodome crccheck

python3 -c "import driver_52xd; print('OK: driver_52xd imports')"
echo ""
echo "venv ready: source ${DUMP}/.venv/bin/activate"