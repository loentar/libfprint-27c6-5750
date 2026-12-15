#!/usr/bin/env bash
# One-time: replace factory (Windows Hello) PSK with the Linux community PSK and
# flash GFUSB_GM168SEC_APP_10019 via goodix-fp-dump (IAP path). Required when APP
# firmware rejects PRESET_PSK_WRITE (see journal: "community PSK write failed").
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DUMP="${GOODIX_FP_DUMP:-/tmp/goodix-fp-dump}"
PRODUCT="${1:-0x5750}"

if [[ ! -f "${DUMP}/driver_52xd.py" ]]; then
  echo "Clone goodix-fp-dump with firmware submodule:" >&2
  echo "  git clone --recurse-submodules https://github.com/goodix-fp-linux-dev/goodix-fp-dump.git ${DUMP}" >&2
  exit 1
fi

if [[ ! -f "${DUMP}/firmware/52xd/GFUSB_GM168SEC_APP_10019.bin" ]]; then
  echo "Missing firmware blobs. In ${DUMP} run:" >&2
  echo "  git submodule update --init --recursive" >&2
  exit 1
fi

PYTHON="${DUMP}/.venv/bin/python3"
if [[ ! -x "${PYTHON}" ]]; then
  if python3 -c "import usb" 2>/dev/null; then
    PYTHON="$(command -v python3)"
  else
    echo "Set up USB venv (no spidev build):" >&2
    echo "  ${ROOT}/scripts/setup-goodix-fp-dump-venv.sh" >&2
    exit 1
  fi
fi

if ! "${PYTHON}" -c "import usb" 2>/dev/null; then
  echo "PyUSB missing for ${PYTHON}. Run:" >&2
  echo "  ${ROOT}/scripts/setup-goodix-fp-dump-venv.sh" >&2
  exit 1
fi

echo "This will ERASE APP firmware and reflash community PSK + APP_10019."
echo "Windows Hello fingerprint sign-in may stop until re-paired."
echo "fprintd must be stopped for exclusive USB access."
read -r -p "Continue? [y/N] " ans
[[ "${ans}" == [yY] ]] || exit 0

sudo systemctl stop fprintd || true

python3 "${ROOT}/scripts/patch-goodix-fp-dump-usb.py" "${DUMP}"

cd "${DUMP}"
# sudo drops venv from PATH; use the venv interpreter by absolute path.
export GOODIX_LINUX_PROVISION_ONLY=1
exec sudo -E env GOODIX_LINUX_PROVISION_ONLY=1 "${PYTHON}" -c \
  "import driver_52xd; driver_52xd.main(${PRODUCT})"