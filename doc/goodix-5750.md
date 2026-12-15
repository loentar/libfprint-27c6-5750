# Goodix 27c6:5750 (GM168SEC) on Ubuntu

The `goodix521d` driver in this tree supports the USB fingerprint reader `27c6:5750` with firmware `GFUSB_GM168SEC_APP_10019`. It was tested on Ubuntu 24.04.

The library is installed under `/usr/local`. `fprintd` from the distribution then loads that build instead of the packaged `libfprint`.

The examples below assume this repository is cloned at `~/libfprint`. If you cloned it somewhere else, `cd` to that directory instead.

## Packages

```bash
sudo apt install fprintd meson ninja-build pkg-config \
  libglib2.0-dev libgusb-dev libgudev-1.0-dev \
  libnss3-dev libpixman-1-dev libssl-dev
```

## Build and install

```bash
cd ~/libfprint
./scripts/build-with-goodix521d.sh
sudo ./scripts/install-goodix521d.sh
sudo systemctl restart fprintd
fprintd-list "$USER"
```

The device list should include `27c6:5750`. After the restart, `fprintd` uses `/usr/local/lib/x86_64-linux-gnu/libfprint-2.so.2`.

## Enroll and verify

Enrollment is 12 presses of the same finger. Lift the finger between presses. The next press is accepted only after the sensor is empty.

```bash
fprintd-enroll
fprintd-verify
```

For about a second after `fprintd-enroll` starts, the driver sets the sensor exposure. Place the finger when the client is waiting for a touch, not in the same moment you press Enter.

Delete the prints stored for the current user:

```bash
fprintd-delete "$USER"
```

## If the device fails to open because of the PSK

Do this once, and only if `journalctl -u fprintd` reports a TLS failure or `community PSK write failed`. The script erases the fingerprint module firmware and writes `APP_10019` with the community PSK. It does not touch UEFI or the rest of the system. Windows Hello fingerprint sign-in may need to be set up again afterwards.

Do not run it again when the reader is already on `GFUSB_GM168SEC_APP_10019` and enrollment works.

```bash
cd ~/libfprint
sudo systemctl stop fprintd
./scripts/setup-goodix-fp-dump-venv.sh
sudo ./scripts/provision-goodix5750-psk.sh
sudo systemctl restart fprintd
```

`setup-goodix-fp-dump-venv.sh` expects a clone of [goodix-fp-dump](https://github.com/goodix-fp-linux-dev/goodix-fp-dump) with its firmware submodule. The default location is `/tmp/goodix-fp-dump`:

```bash
git clone --recurse-submodules https://github.com/goodix-fp-linux-dev/goodix-fp-dump.git /tmp/goodix-fp-dump
```

## Journal

A normal run writes almost nothing. Driver errors show up here:

```bash
journalctl -u fprintd -f
```

Frame, OTP, and exposure traces:

```bash
sudo mkdir -p /etc/systemd/system/fprintd.service.d
printf '[Service]\nEnvironment=G_MESSAGES_DEBUG=libfprint\n' | sudo tee /etc/systemd/system/fprintd.service.d/debug.conf
sudo systemctl daemon-reload
sudo systemctl restart fprintd
```

To turn that off, delete `debug.conf`, then run `daemon-reload` and `restart` again.

## Switch back to the distribution library

```bash
sudo rm -f /etc/ld.so.conf.d/99-libfprint-local.conf
sudo ldconfig
sudo systemctl restart fprintd
```
