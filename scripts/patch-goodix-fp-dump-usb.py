#!/usr/bin/env python3
"""Patch goodix-fp-dump for USB 521d/5750: claim interface + tolerant command reads."""
from __future__ import annotations

import sys
from pathlib import Path

DUMP = Path(sys.argv[1] if len(sys.argv) > 1 else "/tmp/goodix-fp-dump")

READ_COMMAND_RESPONSE = '''
    def read_command_response(self, expected_command: int, timeout: float | None = 5) -> bytes:
        """Match libfprint: drain packs until expected command (skip COMMAND_ACK)."""
        import time

        deadline = None if timeout is None else time.time() + timeout
        last_hex = ""

        while deadline is None or time.time() < deadline:
            try:
                raw_pack = self.protocol.read(timeout=0.5 if timeout is not None else 5)
            except usb.core.USBTimeoutError as error:
                if error.backend_error_code == -7 and deadline is not None and time.time() < deadline:
                    continue
                raise

            last_hex = raw_pack.hex()
            body = check_message_pack(raw_pack)
            try:
                return check_message_protocol(body, expected_command)
            except ValueError:
                try:
                    check_message_protocol(body, COMMAND_ACK)
                    continue
                except ValueError:
                    pass
                cmd = body[0] if body else -1
                raise ValueError(
                    f"Unexpected command 0x{cmd:02x}, wanted 0x{expected_command:02x}; "
                    f"pack={last_hex[:128]}"
                ) from None

        raise TimeoutError(
            f"Timed out waiting command 0x{expected_command:02x}; last={last_hex[:128]}"
        )

'''


def patch_protocol(path: Path) -> None:
    text = path.read_text()
    if "claim_interface" in text:
        print("protocol.py: already patched")
    else:
        if "except ImportError" not in text:
            text = text.replace(
                "import spidev",
                "try:\n    import spidev\nexcept ImportError:\n    spidev = None",
                1,
            )
        needle = "        self.device.set_configuration()\n"
        insert = (
            "        self.interface_number = interface_data.bInterfaceNumber\n\n"
            "        self.device.set_configuration()\n"
            "        usb.util.claim_interface(self.device, self.interface_number)\n"
        )
        if needle not in text:
            raise SystemExit("protocol.py: anchor not found")
        text = text.replace(needle, insert, 1)
        path.write_text(text)
        print("protocol.py: patched")


def patch_driver_52xd(path: Path) -> None:
    text = path.read_text()
    if "GOODIX_LINUX_PROVISION_ONLY" in text:
        print("driver_52xd.py: already patched")
        return

    if "import os\n" not in text and "import os" not in text:
        text = text.replace("import hashlib\n", "import hashlib\nimport os\n", 1)

    old = """            run_driver(device)
            return"""
    new = """            if os.environ.get("GOODIX_LINUX_PROVISION_ONLY"):
                print("Linux provision complete (GFUSB_GM168SEC_APP_10019 + community PSK).")
                return

            run_driver(device)
            return"""
    if old not in text:
        raise SystemExit("driver_52xd.py: anchor not found")
    path.write_text(text.replace(old, new, 1))
    print("driver_52xd.py: skip run_driver when GOODIX_LINUX_PROVISION_ONLY=1")


def patch_goodix(path: Path) -> None:
    text = path.read_text()
    if "read_command_response" not in text:
        text = text.replace("class Device:\n", "class Device:\n" + READ_COMMAND_RESPONSE, 1)

    replacements = [
        (
            """        if isinstance(self.protocol, protocol.USBProtocol):
            check_ack(
                check_message_protocol(
                    check_message_pack(self.protocol.read()), COMMAND_ACK),
                COMMAND_FIRMWARE_VERSION)

        return check_message_protocol(
            check_message_pack(self.protocol.read()),
            COMMAND_FIRMWARE_VERSION).split(b"\\x00")[0].decode()""",
            """        if isinstance(self.protocol, protocol.USBProtocol):
            message = self.read_command_response(COMMAND_FIRMWARE_VERSION)
        else:
            message = check_message_protocol(
                check_message_pack(self.protocol.read()),
                COMMAND_FIRMWARE_VERSION)

        return message.split(b"\\x00")[0].decode()""",
        ),
        (
            """        if isinstance(self.protocol, protocol.USBProtocol):
            check_ack(
                check_message_protocol(
                    check_message_pack(self.protocol.read()), COMMAND_ACK),
                COMMAND_MCU_ERASE_APP)

        if not reply:
            return None

        message = check_message_protocol(
            check_message_pack(self.protocol.read()), COMMAND_MCU_ERASE_APP)""",
            """        if not reply:
            if isinstance(self.protocol, protocol.USBProtocol):
                try:
                    self.read_command_response(COMMAND_MCU_ERASE_APP)
                except (ValueError, TimeoutError):
                    pass
            return None

        if isinstance(self.protocol, protocol.USBProtocol):
            message = self.read_command_response(COMMAND_MCU_ERASE_APP)
        else:
            message = check_message_protocol(
                check_message_pack(self.protocol.read()), COMMAND_MCU_ERASE_APP)""",
        ),
        (
            """        if isinstance(self.protocol, protocol.USBProtocol):
            check_ack(
                check_message_protocol(
                    check_message_pack(self.protocol.read()), COMMAND_ACK),
                COMMAND_PRESET_PSK_WRITE_R)

        message = check_message_protocol(
            check_message_pack(self.protocol.read()),
            COMMAND_PRESET_PSK_WRITE_R)""",
            """        if isinstance(self.protocol, protocol.USBProtocol):
            message = self.read_command_response(COMMAND_PRESET_PSK_WRITE_R)
        else:
            message = check_message_protocol(
                check_message_pack(self.protocol.read()),
                COMMAND_PRESET_PSK_WRITE_R)""",
        ),
        (
            """        if isinstance(self.protocol, protocol.USBProtocol):
            check_ack(
                check_message_protocol(
                    check_message_pack(self.protocol.read()), COMMAND_ACK),
                COMMAND_PRESET_PSK_READ_R)

        message = check_message_protocol(
            check_message_pack(self.protocol.read()),
            COMMAND_PRESET_PSK_READ_R)""",
            """        if isinstance(self.protocol, protocol.USBProtocol):
            message = self.read_command_response(COMMAND_PRESET_PSK_READ_R)
        else:
            message = check_message_protocol(
                check_message_pack(self.protocol.read()),
                COMMAND_PRESET_PSK_READ_R)""",
        ),
        (
            """    def read_otp(self):
        print("read_otp()")

        self.protocol.write(
            encode_message_pack(
                encode_message_protocol(b"\\x00\\x00", COMMAND_READ_OTP)))

        if isinstance(self.protocol, protocol.USBProtocol):
            check_ack(
                check_message_protocol(
                    check_message_pack(self.protocol.read()), COMMAND_ACK),
                COMMAND_READ_OTP)

        return check_message_protocol(check_message_pack(self.protocol.read()),
                                      COMMAND_READ_OTP)""",
            """    def read_otp(self):
        print("read_otp()")

        self.protocol.write(
            encode_message_pack(
                encode_message_protocol(b"\\x40\\x00", COMMAND_READ_OTP)))

        if isinstance(self.protocol, protocol.USBProtocol):
            return self.read_command_response(COMMAND_READ_OTP)
        return check_message_protocol(check_message_pack(self.protocol.read()),
                                      COMMAND_READ_OTP)""",
        ),
    ]

    changed = False
    for old, new in replacements:
        if old in text:
            text = text.replace(old, new, 1)
            changed = True

    if changed:
        path.write_text(text)
        print("goodix.py: patched")
    elif "read_command_response" in text:
        print("goodix.py: already patched")
    else:
        raise SystemExit("goodix.py: expected blocks not found (upstream changed?)")


def main() -> None:
    patch_protocol(DUMP / "protocol.py")
    patch_goodix(DUMP / "goodix.py")
    patch_driver_52xd(DUMP / "driver_52xd.py")


if __name__ == "__main__":
    main()