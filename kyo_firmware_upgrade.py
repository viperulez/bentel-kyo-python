#!/usr/bin/env python3
"""Bentel KYO firmware upgrade tool.

Reverse-engineered from RFH_Kyo32_213_Ita.exe.
Loads firmware from a .bin file or extracts it from an RFH .exe,
then uploads it to the panel via serial.

Usage:
    python kyo_firmware_upgrade.py --port /dev/ttyUSB0 --firmware kyo32_firmware_v2.13.bin
    python kyo_firmware_upgrade.py --port /dev/ttyUSB0 --rfh RFH_Kyo32_213_Ita.exe --model kyo32
    python kyo_firmware_upgrade.py --extract-only --rfh RFH_Kyo32_213_Ita.exe --model kyo32

CAUTION: Firmware flashing can brick the panel if interrupted.
         Ensure stable power (battery backup) and do NOT disconnect during transfer.
"""

import argparse
import logging
import os
import sys

import serial

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from bentel_kyo.firmware import (
    FirmwareUpgrader,
    extract_firmware_from_rfh,
    extract_upgrade_payloads,
    RFH_PAYLOADS,
    FIRMWARE_FLASH_SIZE,
)
from bentel_kyo.protocol import BAUD_RATE, PARITY, STOPBITS, BYTESIZE

log = logging.getLogger("kyo_firmware")


def progress_callback(step, current, total):
    """CLI progress display."""
    if total > 0:
        pct = current * 100 // total
        bar_len = 40
        filled = bar_len * current // total
        bar = '=' * filled + '-' * (bar_len - filled)
        print(f"\r  [{bar}] {pct:3d}% ({step})", end='', flush=True)
        if current >= total:
            print()
    else:
        print(f"  {step}...", flush=True)


def validate_firmware(data, model=None):
    """Basic firmware validation checks."""
    size = len(data)
    if size == 0:
        print("ERROR: Empty firmware file")
        return False
    if size > FIRMWARE_FLASH_SIZE:
        print(f"ERROR: Firmware too large ({size} > {FIRMWARE_FLASH_SIZE})")
        return False

    # Check for version string
    version_str = None
    for tag in [b'KYO32G', b'KYO32', b'KYO8G', b'KYO8W', b'KYO8', b'KYO4', b'KYO16D']:
        idx = data.find(tag)
        if idx >= 0:
            end = data.find(b'\x00', idx)
            if end < 0:
                end = idx + 20
            version_str = data[idx:end].decode('ascii', errors='replace')
            break

    if version_str:
        print(f"  Firmware version string: {version_str}")
    else:
        print("  WARNING: No version string found in firmware")

    # Check for HCS08 reset vector at end (last 2 bytes)
    if size >= 2:
        reset_vec = (data[-2] << 8) | data[-1]
        if reset_vec == 0x0000 or reset_vec == 0xFFFF:
            print(f"  NOTE: Reset vector at 0xFFFE-0xFFFF = 0x{reset_vec:04X} "
                  "(vectors may be sent separately)")

    print(f"  Size: {size} bytes ({size/1024:.1f} KB)")
    return True


def main():
    parser = argparse.ArgumentParser(
        description="Bentel KYO firmware upgrade tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  Upload firmware from .bin file:
    %(prog)s --port /dev/ttyUSB0 --firmware firmware.bin

  Extract and upload from RFH exe:
    %(prog)s --port /dev/ttyUSB0 --rfh RFH_Kyo32_213_Ita.exe --model kyo32

  Extract firmware to file (no serial needed):
    %(prog)s --extract-only --rfh RFH_Kyo32_213_Ita.exe --model kyo32 -o kyo32.bin

  Validate a firmware file:
    %(prog)s --validate --firmware firmware.bin
""")

    parser.add_argument('--port', '-p', help='Serial port (e.g., /dev/ttyUSB0)')
    parser.add_argument('--firmware', '-f', help='Path to firmware .bin file')
    parser.add_argument('--rfh', help='Path to RFH exe to extract firmware from')
    parser.add_argument('--model', '-m', choices=['kyo8', 'kyo32'],
                        default='kyo32', help='Panel model (default: kyo32)')
    parser.add_argument('--extract-only', action='store_true',
                        help='Extract firmware from RFH exe and exit')
    parser.add_argument('--validate', action='store_true',
                        help='Validate firmware file and exit')
    parser.add_argument('-o', '--output', help='Output path for extracted firmware')
    parser.add_argument('--yes', '-y', action='store_true',
                        help='Skip confirmation prompt')
    parser.add_argument('-v', '--verbose', action='store_true',
                        help='Verbose logging')

    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format='%(asctime)s %(levelname)s %(message)s',
    )

    # --- Extract mode ---
    if args.extract_only:
        if not args.rfh:
            parser.error("--extract-only requires --rfh")
        print(f"Extracting {args.model} firmware from {args.rfh}...")
        fw = extract_firmware_from_rfh(args.rfh, args.model)
        validate_firmware(fw, args.model)

        out_path = args.output or f"{args.model}_firmware.bin"
        with open(out_path, 'wb') as f:
            f.write(fw)
        print(f"  Written to {out_path}")
        return

    # --- Validate mode ---
    if args.validate:
        if not args.firmware:
            parser.error("--validate requires --firmware")
        print(f"Validating {args.firmware}...")
        with open(args.firmware, 'rb') as f:
            fw = f.read()
        if validate_firmware(fw, args.model):
            print("  Firmware looks valid")
        return

    # --- Upgrade mode ---
    if not args.port:
        parser.error("--port is required for firmware upgrade")
    if not args.firmware and not args.rfh:
        parser.error("Either --firmware or --rfh is required")

    # Load firmware
    if args.firmware:
        print(f"Loading firmware from {args.firmware}...")
        with open(args.firmware, 'rb') as f:
            fw = f.read()
    else:
        print(f"Extracting {args.model} firmware from {args.rfh}...")
        fw = extract_firmware_from_rfh(args.rfh, args.model)

    if not validate_firmware(fw, args.model):
        sys.exit(1)

    # Confirmation
    if not args.yes:
        print()
        print("=" * 60)
        print("  WARNING: FIRMWARE UPGRADE")
        print()
        print("  - Ensure the panel has battery backup")
        print("  - Insert PRG/SERV jumper on the panel")
        print("  - Do NOT disconnect power or serial during transfer")
        print("  - An interrupted upgrade may brick the panel")
        print("=" * 60)
        print()
        resp = input("Continue with firmware upgrade? [y/N] ")
        if resp.lower() not in ('y', 'yes'):
            print("Aborted.")
            sys.exit(0)

    # Open serial
    print(f"Opening {args.port} at {BAUD_RATE} 8E1...")
    try:
        ser = serial.Serial(
            port=args.port,
            baudrate=BAUD_RATE,
            parity=PARITY,
            stopbits=STOPBITS,
            bytesize=BYTESIZE,
            timeout=0.5,
        )
    except serial.SerialException as e:
        print(f"ERROR: Cannot open serial port: {e}")
        sys.exit(1)

    # Extract sub-payloads from firmware image
    print("Extracting upgrade payloads from firmware image...")
    payloads = extract_upgrade_payloads(fw)
    print(f"  system_files: {len(payloads['system_files_data'])} bytes")
    print(f"  eeprom_raw:   {len(payloads['eeprom_raw_data'])} bytes")
    print(f"  constants:    {len(payloads['constants_data'])} bytes")
    print(f"  eeprom_code:  {len(payloads['eeprom_code_data'])} bytes")
    print(f"  vectors:      {len(payloads['vectors_data'])} bytes")

    # Run upgrade
    upgrader = FirmwareUpgrader(ser, progress_cb=progress_callback)
    try:
        ok = upgrader.upgrade(fw, **payloads)
    except KeyboardInterrupt:
        print("\n\nINTERRUPTED! Panel may be in inconsistent state.")
        print("If the panel is unresponsive, try power cycling it.")
        sys.exit(2)
    except Exception as e:
        print(f"\nERROR: {e}")
        log.exception("Upgrade failed")
        sys.exit(1)
    finally:
        if ser.is_open:
            ser.close()

    if ok:
        print("\nFirmware upgrade completed successfully!")
        print("Remove the PRG/SERV jumper and power-cycle the panel.")
    else:
        print("\nFirmware upgrade FAILED.")
        print("Check the log output above for details.")
        sys.exit(1)


if __name__ == '__main__':
    main()
