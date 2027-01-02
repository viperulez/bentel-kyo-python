#!/usr/bin/env python3
"""
Bentel BGSM-G Module Direct Communication Tool

Communicates directly with a BGSM-G module via AT commands over RS-232.
This is a SEPARATE serial connection from the KYO panel protocol.

Usage:
    python3 kyo_bgsm.py /dev/ttyUSB1 --identify         # Module ID, IMEI, SIM
    python3 kyo_bgsm.py /dev/ttyUSB1 --phonebook         # Read phonebook
    python3 kyo_bgsm.py /dev/ttyUSB1 --sms-list          # List SMS messages
    python3 kyo_bgsm.py /dev/ttyUSB1 --operator          # Current network operator
    python3 kyo_bgsm.py /dev/ttyUSB1 --at "AT+CSQ"       # Send raw AT command

Serial parameters: 9600 baud, 8E1, DTR asserted.
Cable: null-modem USB-to-RS232, connected to the BGSM-G module serial port.

NOTE: Not yet tested on live hardware. The AT command set was reverse-engineered
from B_Gsm.exe (Delphi PE32, Bentel Security Suite).
"""

import argparse
import sys

from bentel_kyo.bgsm import BgsmModule


def _safe(text):
    """Sanitize modem-derived strings before terminal display."""
    if not text:
        return text
    return ''.join(c if c.isprintable() else f'\\x{ord(c):02x}' for c in str(text))


def main():
    parser = argparse.ArgumentParser(
        description='Bentel BGSM-G Module Direct Communication',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__
    )
    parser.add_argument('port', help='Serial port for BGSM-G (e.g. /dev/ttyUSB1)')
    parser.add_argument('--identify', action='store_true',
                        help='Show module manufacturer, model, revision, IMEI, SIM')
    parser.add_argument('--operator', action='store_true',
                        help='Show current network operator')
    parser.add_argument('--phonebook', nargs='?', const='ME', metavar='STORE',
                        help='Read phonebook (ME=module, MT=combined; default: ME)')
    parser.add_argument('--sms-list', action='store_true',
                        help='List all SMS messages')
    parser.add_argument('--sms-delete-all', action='store_true',
                        help='Delete all SMS messages')
    parser.add_argument('--close-ip', action='store_true',
                        help='Close active GPRS/IP connections')
    parser.add_argument('--sync-time', action='store_true',
                        help='Sync module clock to PC time')
    parser.add_argument('--at', metavar='CMD',
                        help='Send raw AT command and print response')
    parser.add_argument('-v', '--verbose', action='store_true',
                        help='Show TX/RX data')

    args = parser.parse_args()

    has_cmd = any([args.identify, args.operator, args.phonebook is not None,
                   args.sms_list, args.sms_delete_all, args.close_ip,
                   args.sync_time, args.at])
    if not has_cmd:
        args.identify = True

    bgsm = BgsmModule(args.port, verbose=args.verbose)

    try:
        bgsm.connect()
        print(f"Connected to BGSM-G at {args.port} (9600 8E1, DTR)")

        if args.identify:
            info = bgsm.identify()
            print("\n=== BGSM-G Module Identification ===")
            for key, value in info.items():
                label = key.replace('_', ' ').title()
                print(f"  {label}: {_safe(value) or '(not available)'}")

        if args.operator:
            op = bgsm.get_operator()
            print(f"\nOperator: {_safe(op) or '(not available)'}")

        if args.phonebook is not None:
            store = args.phonebook or 'ME'
            max_ent = 100 if store == 'ME' else 200
            entries = bgsm.read_phonebook(store=store, max_entries=max_ent)
            print(f"\n=== Phonebook ({store}) — {len(entries)} entries ===")
            for e in entries:
                name_str = f"  [{_safe(e['name'])}]" if e['name'] else ''
                print(f"  #{e['index']:3d}: {_safe(e['number'])}{name_str}")
            if not entries:
                print("  (empty)")

        if args.sms_list:
            messages = bgsm.list_sms()
            print(f"\n=== SMS Messages — {len(messages)} total ===")
            for m in messages:
                print(f"  #{m['index']}: [{_safe(m['status'])}] From: {_safe(m['sender'])}  {_safe(m['timestamp'])}")
                if m['text']:
                    print(f"         {_safe(m['text'])}")
            if not messages:
                print("  (no messages)")

        if args.sms_delete_all:
            print("\nDeleting all SMS messages...", end=' ')
            if bgsm.delete_all_sms():
                print("OK")
            else:
                print("FAILED")

        if args.close_ip:
            print("\nClosing IP connections...", end=' ')
            if bgsm.close_ip():
                print("OK")
            else:
                print("FAILED (may already be closed)")

        if args.sync_time:
            print("\nSyncing module clock to PC time...", end=' ')
            if bgsm.set_clock():
                print("OK")
            else:
                print("FAILED")

        if args.at:
            print(f"\nSending: {args.at}")
            resp = bgsm._send_at(args.at)
            if resp:
                for line in resp:
                    print(f"  {_safe(line)}")
            else:
                print("  (no response or error)")

    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    finally:
        bgsm.close()

    return 0


if __name__ == '__main__':
    sys.exit(main())
