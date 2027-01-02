#!/usr/bin/env python3
"""
Bentel KYO Serial Communication Tool

Communicates with Bentel KYO alarm panels over RS232 serial port.
Protocol reverse-engineered by the espkyogate community project.

Usage:
    python3 kyo_serial.py /dev/ttyUSB0 --info          # Panel model/firmware
    python3 kyo_serial.py /dev/ttyUSB0 --status         # Zone & partition status
    python3 kyo_serial.py /dev/ttyUSB0 --codes          # Read access codes (PINs)
    python3 kyo_serial.py /dev/ttyUSB0 --names          # Read zone/partition names
    python3 kyo_serial.py /dev/ttyUSB0 --zones          # Zone configuration
    python3 kyo_serial.py /dev/ttyUSB0 --timers         # Partition timers
    python3 kyo_serial.py /dev/ttyUSB0 --esn            # Wireless zone serial numbers
    python3 kyo_serial.py /dev/ttyUSB0 --events 50      # Last 50 event log entries
    python3 kyo_serial.py /dev/ttyUSB0 --partition-flags  # Real-time partition flags (F003)
    python3 kyo_serial.py /dev/ttyUSB0 --bnet           # BNet device status (F007)
    python3 kyo_serial.py /dev/ttyUSB0 --output-status  # Output activity status (F008)
    python3 kyo_serial.py /dev/ttyUSB0 --fw-config      # Firmware config block (F009)
    python3 kyo_serial.py /dev/ttyUSB0 --bgsm-cid      # BGSM CID registers (0x0130)
    python3 kyo_serial.py /dev/ttyUSB0 --bgsm-cid-alt  # BGSM CID alternate block (0x0140)
    python3 kyo_serial.py /dev/ttyUSB0 --scan           # Memory scan (config dump)
    python3 kyo_serial.py /dev/ttyUSB0 --all            # Everything
    python3 kyo_serial.py /dev/ttyUSB0 --arm 1,2        # Arm partitions 1,2
    python3 kyo_serial.py /dev/ttyUSB0 --disarm         # Disarm all
    python3 kyo_serial.py /dev/ttyUSB0 --sync-time      # Sync panel clock to PC
    python3 kyo_serial.py /dev/ttyUSB0 --output-pulse 1,500  # Pulse output 1 for 500ms

Serial parameters: 9600 baud, 8E1 (8 data, Even parity, 1 stop)
Cable: null-modem USB-to-RS232 (TX/RX crossed)

Based on protocol from:
  https://github.com/lorenzo-deluca/espkyogate
  https://github.com/lcavalli/esp-kyo-alarm-generic
"""

import argparse
import os
import sys

from bentel_kyo import KyoPanel
from bentel_kyo import models


def _mask_pin(pin, show=False):
    if not pin:
        return '(none)'
    if show:
        return pin
    return pin[0] + '*' * (len(pin) - 2) + pin[-1] if len(pin) > 2 else '**'


def _print_sensor_status(data):
    if data is None:
        print("No response")
        return

    print(f"\n=== Sensor Status ===")
    print("\nZone status:")
    for z in data['zones']:
        state = "ALARM" if z['alarm'] else "OK"
        tamper = " TAMPER" if z['tamper'] else ""
        print(f"  Zone {z['number']:2d}: {state}{tamper}")

    print(f"\nWarnings: {', '.join(data['warnings']) if data['warnings'] else 'None'}")
    alarms = [f"P{p}" for p in data['partition_alarms']]
    print(f"Partition alarms: {', '.join(alarms) if alarms else 'None'}")
    tampers = data.get('system_tampers', [])
    print(f"System tampers: {', '.join(tampers) if tampers else 'None'}")


def _print_partition_status(data):
    if data is None:
        print("Read failed")
        return

    print(f"\n=== Partition Status ===")
    state_display = {
        'ARMED_TOTAL': 'ARMED TOTAL',
        'ARMED_PARTIAL': 'ARMED PARTIAL',
        'ARMED_NIGHT': 'ARMED PARTIAL (delay 0)',
        'DISARMED': 'DISARMED',
        'UNKNOWN': 'unknown',
    }
    for p in data['partitions']:
        print(f"  Partition {p['number']}: {state_display.get(p['state'], p['state'])}")

    if data['siren'] is not None:
        print(f"\nSiren: {'ACTIVE' if data['siren'] else 'off'}")

    outputs = data.get('outputs', [])
    if outputs:
        print(f"Active outputs: {', '.join(str(o) for o in outputs)}")

    bypass = data.get('zone_bypass', [])
    if bypass:
        print(f"Bypassed zones: {', '.join(str(z) for z in bypass)}")

    alarm_mem = data.get('zone_alarm_memory', [])
    if alarm_mem:
        print(f"Alarm memory: {', '.join(str(z) for z in alarm_mem)}")

    tamper_mem = data.get('zone_tamper_memory', [])
    if tamper_mem:
        print(f"Tamper memory: {', '.join(str(z) for z in tamper_mem)}")


def _print_codes(codes, show_pins=False):
    if codes is None:
        print("Read failed")
        return

    print(f"\n=== Access Codes ===")
    print(f"{'Slot':>4}  {'PIN':>8}  {'Status'}")
    print("-" * 45)

    for c in codes:
        pin = _mask_pin(c['pin'], show_pins)
        raw = ' '.join(f"{b:02X}" for b in c['raw_bytes'][:3]) if show_pins else '** ** **'

        role = ""
        if c['role'] == 'installer_master':
            role = " [INSTALLER MASTER]"
        elif c['role'] == 'installer':
            role = " [INSTALLER]"
        elif c['role'] == 'user1':
            role = " [User 1]"

        print(f"{c['slot']:4d}  {pin:>8}  {c['status']:16s} ({raw}){role}")


def _print_names(names, label):
    if names is None:
        print(f"Read failed")
        return

    print(f"\n=== {label} Names ===")
    for n in names:
        if n['name']:
            print(f"  {label} {n['number']:2d}: {n['name']}")


def _print_zone_config(zones):
    if zones is None:
        print("Read failed")
        return

    print(f"\n=== Zone Configuration ===")
    print(f"{'Zone':>4}  {'Type':<10} {'Area':>4}  {'Enrolled':>8}  {'Attr':>4}  {'Raw'}")
    print("-" * 55)

    for z in zones:
        area_str = ','.join(str(a) for a in z['areas']) if z['areas'] else '-'
        enrolled = "Yes" if z['enrolled'] else "No"
        attr = f"0x{z['attr']:02X}"
        raw = ' '.join(f"{b:02X}" for b in z['raw_bytes'])
        print(f"{z['number']:4d}  {z['type']:<10} {area_str:>4}  {enrolled:>8}  {attr:>4}  ({raw})")


def _print_timers(data):
    if data is None:
        print("Read failed")
        return

    print(f"\n=== Timers ===")
    print(f"{'Part':>4}  {'Entry(s)':>8}  {'Exit(s)':>7}  {'Siren':>5}")
    print("-" * 35)
    for p in data['partitions']:
        print(f"{p['number']:4d}  {p['entry_delay']:8d}  {p['exit_delay']:7d}  {p['siren']:5d}")

    if data['siren_global'] is not None:
        print(f"\nSiren duration (global): {data['siren_global']} min")


def _print_esn(esns):
    if esns is None:
        print("\n=== Zone ESN ===")
        print("  Not available on this panel")
        return

    print(f"\n=== Zone ESN (wireless serial numbers) ===")
    found = False
    for z in esns:
        if z['esn']:
            print(f"  Zone {z['number']:2d}: {z['esn']}")
            found = True
    if not found:
        print("  No wireless zones enrolled")


def _print_events(events):
    if events is None:
        print("Read failed")
        return

    if events and 'raw' in events[0]:
        print("\n=== Event Log (KYO8 — raw) ===")
        data = events[0]['raw']
        for row in range(0, len(data), 16):
            hex_str = ' '.join(f'{b:02X}' for b in data[row:row+16])
            print(f"  {hex_str}")
        return

    print(f"\n=== Event Log ===")
    print(f"{'Date':>12}  {'Time':>5}  {'Event':<35}  {'Code':>6}")
    print("-" * 65)
    for e in events:
        print(f"{e['date']:>12}  {e['time']:>5}  {e['event']:<35}  0x{e['code']:04X}")
    print(f"\nTotal events: {len(events)}")


def _print_memory_scan(blocks, start, end):
    if blocks is None:
        print("No data")
        return

    print(f"\n=== Memory Scan 0x{start:04X}-0x{end:04X} ===")
    for block in blocks:
        addr = block['address']
        data = block['data']
        is_masked = block.get('masked', False)

        for row in range(0, len(data), 16):
            row_addr = addr + row
            hex_str = ''
            ascii_str = ''
            for i in range(16):
                if row + i >= len(data):
                    hex_str += '   '
                    ascii_str += ' '
                    continue
                b = data[row + i]
                if is_masked and b == 0x00:
                    hex_str += 'XX '
                    ascii_str += '.'
                else:
                    hex_str += f'{b:02X} '
                    ascii_str += chr(b) if 0x20 <= b <= 0x7E else '.'

            print(f"0x{row_addr:04X}: {hex_str} |{ascii_str}|")


def _print_partition_flags(data):
    if data is None:
        print("Read failed")
        return

    print(f"\n=== Partition Flags (F003 — runtime RAM) ===")
    print(f"Raw bytes: {data['hex']}")
    for i, b in enumerate(data['raw']):
        print(f"  FF{0x09+i:02X}: 0x{b:02X}  ({b:08b})")


def _print_bnet_status(data):
    if data is None:
        print("Read failed")
        return

    print(f"\n=== BNet Status (F007) ===")
    print(f"Activity counter: 0x{data['activity']:02X} ({data['activity']})")
    print(f"Device active: {'Yes' if data['active'] else 'No'}")


def _print_output_activity(data):
    if data is None:
        print("Read failed")
        return

    print(f"\n=== Output Activity (F008) ===")
    print(f"Status byte: {data['hex']}  ({data['status']:08b})")


def _print_fw_config(data):
    if data is None:
        print("Read failed")
        return

    print(f"\n=== Firmware Config (F009) ===")
    print(f"Raw bytes: {data['hex']}")
    ascii_str = ''.join(chr(b) if 0x20 <= b <= 0x7E else '.' for b in data['raw'])
    print(f"ASCII:      {ascii_str}")
    for i, b in enumerate(data['raw']):
        print(f"  FD{0x10+i:02X}: 0x{b:02X}  ({b:08b})")


def _print_bgsm_cid(data):
    if data is None:
        print("Read failed")
        return

    label = data['block'].capitalize()
    print(f"\n=== BGSM CID Registers ({label}, 0x{data['address']:04X}) ===")
    print(f"Raw bytes: {data['hex']}")
    for i in range(0, len(data['raw']), 7):
        slot = data['raw'][i:i+7]
        if all(b == 0 for b in slot) or all(b == 0xFF for b in slot):
            continue
        slot_hex = ' '.join(f'{b:02X}' for b in slot)
        print(f"  Device slot {i//7}: {slot_hex}")


def _show_config_diff(panel, saved_config, info):
    """Show differences between saved config and current panel state."""
    # Names diff
    for name_type, label in [('zone_names', 'Zone'), ('partition_names', 'Partition'), ('code_names', 'Code')]:
        saved = saved_config.get(name_type)
        if saved is None:
            continue
        current = panel.read_names(name_type.replace('_names', ''))
        if current is None:
            print(f"\n  {label} names: could not read current state")
            continue
        current_map = {n['number']: n['name'] for n in current}
        diffs = []
        for s in saved:
            cur = current_map.get(s['number'], '')
            if s['name'] != cur:
                diffs.append((s['number'], cur, s['name']))
        if diffs:
            print(f"\n  {label} name changes ({len(diffs)}):")
            for num, old, new in diffs:
                print(f"    {label} {num:2d}: '{old}' -> '{new}'")
        else:
            print(f"\n  {label} names: no changes")

    # Timers diff
    saved_timers = saved_config.get('timers')
    if saved_timers:
        current_timers = panel.read_timers()
        if current_timers:
            diffs = []
            for sp in saved_timers.get('partitions', []):
                for cp in current_timers['partitions']:
                    if cp['number'] == sp['number']:
                        changes = []
                        if sp['entry_delay'] != cp['entry_delay']:
                            changes.append(f"entry {cp['entry_delay']}→{sp['entry_delay']}")
                        if sp['exit_delay'] != cp['exit_delay']:
                            changes.append(f"exit {cp['exit_delay']}→{sp['exit_delay']}")
                        if sp['siren'] != cp['siren']:
                            changes.append(f"siren {cp['siren']}→{sp['siren']}")
                        if changes:
                            diffs.append((sp['number'], ', '.join(changes)))
            if diffs:
                print(f"\n  Timer changes ({len(diffs)}):")
                for num, desc in diffs:
                    print(f"    Partition {num}: {desc}")
            else:
                print(f"\n  Timers: no changes")

    # Codes diff (count only, don't show PINs)
    saved_codes = saved_config.get('access_codes')
    if saved_codes:
        current_codes = panel.read_access_codes()
        if current_codes:
            diff_count = 0
            for sc in saved_codes:
                for cc in current_codes:
                    if cc['slot'] == sc['slot'] and cc['raw_bytes'] != sc['raw_bytes']:
                        diff_count += 1
            if diff_count:
                print(f"\n  Access codes: {diff_count} slot(s) differ")
            else:
                print(f"\n  Access codes: no changes")

    # Zone config diff
    saved_zones = saved_config.get('zone_config')
    if saved_zones:
        current_zones = panel.read_zone_config()
        if current_zones:
            diffs = []
            current_map = {z['number']: z for z in current_zones}
            for sz in saved_zones:
                cz = current_map.get(sz['number'])
                if cz and sz['raw_bytes'] != cz['raw_bytes']:
                    diffs.append(sz['number'])
            if diffs:
                print(f"\n  Zone config: {len(diffs)} zone(s) differ: {diffs}")
            else:
                print(f"\n  Zone config: no changes")


def _write_chunked_names(panel, name_type, saved_names, info):
    """Write name table in 64-byte chunks (4 names of 16 bytes each)."""
    addr_map = {
        'zone': models.ZONE_NAME_ADDR,
        'partition': models.PART_NAME_ADDR,
        'code': models.CODE_NAME_ADDR,
    }
    addrs = addr_map[name_type][panel.family]
    max_count = info['zones'] if name_type == 'zone' else (
        info['partitions'] if name_type == 'partition' else info['codes']
    )

    name_map = {n['number']: n['name'] for n in saved_names}
    success = 0
    fail = 0

    idx = 0
    for addr in addrs:
        if idx >= max_count:
            break
        chunk = bytearray()
        chunk_count = 0
        for n in range(4):
            if idx >= max_count:
                break
            name = name_map.get(idx + 1, '')
            name_bytes = name.encode('ascii', errors='replace')[:16]
            name_bytes = name_bytes.ljust(16, b'\x00')
            chunk.extend(name_bytes)
            chunk_count += 1
            idx += 1

        if chunk:
            ok = panel.write_register(addr, bytes(chunk), verify=True)
            if ok:
                success += chunk_count
            else:
                fail += chunk_count
                print(f"    FAIL: write at 0x{addr:04X}")

    return success, fail


def _apply_names(panel, saved_config, info):
    """Write zone/partition/code names from saved config."""
    print(f"\n--- Writing names ---")
    for name_type, label in [('zone_names', 'Zone'), ('partition_names', 'Partition'), ('code_names', 'Code')]:
        saved = saved_config.get(name_type)
        if saved is None:
            print(f"  {label} names: not in backup, skipping")
            continue
        print(f"  Writing {label} names ({len(saved)} entries)...")
        ok, fail = _write_chunked_names(panel, name_type.replace('_names', ''), saved, info)
        print(f"  {label} names: {ok} OK, {fail} FAIL")


def _apply_timers(panel, saved_config, info):
    """Write partition timers from saved config."""
    saved_timers = saved_config.get('timers')
    if not saved_timers:
        print("\n--- Timers: not in backup, skipping ---")
        return

    print(f"\n--- Writing timers ---")
    is_kyo8 = panel.family == 'kyo8'
    parts = saved_timers.get('partitions', [])

    if is_kyo8:
        num_parts = info['partitions']
        data = bytearray(32)
        for p in parts:
            i = p['number'] - 1
            if i < num_parts:
                data[i] = p['exit_delay'] & 0xFF
                data[4 + i] = p['entry_delay'] & 0xFF
        siren_offset = 0x00FA - 0x00DC
        if siren_offset < len(data) and saved_timers.get('siren_global') is not None:
            data[siren_offset] = saved_timers['siren_global'] & 0xFF
        ok = panel.write_register(0x00DC, bytes(data), verify=True)
    else:
        data = bytearray(27)
        for p in parts:
            i = p['number'] - 1
            if i < 8:
                data[i * 2] = p['entry_delay'] & 0xFF
                data[i * 2 + 1] = p['exit_delay'] & 0xFF
                data[16 + i] = p['siren'] & 0xFF
        addr = models.TIMER_ADDR[panel.family]
        ok = panel.write_register(addr, bytes(data), verify=True)

    print(f"  Timers: {'OK' if ok else 'FAIL'}")


def _apply_codes(panel, saved_config, info):
    """Write access codes (PINs) from saved config."""
    saved_codes = saved_config.get('access_codes')
    if not saved_codes:
        print("\n--- Access codes: not in backup, skipping ---")
        return

    print(f"\n--- Writing access codes ---")
    print(f"  WARNING: This will overwrite ALL PINs on the panel!")

    if panel.family == 'kyo8':
        print("  KYO8 code format not yet supported for writing")
        return

    base_addr = models.CODE_ADDR[panel.family]
    num_codes = info['codes']
    code_map = {c['slot']: c for c in saved_codes}

    all_data = bytearray()
    for i in range(num_codes):
        c = code_map.get(i + 1)
        if c and 'raw_bytes' in c:
            raw = c['raw_bytes']
            all_data.extend(bytes(raw[:3]))
        else:
            all_data.extend(b'\xFF\xFF\xFF')

    success = 0
    fail = 0
    offset = 0
    while offset < len(all_data):
        chunk_len = min(64, len(all_data) - offset)
        chunk = all_data[offset:offset + chunk_len]
        ok = panel.write_register(base_addr + offset, bytes(chunk), verify=True)
        if ok:
            success += chunk_len // 3
        else:
            fail += chunk_len // 3
            print(f"    FAIL: write at 0x{base_addr + offset:04X}")
        offset += chunk_len

    print(f"  Access codes: {success} OK, {fail} FAIL")


def _apply_zones(panel, saved_config, info):
    """Write zone configuration from saved config."""
    saved_zones = saved_config.get('zone_config')
    if not saved_zones:
        print("\n--- Zone config: not in backup, skipping ---")
        return

    print(f"\n--- Writing zone configuration ---")
    print(f"  WARNING: This can disable security zones!")

    base = models.ZONE_CONFIG_ADDR[panel.family]
    num_zones = info['zones']

    all_data = bytearray()
    zone_map = {z['number']: z for z in saved_zones}
    for i in range(num_zones):
        z = zone_map.get(i + 1)
        if z and 'raw_bytes' in z:
            all_data.extend(bytes(z['raw_bytes'][:4]))
        else:
            all_data.extend(b'\x00\x00\x00\x00')

    success = 0
    fail = 0
    offset = 0
    while offset < len(all_data):
        chunk_len = min(64, len(all_data) - offset)
        chunk = all_data[offset:offset + chunk_len]
        ok = panel.write_register(base + offset, bytes(chunk), verify=True)
        if ok:
            success += chunk_len // 4
        else:
            fail += chunk_len // 4
            print(f"    FAIL: write at 0x{base + offset:04X}")
        offset += chunk_len

    print(f"  Zone config: {success} OK, {fail} FAIL")


def main():
    parser = argparse.ArgumentParser(
        description='Bentel KYO Serial Communication Tool',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__
    )
    parser.add_argument('port', help='Serial port (e.g. /dev/ttyUSB0)')
    parser.add_argument('--info', action='store_true', help='Show panel model/firmware')
    parser.add_argument('--status', action='store_true', help='Show zone & partition status')
    parser.add_argument('--codes', action='store_true', help='Read access codes (PINs)')
    parser.add_argument('--names', action='store_true', help='Read zone/partition/code names')
    parser.add_argument('--zones', action='store_true', help='Read zone configuration')
    parser.add_argument('--timers', action='store_true', help='Read partition timers')
    parser.add_argument('--esn', action='store_true',
                        help='Read zone ESN (wireless serial numbers, slow)')
    parser.add_argument('--events', nargs='?', type=int, const=50,
                        help='Read event log (default: last 50)')
    parser.add_argument('--scan', nargs='?', const='0x0000-0x03FF',
                        help='Memory scan (default: 0x0000-0x03FF)')
    parser.add_argument('--partition-flags', action='store_true',
                        help='Read real-time partition flags (F003)')
    parser.add_argument('--bnet', action='store_true',
                        help='Read BNet device status (F007)')
    parser.add_argument('--output-status', action='store_true',
                        help='Read output activity status (F008)')
    parser.add_argument('--fw-config', action='store_true',
                        help='Read firmware configuration block (F009)')
    parser.add_argument('--bgsm-cid', action='store_true',
                        help='Read BGSM CID registers (0x0130-0x013F)')
    parser.add_argument('--bgsm-cid-alt', action='store_true',
                        help='Read BGSM CID alternate block (0x0140-0x014F, dual-BGSM)')
    parser.add_argument('--all', action='store_true', help='Read everything')
    parser.add_argument('-v', '--verbose', action='store_true', help='Show TX/RX hex')
    parser.add_argument('--no-mask', action='store_true',
                        help='Do NOT mask secret addresses in scan/codes')

    config_grp = parser.add_argument_group('Configuration save/load')
    config_grp.add_argument('--save-config', metavar='FILE',
                            help='Save panel configuration to JSON file')
    config_grp.add_argument('--save-full-config', metavar='FILE',
                            help='Save COMPLETE config (all ~350 registers) to JSON file')
    config_grp.add_argument('--load-config', metavar='FILE',
                            help='Load configuration from JSON file (dry-run by default)')
    config_grp.add_argument('--write-names', action='store_true',
                            help='With --load-config: write zone/partition/code names (safe)')
    config_grp.add_argument('--write-timers', action='store_true',
                            help='With --load-config: write partition timers (low risk)')
    config_grp.add_argument('--write-codes', action='store_true',
                            help='With --load-config: write access codes/PINs (medium risk)')
    config_grp.add_argument('--write-zones', action='store_true',
                            help='With --load-config: write zone configuration (HIGH risk)')
    config_grp.add_argument('--include-esn', action='store_true',
                            help='With --save-config: include wireless zone ESN (slow)')
    config_grp.add_argument('--include-raw', action='store_true',
                            help='With --save-config: include raw memory dump')
    config_grp.add_argument('--confirm', action='store_true',
                            help='Required for --write-codes')
    config_grp.add_argument('--i-know-what-im-doing', action='store_true',
                            help='Required for --write-zones')

    write_grp = parser.add_argument_group('Write commands (use with care!)')
    write_grp.add_argument('--arm', type=str, metavar='PARTITIONS',
                           help='Arm partitions totally (e.g. "1,2,3")')
    write_grp.add_argument('--arm-partial', type=str, metavar='PARTITIONS',
                           help='Arm partitions partially')
    write_grp.add_argument('--arm-night', type=str, metavar='PARTITIONS',
                           help='Arm partitions night mode (partial delay 0)')
    write_grp.add_argument('--disarm', action='store_true', help='Disarm all partitions')
    write_grp.add_argument('--reset-alarms', action='store_true', help='Reset alarm memory')
    write_grp.add_argument('--output-on', type=int, metavar='N', help='Activate output N')
    write_grp.add_argument('--output-off', type=int, metavar='N', help='Deactivate output N')
    write_grp.add_argument('--output-pulse', type=str, metavar='N,MS',
                           help='Pulse output N for MS milliseconds (e.g. "1,500")')
    write_grp.add_argument('--sync-time', action='store_true', help='Sync panel time to PC')
    write_grp.add_argument('--bypass', type=int, metavar='ZONE', help='Bypass zone N')
    write_grp.add_argument('--unbypass', type=int, metavar='ZONE', help='Unbypass zone N')
    write_grp.add_argument('--session-reset', action='store_true',
                           help='Reset serial monitoring session')

    args = parser.parse_args()

    has_config = args.save_config or args.save_full_config or args.load_config
    has_read = any([args.info, args.status, args.codes, args.names, args.zones,
                     args.timers, args.esn, args.events is not None, args.scan,
                     args.partition_flags, args.bnet, args.output_status,
                     args.fw_config, args.bgsm_cid, args.bgsm_cid_alt, args.all])
    has_write = any([args.arm, args.arm_partial, args.arm_night, args.disarm,
                     args.reset_alarms, args.output_on, args.output_off,
                     args.output_pulse, args.sync_time, args.bypass,
                     args.unbypass, args.session_reset])
    if not has_read and not has_write and not has_config:
        args.info = True

    panel = KyoPanel(args.port, verbose=args.verbose)

    try:
        panel.connect()
        print(f"Connected to {args.port} (9600 8E1)")

        info = panel.detect_model()
        if info is None:
            print("\nFailed to detect panel. Try with -v for debug output.")
            return 1

        # ---- CONFIG SAVE ----
        if args.save_config:
            def _save_progress(name, current, total):
                print(f"  [{current}/{total}] Reading {name}...")

            print(f"\n=== Saving Configuration ===")
            print(f"Panel: {info['model']} ({info['firmware']})")
            config = panel.save_config(
                include_esn=args.include_esn,
                include_raw=args.include_raw,
                progress_cb=_save_progress,
            )
            if config is None:
                print("ERROR: Failed to read panel configuration")
                return 1

            digest = panel.save_config_to_file(config, args.save_config)
            file_size = os.path.getsize(args.save_config)

            print(f"\nConfiguration saved to: {args.save_config}")
            print(f"File size: {file_size:,} bytes")
            print(f"SHA-256: {digest}")

            has_codes = bool(config.get('config', {}).get('access_codes'))
            if has_codes:
                print(f"\nWARNING: File contains access codes (PINs) in cleartext.")
                print(f"         File created with 600 permissions (owner read/write only).")

        # ---- FULL CONFIG SAVE ----
        if args.save_full_config:
            def _full_progress(name, current, total):
                pct = current * 100 // total if total else 0
                print(f"  [{current}/{total} {pct}%] Reading {name}...")

            print(f"\n=== Saving Full Configuration (all registers) ===")
            print(f"Panel: {info['model']} ({info['firmware']})")
            config = panel.read_full_config(
                include_esn=args.include_esn,
                progress_cb=_full_progress,
            )
            if config is None:
                print("ERROR: Failed to read panel configuration")
                return 1

            ext_count = len(config.get('extended', {}))
            parsed_count = sum(
                1 for v in config.get('parsed', {}).values()
                if isinstance(v, dict) and 'fields' in v
            )

            digest = panel.save_config_to_file(config, args.save_full_config)
            file_size = os.path.getsize(args.save_full_config)

            print(f"\nFull configuration saved to: {args.save_full_config}")
            print(f"Extended register blocks: {ext_count}")
            print(f"Parsed config blocks: {parsed_count}")
            print(f"File size: {file_size:,} bytes")
            print(f"SHA-256: {digest}")

            has_codes = bool(config.get('config', {}).get('access_codes'))
            if has_codes:
                print(f"\nWARNING: File contains access codes (PINs) in cleartext.")
                print(f"         File created with 600 permissions (owner read/write only).")

        # ---- CONFIG LOAD ----
        if args.load_config:
            print(f"\n=== Loading Configuration ===")
            try:
                config, file_warnings = panel.load_config_from_file(args.load_config)
            except ValueError as e:
                print(f"ERROR: {e}")
                return 1

            for w in file_warnings:
                print(f"  WARNING: {w}")

            ok, compat_warnings = panel.validate_config_for_load(config)
            for w in compat_warnings:
                print(f"  WARNING: {w}")
            if not ok:
                print(f"ERROR: Configuration not compatible with this panel")
                for w in compat_warnings:
                    print(f"  {w}")
                return 1

            saved_meta = config['meta']['panel']
            print(f"Backup from: {saved_meta['model']} ({saved_meta.get('firmware', '?')})")
            print(f"Timestamp:   {config['meta']['timestamp']}")
            print(f"Panel now:   {info['model']} ({info['firmware']})")

            has_any_write = args.write_names or args.write_timers or args.write_codes or args.write_zones

            if args.write_codes and not args.confirm:
                print("\nERROR: --write-codes requires --confirm (PINs will be overwritten)")
                return 1
            if args.write_zones and not args.i_know_what_im_doing:
                print("\nERROR: --write-zones requires --i-know-what-im-doing")
                return 1

            saved_config = config.get('config', {})

            if not has_any_write:
                print("\nDry-run mode (no --write-* flags). Showing diff:")
                _show_config_diff(panel, saved_config, info)
                print("\nTo apply changes, add one or more: --write-names, --write-timers, --write-codes, --write-zones")
            else:
                if args.write_names:
                    _apply_names(panel, saved_config, info)
                if args.write_timers:
                    _apply_timers(panel, saved_config, info)
                if args.write_codes:
                    _apply_codes(panel, saved_config, info)
                if args.write_zones:
                    _apply_zones(panel, saved_config, info)

        if args.info or args.all:
            print(f"\n=== Panel Detection ===")
            print(f"Firmware string: '{info['firmware']}'")
            print(f"Model: {info['model']}")
            print(f"Zones: {info['zones']}, Partitions: {info['partitions']}, Codes: {info['codes']}")

        if args.all or args.status:
            _print_sensor_status(panel.read_sensor_status())
            _print_partition_status(panel.read_partition_status())

        if args.all or args.codes:
            _print_codes(panel.read_access_codes(), show_pins=args.no_mask)

        if args.all or args.names:
            _print_names(panel.read_names('zone'), 'Zone')
            _print_names(panel.read_names('partition'), 'Partition')
            _print_names(panel.read_names('code'), 'Code')
            _print_names(panel.read_names('output'), 'Output')
            _print_names(panel.read_names('keyfob'), 'Keyfob')

        if args.all or args.zones:
            _print_zone_config(panel.read_zone_config())

        if args.all or args.timers:
            _print_timers(panel.read_timers())

        if args.all or args.esn:
            _print_esn(panel.read_zone_esn())
            keyfob_esn = panel.read_keyfob_esn()
            if keyfob_esn:
                print("\n=== Keyfob ESN ===")
                for entry in keyfob_esn:
                    esn_str = entry['esn'] or "(not enrolled)"
                    print(f"  Keyfob {entry['number']:2d}: {esn_str}")

        if args.all or args.partition_flags:
            _print_partition_flags(panel.read_partition_flags())

        if args.all or args.bnet:
            _print_bnet_status(panel.read_bnet_status())

        if args.all or args.output_status:
            _print_output_activity(panel.read_output_activity())

        if args.all or args.fw_config:
            _print_fw_config(panel.read_fw_config())

        if args.all or args.bgsm_cid:
            _print_bgsm_cid(panel.read_bgsm_cid(alternate=False))

        if args.bgsm_cid_alt:
            _print_bgsm_cid(panel.read_bgsm_cid(alternate=True))

        if args.events is not None:
            _print_events(panel.read_event_log(max_events=args.events))

        if args.scan:
            if args.scan and '-' in args.scan:
                parts = args.scan.split('-')
                start = int(parts[0], 16)
                end = int(parts[1], 16)
            else:
                start, end = 0x0000, 0x03FF
            _print_memory_scan(panel.memory_scan(start, end, mask_codes=not args.no_mask),
                               start, end)

        # Write commands
        def _parse_partitions(s):
            mask = 0
            for p in s.split(','):
                mask |= 1 << (int(p.strip()) - 1)
            return mask

        def _run_write(label, func, *a, **kw):
            print(f"\n{label}...")
            print("OK" if func(*a, **kw) else "FAILED")

        if args.arm:
            for p in args.arm.split(','):
                pn = int(p.strip())
                _run_write(f"Arming partition {pn} totally",
                           panel.arm_partition, pn, 'total')

        if args.arm_partial:
            for p in args.arm_partial.split(','):
                pn = int(p.strip())
                _run_write(f"Arming partition {pn} partially",
                           panel.arm_partition, pn, 'partial')

        if args.arm_night:
            for p in args.arm_night.split(','):
                pn = int(p.strip())
                _run_write(f"Arming partition {pn} night mode",
                           panel.arm_partition, pn, 'night')

        if args.disarm:
            _run_write("Disarming all partitions", panel.arm_partitions)

        if args.reset_alarms:
            _run_write("Resetting alarm memory", panel.reset_alarms)

        if args.output_on:
            _run_write(f"Activating output {args.output_on}",
                       panel.activate_output, args.output_on)

        if args.output_off:
            _run_write(f"Deactivating output {args.output_off}",
                       panel.deactivate_output, args.output_off)

        if args.output_pulse:
            parts = args.output_pulse.split(',')
            if len(parts) != 2:
                print("\n--output-pulse requires N,MS (e.g. '1,500')")
            else:
                out_num = int(parts[0].strip())
                duration = int(parts[1].strip())
                _run_write(f"Pulsing output {out_num} for {duration}ms",
                           panel.pulse_output, out_num, duration)

        if args.sync_time:
            from datetime import datetime
            now = datetime.now()
            _run_write(f"Syncing time to {now.strftime('%d/%m/%Y %H:%M:%S')}",
                       panel.sync_time)

        if args.bypass:
            _run_write(f"Bypassing zone {args.bypass}",
                       panel.exclude_zone, args.bypass)

        if args.unbypass:
            _run_write(f"Unbypassing zone {args.unbypass}",
                       panel.include_zone, args.unbypass)

        if args.session_reset:
            _run_write("Resetting serial session", panel.session_reset)

    except Exception as e:
        if 'serial' in type(e).__module__:
            print(f"Serial error: {e}")
        else:
            raise
        return 1
    except KeyboardInterrupt:
        print("\nInterrupted")
    finally:
        panel.close()

    return 0


if __name__ == '__main__':
    sys.exit(main())
