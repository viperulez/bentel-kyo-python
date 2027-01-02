# bentel-kyo

Python library and CLI tools for Bentel KYO alarm panels over RS-232 serial.

Supports reading panel status, zones, events, access codes, firmware version,
complete configuration backup/restore (~350 registers), full firmware upgrades,
and direct communication with BGSM-G GSM modules — all from the command line
or your own Python scripts.

## Supported panels

| Model   | Zones | Partitions | Codes | Family |
|---------|------:|:----------:|------:|--------|
| KYO4    |     8 |     4      |     8 | kyo8   |
| KYO8    |     8 |     4      |     8 | kyo8   |
| KYO8G   |     8 |     4      |     8 | kyo8   |
| KYO8W   |     8 |     8      |    24 | kyo8w  |
| KYO32   |    32 |     8      |    24 | kyo32  |
| KYO32G  |    32 |     8      |    24 | kyo32g |

## Hardware connection

Connect to the panel's RS-232 port using a **null-modem USB-to-RS232** cable
(TX/RX crossed, pin 5 GND).

Serial parameters: **9600 baud, 8 data bits, Even parity, 1 stop bit** (8E1).

## Installation

```bash
pip install .
```

Or for development:

```bash
pip install -e .
```

Requires Python 3.9+ and [pyserial](https://pypi.org/project/pyserial/).

## CLI tools

### kyo-serial

Read and control the panel from the command line.

```bash
# Auto-detect panel and show firmware version
kyo-serial /dev/ttyUSB0 --info

# Real-time zone and partition status
kyo-serial /dev/ttyUSB0 --status

# Read access codes (PINs are masked by default)
kyo-serial /dev/ttyUSB0 --codes
kyo-serial /dev/ttyUSB0 --codes --no-mask    # show PINs in clear

# Zone names, configuration, timers
kyo-serial /dev/ttyUSB0 --names
kyo-serial /dev/ttyUSB0 --zones
kyo-serial /dev/ttyUSB0 --timers

# Wireless zone serial numbers
kyo-serial /dev/ttyUSB0 --esn

# Event log (last N events)
kyo-serial /dev/ttyUSB0 --events 50

# Firmware-level sub-registers
kyo-serial /dev/ttyUSB0 --partition-flags  # Real-time partition flags (F003)
kyo-serial /dev/ttyUSB0 --bnet            # BNet device status (F007)
kyo-serial /dev/ttyUSB0 --output-status   # Output activity (F008)
kyo-serial /dev/ttyUSB0 --fw-config       # Firmware config block (F009)

# BGSM CID registers (GSM communicator event reporting)
kyo-serial /dev/ttyUSB0 --bgsm-cid        # Primary block (0x0130)
kyo-serial /dev/ttyUSB0 --bgsm-cid-alt    # Alternate block (0x0140, dual-BGSM)

# Memory scan (advanced)
kyo-serial /dev/ttyUSB0 --scan

# Everything at once
kyo-serial /dev/ttyUSB0 --all

# Arm partitions 1+2 (total), disarm partition 3
kyo-serial /dev/ttyUSB0 --arm 1,2

# Reset alarm memory
kyo-serial /dev/ttyUSB0 --reset-alarms

# Sync panel clock to system time
kyo-serial /dev/ttyUSB0 --sync-time

# Bypass/restore zone 5
kyo-serial /dev/ttyUSB0 --bypass 5
kyo-serial /dev/ttyUSB0 --unbypass 5

# Activate/deactivate output 3
kyo-serial /dev/ttyUSB0 --output-on 3
kyo-serial /dev/ttyUSB0 --output-off 3

# Save panel configuration to file (read-only, safe)
kyo-serial /dev/ttyUSB0 --save-config backup.json
kyo-serial /dev/ttyUSB0 --save-config backup.json --include-esn --include-raw

# Save COMPLETE configuration (all ~350 registers, for full panel backup)
kyo-serial /dev/ttyUSB0 --save-full-config backup_full.json
kyo-serial /dev/ttyUSB0 --save-full-config backup_full.json --include-esn

# Load configuration back (dry-run by default, shows diff)
kyo-serial /dev/ttyUSB0 --load-config backup.json

# Restore zone/partition/code names (safe — only display strings)
kyo-serial /dev/ttyUSB0 --load-config backup.json --write-names

# Restore partition timers (low risk — reversible from keypad)
kyo-serial /dev/ttyUSB0 --load-config backup.json --write-timers

# Restore access codes/PINs (medium risk — requires --confirm)
kyo-serial /dev/ttyUSB0 --load-config backup.json --write-codes --confirm

# Restore zone configuration (HIGH risk — requires double confirm)
kyo-serial /dev/ttyUSB0 --load-config backup.json --write-zones --confirm --i-know-what-im-doing
```

**`--save-config`** saves the ~97 parsed registers (names, codes, zones, timers)
as structured data. **`--save-full-config`** saves everything `--save-config` does
plus ~350 additional registers discovered from Kyo_Unit.exe reverse engineering
(system options, area config, zone attributes, expansion modules, output config,
event-action tables, communicator settings, and more) — the most complete panel
backup possible.

The load feature uses a tiered safety model — each write tier requires
progressively stronger confirmation flags. Backup files contain access codes
in cleartext and are automatically protected with `chmod 600`.

### kyo-firmware-upgrade

Flash firmware from a `.bin` file or extract it from the original Bentel
RFH updater executable.

```bash
# Upgrade from a firmware binary
kyo-firmware-upgrade --port /dev/ttyUSB0 --firmware firmware/kyo32_firmware_v2.13.bin

# Extract firmware from the official RFH updater and flash
kyo-firmware-upgrade --port /dev/ttyUSB0 --rfh RFH_Kyo32_213_Ita.exe --model kyo32

# Extract firmware without flashing (save to file)
kyo-firmware-upgrade --rfh RFH_Kyo32_213_Ita.exe --model kyo32 --extract-only -o kyo32_fw.bin

# Validate a firmware binary
kyo-firmware-upgrade --firmware firmware/kyo32_firmware_v2.13.bin --validate

# Skip confirmation prompt
kyo-firmware-upgrade --port /dev/ttyUSB0 --firmware firmware/kyo32_firmware_v2.13.bin --yes
```

### kyo-bgsm

Communicate directly with a BGSM-G GSM module via AT commands over a separate
RS-232 connection (9600 baud, 8E1, DTR asserted).

```bash
# Module identification (manufacturer, model, IMEI, SIM ICCID)
kyo-bgsm /dev/ttyUSB1 --identify

# Read phonebook
kyo-bgsm /dev/ttyUSB1 --phonebook

# List SMS messages
kyo-bgsm /dev/ttyUSB1 --sms-list

# Current network operator
kyo-bgsm /dev/ttyUSB1 --operator

# Send raw AT command
kyo-bgsm /dev/ttyUSB1 --at "AT+CSQ"

# Verbose mode (show TX/RX data)
kyo-bgsm /dev/ttyUSB1 --identify -v
```

## Library usage

### Reading panel status

```python
from bentel_kyo import KyoPanel

with KyoPanel('/dev/ttyUSB0') as panel:
    info = panel.detect_model()
    print(f"Model: {info['model']}, FW: {info['version']}")

    status = panel.read_sensor_status()
    for z in status['zones']:
        if z['alarm']:
            print(f"ALARM: zone {z['number']} ({z['name']})")

    codes = panel.read_access_codes()
    for c in codes:
        print(f"Slot {c['slot']}: {c['pin']} ({c['status']})")
```

### Complete configuration backup

```python
from bentel_kyo import KyoPanel

with KyoPanel('/dev/ttyUSB0') as panel:
    panel.detect_model()

    # Full backup: all ~350 registers
    config = panel.read_full_config(
        include_esn=True,
        progress_cb=lambda name, cur, tot: print(f"  [{cur}/{tot}] {name}")
    )

    # Save to file (SHA-256 integrity, chmod 600)
    digest = panel.save_config_to_file(config, 'backup_full.json')
    print(f"Saved, SHA-256: {digest}")

    # Extended registers are raw byte arrays
    if 'system_options' in config['extended']:
        data = config['extended']['system_options']['data']
        print(f"System options: {len(data)} bytes at 0x{config['extended']['system_options']['address']:04X}")
```

### Firmware upgrade

```python
from bentel_kyo import FirmwareUpgrader, extract_upgrade_payloads

with open('firmware/kyo32_firmware_v2.13.bin', 'rb') as f:
    firmware = f.read()

payloads = extract_upgrade_payloads(firmware)

def on_progress(step, current, total):
    print(f"  {step}: {current}/{total}")

upgrader = FirmwareUpgrader.from_port('/dev/ttyUSB0', progress_cb=on_progress)
success = upgrader.upgrade(firmware, **payloads)
print("OK" if success else "FAILED")
```

### Extracting firmware from the official updater

```python
from bentel_kyo import extract_firmware_from_rfh, RFH_PAYLOADS

with open('RFH_Kyo32_213_Ita.exe', 'rb') as f:
    rfh_data = f.read()

offset, size = RFH_PAYLOADS['kyo32']
firmware = extract_firmware_from_rfh(rfh_data, offset, size)

with open('kyo32_firmware_v2.13.bin', 'wb') as f:
    f.write(firmware)
```

### BGSM-G module communication

```python
from bentel_kyo import BgsmModule

with BgsmModule('/dev/ttyUSB1') as bgsm:
    info = bgsm.identify()
    print(f"IMEI: {info['imei']}, Operator: {info['operator']}")

    entries = bgsm.read_phonebook()
    for e in entries:
        print(f"  #{e['index']}: {e['number']} [{e['name']}]")

    messages = bgsm.list_sms()
    for m in messages:
        print(f"  SMS #{m['index']}: {m['text']}")
```

### Reading BGSM CID registers via panel

```python
from bentel_kyo import KyoPanel

with KyoPanel('/dev/ttyUSB0') as panel:
    panel.detect_model()
    cid = panel.read_bgsm_cid()           # primary block at 0x0130
    cid_alt = panel.read_bgsm_cid(alternate=True)  # alternate at 0x0140
    if cid:
        print(f"BGSM CID: {cid['hex']}")
```

## Included firmware

The `firmware/` directory contains firmware binaries extracted from the official
Bentel RFH updater tools:

| File | Model | Version | Size |
|------|-------|---------|------|
| `kyo32_firmware_v2.13.bin` | KYO32/KYO32G/KYO8W | 2.13 | 56 KB |
| `kyo8_firmware_v2.11.bin` | KYO8/KYO8G/KYO4 | 2.11 | 56 KB |

These are raw flash images mapped at address range 0x2000–0xFFFF (the MCU
runs from external NOR flash; the bootloader occupies 0x0000–0x1FFF).

## KyoPanel API reference

| Method | Description |
|--------|-------------|
| `connect()` | Open serial connection |
| `close()` | Close serial connection |
| `detect_model()` | Auto-detect panel model and firmware version |
| `read_sensor_status()` | Real-time zone and partition status |
| `read_partition_status()` | Partition arming status |
| `read_access_codes()` | Read all access codes (PINs) |
| `read_event_log(max_events)` | Read event log ring buffer |
| `read_names(name_type)` | Read zone/partition/output names |
| `read_zone_config()` | Read zone configuration |
| `read_zone_esn()` | Read wireless zone serial numbers |
| `read_timers()` | Read partition entry/exit timers |
| `read_partition_flags()` | Real-time partition flags (F003, 6 bytes from RAM) |
| `read_bnet_status()` | BNet bus device activity (F007, 1 byte) |
| `read_output_activity()` | Output/activity status (F008, 1 byte) |
| `read_fw_config()` | Firmware configuration block (F009, 12 bytes) |
| `memory_scan(start, end)` | Low-level memory scan |
| `arm_partitions(total, partial, partial_d0)` | Arm/disarm partitions |
| `reset_alarms()` | Reset alarm memory |
| `sync_time()` | Sync panel clock to system time |
| `update_datetime(d, m, y, h, m, s)` | Set panel date/time |
| `exclude_zone(n)` / `include_zone(n)` | Bypass/restore a zone |
| `activate_output(n)` / `deactivate_output(n)` | Control outputs |
| `pulse_output(n, ms)` | Pulse an output for N milliseconds |
| `read_bgsm_cid(alternate)` | Read BGSM CID registers (0x0130 or 0x0140) |
| `save_config(include_esn, ...)` | Read parsed config (names, codes, zones, timers) |
| `read_full_config(include_esn, ...)` | Read complete config (~350 registers, raw + parsed) |
| `save_config_to_file(config, path)` | Write config dict to JSON with SHA-256 integrity |
| `load_config_from_file(path)` | Load config from JSON file |
| `validate_config_for_load(config)` | Validate config compatibility before restore |
| `write_register(address, data)` | Write data to EEPROM register |
| `session_reset()` | Reset monitoring session (sub-cmd 0x0D) |
| `firmware_upgrader(progress_cb)` | Create a FirmwareUpgrader from this connection |

## BgsmModule API reference

| Method | Description |
|--------|-------------|
| `connect()` | Open serial connection (9600 8E1, DTR) |
| `close()` | Close serial connection |
| `identify()` | Full module ID (manufacturer, model, revision, IMEI, SIM, operator) |
| `get_manufacturer()` | Manufacturer string (AT+CGMI) |
| `get_model()` | Model string (AT+CGMM) |
| `get_revision()` | Firmware revision (AT+GMR) |
| `get_imei()` | IMEI number (AT+CGSN) |
| `get_sim_iccid()` | SIM ICCID via restricted SIM access |
| `get_operator()` | Current network operator (AT+COPS?) |
| `read_phonebook(store, max_entries)` | Read phonebook entries |
| `write_phonebook(index, number, name)` | Write a phonebook entry |
| `list_sms()` | List all SMS messages |
| `delete_sms(index)` | Delete SMS by index |
| `delete_all_sms()` | Delete all SMS messages |
| `close_ip()` | Close GPRS/IP connections (SiWi/Motorola extensions) |
| `set_clock(dt)` | Sync module clock |

## Serial protocol

The KYO panels use a simple framed protocol over RS-232.
See [docs/PROTOCOL.md](docs/PROTOCOL.md) for the complete protocol reference
including read sub-registers, 17 write sub-commands, 3400+ event codes
(full event table from KYO320 installation manual), EEPROM layout, and
the BGSM-G module section (CID registers, AT commands, SMS remote control).

**Read frame** (host → panel):
```
F0 ADDR_LO ADDR_HI (LEN-1) 00 HDR_CHK
```

**Write frame** (host → panel):
```
0F B1 B2 B3 00 SUB_CMD [DATA...] PAYLOAD_CHK
```

Where `HDR_CHK = sum(bytes[0:5]) & 0xFF` and `PAYLOAD_CHK = sum(data) & 0xFF`.

### Read sub-registers

| Address | Bytes | Content |
|---------|-------|---------|
| 0x0000 | 12 | Firmware version string |
| 0xF003 | 6 | Partition arm / system status |
| 0xF004 | 11 | Real-time zone sensor + I/O status |
| 0xF007 | 1 | BNet device activity counter |
| 0xF008 | 1 | Output / activity status byte |
| 0xF009 | 12 | Firmware configuration block |

F001, F002, F005, F006 are write-only sub-registers (no READ handler).
Addresses ≥ 0xC000 read directly from EEPROM.

**Firmware transfer** uses raw 128-byte blocks at 38400 baud with single-byte
checksum echo — see `firmware.py` for the complete 15-step upgrade sequence.

## Warning

**Firmware upgrade is a potentially dangerous operation.** A failed or
interrupted upgrade can brick your panel. Make sure you have:

- A stable power supply (panel + serial adapter)
- The correct firmware file for your panel model
- A reliable serial connection (quality null-modem cable, no USB hubs)

The authors accept no responsibility for bricked panels. Use at your own risk.

## Acknowledgments

This project builds on the work of the Bentel/KYO community:

- **[espkyogate](https://github.com/lorenzo-deluca/espkyogate)** by Lorenzo De Luca — pioneered the reverse engineering of the KYO serial protocol and built an ESP8266 bridge for Home Assistant integration. The protocol documentation in that project was the starting point for this library.
- **[esp-kyo-alarm-generic](https://github.com/lcavalli/esp-kyo-alarm-generic)** by Lorenzo Cavalli — ESPHome component for KYO panels, providing a clean reference implementation of the serial protocol.
- **[Home Assistant Community](https://community.home-assistant.io/t/bentel-kyo32-alarm-system-integration/317266)** — the forum thread where users shared findings about the KYO protocol and helped each other with integration.
- **[Renesas H8S/2378 Group Hardware Manual](https://www.renesas.com/en/document/mah/h8s2378-group-hardware-manual-rev700)** — documentation for the H8S/2373 microcontroller used in KYO32/KYO8W panels.

## License

MIT — see [LICENSE](LICENSE).
