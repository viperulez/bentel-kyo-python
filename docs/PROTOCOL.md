# Bentel KYO Serial Protocol

Complete protocol reference for Bentel KYO alarm panels (KYO4, KYO8, KYO8G,
KYO8W, KYO32, KYO32G) over RS-232.

Based on community reverse engineering (espkyogate, esp-kyo-alarm-generic)
and firmware v2.13 analysis of the Renesas H8S/2373 MCU.

---

## 1. Physical Layer

| Parameter | Value |
|-----------|-------|
| Baud rate | 9600 (normal) / 38400 (firmware transfer only) |
| Data bits | 8 |
| Parity | Even |
| Stop bits | 1 |
| Connector | RS-232 (null-modem, TX/RX crossed) |

The panel's RS-232 port uses 3-wire connection: TX, RX, GND (pin 5).

---

## 2. Frame Format

### Read Command (host → panel)

```
F0 ADDR_LO ADDR_HI (LEN-1) 00 HDR_CHK
```

| Byte | Field | Description |
|------|-------|-------------|
| 0 | Command | `0xF0` = Read |
| 1 | ADDR_LO | Low byte of address |
| 2 | ADDR_HI | High byte of address |
| 3 | LEN-1 | Length minus one (0 = 1 byte, 0x0A = 11 bytes) |
| 4 | Reserved | Always `0x00` |
| 5 | HDR_CHK | `sum(bytes[0:5]) & 0xFF` |

The panel responds with the requested data bytes.

### Write Command (host → panel)

```
0F B1 B2 B3 B4 SUB_CMD [DATA...] PAYLOAD_CHK
```

| Byte | Field | Description |
|------|-------|-------------|
| 0 | Command | `0x0F` = Write |
| 1-4 | Header | Command-specific parameters |
| 5 | SUB_CMD | Sub-command code (see Section 4) |
| 6+ | Data | Command payload (variable length) |
| last | PAYLOAD_CHK | `sum(data_bytes) & 0xFF` |

### Command Recognition

The firmware's serial RX handler at `0xE6E8` detects commands by XORing
the received byte with the value at RAM address `0xEF81`:

- XOR result == `0xF0` → Read command
- XOR result == `0x0F` → Write command

---

## 3. Read Sub-Registers (F000–F009)

The firmware's `sensor_status_handler` at `0x4D12` dispatches read commands
based on the full 16-bit address where the high byte is `0xF0`.

10 sub-registers are implemented. Community libraries previously documented
only F000 and F002.

| Sub-Register | Length | Content | Status |
|-------------|--------|---------|--------|
| F000 | 12 | Firmware version string (e.g. "KYO32   2.13") | Documented |
| F001 | 11 | Zone tamper/fault status bitmask | **New** |
| F002 | 11 | Real-time zone sensor status | Documented |
| F003 | 11 | System flags / partition arm status | **New** |
| F004 | 11 | Raw sensor input state (direct port reads) | **New** |
| F005 | 11 | Event log entries | **New** |
| F006 | 11 | User/access codes | **New** |
| F007 | 6 | Current date/time (DD MM YY HH MM SS) | **New** |
| F008 | 11 | Output activation status | **New** |
| F009 | 11 | Extended status / hardware diagnostic | **New** |

### Reading a sub-register

```python
from bentel_kyo.protocol import build_read_sub_register

cmd = build_read_sub_register(0x07, length=6)  # F007: date/time
```

---

## 4. Write Sub-Commands

The firmware's `cmd_dispatcher` at `0x60E2` routes write commands based on
`byte[5]` (the sub-command code). 17 sub-commands are implemented.

| Sub-Cmd | Function | Payload | Status |
|---------|----------|---------|--------|
| 0x01 | Zone config write | Zone bitmasks | Documented |
| 0x02 | Arm/disarm partitions | Total + partial masks | Documented |
| 0x03 | Access code write | Code data | Documented |
| 0x04 | Partition config | Config bytes | Documented |
| 0x05 | Reset alarms | `0xFF 0x00 0xFF` | Documented |
| 0x06 | Output control | Activate/deactivate masks | Documented |
| 0x07 | Date/time + zone bypass | DD MM YY HH MM SS or bypass mask | Documented |
| 0x08 | Timer config | Entry/exit delay values | Documented |
| 0x09 | System config write | Config bytes | Documented |
| 0x0A | Name write | Zone/partition/output names | Documented |
| 0x0B | Extended monitoring start | (minimal) | **New** |
| 0x0C | Extended monitoring config | Configuration bytes | **New** |
| 0x0D | Session reset | (no payload) | **New** |
| 0x0E | Zone config update (DE32 table) | Zone config bitmask | **New** |
| 0x10 | I/O direct hardware control | Port/bit commands | **New** (dangerous, not in library) |
| 0xFE | NOP | (ignored) | **New** |
| 0xFF | NOP | (ignored) | **New** |

### Sub-command 0x0D: Session Reset

Resets the current monitoring session. Equivalent to disconnecting and
reconnecting. Safe to use for recovery from desynchronized state.

### Sub-command 0x10: I/O Direct Control

**Not included in the library.** This command allows direct manipulation
of hardware I/O ports, bypassing all safety logic. Incorrect use can
trigger alarms, disable zones, or damage connected devices.

---

## 5. Event Codes

Events are logged by the firmware's `serial_cmd_handler` at `0x6CB6`.
Three entry stubs at `0x6C9C`, `0x6CA0`, `0x6CA6` set the zone context
before calling the main handler.

### Standard Event Codes (0x0000–0x01A8)

These are documented in the community protocol specifications.

### Undocumented Event Codes (0x01A9–0x01C5)

28 event codes found in firmware analysis. All codes in this range are
fault/restore pairs or standalone events related to system diagnostics.

| Code | Type | Description (from firmware context) |
|------|------|-------------------------------------|
| 0x01A9 | Event | System diagnostic event |
| 0x01AA | Fault | Paired with 0x01AB (restore) |
| 0x01AB | Restore | Restore for 0x01AA |
| 0x01AC | Event | Standalone diagnostic |
| 0x01AD | Fault | Paired with 0x01B3 (restore) |
| 0x01AE | Fault | Paired with 0x01B4 (restore) |
| 0x01AF | Fault | Paired with 0x01B5 (restore) |
| 0x01B0 | Fault | Paired with 0x01B6 (restore) |
| 0x01B1 | Event | Remapped from bit 12 of dispatch word |
| 0x01B2 | Fault | Paired with 0x01B8 (restore) |
| 0x01B3 | Restore | Restore for 0x01AD |
| 0x01B4 | Restore | Restore for 0x01AE |
| 0x01B5 | Restore | Restore for 0x01AF |
| 0x01B6 | Restore | Restore for 0x01B0 |
| 0x01B7 | Event | Standalone |
| 0x01B8 | Restore | Restore for 0x01B2 |
| 0x01B9 | Dynamic | Runtime-generated event |
| 0x01BA | Dynamic | Runtime-generated event |
| 0x01BB | Dynamic | Runtime-generated event |
| 0x01BC | Event | Standalone |
| 0x01BD | Event | Standalone |
| 0x01BE | Event | Standalone |
| 0x01BF | Event | Standalone |
| 0x01C0 | Fault | Paired with 0x01C1 (restore) |
| 0x01C1 | Restore | Restore for 0x01C0 |
| 0x01C2 | Event | Remapped from dispatch |
| 0x01C3 | Event | Remapped from dispatch |
| 0x01C4 | Event | Remapped from bit 11, high |
| 0x01C5 | Event | Remapped from bit 11, low |

### Event Dispatch Remapping (0x6EA2)

The firmware remaps certain bit patterns in the event dispatch word:

- Bit 13 set → event code `0x01A8`
- Bit 12 set → event code `0x01B1`
- Bit 11 set → event codes `0x01C4` / `0x01C5`
- Values >= `0x0400` are I/O triggers (not logged): `0x8008`, `0x8080`, `0x8168`

---

## 6. EEPROM Layout

### G-Variant Addresses

Firmware v2.13 uses exclusively the G-variant EEPROM layout:

| Address | Content |
|---------|---------|
| 0x00A5 | System configuration flags |
| 0x01B4 | Access code base (code_index * 3 + 0x01B4) |
| 0x0938 | Zone configuration table (64-byte blocks) |
| 0x0D3D | Event log ring buffer base |
| 0x1502 | Partition configuration |

The non-G addresses (0x009F, 0x019E, 0x0D27, 0x14EC) are **not present**
in the firmware.

### Dual Use: 0x01B4

The value `0x01B4` serves two distinct roles in the firmware:
1. As an **event code** passed to the event handler
2. As an **EEPROM base address** for access code storage

---

## 7. Dual Model Support

The firmware supports both KYO32 and KYO8W in a single binary.

**Detection**: RAM address `@0x4:8` stores the model byte:
- `0x57` ('W') = KYO8W
- Any other value = KYO32

RAM address `@0x3:8` stores the zone count.

---

## 8. Hardware Notes

### MCU: Renesas H8S/2373 (HD6412373)

- 16-bit CPU, 32-bit internal architecture
- ROMless variant (no on-chip ROM)
- 16KB on-chip RAM (0xFF8000-0xFFBFFF)
- External NOR flash: ST M29W800DB (0x0000-0xFFFF mapped)
- External SRAM: CY62147EV30LL

### Serial Ports

| Port | Usage | Config |
|------|-------|--------|
| SCI0 | Monitoring output | Standard async |
| SCI1 | RS-232 main (host communication) | 9600 8E1 |
| SCI2 | BNet expansion bus | Multiprocessor mode (SMR=0xAA) |

### Bootloader

The bootloader occupies 0x0000-0x1FFF and provides 9 entry points used
as OS-level services by the application firmware. The firmware cannot
write to flash — all flash operations are bootloader-only.

---

## 9. Security Notes

- Factory default codes: `0200` (installer), `0300` (user)
- No backdoor codes found in firmware analysis
- No firmware self-modification capability
- Access codes stored in EEPROM at 0x01B4 + (index * 3)
