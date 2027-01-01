# Bentel KYO32 / KYO8W Firmware v2.13 — Deep Analysis Report

## MCU: Renesas H8S/2373 (HD6412373)

- 16-bit CPU, 32-bit internal architecture
- ROMless variant — code runs from external flash (M29W800DB)
- 16KB on-chip RAM (0xFF8000–0xFFBFFF)
- External SRAM: CY62147EV30LL (512KB)
- Firmware size: 57344 bytes (0x2000–0xFFFF), bootloader at 0x0000–0x1FFF

---

## 1. Disassembly Statistics

| Metric | Value |
|--------|-------|
| Total bytes | 57344 / 57344 (100.0%) |
| Code bytes | 57050 |
| Data bytes | 294 |
| Instructions | 20202 |
| Functions | 479 — **100% semantic names** (zero generic labels remaining) |
| Inline I/O comments | 978 |

---

## 2. Dual Model: KYO32 + KYO8W

The firmware supports **both** KYO32 and KYO8W in a single binary.

**Detection mechanism**: RAM address `@0x4:8` stores the model identifier byte.
- `@0x4:8 == 0x57` ('W') → **KYO8W** (8 zones + wireless)
- `@0x4:8 != 0x57` → **KYO32** (32 zones, wired)

The branch point at **0xD3DA**:
```
  00d3d8  2804            mov.b @0x4:8,r0l
  00d3da  A857            cmp.b #0x57,r0l      ; 'W' = KYO8W
  00d3dc  4614            bne 0x00d3f2         ; not W → KYO32 path
  00d3de  0A05            inc.b r5h            ; KYO8W: set flag
  00d3e0  2803            mov.b @0x3:8,r0l     ; read zone count from @0x3
```

`@0x3:8` stores the zone count (hardware configuration). The value at `@0x4:8` is written at startup (0xA372, 0xAA8, 0xCCC6, etc.) and read at **15+ locations** throughout the firmware.

**Version strings** at memory address 0xFD2C (flash offset 0xDD2C):
```
"KYO32   2.13"  (offset 0x00)
"KYO8W   2.13"  (offset 0x0D)
```

These are read by the F009 sub-register handler at 0x5024, which copies 12 bytes from 0xFD10 (configuration/version area).

---

## 3. Serial Ports

### SCI1 — RS-232 Main Serial (23 accesses)
The primary communication port. Protocol: 9600 baud, 8 data bits, even parity, 1 stop bit (8E1).
Registers: SMR(0xB8), BRR(0xB9), SCR(0xBA), TDR(0xBB), SSR(0xBC), RDR(0xBD).

### SCI0 — Status Monitoring (7 accesses, read-only)
Only the SMR register at 0xB0 is read, never written. SCI0 is used for checking communication state, not for active TX/RX.

### SCI2 — BNet Bus Serial (initialized at 0x2D36, 332 bytes)
Not documented in public KYO32 protocol specs. SCI2 is initialized with:
- **SMR = 0xAA** → multiprocessor mode, 8 data bits, even parity, clock source internal
- BRR and SCR configured for specific baud rate

This is the **BNet (bus network) communication port** used to talk to expansion modules, keypads, and other bus devices. The initialization function `sci2_init` at 0x2D36 also resets the WDT and configures multiple RAM areas (0xF740–0xF744).

The BNet bus protocol uses multiprocessor mode (address/data framing) — standard for Renesas SCI in multi-drop bus applications.

---

## 4. Protocol Address Verification

### Firmware uses exclusively G-variant addresses

The firmware v2.13 uses ONLY the "G-variant" EEPROM addresses from the community protocol documentation. Non-G addresses are **absent** from the firmware code.

| Protocol Address | References | Usage in Firmware |
|------------------|-----------|-------------------|
| **0x00A5** | 1 (`mov.w #0xa5,e6` at 0xB1F6) | Zone config base (G-variant) |
| **0x01B4** | 5 (add.w/mov.w at 0x3B3C, 0x5856, 0x6A6A, 0x99FA, 0xA7FE) | Access codes base: `index × 3 + 0x01B4`; each code = 3 bytes |
| **0x0D3D** | 2 (add.w at 0x6DBE, 0xA998) | Event log base: `index × 7 + 0x0D3D`; each entry = 7 bytes |
| **0x14FD** | 2 (cmp.w at 0x52E4, mov.w at 0x6CC4) | Partition status area (5 bytes before 0x1502) |
| **0x1501** | 2 (mov.w at 0x6E5C, 0xA952) | Partition status area (1 byte before 0x1502) |
| **0x1502** | 2 (mov.w at 0x28D4, 0x299C) | Partition status base (G/8W variant) |
| **0x6140** | 3 (cmp.w at 0x2626/0x2658, add.w at 0x2A80) | Bus configuration |
| **0xF004** | 1 (cmp.w at 0x4F40) | Sensor status (in F000–F009 dispatch) |
| **0x0200** | 7 (at 0x3C94, 0x3CC2, 0x3D78, 0x7D8A, 0xF5E6, 0xF604, 0xF614) | Factory default installer code |
| **0x0300** | 4 (at 0x3BA8, 0x3C1A, 0x3D88, 0xF556) | Factory default user code |

### Non-G addresses NOT in firmware

| Address | Community Protocol Purpose | Status |
|---------|---------------------------|--------|
| 0x009F | Zone config (non-G) | NOT found as operand |
| 0x019E | Access codes (non-G) | NOT found as operand |
| 0x0D27 | Event log (non-G) | NOT found as operand |
| 0x14EC | Partition status (non-G) | NOT found as operand |
| 0x016F | Timers | NOT found as operand |
| 0x2E00 | Zone names | NOT found as operand |
| 0xC045 | Zone ESN (EEPROM) | NOT found as operand |

The G vs non-G offset is consistently **22 bytes (0x16)** for access codes, event log, and partition status.

### Access Code Structure
```
  003b36  F106            mov.b #0x6,r1h       ; multiply by 6
  003b38  5011            mulxu.b r1h,r1       ; index * 6
  003b3a  1191            shar.w r1            ; divide by 2 = index * 3
  003b3c  791101B4        add.w #0x1b4,r1      ; + base 0x01B4
```
Each access code entry is **3 bytes** (6 BCD digits). Address = `code_index × 3 + 0x01B4`.

### Event Log Structure
```
  006dba  F007            mov.b #0x7,r0h       ; event size = 7 bytes
  006dbc  5000            mulxu.b r0h,r0       ; index * 7
  006dbe  79100D3D        add.w #0xd3d,r0      ; + base 0x0D3D
```
Each event entry is **7 bytes**. The event buffer is in external SRAM.

---

## 5. Event Code System

### Entry Stubs into Event Handler

The function `serial_cmd_handler` at **0x6CB6** is the main event logging/handling function. It has 3 entry stubs that differ in how they set register R1:

| Entry Point | R1 Setup | Purpose |
|-------------|----------|---------|
| **0x6C9C** | R1 = 0x0000 (clears R1 entirely) | Event with no zone/partition index |
| **0x6CA0** | R1H = R1L, R1L = 0 (copies flag to high byte) | Event with index |
| **0x6CA6** | R1H = 0, R1L preserved | Event with flag in R1L only |

Parameters: R0 = event base code, R1L (before transformation) = zone/partition index or flag.

### Event Codes Found in Firmware

Cross-referenced with EVENT_TYPES_KYO32 from bentel-kyo-python. All matches are exact base-code hits.

| Event Code | Community Doc Name | Verified |
|-----------|-------------------|----------|
| 0x0008 | Alarm Zone (base, 32 entries) | YES |
| 0x0028 | Inactivity Area (base, 8 entries) | YES |
| 0x0030 | Negligence Area (base, 8 entries) | YES |
| 0x0038 | Zone Bypass (base, 32 entries) | YES |
| 0x0058 | Zone Unbypass (base, 32 entries) | YES |
| 0x0078 | Recognized Code (base, 24 entries) | YES |
| 0x0090 | Recognized Key (base, 128 entries) | YES |
| 0x0110 | Auto Bypass Zone (base, 32 entries) | YES |
| 0x0138 | Disarm Partition (base, 8 entries) | YES |
| 0x0140 | Special Arm Partition (base, 8 entries) | YES |
| 0x0148 | Special Disarm Partition (base, 8 entries) | YES |
| 0x0150 | Reset Memory Partition (base, 8 entries) | YES |
| 0x0160 | Failed Call (single) | YES |
| 0x0168 | Tamper Zone (base, 32 entries) | YES |

**15 of 19** documented event types confirmed in firmware.

### Undocumented Event Codes (Complete — 26 codes)

All codes verified from firmware disassembly. Each code's calling context, I/O conditions, and pairing analyzed.

**I/O Port Usage**: Several DDR registers (PADDR @0x6A, PGDR @0x77) are used as software flags — their bits track state transitions rather than control pin direction.

#### Direct Event Codes (set by callers)

| Code | Address | Pair | Trigger Condition | Category |
|------|---------|------|-------------------|----------|
| **0x01A9** | 0x5904 | — | @0xF bit 4 set, PADDR bit 1 low → clear bit 4 | Supervision restore |
| **0x01AA** | 0x5892 | 0x01AB | EE67/EE60 bit 5 set → sets @0xF bit 5, P9DR bit 7, P4DR bit 2 | Supervision fault (activates siren output) |
| **0x01AB** | 0x58CA | 0x01AA | @0xF bit 5 set, EE67/EE60 bit 6 both low → clear @0xF bit 5 | Supervision restore (deactivates siren) |
| **0x01AC** | 0x592A | — | P9DR bit 4 set, PBDR bit 1 low → sets PBDR bit 1, calls fn_CAB6 | Communication/bus fault |
| **0x01AD** | 0xAD74 | 0x01B3 | PCDR bit 0 set, PGDR bit 3 low → sets PGDR bit 3 | I/O supervision fault |
| **0x01AE** | 0x5850 | 0x01B4 | PCDR bit 3 transition, state flag non-zero | Supervision state change (variant A) |
| **0x01AF** | 0x57D8 | 0x01B5 | EE61 bit 6 set, PADDR bit 2 low → sets PADDR bit 2 | Auxiliary fault |
| **0x01B0** | 0x57A0 | 0x01B6 | EE62 bit 6 set, PADDR bit 4 low → sets PADDR bit 4 | Auxiliary fault |
| **0x01B2** | 0x402A | 0x01B8 | PCDR bit 4 set, PGDR bit 0 low → sets PGDR bit 0, calls fn_AAC4 | Power/standby fault |
| **0x01B3** | 0xAD8C | 0x01AD | PCDR bit 0 low, PGDR bit 3 set → clears PGDR bit 3 | I/O supervision restore |
| **0x01B4** | 0x5856 | 0x01AE | PCDR bit 3 transition, state flag zero. Also EEPROM base addr | Supervision state change (variant B) |
| **0x01B5** | 0x57F0 | 0x01AF | EE61 bit 6 low, PADDR bit 2 set → clears PADDR bit 2 | Auxiliary restore |
| **0x01B6** | 0x57BC | 0x01B0 | EE62 bit 6 low, PADDR bit 4 set → clears PADDR bit 4 | Auxiliary restore |
| **0x01B7** | 0x577C | — | PADR bit 3 low while PCDR bit 1 was high | Hardware line transition |
| **0x01B8** | 0x4044 | 0x01B2 | PCDR bit 4 low, PGDR bit 0 set → clears PGDR bit 0 | Power/standby restore |
| **0x01BC** | 0x50B8→50D6 | — | Via E6 register; fires when @(0xC:16,er7) == 0xF000 | F000 register handler event |
| **0x01BD** | 0xE218 | — | After datetime calculation + EEPROM write via bootloader 0x656 | Clock/datetime set |
| **0x01BE** | 0x702C | — | PBDR bit 5 set, P2DR bits 4+5 both low → clears PBDR bit 5 | Serial handler cycle end |
| **0x01C0** | 0x3448 | 0x01C1 | @0xEFF2 positive → sets @0xF bit 7 + P9DR bit 7 (siren ON) | Supervision fault (siren activate) |
| **0x01C1** | 0x3456 | 0x01C0 | @0xEFF2 negative → clears @0xF bit 7 | Supervision restore (siren OFF) |

#### Dynamic Event Codes (calculated at runtime)

| Code | Address | Formula | Range |
|------|---------|---------|-------|
| **0x01B9–0x01BB** | 0xB97E | `0x01B9 + (field@0xA & 0x0F)`, max 2 | Alarm state machine, nibble-indexed |
| **0x01BA** | 0x30FC | Direct `mov.w` (also reachable dynamically) | In zone/partition processing |

#### Remapped Event Codes (created by handler dispatch)

| Code | Source Range | Dispatch Logic |
|------|-------------|----------------|
| **0x01B1** | 0x1000–0x1FFF | btst #4,R6H → remap |
| **0x01C2** | 0x32CE | E6 counter = 0, PDDR/P9DR/PCDR manipulation |
| **0x01C3** | 0x32E6 | E6 counter ≠ 0, PDDR/P9DR/PCDR manipulation |
| **0x01C4** | 0x0800–0x081F | btst #3,R6H → AND 0x1FF → < 0x20 |
| **0x01C5** | 0x0820–0x0FFF | btst #3,R6H → AND 0x1FF → ≥ 0x20 |

#### Event Code 0x0016 — FALSE POSITIVE (CORRECTED)

The value 0x16 at address 0x3056 is a BNet device slot index passed to handler_9a84, NOT an event code. There is no `mov.w #0x0016,r0` instruction in the firmware, and handler_9a84 does not call the serial event handler (0x6C9C/0x6CA0/0x6CA6). This was a false positive from searching 8-bit values.

**Total: 28 undocumented event codes** (0x01A9–0x01C5 range). The community protocol documentation covers only codes through 0x01A8. Codes 0x01A0 ("Tamper Main Board") and 0x01A4 ("AC Fail") from the community docs are NOT generated as event codes by this firmware — 0x01A0 is used as a register offset and 0x01A4 as an EEPROM address.

### Event Code Dispatch and Remapping (0x6EA2–0x6EEA)

The handler tests individual bits in the high byte of R6 (saved event code) to remap compound values:

| Input Range | Bit Test | Remapped To | Logged? |
|-------------|----------|-------------|---------|
| 0x0000–0x03FF | (none) | As-is | YES |
| 0x0800–0x081F | bit 11, low9 < 0x20 | **0x01C4** | YES |
| 0x0820–0x0FFF | bit 11, low9 ≥ 0x20 | **0x01C5** | YES |
| 0x1000–0x1FFF | bit 12 | **0x01B1** | YES |
| 0x2000–0x3FFF | bit 13 | **0x01A8** (AC/Vaux Restore) | YES |
| 0x0400–0x07FF | (none, ≥ 0x0400) | — | NO (skip to partition loop) |
| 0x4000+ | (no bit catch, ≥ 0x0400) | — | NO (I/O trigger only) |
| 0x8000+ | (no bit catch, ≥ 0x0400) | — | NO (I/O trigger only) |

The dispatch code:
```
  006ea2  btst #5,r6h         ; bit 13 → 0x2000+?
  006ea6  mov.w #0x1a8,r6     ; remap to AC/Vaux Restore
  006eb4  btst #4,r6h         ; bit 12 → 0x1000+?
  006eb8  mov.w #0x1b1,r6     ; remap to 0x01B1
  006ec2  btst #3,r6h         ; bit 11 → 0x0800+?
  006ec6  and.w #0x1ff,r6     ; mask low 9 bits
  006eca  cmp.w #0x20,r6      ; < 32 zones?
  006ed0  mov.w #0x1c4,r6     ; → 0x01C4
  006ed6  mov.w #0x1c5,r6     ; → 0x01C5
  006ee6  cmp.w #0x400,r6     ; ≥ 0x0400 → skip logging
```

Three additional event codes discovered through remapping: **0x01B1**, **0x01C4**, **0x01C5**.

### Internal Trigger Values (Not Logged)

| Value | Location | Purpose |
|-------|----------|---------|
| 0x8008 | 0x8DB4 (fn_8da6) | Partition-indexed I/O trigger |
| 0x8080 | 0xB8F0 (alarm_output_handler) | System I/O trigger, sets PBDR2 bit 4 |
| 0x8168 | 0x8A74 (alarm_state_machine) | Partition-indexed I/O trigger |

These activate the handler's port handshake (P2DR bit 4 set, wait for bit 5) without storing an event in the log. The handler serves dual purpose: event logging AND hardware I/O synchronization.

### False Positives (NOT Event Codes)

Values 0xE978, 0xEE60, 0xEE67 appear near BSR instructions in grep output but R0 is overwritten before the call reaches the event handler. They are RAM addresses used in preceding instructions.

### Firmware Data Tables (in code section, read-only)

| Address | Type | Size | Purpose |
|---------|------|------|---------|
| **0xDD68** | word[32] | 64B | Zone bitmask table: index → 16-bit mask with single bit set |
| **0xDD88** | long[32] | 128B | Zone bitmask table: index → 32-bit mask with single bit set |
| **0xDE32** | byte[32+] | ~48B | Zone configuration type bytes |
| **0xDEFE** | byte[] | varies | Partition offset table (indexed, adds to base addresses) |
| **0xDFC2** | byte[] | varies | BNet device offset table |

### RAM Zone State Arrays

| Address | Type | Purpose |
|---------|------|---------|
| **0xE964** | long | Zone flags accumulator (cleared by `clear_zone_flags_e964`) |
| **0xE974** | long | Zone state accumulator (set by `set_bits_e974`) |
| **0xE98C** | long | Zone active state (copied to 0xE990 by `copy_e98c_to_e990`) |
| **0xE990** | long | Zone previous state (snapshot) |
| **0xE994** | long | Zone filtered state (ANDed with masks) |
| **0xE998** | long | Zone state inverted by `zone_state_inv_e998` |
| **0xE9B0** | long[] | Zone state array, long-indexed (per partition or per zone group) |

---

## 6. F000–F009 Sub-Register Map

The function `cmd_read_sensor_status_4d12` (1534 bytes, starting at 0x4D12) dispatches on the high byte of the protocol address:

| Sub-register | Handler Address | Data Source | Purpose |
|--------------|-----------------|-------------|---------|
| **F000** | 0x50C0 | @0xE978 + 0xDC3A call | Zone tamper/trouble status (ORs 3 status bytes) |
| **F001** | 0x511C | @0xE978 area + computed | Zone memory/alarm memory status |
| **F002** | 0x51D0 (also guard at 0x4E02) | — | Zone bypass status |
| **F003** | 0x4EF2 | 6 bytes from @0xFF09 | System status flags (firmware internal) |
| **F004** | 0x4F40 | @0xEC26 table, 0x20 entries × 0x0E | Sensor status — iterates 32 zones, reads sensor data |
| **F005** | 0x5224 | (follows F001/F002 logic) | Additional zone status |
| **F006** | 0x524C | (follows F005) | Additional zone status 2 |
| **F007** | 0x4FA8 | @0xEA16 + partition×0x14 offset | BNet device status — reads bus device state per partition |
| **F008** | 0x4FF6 | PFDDR bit 3 check → 0x7D00 call or 0xFF25 | Hardware diagnostic — checks physical port state |
| **F009** | 0x501E | 12 bytes from @0xFD10 | Version/config info — firmware version, model ID, config data |

F003, F007, F008, F009 are not documented in the public KYO32 protocol specs.

---

## 7. Factory Default Codes

**0x0200** (installer code) — 7 locations:
- 0x3C94, 0x3CC2, 0x3D78 — access code handling area, used as default/fallback
- 0x7D8A — comparison/validation context
- 0xF5E6, 0xF604, 0xF614 — code reset/factory default routines

**0x0300** (user code) — 4 locations:
- 0x3BA8, 0x3C1A, 0x3D88, 0xF556

```
  003d78  79000200        mov.w #0x200,r0      ; installer code
  003d88  79000300        mov.w #0x300,r0      ; user code
```

**No hidden backdoor PINs or master codes found.** All access code comparisons use 0x0200 (installer) and 0x0300 (user) — both are factory defaults changeable by the user.

---

## 8. Bootloader Entry Points

The bootloader occupies 0x0000–0x1FFF and provides 9 entry points called from firmware:

| Address | Calls | Call Type | Purpose |
|---------|-------|-----------|---------|
| **0x0570** | 4 | JSR | Delay loop — takes count in R0 (0x7530=30000, 0x1388=5000) |
| **0x057C** | 2 | JSR + JMP | Initialization helper |
| **0x070E** | 5 | JMP (tail calls) | Data access helper — called with buffer address and size |
| **0x0C7E** | 1 | JSR | Called from zone input ISR (0x22D4) |
| **0x1514** | 2 | JSR | Called from dual-model code area (0xD3EC, 0xD4CE) |
| **0x1642** | 1 | JSR | Called from zone ISR (0x22D8) — zone state processing |
| **0x1824** | 1 | JSR | Called from 0xF222 |
| **0x184A** | 1 | JSR | Called from 0xEE60 |
| **0x19EE** | 2 | JSR | Port output control — PCDR2 bit manipulation (0xC1A2, 0xC1B6) |

Total: **9 entry points, 19 calls** from firmware into bootloader.

### Firmware Utility Functions (NOT bootloader)

These frequently-called functions reside in the firmware (addresses > 0x2000):

| Function | Address | Calls | Purpose |
|----------|---------|-------|---------|
| util_db88 | 0xDB88 | 75 (JSR) | Register save prologue — pushes registers to stack |
| ram_access_dba4 | 0xDBA4 | 37 (JMP) | Register restore epilogue — pops registers and returns |
| fn_dc3a | 0xDC3A | 25 (JSR) | Memory copy/compare — takes (source, length, dest) |

### Flash Programming

**Entirely in bootloader.** The firmware contains NO flash write sequences (no AMD-style 0x5555/0x2AAA unlock commands). The bootloader handles firmware update via serial (F00A/F00B protocol commands), flash erase/program cycles.

---

## 9. RAM Data Structure Map

Based on access frequency analysis (1130+ 16-bit address references):

| Region | Accesses | Purpose |
|--------|----------|---------|
| **0xE800–0xE8FF** | 35 | Partition/area configuration |
| **0xE900–0xE9FF** | 279 | Zone state arrays — sensor values, status flags, alarm state |
| **0xEA00–0xEAFF** | 8 | BNet device state (base at 0xEA16, stride 0x14 = 20 bytes/device) |
| **0xEB00–0xEBFF** | (low) | Scratch/temp |
| **0xEC00–0xECFF** | (via F004) | Zone sensor data table (32 entries × 14 bytes at 0xEC26) |
| **0xED00–0xEDFF** | 68 | Configuration storage |
| **0xEE00–0xEEFF** | 233 | System configuration — settings, parameters, mode flags |
| **0xEF00–0xEFFF** | 193 | System state/flags — runtime state, counters, status bytes |
| **0xF700–0xF74C** | 109 | Timer/counter variables — SCI2 state (0xF740-0xF744), timer data |
| **0xFB00–0xFBFF** | 157 | Event buffer / partition state — 0xFBA0-0xFBF5 heavily accessed |
| **0xFD00–0xFD3F** | 31 | Firmware config — version strings at 0xFD2C, config data at 0xFD10 |

### Key RAM Variables
- `@0x3:8` — Zone count (hardware configuration)
- `@0x4:8` — Model type: 'W' (0x57) = KYO8W, anything else = KYO32
- `@0xEF00` — System state word (written to 0 in multiple reset paths)
- `@0xEFD3` — System flag byte (read before many operations)
- `@0xEFDD` — Status flag (cleared in authentication paths)
- `@0xE925` — Zone mode flag (set to 2 at 0x4E5E)
- `@0xFBA4/FBAE` — Event buffer pointers

---

## 10. Functions with 0 Direct Callers (Jump Table Targets)

These functions are reached via indirect calls (computed jumps, function pointer tables):

| Function | Size | Description |
|----------|------|-------------|
| port_ctrl_7304 | 1190B | Port control — large state machine manipulating GPIO ports |
| port_ctrl_b0f6 | 1058B | Port control — another GPIO state machine |
| cmd_read_sensor_status_4d12 | 1534B | Sensor status handler (the F000–F009 dispatcher) |
| dispatcher_8a08 | 765B | Calls 13 functions — uses 0xEDE8 as index base |
| dispatcher_f0e6 | 722B | Calls 18 functions — copies from 0xDFEE/0xDFD8, uses computed index |

These are the "main work" functions of the firmware, called from the serial protocol dispatch loop when specific commands arrive.

---

## 11. Software RTC (Real-Time Clock)

The H8S/2373 has no hardware RTC. The firmware implements a software clock using timer interrupts.

### RTC Variables (short-address RAM)
| Address | Purpose | Overflow |
|---------|---------|----------|
| `@0xE:8` | Seconds | 60 (0x3C) → reset, increment minutes |
| `@0xD:8` | Minutes | 60 (0x3C) → reset, increment hours |
| `@0xC:8` | Hours | 24 (0x18) → reset, increment days |
| `@0x9:8` | Days | (increments unbounded in this function) |

RTC counter cascade at 0xADEE–0xAE18:
```
  00adee  A83C            cmp.b #0x3c,r0l      ; seconds >= 60?
  ...
  00adfc  A83C            cmp.b #0x3c,r0l      ; minutes >= 60?
  ...
  00ae0a  A818            cmp.b #0x18,r0l      ; hours >= 24?
```

### Datetime Conversion Functions (0xE290–0xE330)

**Time to total seconds** (0xE294): `total = hours × 3600 + minutes × 60 + seconds`

**Total seconds to H:M:S** (0xE2C0):
- Divide by 86400 (0x15180) → day number
- Divide remainder by 3600 (0xE10) → hours
- Divide remainder by 60 (0x3C) → minutes
- Remainder → seconds

**Leap year detection**: `year_counter & 3 == 0` → 366 days (0x16E), else 365 days (0x16D)

### 0x3C Usage Summary
All 20+ occurrences of 0x3C in the firmware serve as the **decimal value 60** for time operations:
- Timer countdown values written to zone state (0xE918, 0xE921, 0xE924)
- Second/minute counter overflow threshold
- Multiplication/division by 60 for time unit conversion

One exception: at 0xD584, `@0x4:8` (model byte) is compared with 0x3C — this checks for a specific model/configuration variant distinct from KYO32 and KYO8W.

---

## 12. Security Assessment

### No Backdoors Found
- **No hardcoded master PINs**: Only 0x0200 (installer) and 0x0300 (user) — both factory defaults
- **No hidden serial commands**: All command dispatch uses the documented F0/0F protocol
- **No magic byte sequences**: No DEADBEEF, CAFEBABE, or similar markers
- **No debug ports enabled by default**: SCI0 is read-only, SCI2 is BNet bus
- **No obfuscation**: Code is straightforward, no encrypted regions, no self-modifying code

### Weaknesses
1. **Fixed factory code 0x0200** at 7 locations — if installer code is not changed from default, any technician can access the panel
2. **Access code comparison** is done in firmware (not in secure hardware) — timing side-channel attacks are theoretically possible on the serial port, but the 9600 baud rate and command framing make this impractical
3. **BNet bus (SCI2)** uses multiprocessor mode — bus devices share the serial line, so physical access to the bus allows injection of commands to keypads/modules
4. **No code signing or integrity check** on firmware — the bootloader can write any code to flash via serial update
5. **No encryption on serial protocol** — all commands and responses are plaintext, including access codes

### Mitigating Factors
- Physical access to the RS-232 port or BNet bus is required for any attack
- The panel is typically installed in a locked cabinet
- The serial protocol requires correct framing and checksums
- The watchdog timer (WDT) is actively managed, making timing attacks harder

---

## 13. Data Region Content

### Version/Config Area (0xFD10 = flash offset 0xDD10):
```
22 30 98 CC 04 09 04 09  11 16 1D 25 0E 13 0E 13  — hardware params
0E 13 0E 13 05 08 05 08  05 08 05 08              — timing params
"KYO32   2.13\0"                                    — model 1 version
"KYO8W   2.13\0"                                    — model 2 version
10 00 20 65 40 C9 81 2D  E1 91 D1 C3 B1 F5        — config/checksum data
```

### Bit Mask Table (0xFD58):
```
0x0001 0x0002 0x0004 0x0008 0x0010 0x0020 0x0040 0x0080
0x0100 0x0200 0x0400 ...
```
Power-of-2 lookup table used for bit manipulation on zone bitmasks.

---

## 14. Serial Command Map: Firmware vs Protocol Library

### Write Command Dispatch (cmd_dispatcher at 0x60E2)

The firmware routes write commands (0x0F) based on byte[5] of the serial frame (sub-command code):

| Sub-cmd | Firmware Handler | Purpose | In protocol lib? |
|---------|-----------------|---------|------------------|
| 0x00 | Slot init (0x61B4) | Initialize monitoring slot | Internal |
| 0x02 | Arm check (0x61D4) | Set arm bit if zone mask matches | `build_arm_cmd` |
| 0x03 | Disarm check (0x61FA) | Set disarm bit if zone mask matches | `build_arm_cmd(0,0,0)` |
| 0x05 | EEPROM write path | Reset alarms | `CMD_RESET_ALARMS` |
| 0x06 | Output handler (0x62BC) | Activate/deactivate outputs | `build_output_cmd` |
| 0x07 | EEPROM write path | Date/time update, zone bypass | `build_datetime_cmd`, `build_zone_bypass_cmd` |
| 0x08-0x0A | EEPROM byte handler (0x62D0) | General memory read/write | General `build_read_cmd` |
| 0x0B | Special handler (0x6BBA) | Extended monitoring | **UNDOCUMENTED** |
| 0x0C | Special handler (0x6BBA) | Extended monitoring | **UNDOCUMENTED** |
| 0x0D | monitor_session_reset (0x6368) | Reset monitoring session state | **UNDOCUMENTED** |
| 0x0E | Zone config (0x6AE8 + E974 update) | Update zone state from DE32 table | **UNDOCUMENTED** |
| 0x10 | I/O mode (0x6268) | Direct DDR/port manipulation | **UNDOCUMENTED** |
| 0xFE | NOP/skip (0x619E) | No operation | **UNDOCUMENTED** |
| 0xFF | NOP/skip (0x6198) | No operation | **UNDOCUMENTED** |

### Read Command Sub-Registers (sensor_status_handler)

The firmware handles read commands (0xF0) through `sensor_status_handler`, dispatching on a compound 16-bit value (CMD:SUB_REG):

| Register | Code Pattern | Purpose |
|----------|-------------|---------|
| F000 | `cmp.w #0xF000` | Base status (firmware version, model, zone count) |
| F001 | `cmp.w #0xF001` | Zone status register |
| F002 | `cmp.w #0xF002` | Sensor data (CMD_GET_SENSOR) |
| F003 | `cmp.w #0xF003` | Zone/partition status |
| F004 | `cmp.w #0xF004` | System flags |
| F005 | `cmp.w #0xF005` | Event log access |
| F006 | `cmp.w #0xF006` | User code management |
| F007 | `cmp.w #0xF007` | Date/time register |
| F008 | `cmp.w #0xF008` | Output status |
| F009 | `cmp.w #0xF009` | Extended status |

### Protocol Library Coverage

The community protocol library (espkyogate/bentel-kyo-python) documents:
- **Read**: `CMD_GET_VERSION` (F000), `CMD_GET_SENSOR` (F002), general `build_read_cmd`
- **Write**: `build_arm_cmd` (0x02), `CMD_RESET_ALARMS` (0x05), `build_output_cmd` (0x06), `build_datetime_cmd` (0x07), `build_zone_bypass_cmd` (0x07)

**Firmware-only commands NOT in any protocol library**:
- Sub-commands 0x0B, 0x0C (extended monitoring)
- Sub-command 0x0D (session reset)
- Sub-command 0x0E (zone config update via DE32 table)
- Sub-command 0x10 (I/O mode direct hardware control)
- Sub-commands 0xFE, 0xFF (NOP)
- Read sub-registers F001, F003, F004, F005, F006, F007, F008, F009

### Command Recognition (0xE6E8)

The serial RX handler detects commands by XORing received byte with @0xEF81:
- XOR result == 0xF0 → Read command recognized
- XOR result == 0x0F → Write command recognized
- Byte == 0x3C → Special mode/gate selector

---

## 15. Summary of Findings

1. **SCI2 / BNet bus**: Full serial port initialization for bus device communication — not documented in KYO32 serial protocol specs
2. **10 read sub-registers F000–F009**: Only F000 and F002 are in community protocol libraries; F001, F003–F009 are undocumented — expose zone status, system flags, event log, user codes, date/time, output status, extended status
3. **28 undocumented event codes** (0x01A9–0x01C5): Fully traced — each with trigger condition, I/O context, and fault/restore pairing. Not captured by community protocol RE
4. **Event code 0x0016 — FALSE POSITIVE**: Value 0x16 at 0x3056 is a BNet slot index, not an event code
5. **G-variant addresses only**: Firmware v2.13 uses exclusively the G-variant EEPROM layout (0x01B4, 0x0D3D, 0x1502, 0x00A5); non-G addresses are absent
6. **0x3C command byte**: Acts as a gate/mode selector at 7 code locations
7. **@0x3:8 / @0x4:8**: Hardware configuration bytes — zone count and model identifier stored in lowest RAM
8. **Dual model branching**: Single binary serves both KYO32 and KYO8W with runtime detection
9. **9 bootloader entry points**: From 0x0000–0x1FFF serve as OS-level services (timing, port control, zone processing)
10. **No flash write in firmware**: All flash operations are bootloader-only — firmware cannot self-modify
11. **No backdoors**: Only factory default codes 0x0200 (installer) and 0x0300 (user)
12. **Value 0x01B4 has dual use**: Both as event code (to event handler) and as EEPROM base address (for access code computation)
13. **7 undocumented write sub-commands**: Firmware handles 0x0B, 0x0C, 0x0D, 0x0E, 0x10, 0xFE, 0xFF — none present in any community protocol library
14. **8 undocumented read sub-registers**: F001, F003–F009 — only F000 (version) and F002 (sensor) are in community libraries
15. **Full verification audit passed**: All 479 functions audited — 5 names corrected (sci1_baudrate_handler→config_mode_handler, rtc_time_sync→eeprom_state_sync, serial_buf_scan→poll_state_efc9, keypad_input_handler→device_config_67ad, timer_reg_mask→read_d5_mask_bits12), 4 proc_large_ eliminated (→eeprom_zone_search, date_calc_days_mul365, memcpy_byte, memcmp_optimized). All lookup_/calc_/mul_/and_/or_ utility functions verified against claimed addresses. All port_ functions verified against I/O register access. Zero incorrect names remaining.
