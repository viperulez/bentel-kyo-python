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

## 3. Read Sub-Registers

The firmware's `sensor_status_handler` at `0x4D12` dispatches read commands
based on the 16-bit address field in the frame.

Address 0x0000 returns the firmware version (commonly called "F000" in
community docs, but the address field is actually 0x0000, not 0xF000).
True F0xx sub-registers use addresses where ADDR_HI = 0xF0.

Only 5 addresses have dedicated READ handlers. F001, F002, F005, F006
are write-only sub-registers (no READ handler exists). Addresses ≥ 0xC000
trigger direct EEPROM read. All other addresses perform generic RAM/flash
read.

| Address | Length | Source | Content |
|---------|--------|--------|---------|
| 0x0000 | 12 | DD3A/DD47 (flash) | Firmware version string (e.g. "KYO32   2.13"). Model selected by PBDR2 bit 6. 'G' variant appends 0x47 if PBDDR bit 2 set. |
| 0xF003 | 6 | FF09 (on-chip RAM) | Partition arm / system status flags (6 bytes of runtime state) |
| 0xF004 | 11 | EC26+n*14, E97C, PCDR, @0x01, @0x0F | Real-time zone sensor + I/O status. Iterates 32 zones from EC26 table, reads zone state from E97C, plus 3 raw I/O port pins. |
| 0xF007 | 1 | EA1A+n*20 (BNet table) | BNet device poll / activity counter. Device index from @0x2D. Returns 0x00 or 0xFF if no device active (PBDDR bit 1 clear). |
| 0xF008 | 1 | FF25 (computed) | Output / activity status byte. Computed via subroutines when PFDDR bit 3 set; otherwise returns 0x03. |
| 0xF009 | 12 | FD10 (firmware data) | Firmware configuration block (12 bytes adjacent to version strings) |
| ≥ 0xC000 | Variable | EEPROM via bootloader | Direct EEPROM read through bootloader routines |
| Other | Variable | Generic RAM/flash | Direct memory read via subroutine @0x2700 |

### Reading a sub-register

```python
from bentel_kyo.protocol import build_read_sub_register

cmd = build_read_sub_register(0x03, length=6)  # F003: partition status
```

---

## 4. Write Sub-Commands

The firmware's `cmd_dispatcher` at `0x60E2` routes write commands based on
`byte[5]` (the sub-command code). 17 sub-commands are implemented.

The write frame also uses addresses in the F0xx range (F000–F007) for
sub-register writes. These are distinct from the read sub-registers —
F001, F002, F005, F006 exist only as write targets.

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
| 0x0B | Extended monitoring start | (minimal) | From firmware |
| 0x0C | Extended monitoring config | Configuration bytes | From firmware |
| 0x0D | Session reset | (no payload) | From firmware |
| 0x0E | Zone config update (DE32 table) | Zone config bitmask | From firmware |
| 0x10 | I/O direct hardware control | Port/bit commands | From firmware (dangerous, not in library) |
| 0xFE | NOP | (ignored) | From firmware |
| 0xFF | NOP | (ignored) | From firmware |

### Write-side F0xx Handlers

These operate on the address field (not byte[5]):

| Address | Target RAM | Function |
|---------|-----------|----------|
| 0x0000 (F000) | E978 + events | Zone status buffer update, triggers events 0x01BC, 0x0140, 0x0148 |
| 0xF001 | E98C (zone tamper bitmask) | Per-zone tamper/fault update, generates events 0x0038/0x0058 per zone |
| 0xF002 | EF4C, EEF4 | System validation + state write (validates via 3 bytes at EEPROM 0x01FC) |
| 0xF003 | EDEE (clears bit 8) | Configuration reset via bootloader |
| 0xF005 | EE75 (OR update) | Event generation + system config monitoring flag update |
| 0xF006 | E91A (OR-AND mask) | Zone/partition flag mask update (output control bitmask) |
| 0xF007 | EA18/EA19+n*20 | BNet device configuration write, device index from frame byte[8] |

### Sub-command 0x0D: Session Reset

Resets the current monitoring session. Equivalent to disconnecting and
reconnecting. Safe to use for recovery from desynchronized state.

### Sub-command 0x10: I/O Direct Control

**Not included in the library.** This command allows direct manipulation
of hardware I/O ports, bypassing all safety logic. Incorrect use can
trigger alarms, disable zones, or damage connected devices.

---

## 5. Event Codes

The KYO320 supports 3418+ events. Events are logged by the firmware's
`serial_cmd_handler` at `0x6CB6`. Three entry stubs at `0x6C9C`,
`0x6CA0`, `0x6CA6` set the zone context before calling the main handler.

### Event ID Ranges (from KYO320 installation manual)

Event IDs are 16-bit integers. Each event fires ("SI VERIFICA QUANDO")
and terminates ("TERMINA QUANDO") under specific conditions.

#### Zone Events

| Range | Event | Trigger |
|-------|-------|---------|
| 0001-0280 | Allarme zona n | Zone goes into alarm |
| 0281-0344 | Allarme Zona via Radio n | Radio zone goes into alarm |
| 0345-0624 | Sabotaggio zona n | Zone tamper detected |
| 0625-0688 | Sabotaggio Zona via Radio n | Radio zone tamper detected |

#### Area Events

| Range | Event |
|-------|-------|
| 0689-0720 | Allarme Incendio Area n |
| 0721-0752 | Allarme 24h Area n |
| 0753-0784 | Allarme Furto Area n |
| 0785-0816 | Allarme Generico Area n |
| 0817-0848 | Allarme Sabotaggio Area n |
| 0849-0880 | Allarme Generico+Sabotaggio Area n |
| 0881-0912 | Allarme su Inserimento Totale Area n |
| 0913-0944 | Allarme su Inserimento Parziale Area n |

#### Central Events

| ID | Event |
|----|-------|
| 0945 | Allarme Incendio Centrale |
| 0946 | Allarme 24h Centrale |
| 0947 | Allarme Furto Centrale |
| 0948 | Allarme Generico Centrale |
| 0949 | Allarme Sabotaggio Centrale |
| 0950 | Allarme Generico+Sabotaggio Centrale |
| 0951 | Sabotaggio Centrale (antisabotaggio/antistrappo) |
| 0952 | Stop Allarmi (ponticello STOP ALLARMI 50) |
| 0953 | Allarme Linea Antisabotaggio (ASB) |
| 0954-0956 | Sabotaggio Uscita Controllata n |
| 0957 | Sabotaggio Lettore |
| 0958 | Sabotaggio Espansione d'Ingresso |
| 0959-0960 | Sabotaggio Tastiera / Tastiera LED |
| 0961 | Sabotaggio Espansione di Uscita |
| 0962 | Sabotaggio Stazione di Alimentazione |
| 0963 | Sabotaggio Ricevitore |

#### Generic Events (have start and end conditions)

| Range/ID | Event |
|----------|-------|
| 0964-0969 | Scomparsa dispositivi bus (Lettore, Esp. Ingr., Tastiera, Tast. LED, Esp. Usc., Staz. Alim.) |
| 0970 | Scomparsa Ricevitore |
| 0971 | Chiave Falsa |
| 0972-0980 | Guasto Fusibile (+F, +B1-B5, BPI1, BPI2, KEYBUS) |
| 0981 | Mancanza rete 230V |
| 0982 | Batteria bassa (<11.4V / restore >12.3V) |
| 0983 | Batteria Inefficiente |
| 0984-0989 | Stazione Alimentazione BPI (Mancanza Rete, Batt. bassa, Inefficiente, disconnessa, Caricabatt. guasto, Switching disconnesso) |
| 0990 | Uscite 1/2/3 in corto su Stazione Alimentazione |
| 0991 | Batteria bassa Memoria (passati 2 anni da Reset) |
| 0992 | Batteria bassa Sensore via Radio |
| 0993-0997 | Memoria Sabotaggio (Dispositivo BPI, Linea Antisab., Centrale, Chiave Falsa, Uscita Controllata) |
| 0998 | Scomparsa Sensore via Radio |
| 0999 | Guasto Generico (stop eventi fuse/batt/rete, reset orologio/prog/batt.litio) |
| 1000-1001 | Manutenzione Installatore / Vigilanza (via Teleassistenza) |
| 1002 | Aggiornata Ora Legale/Solare |
| 1003-1034 | Non Pronto all'Inserimento su Area n |
| 1035-1066 | Inserimento Parziale Area n |
| 1067-1098 | Inserimento Totale Area n |
| 1099-1130 | Disinserimento Area n |
| 1131-1162 | Tempo di Uscita Area n |
| 1163-1194 | Tempo d'Ingresso Area n |
| 1195-1226 | Tempo Preavviso Area n |
| 1227-1258 | Memoria Allarme Area n |
| 1259-1290 | Memoria Sabotaggio Area n |
| 1291-1790 | Riconosciuta Chiave n (up to 500 digital keys) |
| 1791-1822 | Chiave Valida su Lettore n |
| 1823-1854 | Chiave valida su area n |
| 1855-1886 | Blocco Allarme su Area n |
| 1887 | Blocco Allarme di Centrale |
| 1888-2167 | Esclusione Zona n (280 wired zones) |
| 2168-2231 | Esclusione Zona via Radio n |
| 2232 | Mancanza Linea Telefonica (<3V for 45s) |
| 2233 | Errore stampante |
| 2234 | Coda Telefonica piena (254th action) |
| 2235-2298 | Timer n (64 timers) |
| 2299-2578 | Tempo Reale Zona n (wired zone resistance in alarm range) |
| 2579-2642 | Tempo Reale Zona via Radio n |

#### Spot Events (fire once, no duration)

| Range/ID | Event |
|----------|-------|
| 2643 | Test periodico (Teleassistenza) |
| 2644-2675 | Reset su Area n |
| 2676 | Reset di Centrale |
| 2676+ | Super Tasto [Incendio/Soccorso/Furto/1/2/3] (tastiera nnn) |
| 2917 | Super Tasto su KeyFob |
| 2949-2980 | Campanello su Area n |
| 2981-3012 | Negligenza su Area n |
| 3013-3044 | Inattività su Area n |
| 3045-3092 | Blocco Tastiera n |
| 3093-3287 | Riconosciuto Codice Utente n (tasto ON/OFF/↓/A/B/C/D) |
| 3288-3335 | Riconosciuto Codice su Tastiera n |
| 3336-3367 | Riconosciuto codice su area n |
| 3368 | Codice non valido |
| 3369 | Riconosciuto Codice Installatore |
| 3370 | Riconosciuto Tono Kissoff |
| 3371-3382 | Eventi telefonici (Inizio/Riuscita/Fallita per Avvisatore, Com. Digitale, Contact ID, Teleassistenza, B-NET) |
| 3383-3414 | Evento Personalizzato n (32 custom events) |

#### Special Events

| ID | Event |
|----|-------|
| 3415 | Messaggio di segreteria domestica (VOX) |
| 3416 | Scomparsa scheda B-NET |
| 3417 | Scomparsa Rete LAN |
| 3418 | Scomparsa ricevitore IP |

### Firmware Internal Event Codes

The firmware uses internal event indices (different from the BSS event
IDs above). These are the codes passed to the event handler stubs:

| Internal Code | Decimal | Used by |
|---------------|---------|---------|
| 0x01BC | 444 | F000/F001/F005 write handlers (generic event trigger) |
| 0x0140 | 320 | F000 write (zone status at E97B) |
| 0x0148 | 328 | F000 write (zone status at E97B) |
| 0x0038 | 56 | F001 write (per-zone tamper, zone config bit 1 clear) |
| 0x0058 | 88 | F001 write (per-zone tamper, second pass) |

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

## 9. BGSM-G Module

The BGSM-G (GSM/GPRS communicator, NXP LPC2103 / DSC GS3055-I) has two communication
interfaces:

### 9.1 KYO Panel Registers (via F0 Protocol)

BGSM CID (Contact ID) configuration is stored in the KYO panel's register space:

| Address Range | Size | Content |
|---------------|------|---------|
| 0x0130–0x013F | 16B | Primary BGSM CID block |
| 0x0140–0x014F | 16B | Alternate BGSM CID block (dual-BGSM configurations) |

The firmware's `serial_cmd_handler` (0x6CB6) validates addresses in `[0x0130, 0x013F]`
and uses an event-log-based offset: `0x0D3D + device_index × 7`. Each 7-byte slot
in this overlay corresponds to a CID event reporting entry for one bus device.

For dual-BGSM configurations, the write handler at 0xC5B2 selects between base 0x0130
(primary) and 0x0140 (alternate) based on I/O register 0x5D bit 3.

Read these registers via the standard F0 protocol:
```
F0 30 01 0F 00 50    — read 16 bytes at 0x0130 (primary block)
F0 40 01 0F 00 60    — read 16 bytes at 0x0140 (alternate block)
```

### 9.2 Direct AT Commands (Separate Serial Connection)

When connected directly to the BGSM-G module's serial port (not through the KYO panel),
the module accepts standard GSM AT commands at 9600 baud, 8E1 with DTR asserted.

| Command | Purpose |
|---------|---------|
| `AT+CGMI` | Manufacturer identification |
| `AT+CGMM` | Model identification |
| `AT+GMR` | Firmware revision |
| `AT+CGSN` | IMEI number |
| `AT+CRSM=176,242` | SIM ICCID (via restricted SIM access) |
| `AT+COPS?` | Current network operator |
| `AT+CMGF=1` | Set SMS text mode |
| `AT+CSMP=17,167,0,0` | SMS text parameters (24h validity) |
| `AT+CMGL="ALL"` | List all SMS messages |
| `AT+CMGD=<n>` | Delete SMS by index |
| `AT+CMGD=1,4` | Delete all SMS |
| `AT+CMGW` | Write SMS to storage |
| `AT+CPBS="ME"/"MT"` | Select phonebook storage |
| `AT+CPBR=1,100` | Read phonebook entries |
| `AT+CPBW=<idx>,"<num>"` | Write phonebook entry |
| `AT+CPMS="<store>"` | Select message storage |
| `AT+CCLK="<datetime>"` | Set module clock |
| `AT+MIPCALL=0` | Close GPRS connection (SiWi/Motorola extension) |
| `AT+MIPCLOSE=1` | Close IP socket (SiWi/Motorola extension) |

### 9.3 SMS Remote Control

The BGSM-G supports remote output control via SMS:
- `#<user_code>#<command>=ON` — activate output
- `#<user_code>#<command>=OFF` — deactivate output
- `#<user_code>#*PRG*` — enable remote programming

### 9.4 BGSM Configuration (BGSM.INI)

B_Gsm.exe stores BGSM-specific configuration in `.\BGSM.INI`:

| Key | Description |
|-----|-------------|
| `ServBGSM_I_1` | CID receiver address 1 |
| `ServBGSM_I_2` | CID receiver address 2 |
| `MaskEventiBGSM_I` | Event reporting mask |
| `MaskSms` / `MaskTel` | SMS and telephone event masks |
| `Telefono` / `TelCentrale` | Phone numbers |
| `SMSAttiv` / `SMSRipr` | SMS activation/restore text |
| `SMSDataPrimo` / `SMSOraPrimo` | First periodic SMS date/time |
| `SMSIntervallo1` / `SMSIntervallo2` | Periodic intervals (days/hours) |

---

## 10. Security Notes

- Factory default codes: `0200` (installer), `0300` (user)
- No backdoor codes found in firmware analysis
- No firmware self-modification capability
- Access codes stored in EEPROM at 0x01B4 + (index * 3)
