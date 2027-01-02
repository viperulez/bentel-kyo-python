"""
Bentel KYO panel model definitions and memory maps.

KYO8W note: only partition status (0x1502) is confirmed as KYO32G.
All other registers (names, codes, zone config) default to KYO32 non-G
per community code — no KYO8W config-memory trace exists yet.
"""

# CP437 high-byte → Unicode. The Bentel panel stores names in Code Page 437.
CP437_HIGH = (
    'ÇüéâäàåçêëèïîìÄÅ'  # 0x80-0x8F
    'ÉæÆôöòûùÿÖÜ¢£¥₧ƒ'  # 0x90-0x9F
    'áíóúñÑªº¿⌐¬½¼¡«»'  # 0xA0-0xAF
    '░▒▓│┤╡╢╖╕╣║╗╝╜╛┐'  # 0xB0-0xBF
    '└┴┬├─┼╞╟╚╔╩╦╠═╬╧'  # 0xC0-0xCF
    '╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀'  # 0xD0-0xDF
    'αßΓπΣσµτΦΘΩδ∞φε∩'  # 0xE0-0xEF
    '≡±≥≤⌠⌡÷≈°∙·√ⁿ²■\xa0'  # 0xF0-0xFF
)


def decode_panel_name(data):
    """Decode a 16-byte panel name from CP437 to UTF-8 string."""
    chars = []
    for b in data:
        if b == 0x00:
            break
        elif 0x20 <= b <= 0x7E:
            chars.append(chr(b))
        elif b >= 0x80:
            chars.append(CP437_HIGH[b - 0x80])
    return ''.join(chars).rstrip()

MODELS = {
    'KYO4':  {'zones': 8,  'partitions': 4, 'codes': 8,  'family': 'kyo8'},
    'KYO8':  {'zones': 8,  'partitions': 4, 'codes': 8,  'family': 'kyo8'},
    'KYO8G': {'zones': 8,  'partitions': 4, 'codes': 8,  'family': 'kyo8'},
    'KYO8W': {'zones': 8,  'partitions': 8, 'codes': 24, 'family': 'kyo8w'},
    'KYO32': {'zones': 32, 'partitions': 8, 'codes': 24, 'family': 'kyo32'},
    'KYO32G':{'zones': 32, 'partitions': 8, 'codes': 24, 'family': 'kyo32g'},
}

# Detection order: longest prefix first to avoid KYO32 matching KYO32G
MODEL_DETECT_ORDER = ['KYO32G', 'KYO32', 'KYO8G', 'KYO8W', 'KYO8', 'KYO4']

# Access codes: 3 bytes BCD per slot (KYO32), ASCII (KYO8)
CODE_ADDR = {
    'kyo32': 0x019E,
    'kyo32g': 0x01B4,
    'kyo8w': 0x019E,
    'kyo8': 0x2E60,
}

# Zone names: 16 ASCII bytes per zone, 4 per 64-byte block
ZONE_NAME_ADDR = {
    'kyo32': [0x2E00, 0x2E40, 0x2E80, 0x2EC0, 0x2F00, 0x2F40, 0x2F80, 0x2FC0],
    'kyo32g': [0x19B0, 0x19F0, 0x1A30, 0x1A70, 0x1AB0, 0x1AF0, 0x1B30, 0x1B70],
    'kyo8w': [0x2E00, 0x2E40, 0x2E80, 0x2EC0, 0x2F00, 0x2F40, 0x2F80, 0x2FC0],
    'kyo8': [0x3250, 0x3290],
}

# Partition names
PART_NAME_ADDR = {
    'kyo32': [0x2BA0, 0x2BE0],
    'kyo32g': [0x1750, 0x1790],
    'kyo8w': [0x2BA0, 0x2BE0],
    'kyo8': [0x32D0],
}

# Code names
CODE_NAME_ADDR = {
    'kyo32': [0x3000, 0x3040, 0x3080, 0x30C0, 0x3100, 0x3140],
    'kyo32g': [0x1BB0, 0x1BF0, 0x1C30, 0x1C70, 0x1CB0, 0x1CF0],
    'kyo8w': [0x3000, 0x3040, 0x3080, 0x30C0, 0x3100, 0x3140],
    'kyo8': [0x3490, 0x34D0, 0x3510, 0x3550, 0x3590, 0x35D0],
}

# Output names
OUTPUT_NAME_ADDR = {
    'kyo32': [0x3280, 0x32C0, 0x3300, 0x3340],
    'kyo32g': [0x1E30, 0x1E70, 0x1EB0, 0x1EF0],
    'kyo8w': [0x3280, 0x32C0, 0x3300, 0x3340],
    'kyo8': [0x3710, 0x3750],
}

# Keyfob names
KEYFOB_NAME_ADDR = {
    'kyo32': [0x3180, 0x31C0, 0x3200, 0x3240],
    'kyo32g': [0x1D30, 0x1D70, 0x1DB0, 0x1DF0],
    'kyo8w': [0x3180, 0x31C0, 0x3200, 0x3240],
    'kyo8': [0x3610, 0x3650, 0x3690, 0x36D0],
}

# Keyfob ESN base address (EEPROM, ~1.5s per read)
KEYFOB_ESN_BASE = 0xC0B1
KEYFOB_ESN_BYTES = 3
KEYFOB_MAX = 16

# Max outputs per model family
OUTPUT_MAX = {
    'kyo32': 16,
    'kyo32g': 16,
    'kyo8w': 8,
    'kyo8': 5,
}

# Partition status register
PARTITION_ADDR = {
    'kyo32': 0x14EC,
    'kyo32g': 0x1502,
    'kyo8w': 0x1502,
    'kyo8': 0x0E68,
}

# Zone configuration base
ZONE_CONFIG_ADDR = {
    'kyo32': 0x009F,
    'kyo32g': 0x00A5,
    'kyo8w': 0x009F,
    'kyo8': 0x00A3,
}

# Timers register
TIMER_ADDR = {
    'kyo32': 0x016F,
    'kyo32g': 0x016F,
    'kyo8w': 0x016F,
    'kyo8': 0x00DC,
}

# Event log — KYO32G shifts 0x16 bytes later (same delta as partition status)
EVENT_LOG_ADDR = {
    'kyo8': 0x0D27,
    'kyo32': 0x0D27,
    'kyo32g': 0x0D3D,
    'kyo8w': 0x0D27,
}
EVENT_LOG_SLOTS = 256
EVENT_LOG_RECORD_SIZE = 7

# BGSM CID (Contact ID) register blocks in KYO panel memory.
# Firmware-validated: serial_cmd_handler at 0x6CB6 checks [0x0130, 0x013F],
# write handler at 0xC5B2 selects 0x0130 (primary) or 0x0140 (alternate).
# These overlay the event log area: each 7-byte slot = 0x0D3D + device_index * 7.
BGSM_CID_ADDR = 0x0130       # primary BGSM CID block (16 bytes)
BGSM_CID_ALT_ADDR = 0x0140   # alternate block for dual-BGSM configs (16 bytes)
BGSM_CID_BLOCK_SIZE = 16

# Secret ranges for memory scan masking (access codes + phone numbers)
SECRET_RANGES = {
    'kyo8': [(0x2E60, 0x2E8F)],
    'kyo32g': [(0x019E, 0x020F), (0x02F8, 0x03CF)],
    'kyo32': [(0x019E, 0x020F), (0x02F8, 0x03CF)],
    'kyo8w': [(0x019E, 0x020F), (0x02F8, 0x03CF)],
}

ZONE_TYPE_NAMES = [
    'Instant', 'Delayed', 'Path', '24 Hours',
    'Duress', 'Fire', 'Switch', 'Arm Only',
]

# Non-G models use the raw byte (not a 3-bit mask) for zone type
ZONE_TYPE_RAW = {
    0x00: 'Instant',
    0x01: 'Delayed',
    0x02: 'Path',
    0x18: 'Unconfigured',
}

# KYO32/32G event code ranges: 8 partitions, 32 zones, 24 codes, 128 keys
EVENT_TYPES_KYO32 = {
    (0x0000, 0x0007): ("Alarm Partition", True),
    (0x0008, 0x0027): ("Alarm Zone", True),
    (0x0028, 0x002F): ("Inactivity Area", True),
    (0x0030, 0x0037): ("Negligence Area", True),
    (0x0038, 0x0057): ("Zone Bypass", True),
    (0x0058, 0x0077): ("Zone Unbypass", True),
    (0x0078, 0x008F): ("Recognized Code", True),
    (0x0090, 0x010F): ("Recognized Key", True),
    (0x0110, 0x012F): ("Auto Bypass Zone", True),
    (0x0130, 0x0137): ("Arm Partition", True),
    (0x0138, 0x013F): ("Disarm Partition", True),
    (0x0140, 0x0147): ("Special Arm Partition", True),
    (0x0148, 0x014F): ("Special Disarm Partition", True),
    (0x0150, 0x0157): ("Reset Memory Partition", True),
    (0x0158, 0x015F): ("Coercion Disarm Area", True),
    (0x0160, 0x0160): ("Failed Call", False),
    (0x0168, 0x0187): ("Tamper Zone", True),
    (0x0188, 0x01A7): ("Restore Zone", True),
    (0x01BC, 0x01BC): ("Remote Command", False),
}

# KYO4/8/8G/8W event code ranges: 4 partitions, 8 zones, 8 codes, 16 keys
EVENT_TYPES_KYO8 = {
    (0x0000, 0x0003): ("Alarm Partition", True),
    (0x0004, 0x000B): ("Alarm Zone", True),
    (0x000C, 0x000F): ("Inactivity Area", True),
    (0x0010, 0x0013): ("Negligence Area", True),
    (0x0014, 0x001B): ("Zone Bypass", True),
    (0x001C, 0x0023): ("Zone Unbypass", True),
    (0x0024, 0x002B): ("Recognized Code", True),
    (0x002C, 0x003B): ("Recognized Key", True),
    (0x003C, 0x0043): ("Auto Bypass Zone", True),
    (0x0044, 0x0047): ("Arm Partition", True),
    (0x0048, 0x004B): ("Disarm Partition", True),
    (0x004C, 0x004F): ("Special Arm Partition", True),
    (0x0050, 0x0053): ("Special Disarm Partition", True),
    (0x0054, 0x0057): ("Reset Memory Partition", True),
    (0x0058, 0x005B): ("Coercion Disarm Area", True),
    (0x005C, 0x005C): ("Failed Call", False),
    (0x0060, 0x0067): ("Tamper Zone", True),
    (0x0068, 0x006F): ("Restore Zone", True),
    (0x0070, 0x0070): ("Remote Command", False),
}

# Backward compat alias
EVENT_TYPES = EVENT_TYPES_KYO32

# System tamper flags: (bit_position, name)
TAMPER_BITS_KYO8 = [
    (4, 'Zone Tamper'),
    (5, 'False Key'),
    (6, 'BPI Tamper'),
    (7, 'System Tamper'),
]

TAMPER_BITS_KYO32 = [
    (2, 'Zone Tamper'),
    (3, 'False Key'),
    (4, 'BPI Tamper'),
    (5, 'System Tamper'),
    (6, 'RF Jamming'),
    (7, 'Wireless Tamper'),
]

WARNING_NAMES_KYO32 = [
    "Mains Failure", "BPI Missing", "Fuse Fault", "Low Battery",
    "Phone Line", "Default Codes", "Wireless Fault",
]

WARNING_NAMES_KYO8 = [
    "Mains Failure", "BPI Missing", "Fuse Fault", "Low Battery",
    "bit4", "Phone Line", "Default Codes",
]

# Full config register blocks for complete panel backup (read_full_config).
# Each tuple: (start_address, byte_count, category_name, families).
# families: None = all families, tuple of family keys = only those.
# Derived from Kyo_Unit.exe RE (994 read calls, 397 unique addresses).
# All blocks are read-only safe. Max 64 bytes per read (protocol limit).
FULL_CONFIG_BLOCKS = [
    # addr   len  category               families
    (0x000C, 21, 'system_options',        None),                              # 0x000C-0x0020
    (0x0023, 41, 'area_config',           None),                              # 0x0023-0x004B
    (0x0053,  1, 'misc_system',           None),
    (0x0058,  4, 'radio_zone',            None),                              # 0x0058-0x005B
    (0x0069, 26, 'global_expansion',      None),                              # 0x0069-0x0082
    (0x0090, 12, 'zone_advanced_1',       None),                              # 0x0090-0x009B
    (0x00A0, 11, 'zone_advanced_2',       None),                              # 0x00A0-0x00AA
    (0x00B4,  9, 'radio_wireless',        None),                              # 0x00B4-0x00BC
    (0x00D1,  2, 'radio_system',          None),
    (0x00DF, 27, 'zone_attributes',       ('kyo32', 'kyo32g', 'kyo8w')),     # 0x00DF-0x00F9
    (0x0168, 11, 'partition_timers',      ('kyo32', 'kyo32g', 'kyo8w')),     # 0x0168-0x0172
    (0x0189, 14, 'code_config',           ('kyo32', 'kyo32g', 'kyo8w')),     # 0x0189-0x0196
    (0x01A6,  3, 'brand_options',         ('kyo32', 'kyo32g', 'kyo8w')),     # 0x01A6-0x01A8
    (0x01BD,  5, 'post_code_config',      ('kyo32', 'kyo32g', 'kyo8w')),     # 0x01BD-0x01C1
    (0x01F5, 63, 'kyo32g_extended',       ('kyo32g',)),                       # 0x01F5-0x0233
    (0x03EA,  4, 'telephone',             None),                              # 0x03EA-0x03ED
    (0x041D,  4, 'options_grid',          None),                              # 0x041D-0x0420
    (0x042E,  5, 'hardware_version',      None),                              # 0x042E-0x0432
    (0x0445, 16, 'config_identity',       None),                              # 0x0445-0x0454
    (0x045E,  1, 'capability_flag',       None),
    (0x0474, 41, 'output_config',         ('kyo32', 'kyo32g', 'kyo8w')),     # 0x0474-0x049C
    (0x04B7,  1, 'output_extended',       ('kyo32', 'kyo32g', 'kyo8w')),
    (0x04C8,  2, 'config_read_5',         None),
    (0x05DC, 25, 'communicator',          None),                              # 0x05DC-0x05F4
    (0x0605, 22, 'event_action',          ('kyo32', 'kyo32g', 'kyo8w')),     # 0x0605-0x061A
]

# Extended name/description blocks for read_full_config.
# 64-byte reads (4 × 16-byte CP437 names each), except 0x2AF9 (32 bytes).
# Timer/event/output descriptions, separate from zone/partition/code names.
EXTENDED_NAME_ADDRS = [0x2711, 0x2751, 0x2791, 0x2AF9]

# ── Structured field definitions for FULL_CONFIG_BLOCKS ──────────────
#
# Each block category maps to a list of field tuples:
#   (offset, size, name, field_type)
#
# offset: byte offset within the block (0-based)
# size:   number of bytes (1 for u8, 2 for u16be, etc.)
# name:   field name (snake_case, from Delphi names where available)
# field_type: one of:
#   'u8'        - unsigned byte (0–255)
#   'u16be'     - unsigned 16-bit big-endian
#   'bitfield'  - byte where individual bits have meaning
#   'bcd4'      - 4-digit BCD code (1 byte per digit, read in order)
#   'raw'       - unparsed bytes (size > 1)
#   'seconds'   - u8 representing seconds
#   'minutes'   - u8 representing minutes
#
# Sources: Kyo_Unit.exe decompilation (142 Delphi field names),
#          KYO32 firmware disassembly (479 semantic functions),
#          espkyogate community code (2142 lines),
#          KYO320 installation manual v3.0,
#          Paradox DB schemas (29 tables, 16 confirmed + 26 new names)
#
# Confidence:
#   3+ sources agree = field is verified
#   2  sources agree = high confidence
#   1  source + logic = inferred (marked with comment)

FULL_CONFIG_FIELDS = {

    # ── system_options: 0x000C, 21 bytes ─────────────────────────────
    # Global panel options, bitfields, and system flags.
    # Kyo_Unit: FUN_0058e1a4, FUN_005997dc, FUN_0054d610
    # Firmware: read by multiple option-check routines
    'system_options': [
        (0,  1, 'sys_reg_000C',       'u8'),        # 0x000C — system register
        (1,  1, 'sys_reg_000D',       'u8'),        # 0x000D
        (2,  1, 'radio_config_flag',  'u8'),        # 0x000E — radio config (§7,§23)
        (3,  1, 'sys_reg_000F',       'u8'),        # 0x000F
        (4,  1, 'opzioni_byte_a',     'bitfield'),  # 0x0010 — Opzioni_A (manual p76-78)
        (5,  1, 'sys_reg_0011',       'u8'),        # 0x0011
        (6,  1, 'sys_reg_0012',       'u8'),        # 0x0012
        (7,  1, 'kyo32g_preamble',    'u8'),        # 0x0013 — KYO32G config preamble
        (8,  1, 'opzioni_byte_b',     'bitfield'),  # 0x0014 — Opzioni_B (manual p76-78)
        (9,  1, 'sys_reg_0015',       'u8'),        # 0x0015
        (10, 1, 'sys_reg_0016',       'u8'),        # 0x0016
        (11, 1, 'zone_area_linking',  'u8'),        # 0x0017 — zone/area linking
        (12, 1, 'opzioni_byte_c',     'bitfield'),  # 0x0018 — Opzioni_C
        (13, 1, 'sys_reg_0019',       'u8'),        # 0x0019
        (14, 1, 'sys_reg_001A',       'u8'),        # 0x001A
        (15, 1, 'sys_reg_001B',       'u8'),        # 0x001B
        (16, 1, 'expansion_sys',      'u8'),        # 0x001C — expansion/system config
        (17, 1, 'sys_reg_001D',       'u8'),        # 0x001D
        (18, 1, 'sys_reg_001E',       'u8'),        # 0x001E
        (19, 1, 'options_grid_1',     'u8'),        # 0x001F — options grid field 1
        (20, 1, 'system_flag',        'u8'),        # 0x0020 — system option flag
    ],

    # ── area_config: 0x0023, 41 bytes ────────────────────────────────
    # Per-area timers and attributes. KYO32 has 10 areas, each with
    # entry/exit/final-exit timer. Then area signals and attributes.
    # Kyo_Unit: FUN_0058e1a4 (SetText 0x304–0x340)
    # Manual: "Aree" (p47-48), 3 timer bytes per area
    # Community: espkyogate read_partition_config_ at 0x016F
    'area_config': [
        # Per-area timers (0x0023-0x0029): individually read by Kyo_Unit
        # Only areas 1-2 have verified 3-byte timer groups.
        # Manual p47: Tempo Ingresso, Tempo Uscita, Tempo Ultima Uscita
        (0,  1, 'area_1_tempo_ingresso',      'seconds'),   # 0x0023
        (1,  1, 'area_1_tempo_uscita',        'seconds'),   # 0x0024
        (2,  1, 'area_1_tempo_ultima_uscita', 'seconds'),   # 0x0025
        (3,  1, 'area_2_tempo_ingresso',      'seconds'),   # 0x0026 → SetText(0x36C)
        (4,  1, 'area_2_tempo_uscita',        'seconds'),   # 0x0027 → SetText(0x370)
        (5,  1, 'area_2_tempo_ultima_uscita', 'seconds'),   # 0x0028 → SetText(0x374)
        (6,  1, 'timeout_dopo_evento',         'seconds'),   # 0x0029 → SetText(0x378) — DB: TimeOutAfterEA
        # 0x002A-0x0031: areas 3+ timers (form loads dynamically)
        (7,  8, 'area_timers_002A_0031',      'raw'),       # 0x002A-0x0031
        # Area attributes: signals, code, timer overrides
        # Kyo_Unit: SetText offsets verified from FUN_0058e1a4 decompilation
        (15, 1, 'segnali_a',                  'bitfield'),  # 0x0032 → SetText(0x31C)
        (16, 1, 'segnali_b',                  'bitfield'),  # 0x0033 → SetText(0x320)
        (17, 1, 'area_attr_0034',             'u8'),        # 0x0034 → SetText(0x324)
        (18, 1, 'area_attr_0035',             'u8'),        # 0x0035 → SetText(0x328)
        (19, 1, 'area_attr_0036',             'u8'),        # 0x0036 → SetText(0x32C)
        (20, 1, 'area_attr_0037',             'u8'),        # 0x0037 → SetText(0x330)
        (21, 1, 'area_attr_0038',             'u8'),        # 0x0038
        (22, 1, 'area_attr_0039',             'u8'),        # 0x0039
        (23, 1, 'codice_area_digit_1',        'u8'),        # 0x003A → SetText(0x37C) reverse
        (24, 1, 'codice_area_digit_2',        'u8'),        # 0x003B
        (25, 1, 'codice_area_digit_3',        'u8'),        # 0x003C
        (26, 1, 'codice_area_digit_4',        'u8'),        # 0x003D — multi-fn callers
        (27, 1, 'area_attr_003E',             'u8'),        # 0x003E → SetText(0x38C)
        (28, 1, 'area_attr_003F',             'u8'),        # 0x003F
        (29, 1, 'area_attr_0040',             'u8'),        # 0x0040
        (30, 1, 'area_attr_0041',             'u8'),        # 0x0041
        (31, 1, 'timer_conferma_allarme',     'minutes'),   # 0x0042 → SetText(0x334) 30-60min
        (32, 1, 'timer_preavviso',            'minutes'),   # 0x0043 → SetText(0x33C)
        (33, 1, 'timer_negligenza',           'minutes'),   # 0x0044 → SetText(0x390) 1-60000
        (34, 1, 'area_option_0045',           'u8'),        # 0x0045 → SetText(0x394)
        (35, 5, 'area_gap_0046_004A',         'raw'),       # 0x0046-0x004A
        (40, 1, 'area_partition_option',      'u8'),        # 0x004B
    ],

    # ── misc_system: 0x0053, 1 byte ─────────────────────────────────
    'misc_system': [
        (0, 1, 'misc_0053', 'u8'),                          # 0x0053
    ],

    # ── radio_zone: 0x0058, 4 bytes ──────────────────────────────────
    # Radio zone configuration.
    # Kyo_Unit: FUN_005eba50 reads 0x0058-0x005B
    'radio_zone': [
        (0, 1, 'radio_zone_0058', 'u8'),
        (1, 1, 'radio_zone_0059', 'u8'),
        (2, 1, 'radio_zone_005A', 'u8'),
        (3, 1, 'radio_zone_005B', 'u8'),
    ],

    # ── global_expansion: 0x0069, 26 bytes ───────────────────────────
    # Global variables (0x0069-0x006B) + zone expansion config (0x0074-0x0082).
    # Kyo_Unit: FUN_005a5dbc reads 0x0074-0x0082 (M-IN/OUT config)
    'global_expansion': [
        (0,  1, 'global_var_0069',   'u8'),        # DAT_00608dc4 — capability flag
        (1,  1, 'global_var_006A',   'u8'),        # DAT_00608dc8 — capability flag
        (2,  1, 'global_var_006B',   'u8'),        # DAT_00608dbc — capability flag
        (3,  8, 'gap_006C_0073',     'raw'),       # 0x006C-0x0073
        (11, 1, 'expansion_0074',    'u8'),        # expansion module config start
        (12, 1, 'expansion_0075',    'u8'),
        (13, 1, 'expansion_0076',    'u8'),
        (14, 1, 'expansion_0077',    'u8'),
        (15, 1, 'expansion_0078',    'u8'),        # cross-ref in KYO32 config
        (16, 1, 'expansion_0079',    'u8'),        # cross-ref in KYO32 config
        (17, 1, 'expansion_007A',    'u8'),
        (18, 1, 'expansion_007B',    'u8'),
        (19, 1, 'expansion_007C',    'u8'),
        (20, 1, 'expansion_007D',    'u8'),
        (21, 1, 'expansion_007E',    'u8'),
        (22, 1, 'expansion_007F',    'u8'),
        (23, 1, 'expansion_0080',    'u8'),
        (24, 1, 'expansion_0081',    'u8'),
        (25, 1, 'expansion_0082',    'u8'),
    ],

    # ── zone_advanced_1: 0x0090, 12 bytes ────────────────────────────
    # Zone advanced config: Bilanciamento, Fasce Tensione, Sensibilità.
    # Kyo_Unit: FUN_00591c38 — per-zone electrical parameters.
    # Manual p40: balancing type, voltage thresholds, sensitivity.
    'zone_advanced_1': [
        (0,  12, 'zone_advanced_0090_009B', 'raw'),  # 12 bytes per-zone config
    ],

    # ── zone_advanced_2: 0x00A0, 11 bytes ────────────────────────────
    # Zone advanced config continuation.
    # Kyo_Unit: FUN_00591c38, FUN_00599ee0
    'zone_advanced_2': [
        (0,  11, 'zone_advanced_00A0_00AA', 'raw'),  # 11 bytes per-zone config
    ],

    # ── radio_wireless: 0x00B4, 9 bytes ──────────────────────────────
    # Via Radio zone configuration.
    # Kyo_Unit: FUN_005997dc, FUN_005eba50
    # Manual p43-44: radio zone binding, supervision, ESN.
    'radio_wireless': [
        (0, 1, 'radio_wireless_00B4', 'u8'),
        (1, 1, 'radio_wireless_00B5', 'u8'),
        (2, 1, 'radio_wireless_00B6', 'u8'),
        (3, 1, 'radio_wireless_00B7', 'u8'),
        (4, 1, 'radio_wireless_00B8', 'u8'),
        (5, 1, 'radio_wireless_00B9', 'u8'),
        (6, 1, 'radio_wireless_00BA', 'u8'),  # inferred — gap in deep analysis
        (7, 1, 'radio_option_00BB',   'u8'),  # FUN_005bb58c
        (8, 1, 'expansion_radio_bridge', 'u8'),  # 0x00BC — FUN_005a5dbc
    ],

    # ── radio_system: 0x00D1, 2 bytes ────────────────────────────────
    'radio_system': [
        (0, 1, 'radio_system_00D1',  'u8'),  # radio/wireless — FUN_005eba50
        (1, 1, 'system_config_00D2', 'u8'),  # read by both config functions
    ],

    # ── zone_attributes: 0x00DF, 27 bytes (KYO32/KYO32G/KYO8W) ─────
    # Per-zone options/attributes bitfields for zones 1-32.
    # Kyo_Unit: FUN_005b511c
    # Manual p39: zone type, attributes (12+), balancing type
    'zone_attributes': [
        (0,  27, 'zone_attr_00DF_00F9', 'raw'),  # 27 bytes zone options
    ],

    # ── partition_timers: 0x0168, 11 bytes (KYO32/KYO32G/KYO8W) ─────
    # Partition timer overrides (entry/exit per partition).
    # Kyo_Unit: FUN_0058e1a4, SetText 0x3A8-0x408
    # Community: read_partition_config_ at 0x016F (26 bytes)
    # NOTE: this block covers 0x0168-0x0172. The community code reads
    #       0x016F-0x0188 which OVERLAPS with this block at 0x016F-0x0172.
    'partition_timers': [
        (0,  1, 'timer_partition_0168', 'u8'),    # SetText(0x3A8)
        (1,  1, 'timer_partition_0169', 'u8'),    # SetText(0x3B0)
        (2,  1, 'timer_partition_016A', 'u8'),    # SetText(0x3B8)
        (3,  1, 'timer_partition_016B', 'u8'),    # SetText(0x3C0)
        (4,  1, 'timer_partition_016C', 'u8'),    # SetText(0x3C8)
        (5,  1, 'timer_partition_016D', 'u8'),    # SetText(0x3D0)
        (6,  1, 'timer_partition_016E', 'u8'),    # SetText(0x3E8)
        # 0x016F-0x0172: overlap with community timer block
        (7,  1, 'timer_partition_016F', 'u8'),    # SetText(0x3F0) — community: entry P1
        (8,  1, 'timer_partition_0170', 'u8'),    # community: exit P1
        (9,  1, 'timer_partition_0171', 'u8'),    # community: entry P2
        (10, 1, 'timer_partition_0172', 'u8'),    # community: exit P2
    ],

    # ── code_config: 0x0189, 14 bytes (KYO32/KYO32G/KYO8W) ──────────
    # Pre-code and code configuration options.
    # Kyo_Unit: FUN_005b511c
    'code_config': [
        (0,  1, 'pre_code_0189',      'u8'),
        (1,  1, 'pre_code_018A',      'u8'),
        (2,  1, 'pre_code_018B',      'u8'),
        (3,  1, 'pre_code_018C',      'u8'),
        (4,  1, 'system_option_018D', 'u8'),  # SICURIT brand check after read
        (5,  8, 'code_gap_018E_0195', 'raw'), # 0x018E-0x0195
        (13, 1, 'code_config_0196',   'u8'),
    ],

    # ── brand_options: 0x01A6, 3 bytes (KYO32/KYO32G/KYO8W) ─────────
    # Brand-specific options (only for non-SICURIT panels).
    'brand_options': [
        (0, 1, 'brand_option_01A6', 'u8'),  # only if NOT SICURIT
        (1, 1, 'brand_option_01A7', 'u8'),
        (2, 1, 'options_grid_01A8', 'u8'),  # Grid(row=4, col=0)
    ],

    # ── post_code_config: 0x01BD, 5 bytes (KYO32/KYO32G/KYO8W) ──────
    'post_code_config': [
        (0, 1, 'post_code_01BD', 'u8'),
        (1, 1, 'post_code_01BE', 'u8'),
        (2, 1, 'post_code_01BF', 'u8'),
        (3, 1, 'post_code_01C0', 'u8'),     # inferred gap
        (4, 1, 'brand_option_01C1', 'u8'),   # only if NOT SICURIT
    ],

    # ── kyo32g_extended: 0x01F5, 63 bytes (KYO32G only) ─────────────
    # KYO32G extended memory. 62/63 bytes read individually by FUN_005bbb38.
    # 5 sub-groups from code flow analysis:
    #   A (off 0-16):  range-check PTR_00603e5c, stride 0x22 — per-entity BPI
    #   B (off 17-40): zone equality checks, grid col 3 — per-zone special
    #   C (off 41-46): range-check PTR_00603cbc, stride 0x22 — per-entity WLS
    #   D (off 47-52): zone equality checks, grid col 3 — per-zone special
    #   E (off 54-62): range-check PTR_00604c4c, stride 0x16, max 8 — outputs
    # Offset 53 (0x022A) is never read by Kyo_Unit.
    'kyo32g_extended': [
        # Group A: per-entity BPI zone config, 17 bytes
        (0,  1, 'g_entity_cfg_01F5', 'u8'),   # 0x01F5
        (1,  1, 'g_entity_cfg_01F6', 'u8'),   # 0x01F6
        (2,  1, 'g_entity_cfg_01F7', 'u8'),   # 0x01F7
        (3,  1, 'g_entity_cfg_01F8', 'u8'),   # 0x01F8
        (4,  1, 'g_entity_cfg_01F9', 'u8'),   # 0x01F9
        (5,  1, 'g_entity_cfg_01FA', 'u8'),   # 0x01FA
        (6,  1, 'g_entity_cfg_01FB', 'u8'),   # 0x01FB
        (7,  1, 'g_entity_cfg_01FC', 'u8'),   # 0x01FC
        (8,  1, 'g_entity_cfg_01FD', 'u8'),   # 0x01FD
        (9,  1, 'g_entity_cfg_01FE', 'u8'),   # 0x01FE
        (10, 1, 'g_entity_cfg_01FF', 'u8'),   # 0x01FF
        (11, 1, 'g_entity_cfg_0200', 'u8'),   # 0x0200
        (12, 1, 'g_entity_cfg_0201', 'u8'),   # 0x0201
        (13, 1, 'g_entity_cfg_0202', 'u8'),   # 0x0202
        (14, 1, 'g_entity_cfg_0203', 'u8'),   # 0x0203
        (15, 1, 'g_entity_cfg_0204', 'u8'),   # 0x0204
        (16, 1, 'g_entity_cfg_0205', 'u8'),   # 0x0205
        # Group B: per-zone special registers, 24 bytes
        (17, 1, 'g_zone_reg_0206',   'u8'),   # 0x0206 — zone == PTR_00604cc0
        (18, 1, 'g_zone_reg_0207',   'u8'),   # 0x0207
        (19, 1, 'g_zone_reg_0208',   'u8'),   # 0x0208
        (20, 1, 'g_zone_reg_0209',   'u8'),   # 0x0209
        (21, 1, 'g_zone_reg_020A',   'u8'),   # 0x020A
        (22, 1, 'g_zone_reg_020B',   'u8'),   # 0x020B
        (23, 1, 'g_zone_reg_020C',   'u8'),   # 0x020C
        (24, 1, 'g_zone_reg_020D',   'u8'),   # 0x020D
        (25, 1, 'g_zone_reg_020E',   'u8'),   # 0x020E
        (26, 1, 'g_zone_reg_020F',   'u8'),   # 0x020F
        (27, 1, 'g_zone_reg_0210',   'u8'),   # 0x0210
        (28, 1, 'g_zone_reg_0211',   'u8'),   # 0x0211
        (29, 1, 'g_zone_reg_0212',   'u8'),   # 0x0212
        (30, 1, 'g_zone_reg_0213',   'u8'),   # 0x0213
        (31, 1, 'g_zone_reg_0214',   'u8'),   # 0x0214
        (32, 1, 'g_zone_reg_0215',   'u8'),   # 0x0215
        (33, 1, 'g_zone_reg_0216',   'u8'),   # 0x0216
        (34, 1, 'g_zone_reg_0217',   'u8'),   # 0x0217
        (35, 1, 'g_zone_reg_0218',   'u8'),   # 0x0218
        (36, 1, 'g_zone_reg_0219',   'u8'),   # 0x0219
        (37, 1, 'g_zone_reg_021A',   'u8'),   # 0x021A
        (38, 1, 'g_zone_reg_021B',   'u8'),   # 0x021B
        (39, 1, 'g_zone_reg_021C',   'u8'),   # 0x021C
        (40, 1, 'g_zone_reg_021D',   'u8'),   # 0x021D
        # Group C: per-entity WLS zone config, 6 bytes
        (41, 1, 'g_wls_cfg_021E',    'u8'),   # 0x021E
        (42, 1, 'g_wls_cfg_021F',    'u8'),   # 0x021F
        (43, 1, 'g_wls_cfg_0220',    'u8'),   # 0x0220
        (44, 1, 'g_wls_cfg_0221',    'u8'),   # 0x0221
        (45, 1, 'g_wls_cfg_0222',    'u8'),   # 0x0222
        (46, 1, 'g_wls_cfg_0223',    'u8'),   # 0x0223
        # Group D: per-zone special registers, 6 bytes
        (47, 1, 'g_zone_reg_0224',   'u8'),   # 0x0224
        (48, 1, 'g_zone_reg_0225',   'u8'),   # 0x0225
        (49, 1, 'g_zone_reg_0226',   'u8'),   # 0x0226
        (50, 1, 'g_zone_reg_0227',   'u8'),   # 0x0227
        (51, 1, 'g_zone_reg_0228',   'u8'),   # 0x0228
        (52, 1, 'g_zone_reg_0229',   'u8'),   # 0x0229
        # Offset 53: 0x022A — NOT read by Kyo_Unit
        (53, 1, 'g_unused_022A',     'u8'),   # 0x022A — never read
        # Group E: per-entity output/partition config, 9 bytes (max 8 entities)
        (54, 1, 'g_out_cfg_022B',    'u8'),   # 0x022B
        (55, 1, 'g_out_cfg_022C',    'u8'),   # 0x022C
        (56, 1, 'g_out_cfg_022D',    'u8'),   # 0x022D
        (57, 1, 'g_out_cfg_022E',    'u8'),   # 0x022E
        (58, 1, 'g_out_cfg_022F',    'u8'),   # 0x022F
        (59, 1, 'g_out_cfg_0230',    'u8'),   # 0x0230
        (60, 1, 'g_out_cfg_0231',    'u8'),   # 0x0231
        (61, 1, 'g_out_cfg_0232',    'u8'),   # 0x0232
        (62, 1, 'g_out_cfg_0233',    'u8'),   # 0x0233
    ],

    # ── telephone: 0x03EA, 4 bytes ───────────────────────────────────
    # Telephone/communicator configuration.
    # Kyo_Unit: FUN_0058e1a4, FUN_005b511c — SetText 0x348-0x358
    # Manual p49-50: Squilli, Ritardo, Controllo Linea, Parametri
    'telephone': [
        (0, 1, 'num_squilli',                 'u8'),  # 0x03EA — SetText(0x358) ring count
        (1, 1, 'ritardo_prima_telefonata',    'u8'),  # 0x03EB — SetText(0x350)
        (2, 1, 'controllo_linea_telefonica',  'u8'),  # 0x03EC — SetText(0x34C)
        (3, 1, 'parametri_telefonici',        'u8'),  # 0x03ED — SetText(0x348)
    ],

    # ── options_grid: 0x041D, 4 bytes ────────────────────────────────
    # Global options grid displayed in Kyo_Unit "Opzioni" tab.
    # Kyo_Unit: FUN_0058e1a4 — Grid(row=0..3, col=0)
    # Delphi: Opzioni_A, Opzioni_B
    'options_grid': [
        (0, 1, 'opzioni_a',     'bitfield'),  # 0x041D — Grid(row=0)
        (1, 1, 'opzioni_b',     'bitfield'),  # 0x041E — Grid(row=1) -- note: 0x41F not used
        (2, 1, 'opzioni_041F',  'u8'),        # 0x041F — gap/unused
        (3, 1, 'opzioni_grid3', 'bitfield'),  # 0x0420 — Grid(row=3)
    ],

    # ── hardware_version: 0x042E, 5 bytes ────────────────────────────
    'hardware_version': [
        (0, 5, 'hw_version_042E_0432', 'raw'),  # hardware version info
    ],

    # ── config_identity: 0x0445, 16 bytes ────────────────────────────
    # Config option, panel identity, and validation registers.
    # Kyo_Unit: FUN_0058e1a4, FUN_00568b94 (Config Validate)
    # Delphi: CodiceCliente, SerialCli, TipoCentrale
    'config_identity': [
        (0,  1, 'config_option_0445', 'u8'),     # 0x0445 — SetText(0x440)
        (1,  11, 'gap_0446_0450',     'raw'),    # 0x0446-0x0450
        (12, 1, 'write_flow_0451',    'u8'),     # 0x0451 — write flow control
        (13, 1, 'codice_cliente',     'u8'),     # 0x0452 — panel client code
        (14, 1, 'serial_cli',        'u8'),      # 0x0453 — panel serial client
        (15, 1, 'tipo_centrale',     'u8'),      # 0x0454 — panel type byte
    ],

    # ── capability_flag: 0x045E, 1 byte ──────────────────────────────
    'capability_flag': [
        (0, 1, 'capability_045E', 'u8'),
    ],

    # ── output_config: 0x0474, 41 bytes (KYO32/KYO32G/KYO8W) ────────
    # Output relay configuration + digital communicator parameters.
    # Kyo_Unit: FUN_005b511c — KYO32 config function
    # Manual p44-47: TipoUscita, PolarUscita, TempoON/OFF, Oscillazione
    # Manual p53-55: Protocollo, CodiceCliente CD, Tentativi
    'output_config': [
        (0,  1, 'output_misc_0474',   'u8'),      # 0x0474 — SetText(0x42C)
        # Output parameters: 0x0475-0x0498 (36 bytes of per-output config)
        (1,  36, 'output_params_0475_0498', 'raw'),
        # Common-config subset: 0x0499-0x049B — SetText(0x434-0x43C)
        (37, 1, 'output_common_0499', 'u8'),       # 0x0499 — SetText(0x434)
        (38, 1, 'output_common_049A', 'u8'),       # 0x049A — SetText(0x438)
        (39, 1, 'output_common_049B', 'u8'),       # 0x049B — SetText(0x43C)
        (40, 1, 'output_tail_049C',   'u8'),       # 0x049C
    ],

    # ── output_extended: 0x04B7, 1 byte (KYO32/KYO32G/KYO8W) ────────
    'output_extended': [
        (0, 1, 'output_ext_04B7', 'u8'),        # isolated register
    ],

    # ── config_read_5: 0x04C8, 2 bytes ───────────────────────────────
    'config_read_5': [
        (0, 1, 'config_04C8', 'u8'),
        (1, 1, 'config_04C9', 'u8'),
    ],

    # ── communicator: 0x05DC, 25 bytes ───────────────────────────────
    # Digital communicator configuration.
    # Manual p53-55: protocollo, codice evento, tentativi, viva voce.
    'communicator': [
        (0,  25, 'communicator_05DC_05F4', 'raw'),  # 25 bytes digital comm config
    ],

    # ── event_action: 0x0605, 22 bytes (KYO32/KYO32G/KYO8W) ─────────
    # Event-to-action configuration table.
    # Kyo_Unit: FUN_00591c38, FUN_005b511c
    # Manual p58-60: up to 100 actions, event→output/comm/phone mapping
    # Note: 0x0614 has boundary check (value > 0x91 = 145 decimal)
    'event_action': [
        (0,  4, 'event_action_0605_0608', 'raw'),   # FUN_00591c38 block
        (4,  1, 'event_action_0609', 'u8'),
        (5,  1, 'event_action_060A', 'u8'),
        (6,  1, 'event_action_060B', 'u8'),
        (7,  1, 'event_action_060C', 'u8'),
        (8,  1, 'event_action_060D', 'u8'),
        (9,  1, 'event_action_060E', 'u8'),
        (10, 1, 'event_action_060F', 'u8'),
        (11, 1, 'event_action_0610', 'u8'),
        (12, 1, 'event_action_0611', 'u8'),
        (13, 1, 'event_action_0612', 'u8'),
        (14, 1, 'event_action_0613', 'u8'),          # SetText(0x448) — common config
        (15, 1, 'event_action_0614', 'u8'),          # SetText(0x450) — val > 0x91 check
        (16, 6, 'event_action_0615_061A', 'raw'),    # remaining bytes
    ],
}

# ── Bitfield definitions for option bytes ─────────────────────────────
#
# Sources:
#   KYO320 installation manual v3.0 (p47-48, p76-78)
#   Kyo_Unit.exe frmOpzioni form analysis
#   Kyo_Unit.exe checkbox control names (chSabSys, chNegligenza, etc.)
#
# NOTE: bit positions within each byte are NOT yet verified from live
# hardware or captured serial dumps. The Kyo_Unit Delphi app loads the
# option→bit mapping from a runtime data table, not from static form
# resources. The option NAMES below are confirmed from the manual.
# Bit assignments should be verified with a --save-full-config dump
# from a panel with known option states.
#
# Structure: field_name → list of option names from manual.
# Index = bit position (bit 0 = LSB), confirmed once verified on hardware.

BITFIELD_OPTION_NAMES = {
    # Manual p76-78: ~25 binary options across system option bytes
    # The 3 system option bytes (0x0010, 0x0014, 0x0018) hold 24 bits total
    'opzioni_byte_a': [  # 0x0010 — 8 bits
        'Disabilita reset memorie sabotaggio con codice utente',
        'Zone in Test anche ad Area disinserita',
        'Abilita timeout attivazione test dinamico batteria',
        'Disabilita reset memorie allarme con codice installatore',
        'Disabilita spie Lettore con Chiave assente',
        'Escludi anche sabotaggio zona',
        'Disabilita inserimento su problemi batteria',
        'Codice installatore bloccato',
    ],
    'opzioni_byte_b': [  # 0x0014 — 8 bits
        'Disabilita inserimento con Aree in allarme',
        'Abilita aggiornamento automatico ora legale/solare',
        'Guida vocale per comandi via telefono',
        'Visualizza zone aperte su tastiere',
        'Visualizza zone campanello su tastiere (tempo reale)',
        'Visualizza zone campanello su tastiere (memoria)',
        'Disabilita evento chiave falsa',
        'Disabilita inserimento scomparsa ricevitore via radio',
    ],
    'opzioni_byte_c': [  # 0x0018 — 8 bits
        'Disabilita inserimento su problemi zone wireless',
        'Abilita registrazione Continua',
        'Gerarchia Codici',
        'Genera sabotaggio su scomparsa Tastiera',
        'Genera sabotaggio su scomparsa Expander-IN',
        'opzione_c_bit5',  # unconfirmed from manual
        'opzione_c_bit6',
        'opzione_c_bit7',
    ],

    # Manual p47-48: per-area signal/attribute checkboxes
    'segnali_a': [  # 0x0032 — per-area signal flags byte A
        'Segnala Preavviso',
        'Timer associato per inserimento',
        'Timer associato per disinserimento',
        'Conferma allarme',
        'Disinserimento con memorie di allarme',
        'Messaggio vocale per area inserita',
        'Messaggio vocale per area disinserita',
        'Autoreset su Inserimento',
    ],
    'segnali_b': [  # 0x0033 — per-area signal flags byte B
        'segnali_b_bit0',
        'segnali_b_bit1',
        'segnali_b_bit2',
        'segnali_b_bit3',
        'segnali_b_bit4',
        'segnali_b_bit5',
        'segnali_b_bit6',
        'segnali_b_bit7',
    ],

    # Options grid (0x041D, 0x041E, 0x0420) — displayed in config grid
    'opzioni_a': [  # 0x041D — Grid(row=0)
        'opzioni_a_bit0',
        'opzioni_a_bit1',
        'opzioni_a_bit2',
        'opzioni_a_bit3',
        'opzioni_a_bit4',
        'opzioni_a_bit5',
        'opzioni_a_bit6',
        'opzioni_a_bit7',
    ],
    'opzioni_b': [  # 0x041E — Grid(row=1)
        'opzioni_b_bit0',
        'opzioni_b_bit1',
        'opzioni_b_bit2',
        'opzioni_b_bit3',
        'opzioni_b_bit4',
        'opzioni_b_bit5',
        'opzioni_b_bit6',
        'opzioni_b_bit7',
    ],
    'opzioni_grid3': [  # 0x0420 — Grid(row=3)
        'opzioni_grid3_bit0',
        'opzioni_grid3_bit1',
        'opzioni_grid3_bit2',
        'opzioni_grid3_bit3',
        'opzioni_grid3_bit4',
        'opzioni_grid3_bit5',
        'opzioni_grid3_bit6',
        'opzioni_grid3_bit7',
    ],
}


def expand_bitfield(field_name, value):
    """Expand a bitfield byte into individual named flags.

    Args:
        field_name: name of the bitfield field (key in BITFIELD_OPTION_NAMES)
        value: integer byte value (0-255)

    Returns:
        dict of option_name → bool, or None if no definitions exist.
    """
    names = BITFIELD_OPTION_NAMES.get(field_name)
    if not names:
        return None
    return {names[i]: bool(value & (1 << i)) for i in range(min(8, len(names)))}


def parse_config_block(category, data):
    """Parse raw config block bytes into named fields.

    Args:
        category: block category name (key in FULL_CONFIG_FIELDS)
        data: list or bytes of raw block data

    Returns:
        dict of field_name → value. u8/seconds/minutes → int,
        bitfield → int (with '_bits' sub-dict if definitions exist),
        raw → list of ints, bcd4 → string.
        Returns None if category has no field definitions.
    """
    fields = FULL_CONFIG_FIELDS.get(category)
    if not fields:
        return None

    result = {}
    for offset, size, name, ftype in fields:
        if offset + size > len(data):
            break
        if size == 1:
            result[name] = data[offset]
            if ftype == 'bitfield':
                bits = expand_bitfield(name, data[offset])
                if bits is not None:
                    result[name + '_bits'] = bits
        elif ftype == 'raw':
            result[name] = list(data[offset:offset + size])
        elif ftype == 'u16be':
            result[name] = (data[offset] << 8) | data[offset + 1]
        elif ftype == 'bcd4':
            digits = [data[offset + i] & 0x0F for i in range(size)]
            result[name] = ''.join(str(d) for d in digits)
        else:
            result[name] = list(data[offset:offset + size])
    return result


def parse_all_config_blocks(extended_data):
    """Parse all extended config blocks into structured fields.

    Args:
        extended_data: dict from read_full_config()['extended'],
            mapping category → {'address': int, 'length': int, 'data': [int]}

    Returns:
        dict of category → parsed fields dict.
        Blocks without field definitions are included with raw data.
    """
    parsed = {}
    for category, block_info in extended_data.items():
        if category == 'extended_names':
            parsed[category] = block_info
            continue
        data = block_info.get('data', [])
        fields = parse_config_block(category, data)
        if fields is not None:
            parsed[category] = {
                'address': block_info['address'],
                'fields': fields,
            }
        else:
            parsed[category] = block_info
    return parsed
