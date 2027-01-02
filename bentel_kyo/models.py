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
