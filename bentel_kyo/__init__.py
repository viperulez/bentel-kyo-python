"""
Bentel KYO alarm panel library.

Communicates with Bentel KYO alarm panels (KYO4/8/8G/8W/32/32G)
over RS232 serial port at 9600 baud, 8E1.

Protocol reverse-engineered from the espkyogate community project,
the official Bentel RFH firmware upgrade tool, and B_Gsm.exe analysis.

Usage — read panel status:

    from bentel_kyo import KyoPanel

    with KyoPanel('/dev/ttyUSB0') as panel:
        info = panel.detect_model()
        status = panel.read_sensor_status()
        codes = panel.read_access_codes()
        bgsm = panel.read_bgsm_cid()

Usage — firmware upgrade:

    from bentel_kyo import (
        FirmwareUpgrader, extract_firmware_from_rfh,
        extract_upgrade_payloads,
    )

    fw = extract_firmware_from_rfh('RFH_Kyo32_213_Ita.exe', 'kyo32')
    payloads = extract_upgrade_payloads(fw)

    upgrader = FirmwareUpgrader.from_port('/dev/ttyUSB0')
    upgrader.upgrade(fw, **payloads)
"""

from .panel import KyoPanel
from .bgsm import BgsmModule
from .protocol import BAUD_RATE, BAUD_RATE_FAST, PARITY, STOPBITS, BYTESIZE
from .models import (
    MODELS, MODEL_DETECT_ORDER, ZONE_TYPE_NAMES,
    EVENT_TYPES, EVENT_TYPES_KYO32, EVENT_TYPES_KYO8,
    BGSM_CID_ADDR, BGSM_CID_ALT_ADDR, BGSM_CID_BLOCK_SIZE,
    FULL_CONFIG_BLOCKS, EXTENDED_NAME_ADDRS,
    FULL_CONFIG_FIELDS, BITFIELD_OPTION_NAMES,
    expand_bitfield, parse_config_block, parse_all_config_blocks,
)
from .firmware import (
    FirmwareUpgrader, extract_firmware_from_rfh,
    extract_upgrade_payloads, RFH_PAYLOADS,
    FIRMWARE_FLASH_SIZE, FLASH_BASE,
)

__version__ = '2.6.0'
__all__ = [
    'KyoPanel',
    'BgsmModule',
    'FirmwareUpgrader',
    'extract_firmware_from_rfh',
    'extract_upgrade_payloads',
    'RFH_PAYLOADS',
    'MODELS',
    'BAUD_RATE',
    'BAUD_RATE_FAST',
    'BGSM_CID_ADDR',
    'BGSM_CID_ALT_ADDR',
    'BGSM_CID_BLOCK_SIZE',
    'FULL_CONFIG_BLOCKS',
    'EXTENDED_NAME_ADDRS',
    'FULL_CONFIG_FIELDS',
    'BITFIELD_OPTION_NAMES',
    'expand_bitfield',
    'parse_config_block',
    'parse_all_config_blocks',
]
