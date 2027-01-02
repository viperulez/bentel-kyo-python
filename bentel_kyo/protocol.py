"""
Bentel KYO serial protocol constants and frame builders.

Serial parameters: 9600 baud, 8E1 (8 data, Even parity, 1 stop bit)
Cable: null-modem USB-to-RS232 (TX/RX crossed, pin 5 GND)

Based on community RE (espkyogate, esp-kyo-alarm-generic) and
firmware v2.13 analysis (Renesas H8S/2373, cmd_dispatcher at 0x60E2,
sensor_status_handler at 0x4D12).
"""

import serial

BAUD_RATE = 9600
BAUD_RATE_FAST = 38400     # serial_setup_2: used during raw firmware transfer
PARITY = serial.PARITY_EVEN
STOPBITS = serial.STOPBITS_ONE
BYTESIZE = serial.EIGHTBITS
TIMEOUT = 0.5
INTER_BYTE_SILENCE = 0.02  # 20ms

CMD_READ = 0xF0
CMD_WRITE = 0x0F

# --- Read sub-registers (F0 xx yy len 00 chk) ---
# The firmware's sensor_status_handler at 0x4D12 dispatches read commands
# on the 16-bit address field. Address 0x0000 = version string.
# Dedicated READ handlers: F003, F004, F007, F008, F009.
# F001, F002, F005, F006 are write-only (no READ handler in firmware).
# Community espkyogate uses F004 (CMD_GET_SENSOR_STATUS) for sensor polling.
# Addresses >= 0xC000 trigger direct EEPROM read.

CMD_GET_VERSION = bytes([0xF0, 0x00, 0x00, 0x0B, 0x00, 0xFB])          # 0x0000: firmware version (12B)
CMD_GET_SENSOR = bytes([0xF0, 0x04, 0xF0, 0x0A, 0x00, 0xEE])          # F004: zone sensor + I/O (11B) — community CMD_GET_SENSOR_STATUS
CMD_GET_PARTITION_STATUS = bytes([0xF0, 0x03, 0xF0, 0x05, 0x00, 0xE8]) # F003: partition arm/system status (6B from FF09)
CMD_GET_BNET_STATUS = bytes([0xF0, 0x07, 0xF0, 0x00, 0x00, 0xE7])     # F007: BNet device poll / activity (1B)
CMD_GET_OUTPUT_ACTIVITY = bytes([0xF0, 0x08, 0xF0, 0x00, 0x00, 0xE8])  # F008: output/activity status byte (1B from FF25)
CMD_GET_FW_CONFIG = bytes([0xF0, 0x09, 0xF0, 0x0B, 0x00, 0xF4])       # F009: firmware config block (12B from FD10)

CMD_RESET_ALARMS = bytes([0x0F, 0x05, 0xF0, 0x01, 0x00, 0x05, 0xFF, 0x00, 0xFF])

# --- Write command addresses ---
# Write frames use the same format as reads: byte[5] is the header checksum.
# The firmware routes writes on the ADDRESS field, not on byte[5].
# F0xx addresses have dedicated handlers in sensor_status_handler@0x4D12:
#   F000 = arm/disarm, F001 = zone bypass, F002 = version, F003 = datetime,
#   F005 = reset, F006 = output, F007 = BNet config.
# Non-F0xx addresses route to direct EEPROM write.
# Community code used: F000 (arm), F001 (bypass), F003 (datetime),
#   F005 (reset), F006 (output).

# Zone ESN base address (EEPROM, ~1s per read)
ZONE_ESN_BASE = 0xC045
ZONE_ESN_BYTES_PER_ZONE = 3


def build_read_cmd(address, length):
    """Build a read command frame.

    Frame: F0 ADDR_LO ADDR_HI LEN-1 00 CHK
    CHK = sum(bytes[0:5]) & 0xFF
    """
    cmd = bytearray(6)
    cmd[0] = CMD_READ
    cmd[1] = address & 0xFF
    cmd[2] = (address >> 8) & 0xFF
    cmd[3] = (length - 1) & 0xFF
    cmd[4] = 0x00
    cmd[5] = sum(cmd[:5]) & 0xFF
    return bytes(cmd)


def crc_arm(cmd_bytes):
    """CRC for arm/disarm commands: (0x203 - sum) & 0xFF."""
    return (0x203 - sum(cmd_bytes)) & 0xFF


def build_arm_cmd(total_mask=0, partial_mask=0, partial_d0_mask=0):
    """Build arm/disarm command. All masks = 0 means disarm all."""
    cmd = bytearray([
        0x0F, 0x00, 0xF0, 0x03, 0x00, 0x02,
        total_mask & 0xFF,
        partial_mask & 0xFF,
        partial_d0_mask & 0xFF,
    ])
    cmd.append(crc_arm(cmd[:9]))
    cmd.append(0xFF)
    return bytes(cmd)


def build_output_cmd(output_num, activate=True):
    """Build output activate/deactivate command.

    Args:
        output_num: 1-8
        activate: True to activate, False to deactivate
    """
    mask = 1 << (output_num - 1)
    if activate:
        return bytes([0x0F, 0x06, 0xF0, 0x01, 0x00, 0x06, mask, 0x00, mask])
    else:
        return bytes([0x0F, 0x06, 0xF0, 0x01, 0x00, 0x06, 0x00, mask, mask])


def build_datetime_cmd(day, month, year, hour, minute, second):
    """Build date/time update command. Year is offset from 2000."""
    cmd = bytearray([
        0x0F, 0x03, 0xF0, 0x05, 0x00, 0x07,
        day, month, year, hour, minute, second,
    ])
    cksum = sum(cmd[6:12]) & 0xFF
    cmd.append(cksum)
    return bytes(cmd)


def build_session_reset_cmd():
    """Build session reset command.

    Writes zero bytes to address 0xF000 (N-1=0, N=1 after firmware increment).
    The firmware's sensor_status_handler routes 0xF000 writes to the arm/disarm
    handler, which with data byte 0x00 resets the session state.

    Frame: [0x0F, 0x00, 0xF0, 0x00, 0x00, HDR_CHK, 0x00, DATA_CHK]
    """
    header = bytearray([0x0F, 0x00, 0xF0, 0x00, 0x00])
    header.append(sum(header) & 0xFF)
    data = bytes([0x00])
    data_chk = sum(data) & 0xFF
    return bytes(header) + data + bytes([data_chk])


def build_monitoring_start_cmd():
    """Build extended monitoring start command.

    NOTE: The exact frame for starting monitoring mode is not yet verified
    against firmware. The firmware's cmd_dispatcher@0x60E2 has handlers for
    monitoring (codes 0x0B/0x0C), but the write frame that triggers them
    has not been traced. This function may not work as expected.

    Use with caution — not verified on live hardware.
    """
    header = bytearray([0x0F, 0x00, 0xF0, 0x00, 0x00])
    header.append(sum(header) & 0xFF)
    data = bytes([0x0B])
    data_chk = sum(data) & 0xFF
    return bytes(header) + data + bytes([data_chk])


def build_read_sub_register(sub_register, length=11):
    """Build a read command for any F0xx sub-register.

    Args:
        sub_register: 0x00-0x09 (the sub-register index)
        length: number of bytes to read (default 11)

    Frame format: F0 SUB_LO F0 (LEN-1) 00 CHK
    The firmware dispatches on the full 16-bit address where high byte = 0xF0.
    """
    if sub_register < 0 or sub_register > 9:
        raise ValueError(f"Sub-register must be 0x00-0x09, got 0x{sub_register:02X}")
    cmd = bytearray(6)
    cmd[0] = CMD_READ
    cmd[1] = sub_register
    cmd[2] = 0xF0
    cmd[3] = (length - 1) & 0xFF
    cmd[4] = 0x00
    cmd[5] = sum(cmd[:5]) & 0xFF
    return bytes(cmd)


def build_eeprom_write_cmd(address, data):
    """Build a raw EEPROM write command frame.

    Writes data bytes to the specified EEPROM address. The frame format
    mirrors the read format with data appended:

        Header: [0x0F] [ADDR_LO] [ADDR_HI] [N-1] [0x00] [HDR_CHK]
        Data:   [D0] [D1] ... [D_{N-1}] [DATA_CHK]

    Firmware path: sensor_status_handler@0x4D12 routes non-F0xx addresses
    to EEPROM write at 0x002648 (addr < 0xC000) or 0x003494 (addr >= 0xC000).

    Args:
        address: 16-bit EEPROM address (0x0000-0xBFFF for config data)
        data: bytes or bytearray to write (1-64 bytes)

    Returns:
        Complete write frame as bytes
    """
    data = bytes(data)
    n = len(data)
    if n < 1 or n > 64:
        raise ValueError(f"Data length must be 1-64, got {n}")
    if address < 0 or address > 0xFFFF:
        raise ValueError(f"Address must be 0x0000-0xFFFF, got 0x{address:04X}")
    header = bytearray(6)
    header[0] = CMD_WRITE
    header[1] = address & 0xFF
    header[2] = (address >> 8) & 0xFF
    header[3] = (n - 1) & 0xFF
    header[4] = 0x00
    header[5] = sum(header[:5]) & 0xFF
    data_chk = sum(data) & 0xFF
    return bytes(header) + data + bytes([data_chk])


def build_zone_bypass_cmd(zone_num, bypass=True):
    """Build zone bypass (exclude) or unbypass (include) command.

    Args:
        zone_num: 1-32
        bypass: True to exclude, False to include
    """
    byte_idx = (zone_num - 1) // 8
    bit = 1 << ((zone_num - 1) % 8)
    mask = [0, 0, 0, 0]
    mask[3 - byte_idx] = bit

    cmd = bytearray([0x0F, 0x01, 0xF0, 0x07, 0x00, 0x07])
    if bypass:
        cmd.extend(mask)
        cmd.extend([0x00, 0x00, 0x00, 0x00])
    else:
        cmd.extend([0x00, 0x00, 0x00, 0x00])
        cmd.extend(mask)
    cmd.append(sum(cmd[6:14]) & 0xFF)
    return bytes(cmd)
