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
# The firmware's sensor_status_handler dispatches on the high byte of the
# address field. F000-F009 are the 10 known sub-registers.
# Community libraries only had F000 (version) and F002 (sensor status).
# Sub-registers F001, F003-F009 found in firmware at 0x4D12.

CMD_GET_VERSION = bytes([0xF0, 0x00, 0x00, 0x0B, 0x00, 0xFB])   # F000: firmware version string
CMD_GET_ZONE_TAMPER = bytes([0xF0, 0x01, 0xF0, 0x0A, 0x00, 0xED])  # F001: zone tamper/fault status
CMD_GET_SENSOR = bytes([0xF0, 0x04, 0xF0, 0x0A, 0x00, 0xEE])    # F002: real-time sensor status (NOTE: addr field is 0xF004, sub-reg is F002)
CMD_GET_SYSTEM_FLAGS = bytes([0xF0, 0x03, 0xF0, 0x0A, 0x00, 0xEF])  # F003: system flags / arm status
CMD_GET_REALTIME_SENSOR = bytes([0xF0, 0x04, 0xF0, 0x0A, 0x00, 0xF0])  # F004: raw sensor input state
CMD_GET_EVENT_LOG = bytes([0xF0, 0x05, 0xF0, 0x0A, 0x00, 0xF1])  # F005: event log entries
CMD_GET_ACCESS_CODES = bytes([0xF0, 0x06, 0xF0, 0x0A, 0x00, 0xF2])  # F006: user/access codes
CMD_GET_DATETIME = bytes([0xF0, 0x07, 0xF0, 0x05, 0x00, 0xE8])   # F007: current date/time (6 bytes)
CMD_GET_OUTPUT_STATUS = bytes([0xF0, 0x08, 0xF0, 0x0A, 0x00, 0xF4])  # F008: output status
CMD_GET_EXTENDED_STATUS = bytes([0xF0, 0x09, 0xF0, 0x0A, 0x00, 0xF5])  # F009: extended status / HW diag

CMD_RESET_ALARMS = bytes([0x0F, 0x05, 0xF0, 0x01, 0x00, 0x05, 0xFF, 0x00, 0xFF])

# --- Write sub-commands (0F b1 b2 b3 00 SUB ...) ---
# Firmware cmd_dispatcher at 0x60E2 routes on byte[5] (sub-command code).
# 17 total sub-commands; community libraries had: 0x02, 0x05, 0x06, 0x07.
# Newly identified from firmware: 0x0B, 0x0C, 0x0D, 0x0E, 0xFE, 0xFF.
# Sub-command 0x10 (I/O direct hardware control) omitted: too dangerous.
SUBCMD_ARM = 0x02
SUBCMD_RESET = 0x05
SUBCMD_OUTPUT = 0x06
SUBCMD_DATETIME_BYPASS = 0x07
SUBCMD_MONITORING_START = 0x0B
SUBCMD_MONITORING_CONFIG = 0x0C
SUBCMD_SESSION_RESET = 0x0D
SUBCMD_ZONE_CONFIG = 0x0E
SUBCMD_NOP_FE = 0xFE
SUBCMD_NOP_FF = 0xFF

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
    """Build session reset command (sub-command 0x0D).

    Resets the current monitoring session state. Safe to send —
    equivalent to disconnecting and reconnecting the serial cable.
    Firmware handler at cmd_dispatcher offset for sub-cmd 0x0D.
    """
    cmd = bytearray([0x0F, 0x00, 0xF0, 0x00, 0x00, SUBCMD_SESSION_RESET])
    cmd.append(sum(cmd[6:]) & 0xFF)
    return bytes(cmd)


def build_monitoring_start_cmd():
    """Build extended monitoring start command (sub-command 0x0B).

    Starts real-time monitoring mode where the panel sends unsolicited
    event notifications. Firmware handler at cmd_dispatcher offset for
    sub-cmd 0x0B.

    NOTE: Not yet verified on live hardware. Use with caution.
    """
    cmd = bytearray([0x0F, 0x00, 0xF0, 0x00, 0x00, SUBCMD_MONITORING_START])
    cmd.append(sum(cmd[6:]) & 0xFF)
    return bytes(cmd)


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
    cmd.append(bit)
    return bytes(cmd)
