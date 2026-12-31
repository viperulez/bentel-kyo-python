"""
Bentel KYO serial protocol constants and frame builders.

Serial parameters: 9600 baud, 8E1 (8 data, Even parity, 1 stop bit)
Cable: null-modem USB-to-RS232 (TX/RX crossed, pin 5 GND)

Based on:
  https://github.com/lorenzo-deluca/espkyogate
  https://github.com/lcavalli/esp-kyo-alarm-generic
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

# Fixed command bytes
CMD_GET_VERSION = bytes([0xF0, 0x00, 0x00, 0x0B, 0x00, 0xFB])
CMD_GET_SENSOR = bytes([0xF0, 0x04, 0xF0, 0x0A, 0x00, 0xEE])
CMD_RESET_ALARMS = bytes([0x0F, 0x05, 0xF0, 0x01, 0x00, 0x05, 0xFF, 0x00, 0xFF])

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
