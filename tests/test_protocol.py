"""Tests for bentel_kyo.protocol — frame builders and checksums."""

from bentel_kyo import protocol as proto


def test_build_read_cmd_version():
    cmd = proto.build_read_cmd(0x0000, 12)
    assert cmd == bytes([0xF0, 0x00, 0x00, 0x0B, 0x00, 0xFB])


def test_build_read_cmd_sensor():
    cmd = proto.build_read_cmd(0xF004, 11)
    assert cmd == bytes([0xF0, 0x04, 0xF0, 0x0A, 0x00, 0xEE])


def test_build_read_cmd_bgsm_cid():
    cmd = proto.build_read_cmd(0x0130, 16)
    expected_chk = (0xF0 + 0x30 + 0x01 + 0x0F + 0x00) & 0xFF
    assert cmd == bytes([0xF0, 0x30, 0x01, 0x0F, 0x00, expected_chk])
    assert cmd[5] == 0x30


def test_build_read_cmd_bgsm_cid_alt():
    cmd = proto.build_read_cmd(0x0140, 16)
    assert cmd[1] == 0x40
    assert cmd[2] == 0x01
    assert cmd[3] == 0x0F
    expected_chk = (0xF0 + 0x40 + 0x01 + 0x0F + 0x00) & 0xFF
    assert cmd[5] == expected_chk


def test_build_read_cmd_checksum():
    for addr in [0x0000, 0x0130, 0x0140, 0x009F, 0x016F, 0xF004]:
        cmd = proto.build_read_cmd(addr, 16)
        assert cmd[5] == sum(cmd[:5]) & 0xFF


def test_crc_arm():
    assert proto.crc_arm(bytes([0x0F, 0x00, 0xF0, 0x03, 0x00, 0x02, 0x00, 0x00, 0x00])) == \
        (0x203 - sum([0x0F, 0x00, 0xF0, 0x03, 0x00, 0x02, 0x00, 0x00, 0x00])) & 0xFF


def test_build_arm_cmd_disarm():
    cmd = proto.build_arm_cmd(0, 0, 0)
    assert cmd[0] == 0x0F
    assert cmd[5] == 0x02
    assert cmd[6] == 0
    assert cmd[7] == 0
    assert cmd[8] == 0
    assert cmd[10] == 0xFF


def test_build_output_cmd_on():
    cmd = proto.build_output_cmd(1, activate=True)
    assert cmd[5] == 0x06
    assert cmd[6] == 0x01  # mask for output 1
    assert cmd[7] == 0x00


def test_build_output_cmd_off():
    cmd = proto.build_output_cmd(3, activate=False)
    assert cmd[5] == 0x06
    assert cmd[6] == 0x00
    assert cmd[7] == 0x04  # mask for output 3


def test_build_datetime_cmd():
    cmd = proto.build_datetime_cmd(15, 6, 27, 14, 30, 0)
    assert cmd[5] == 0x07
    assert cmd[6] == 15   # day
    assert cmd[7] == 6    # month
    assert cmd[8] == 27   # year
    assert cmd[9] == 14   # hour
    assert cmd[10] == 30  # minute
    assert cmd[11] == 0   # second
    assert cmd[12] == sum(cmd[6:12]) & 0xFF


def test_build_session_reset():
    cmd = proto.build_session_reset_cmd()
    assert cmd[0] == 0x0F
    assert cmd[1] == 0x00  # ADDR_LO
    assert cmd[2] == 0xF0  # ADDR_HI → address 0xF000
    assert cmd[5] == sum(cmd[:5]) & 0xFF  # HDR_CHK = 0xFF
    assert cmd[5] == 0xFF
    assert cmd[6] == 0x00  # data byte
    assert cmd[7] == 0x00  # DATA_CHK


def test_build_zone_bypass():
    cmd = proto.build_zone_bypass_cmd(1, bypass=True)
    assert cmd[5] == 0x07
    assert len(cmd) == 15

    cmd = proto.build_zone_bypass_cmd(1, bypass=False)
    assert cmd[5] == 0x07


def test_build_read_sub_register():
    cmd = proto.build_read_sub_register(4, 11)
    assert cmd == bytes([0xF0, 0x04, 0xF0, 0x0A, 0x00, 0xEE])


def test_build_eeprom_write_cmd_basic():
    """Single byte write to timer address 0x016F."""
    cmd = proto.build_eeprom_write_cmd(0x016F, bytes([0x1E]))
    assert cmd[0] == 0x0F       # write marker
    assert cmd[1] == 0x6F       # ADDR_LO
    assert cmd[2] == 0x01       # ADDR_HI
    assert cmd[3] == 0x00       # N-1 = 0 (1 byte)
    assert cmd[4] == 0x00       # fixed
    assert cmd[5] == sum(cmd[:5]) & 0xFF  # header checksum
    assert cmd[6] == 0x1E       # data byte
    assert cmd[7] == 0x1E       # data checksum = sum of data
    assert len(cmd) == 8


def test_build_eeprom_write_cmd_multi():
    """Multi-byte write to zone name address."""
    data = b'Ingresso\x00\x00\x00\x00\x00\x00\x00\x00'
    cmd = proto.build_eeprom_write_cmd(0x019B, data)
    assert cmd[0] == 0x0F
    assert cmd[1] == 0x9B
    assert cmd[2] == 0x01
    assert cmd[3] == len(data) - 1
    assert cmd[5] == sum(cmd[:5]) & 0xFF
    assert cmd[6:6+len(data)] == data
    assert cmd[-1] == sum(data) & 0xFF
    assert len(cmd) == 6 + len(data) + 1


def test_build_eeprom_write_cmd_header_checksum():
    """Verify header checksum for various addresses."""
    for addr in [0x016F, 0x019E, 0x009F, 0x0000, 0x03FF]:
        cmd = proto.build_eeprom_write_cmd(addr, bytes([0xAA, 0xBB]))
        assert cmd[5] == (0x0F + (addr & 0xFF) + ((addr >> 8) & 0xFF) + 0x01 + 0x00) & 0xFF


def test_build_eeprom_write_cmd_data_checksum():
    """Verify data checksum matches firmware expectation."""
    data = bytes([0x10, 0x20, 0x30, 0x40])
    cmd = proto.build_eeprom_write_cmd(0x0100, data)
    assert cmd[-1] == (0x10 + 0x20 + 0x30 + 0x40) & 0xFF


def test_build_eeprom_write_cmd_max_length():
    """64-byte write (firmware max: frame[3] = 0x3F)."""
    data = bytes(range(64))
    cmd = proto.build_eeprom_write_cmd(0x0000, data)
    assert cmd[3] == 0x3F  # N-1 = 63
    assert len(cmd) == 6 + 64 + 1


def test_build_eeprom_write_cmd_symmetry_with_read():
    """Write frame header is the mirror of read frame with 0x0F instead of 0xF0."""
    addr, length = 0x016F, 4
    read_cmd = proto.build_read_cmd(addr, length)
    write_cmd = proto.build_eeprom_write_cmd(addr, bytes([0] * length))
    assert read_cmd[0] == 0xF0
    assert write_cmd[0] == 0x0F
    assert read_cmd[1:5] == write_cmd[1:5]


def test_build_eeprom_write_cmd_validates_length():
    """Reject empty or oversized data."""
    import pytest
    with pytest.raises(ValueError):
        proto.build_eeprom_write_cmd(0x0100, b'')
    with pytest.raises(ValueError):
        proto.build_eeprom_write_cmd(0x0100, bytes(65))


def test_fixed_commands():
    assert proto.CMD_GET_VERSION == bytes([0xF0, 0x00, 0x00, 0x0B, 0x00, 0xFB])
    assert proto.CMD_GET_SENSOR == bytes([0xF0, 0x04, 0xF0, 0x0A, 0x00, 0xEE])
    assert proto.CMD_GET_PARTITION_STATUS == bytes([0xF0, 0x03, 0xF0, 0x05, 0x00, 0xE8])
    assert proto.CMD_GET_BNET_STATUS == bytes([0xF0, 0x07, 0xF0, 0x00, 0x00, 0xE7])
    assert proto.CMD_GET_OUTPUT_ACTIVITY == bytes([0xF0, 0x08, 0xF0, 0x00, 0x00, 0xE8])
    assert proto.CMD_GET_FW_CONFIG == bytes([0xF0, 0x09, 0xF0, 0x0B, 0x00, 0xF4])
