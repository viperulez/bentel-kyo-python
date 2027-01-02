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
    assert cmd[5] == proto.SUBCMD_SESSION_RESET


def test_build_zone_bypass():
    cmd = proto.build_zone_bypass_cmd(1, bypass=True)
    assert cmd[5] == 0x07
    assert len(cmd) == 15

    cmd = proto.build_zone_bypass_cmd(1, bypass=False)
    assert cmd[5] == 0x07


def test_build_read_sub_register():
    cmd = proto.build_read_sub_register(4, 11)
    assert cmd == bytes([0xF0, 0x04, 0xF0, 0x0A, 0x00, 0xEE])


def test_fixed_commands():
    assert proto.CMD_GET_VERSION == bytes([0xF0, 0x00, 0x00, 0x0B, 0x00, 0xFB])
    assert proto.CMD_GET_SENSOR == bytes([0xF0, 0x04, 0xF0, 0x0A, 0x00, 0xEE])
    assert proto.CMD_GET_PARTITION_STATUS == bytes([0xF0, 0x03, 0xF0, 0x05, 0x00, 0xE8])
    assert proto.CMD_GET_BNET_STATUS == bytes([0xF0, 0x07, 0xF0, 0x00, 0x00, 0xE7])
    assert proto.CMD_GET_OUTPUT_ACTIVITY == bytes([0xF0, 0x08, 0xF0, 0x00, 0x00, 0xE8])
    assert proto.CMD_GET_FW_CONFIG == bytes([0xF0, 0x09, 0xF0, 0x0B, 0x00, 0xF4])
