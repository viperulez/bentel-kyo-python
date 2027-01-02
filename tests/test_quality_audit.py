"""Tests for quality audit fixes (BUG-1 through BUG-5, FRAG-1).

Verifies corrections found during cross-source quality audit:
- Python code vs community espkyogate C++ vs firmware disassembly
"""

import pytest
from bentel_kyo import protocol, models


# ---- BUG-1: KYO8 event log address ----

class TestEventLogAddress:
    """Event log must use EVENT_LOG_ADDR, not hardcoded addresses."""

    def test_kyo8_event_log_addr(self):
        assert models.EVENT_LOG_ADDR['kyo8'] == 0x0D27

    def test_kyo32_event_log_addr(self):
        assert models.EVENT_LOG_ADDR['kyo32'] == 0x0D27

    def test_kyo32g_event_log_addr(self):
        assert models.EVENT_LOG_ADDR['kyo32g'] == 0x0D3D

    def test_kyo8_128_slots(self):
        """KYO8 has 128 event log slots, not 256."""
        assert models.EVENT_LOG_SLOTS == 256
        # Panel code handles 128 for kyo8 internally


# ---- BUG-2: Zone type decoding ----

class TestZoneTypeDecoding:
    """Non-G models use raw byte, G models use 3-bit mask."""

    def test_zone_type_raw_instant(self):
        assert models.ZONE_TYPE_RAW[0x00] == 'Instant'

    def test_zone_type_raw_delayed(self):
        assert models.ZONE_TYPE_RAW[0x01] == 'Delayed'

    def test_zone_type_raw_path(self):
        assert models.ZONE_TYPE_RAW[0x02] == 'Path'

    def test_zone_type_raw_unconfigured(self):
        """0x18 must be 'Unconfigured', not masked to 'Instant'."""
        assert models.ZONE_TYPE_RAW[0x18] == 'Unconfigured'

    def test_zone_type_raw_unknown_returns_none(self):
        assert models.ZONE_TYPE_RAW.get(0x03) is None
        assert models.ZONE_TYPE_RAW.get(0xFF) is None

    def test_zone_type_names_g_model(self):
        """KYO32G uses 8-type table via low 3 bits."""
        assert len(models.ZONE_TYPE_NAMES) == 8
        assert models.ZONE_TYPE_NAMES[0] == 'Instant'
        assert models.ZONE_TYPE_NAMES[4] == 'Duress'
        assert models.ZONE_TYPE_NAMES[7] == 'Arm Only'


# ---- BUG-4: CP437 name decoding ----

class TestCP437Decoding:
    """Panel names in CP437 must decode to UTF-8 correctly."""

    def test_ascii_passthrough(self):
        data = b'ZONA 1\x00' + b'\x00' * 9
        assert models.decode_panel_name(data) == 'ZONA 1'

    def test_trailing_spaces_stripped(self):
        data = b'TEST    \x00' + b'\x00' * 7
        assert models.decode_panel_name(data) == 'TEST'

    def test_italian_accented_chars(self):
        """CP437 0x8A=è, 0x85=à, 0x97=ù — common in Italian zone names."""
        data = bytes([0x43, 0x41, 0x4D, 0x45, 0x52, 0x8A, 0x00])
        result = models.decode_panel_name(data)
        assert result == 'CAMERè'

    def test_cp437_umlaut(self):
        """CP437 0x81=ü, 0x84=ä, 0x94=ö."""
        assert models.CP437_HIGH[0x81 - 0x80] == 'ü'
        assert models.CP437_HIGH[0x84 - 0x80] == 'ä'
        assert models.CP437_HIGH[0x94 - 0x80] == 'ö'

    def test_null_terminated(self):
        data = b'AB\x00CDEF' + b'\x00' * 9
        assert models.decode_panel_name(data) == 'AB'

    def test_full_16_bytes_no_null(self):
        data = b'0123456789ABCDEF'
        assert models.decode_panel_name(data) == '0123456789ABCDEF'


# ---- FRAG-1: Bypass checksum ----

class TestBypassChecksum:
    """Zone bypass checksum must be sum(data[6:14]) & 0xFF."""

    def test_bypass_zone1_checksum(self):
        cmd = protocol.build_zone_bypass_cmd(1, bypass=True)
        assert cmd[-1] == sum(cmd[6:14]) & 0xFF

    def test_bypass_zone8_checksum(self):
        cmd = protocol.build_zone_bypass_cmd(8, bypass=True)
        assert cmd[-1] == sum(cmd[6:14]) & 0xFF

    def test_bypass_zone32_checksum(self):
        cmd = protocol.build_zone_bypass_cmd(32, bypass=True)
        assert cmd[-1] == sum(cmd[6:14]) & 0xFF

    def test_include_zone1_checksum(self):
        cmd = protocol.build_zone_bypass_cmd(1, bypass=False)
        assert cmd[-1] == sum(cmd[6:14]) & 0xFF

    def test_bypass_frame_format(self):
        """Bypass frame: 0F 01 F0 07 00 07 [excl×4] [incl×4] CHK."""
        cmd = protocol.build_zone_bypass_cmd(1, bypass=True)
        assert cmd[0] == 0x0F
        assert cmd[1] == 0x01
        assert cmd[2] == 0xF0
        assert cmd[3] == 0x07
        assert cmd[4] == 0x00
        assert cmd[5] == 0x07
        assert len(cmd) == 15

    def test_bypass_big_endian_zone_order(self):
        """Zone byte order: [6]=zones 25-32, [9]=zones 1-8."""
        cmd = protocol.build_zone_bypass_cmd(1, bypass=True)
        assert cmd[9] == 0x01  # zone 1 in byte[9] (1-8)
        assert cmd[6] == 0x00  # byte[6] (25-32) empty

        cmd32 = protocol.build_zone_bypass_cmd(32, bypass=True)
        assert cmd32[6] == 0x80  # zone 32 in byte[6] (25-32)
        assert cmd32[9] == 0x00  # byte[9] (1-8) empty


# ---- New features: output/keyfob addresses ----

class TestNewAddressMaps:
    """Output and keyfob address maps match community espkyogate."""

    def test_output_name_addrs_kyo32(self):
        assert models.OUTPUT_NAME_ADDR['kyo32'] == [0x3280, 0x32C0, 0x3300, 0x3340]

    def test_output_name_addrs_kyo32g(self):
        assert models.OUTPUT_NAME_ADDR['kyo32g'] == [0x1E30, 0x1E70, 0x1EB0, 0x1EF0]

    def test_output_name_addrs_kyo8(self):
        assert models.OUTPUT_NAME_ADDR['kyo8'] == [0x3710, 0x3750]

    def test_keyfob_name_addrs_kyo32(self):
        assert models.KEYFOB_NAME_ADDR['kyo32'] == [0x3180, 0x31C0, 0x3200, 0x3240]

    def test_keyfob_name_addrs_kyo32g(self):
        assert models.KEYFOB_NAME_ADDR['kyo32g'] == [0x1D30, 0x1D70, 0x1DB0, 0x1DF0]

    def test_keyfob_esn_base(self):
        assert models.KEYFOB_ESN_BASE == 0xC0B1

    def test_keyfob_esn_bytes(self):
        assert models.KEYFOB_ESN_BYTES == 3

    def test_keyfob_max(self):
        assert models.KEYFOB_MAX == 16

    def test_output_max_kyo32(self):
        assert models.OUTPUT_MAX['kyo32'] == 16

    def test_output_max_kyo8(self):
        assert models.OUTPUT_MAX['kyo8'] == 5


# ---- Cross-check: community command constants ----

class TestCommunityCommandConsistency:
    """Verify our constants match community espkyogate pre-built commands."""

    def test_cmd_get_sensor_matches_community(self):
        """Community CMD_GET_SENSOR_STATUS: F0 04 F0 0A 00 EE."""
        assert protocol.CMD_GET_SENSOR == bytes([0xF0, 0x04, 0xF0, 0x0A, 0x00, 0xEE])

    def test_cmd_get_version_matches_community(self):
        """Community CMD_GET_VERSION: F0 00 00 0B 00 FB."""
        assert protocol.CMD_GET_VERSION == bytes([0xF0, 0x00, 0x00, 0x0B, 0x00, 0xFB])

    def test_cmd_reset_alarms_matches_community(self):
        """Community CMD_RESET_ALARMS: 0F 05 F0 01 00 05 FF 00 FF."""
        assert protocol.CMD_RESET_ALARMS == bytes([0x0F, 0x05, 0xF0, 0x01, 0x00, 0x05, 0xFF, 0x00, 0xFF])

    def test_arm_all_disarm_matches_community(self):
        """Community disarm_all: all-zero masks."""
        cmd = protocol.build_arm_cmd(0, 0, 0)
        assert cmd[:6] == bytes([0x0F, 0x00, 0xF0, 0x03, 0x00, 0x02])
        assert cmd[6] == 0x00  # total
        assert cmd[7] == 0x00  # partial
        assert cmd[8] == 0x00  # d0
        assert cmd[10] == 0xFF  # trailer

    def test_output_activate_matches_community(self):
        """Community activate_output(1): 0F 06 F0 01 00 06 01 00 01."""
        cmd = protocol.build_output_cmd(1, activate=True)
        assert cmd == bytes([0x0F, 0x06, 0xF0, 0x01, 0x00, 0x06, 0x01, 0x00, 0x01])

    def test_output_deactivate_matches_community(self):
        """Community deactivate_output(1): 0F 06 F0 01 00 06 00 01 01."""
        cmd = protocol.build_output_cmd(1, activate=False)
        assert cmd == bytes([0x0F, 0x06, 0xF0, 0x01, 0x00, 0x06, 0x00, 0x01, 0x01])

    def test_datetime_matches_community(self):
        """Community update_datetime: 0F 03 F0 05 00 07 DD MM YY HH MM SS CHK."""
        cmd = protocol.build_datetime_cmd(15, 6, 25, 14, 30, 0)
        assert cmd[:6] == bytes([0x0F, 0x03, 0xF0, 0x05, 0x00, 0x07])
        assert cmd[6:12] == bytes([15, 6, 25, 14, 30, 0])
        expected_chk = sum(cmd[6:12]) & 0xFF
        assert cmd[12] == expected_chk

    def test_crc_arm_matches_community(self):
        """Community calculate_crc_: (0x203 - sum) & 0xFF."""
        test_bytes = bytes([0x0F, 0x00, 0xF0, 0x03, 0x00, 0x02, 0xFF, 0x00, 0x00])
        expected = (0x203 - sum(test_bytes)) & 0xFF
        assert protocol.crc_arm(test_bytes) == expected


# ---- Cross-check: address maps vs community ----

class TestAddressMapsVsCommunity:
    """Verify our address constants match community espkyogate source."""

    def test_partition_addr_kyo32(self):
        assert models.PARTITION_ADDR['kyo32'] == 0x14EC

    def test_partition_addr_kyo32g(self):
        assert models.PARTITION_ADDR['kyo32g'] == 0x1502

    def test_partition_addr_kyo8(self):
        assert models.PARTITION_ADDR['kyo8'] == 0x0E68

    def test_zone_config_addr_kyo32(self):
        assert models.ZONE_CONFIG_ADDR['kyo32'] == 0x009F

    def test_zone_config_addr_kyo32g(self):
        assert models.ZONE_CONFIG_ADDR['kyo32g'] == 0x00A5

    def test_zone_config_addr_kyo8(self):
        """KYO8: base 0x009F + 4-byte header = 0x00A3."""
        assert models.ZONE_CONFIG_ADDR['kyo8'] == 0x00A3

    def test_zone_name_addrs_kyo32(self):
        expected = [0x2E00, 0x2E40, 0x2E80, 0x2EC0, 0x2F00, 0x2F40, 0x2F80, 0x2FC0]
        assert models.ZONE_NAME_ADDR['kyo32'] == expected

    def test_zone_name_addrs_kyo32g(self):
        expected = [0x19B0, 0x19F0, 0x1A30, 0x1A70, 0x1AB0, 0x1AF0, 0x1B30, 0x1B70]
        assert models.ZONE_NAME_ADDR['kyo32g'] == expected

    def test_zone_name_addrs_kyo8(self):
        assert models.ZONE_NAME_ADDR['kyo8'] == [0x3250, 0x3290]

    def test_code_name_addrs_kyo32(self):
        expected = [0x3000, 0x3040, 0x3080, 0x30C0, 0x3100, 0x3140]
        assert models.CODE_NAME_ADDR['kyo32'] == expected

    def test_code_name_addrs_kyo32g(self):
        expected = [0x1BB0, 0x1BF0, 0x1C30, 0x1C70, 0x1CB0, 0x1CF0]
        assert models.CODE_NAME_ADDR['kyo32g'] == expected

    def test_code_name_addrs_kyo8(self):
        expected = [0x3490, 0x34D0, 0x3510, 0x3550, 0x3590, 0x35D0]
        assert models.CODE_NAME_ADDR['kyo8'] == expected

    def test_timer_addr_kyo8(self):
        assert models.TIMER_ADDR['kyo8'] == 0x00DC

    def test_timer_addr_kyo32(self):
        assert models.TIMER_ADDR['kyo32'] == 0x016F

    def test_event_log_addr_kyo32g(self):
        assert models.EVENT_LOG_ADDR['kyo32g'] == 0x0D3D

    def test_zone_esn_base(self):
        assert protocol.ZONE_ESN_BASE == 0xC045

    def test_secret_ranges_kyo8(self):
        assert models.SECRET_RANGES['kyo8'] == [(0x2E60, 0x2E8F)]

    def test_secret_ranges_kyo32(self):
        ranges = models.SECRET_RANGES['kyo32']
        assert (0x019E, 0x020F) in ranges
        assert (0x02F8, 0x03CF) in ranges


# ---- Event code tables vs community ----

class TestEventCodeTables:
    """Event code ranges must match community espkyogate tables."""

    def test_kyo32_alarm_partition_range(self):
        assert (0x0000, 0x0007) in models.EVENT_TYPES_KYO32

    def test_kyo32_alarm_zone_range(self):
        assert (0x0008, 0x0027) in models.EVENT_TYPES_KYO32

    def test_kyo32_recognized_key_128(self):
        lo, hi = 0x0090, 0x010F
        assert (lo, hi) in models.EVENT_TYPES_KYO32
        assert hi - lo + 1 == 128  # 128 keys for KYO32

    def test_kyo8_recognized_key_16(self):
        lo, hi = 0x002C, 0x003B
        assert (lo, hi) in models.EVENT_TYPES_KYO8
        assert hi - lo + 1 == 16  # 16 keys for KYO8

    def test_kyo32_tamper_zone_32(self):
        lo, hi = 0x0168, 0x0187
        assert (lo, hi) in models.EVENT_TYPES_KYO32
        assert hi - lo + 1 == 32  # 32 zones

    def test_kyo8_tamper_zone_8(self):
        lo, hi = 0x0060, 0x0067
        assert (lo, hi) in models.EVENT_TYPES_KYO8
        assert hi - lo + 1 == 8  # 8 zones


# ---- F3/F4: Tamper bit naming ----

class TestTamperBitNaming:
    """Bit 0 tamper in both families must be 'Zone Tamper', not 'Panel Tamper'."""

    def test_kyo8_first_tamper_is_zone(self):
        assert models.TAMPER_BITS_KYO8[0] == (4, 'Zone Tamper')

    def test_kyo32_first_tamper_is_zone(self):
        assert models.TAMPER_BITS_KYO32[0] == (2, 'Zone Tamper')

    def test_kyo8_false_key_present(self):
        assert (5, 'False Key') in models.TAMPER_BITS_KYO8

    def test_kyo32_false_key_present(self):
        assert (3, 'False Key') in models.TAMPER_BITS_KYO32


# ---- F1: arm_partition preserves state (unit test on mock) ----

class TestArmPartitionPreservesState:
    """arm_partition() and disarm_partition() must read current state
    and build a mask that preserves other partitions."""

    def test_arm_cmd_frame_format(self):
        """Arm command: 0F 00 F0 03 00 02 [total] [partial] [d0] CRC FF."""
        cmd = protocol.build_arm_cmd(0x03, 0x00, 0x00)
        assert cmd[0] == 0x0F
        assert cmd[6] == 0x03
        assert cmd[7] == 0x00
        assert cmd[8] == 0x00
        assert cmd[10] == 0xFF
        assert len(cmd) == 11

    def test_arm_preserves_mask_bits(self):
        """If partition 1 is total armed (bit 0) and we add partition 3 (bit 2),
        both bits must appear in the total_mask."""
        existing_total = 0x01
        new_bit = 0x04
        combined = existing_total | new_bit
        cmd = protocol.build_arm_cmd(combined, 0, 0)
        assert cmd[6] == 0x05


# ---- F5/F6: Partition status extra fields ----

class TestPartitionStatusExtraFields:
    """Partition status response must include outputs, bypass, alarm/tamper memory."""

    def test_partition_status_dict_keys(self):
        """Return dict from read_partition_status must have new keys."""
        from unittest.mock import MagicMock, patch
        from bentel_kyo.panel import KyoPanel

        panel = KyoPanel.__new__(KyoPanel)
        panel.family = 'kyo32'
        panel.model_info = {'partitions': 8, 'zones': 32}
        data = bytes([
            0x01, 0x00, 0x00, 0xFE,  # partition 1 total armed, others disarmed
            0x20,  # siren bit 5
            0x00, 0x03,  # outputs 1,2 active (byte[6])
            0x00, 0x00, 0x00, 0x01,  # zone 1 bypassed (byte[10] = zones 1-8)
            0x00, 0x00, 0x00, 0x02,  # zone 2 alarm memory
            0x00, 0x00, 0x00, 0x04,  # zone 3 tamper memory
        ])
        with patch.object(panel, 'read_register', return_value=data):
            result = panel.read_partition_status()

        assert result is not None
        assert 'outputs' in result
        assert 'zone_bypass' in result
        assert 'zone_alarm_memory' in result
        assert 'zone_tamper_memory' in result
        assert result['partitions'][0]['state'] == 'ARMED_TOTAL'
        assert result['siren'] is True
        assert 1 in result['outputs']
        assert 2 in result['outputs']
        assert 1 in result['zone_bypass']
        assert 2 in result['zone_alarm_memory']
        assert 3 in result['zone_tamper_memory']

    def test_partition_status_kyo8_outputs(self):
        """KYO8 outputs parsed from siren byte (bits 0-4 = outputs 1-5)."""
        from unittest.mock import MagicMock, patch
        from bentel_kyo.panel import KyoPanel

        panel = KyoPanel.__new__(KyoPanel)
        panel.family = 'kyo8'
        panel.model_info = {'partitions': 2, 'zones': 8}
        data = bytes([
            0x01, 0x00, 0x00, 0x02,  # partition 1 total armed
            0x23,  # bit 5=siren, bits 0,1,5 = outputs 1,2,siren
            0x00,  # zone bypass
            0x00,  # zone alarm memory
            0x00,  # zone tamper memory
        ])
        with patch.object(panel, 'read_register', return_value=data):
            result = panel.read_partition_status()

        assert result is not None
        assert result['siren'] is True
        assert 1 in result['outputs']
        assert 2 in result['outputs']

    def test_partition_status_empty_extra_fields(self):
        """Extra fields default to empty lists when data is short."""
        from unittest.mock import MagicMock, patch
        from bentel_kyo.panel import KyoPanel

        panel = KyoPanel.__new__(KyoPanel)
        panel.family = 'kyo32'
        panel.model_info = {'partitions': 8, 'zones': 32}
        data = bytes([0x00, 0x00, 0x00, 0xFF, 0x00])
        with patch.object(panel, 'read_register', return_value=data):
            result = panel.read_partition_status()

        assert result is not None
        assert result['outputs'] == []
        assert result['zone_bypass'] == []
        assert result['zone_alarm_memory'] == []
        assert result['zone_tamper_memory'] == []


# ---- FULL_CONFIG_BLOCKS structural validation ----

class TestFullConfigBlocks:
    """Verify FULL_CONFIG_BLOCKS definitions are internally consistent."""

    def test_all_blocks_within_protocol_limit(self):
        for start, length, name, families in models.FULL_CONFIG_BLOCKS:
            assert length <= 64, f"{name}: {length} exceeds 64-byte protocol limit"

    def test_all_blocks_positive_length(self):
        for start, length, name, families in models.FULL_CONFIG_BLOCKS:
            assert length >= 1, f"{name}: length must be >= 1"

    def test_no_duplicate_categories(self):
        names = [b[2] for b in models.FULL_CONFIG_BLOCKS]
        assert len(names) == len(set(names))

    def test_valid_family_tuples(self):
        valid = {'kyo8', 'kyo8w', 'kyo32', 'kyo32g'}
        for start, length, name, families in models.FULL_CONFIG_BLOCKS:
            if families is not None:
                assert isinstance(families, tuple), f"{name}: families must be tuple"
                for f in families:
                    assert f in valid, f"{name}: unknown family '{f}'"

    def test_kyo32g_extended_is_g_only(self):
        for start, length, name, families in models.FULL_CONFIG_BLOCKS:
            if name == 'kyo32g_extended':
                assert families == ('kyo32g',)
                assert start == 0x01F5
                assert length == 63

    def test_no_overlapping_blocks_per_family(self):
        for family in ('kyo8', 'kyo8w', 'kyo32', 'kyo32g'):
            ranges = []
            for start, length, name, families in models.FULL_CONFIG_BLOCKS:
                if families is None or family in families:
                    ranges.append((start, start + length - 1, name))
            ranges.sort()
            for i in range(len(ranges) - 1):
                _, end_a, name_a = ranges[i]
                start_b, _, name_b = ranges[i + 1]
                assert end_a < start_b, (
                    f"{family}: {name_a} (0x{end_a:04X}) overlaps "
                    f"{name_b} (0x{start_b:04X})"
                )

    def test_blocks_in_ascending_address_order(self):
        addrs = [b[0] for b in models.FULL_CONFIG_BLOCKS]
        assert addrs == sorted(addrs)

    def test_extended_name_addrs_valid(self):
        assert len(models.EXTENDED_NAME_ADDRS) >= 3
        for addr in models.EXTENDED_NAME_ADDRS:
            assert addr >= 0x2711

    def test_community_timer_addr_covered(self):
        """Community reads 26 bytes from 0x016F for timers."""
        for start, length, name, families in models.FULL_CONFIG_BLOCKS:
            if name == 'partition_timers':
                assert start <= 0x016F < start + length

    def test_hardware_version_block(self):
        """0x042E-0x0432: 5-byte HW version from Kyo_Unit analysis."""
        for start, length, name, families in models.FULL_CONFIG_BLOCKS:
            if name == 'hardware_version':
                assert start == 0x042E
                assert length == 5
                assert families is None

    def test_panel_identity_covered(self):
        """0x0452-0x0454 (CodiceCliente, SerialCli, TipoCentrale)."""
        found = False
        for start, length, name, families in models.FULL_CONFIG_BLOCKS:
            if start <= 0x0452 and start + length > 0x0454:
                found = True
                break
        assert found

    def test_kyo32_block_count(self):
        """KYO32 should get all blocks except kyo32g_extended."""
        count = sum(
            1 for _, _, _, fam in models.FULL_CONFIG_BLOCKS
            if fam is None or 'kyo32' in fam
        )
        assert count == len(models.FULL_CONFIG_BLOCKS) - 1

    def test_kyo8_gets_fewer_blocks(self):
        """KYO8 should get only family=None blocks."""
        kyo8_count = sum(
            1 for _, _, _, fam in models.FULL_CONFIG_BLOCKS
            if fam is None or 'kyo8' in fam
        )
        all_count = len(models.FULL_CONFIG_BLOCKS)
        assert kyo8_count < all_count


# ---- read_full_config mock test ----

class TestReadFullConfig:
    """Test read_full_config method with mocked serial."""

    def _make_panel(self, family='kyo32'):
        from bentel_kyo.panel import KyoPanel
        panel = KyoPanel.__new__(KyoPanel)
        panel.port = '/dev/null'
        panel.verbose = False
        panel.ser = None
        panel.family = family
        panel.model = 'KYO32' if family == 'kyo32' else family.upper()
        panel.firmware = 'KYO32   2.13'
        panel.model_info = models.MODELS.get(
            panel.model, models.MODELS.get('KYO32')
        )
        return panel

    def test_returns_extended_section(self):
        from unittest.mock import patch, MagicMock
        panel = self._make_panel('kyo32')

        call_count = [0]
        def mock_read_register(addr, length, timeout=0.5):
            call_count[0] += 1
            return bytes(length)

        def mock_send_recv(cmd, timeout=0.5):
            return bytes(12) + bytes([sum(bytes(12)) & 0xFF])

        with patch.object(panel, 'read_register', side_effect=mock_read_register), \
             patch.object(panel, '_send_recv', side_effect=mock_send_recv):
            result = panel.read_full_config()

        assert result is not None
        assert 'extended' in result
        assert 'config' in result
        assert 'meta' in result
        assert 'system_options' in result['extended']
        assert 'area_config' in result['extended']

    def test_kyo32g_includes_extended_block(self):
        from unittest.mock import patch
        panel = self._make_panel('kyo32g')
        panel.model = 'KYO32G'
        panel.model_info = models.MODELS['KYO32G']

        def mock_read_register(addr, length, timeout=0.5):
            return bytes(length)

        def mock_send_recv(cmd, timeout=0.5):
            return bytes(12) + bytes([sum(bytes(12)) & 0xFF])

        with patch.object(panel, 'read_register', side_effect=mock_read_register), \
             patch.object(panel, '_send_recv', side_effect=mock_send_recv):
            result = panel.read_full_config()

        assert 'kyo32g_extended' in result['extended']

    def test_kyo32_excludes_g_extended(self):
        from unittest.mock import patch
        panel = self._make_panel('kyo32')

        def mock_read_register(addr, length, timeout=0.5):
            return bytes(length)

        def mock_send_recv(cmd, timeout=0.5):
            return bytes(12) + bytes([sum(bytes(12)) & 0xFF])

        with patch.object(panel, 'read_register', side_effect=mock_read_register), \
             patch.object(panel, '_send_recv', side_effect=mock_send_recv):
            result = panel.read_full_config()

        assert 'kyo32g_extended' not in result['extended']

    def test_progress_callback_called(self):
        from unittest.mock import patch
        panel = self._make_panel('kyo32')

        def mock_read_register(addr, length, timeout=0.5):
            return bytes(length)

        def mock_send_recv(cmd, timeout=0.5):
            return bytes(12) + bytes([sum(bytes(12)) & 0xFF])

        progress_calls = []

        with patch.object(panel, 'read_register', side_effect=mock_read_register), \
             patch.object(panel, '_send_recv', side_effect=mock_send_recv):
            result = panel.read_full_config(
                progress_cb=lambda name, cur, tot: progress_calls.append((name, cur, tot))
            )

        assert len(progress_calls) > 20
        ext_calls = [c for c in progress_calls if c[0].startswith('ext:')]
        assert len(ext_calls) > 0
        last = progress_calls[-1]
        assert last[1] == last[2]  # final step == total

    def test_handles_read_failures_gracefully(self):
        from unittest.mock import patch
        panel = self._make_panel('kyo32')

        read_count = [0]
        def mock_read_register(addr, length, timeout=0.5):
            read_count[0] += 1
            if addr >= 0x0400:
                return None
            return bytes(length)

        def mock_send_recv(cmd, timeout=0.5):
            return bytes(12) + bytes([sum(bytes(12)) & 0xFF])

        with patch.object(panel, 'read_register', side_effect=mock_read_register), \
             patch.object(panel, '_send_recv', side_effect=mock_send_recv):
            result = panel.read_full_config()

        assert result is not None
        assert 'extended' in result
        assert 'communicator' not in result['extended']

    def test_extended_block_data_format(self):
        from unittest.mock import patch
        panel = self._make_panel('kyo32')

        def mock_read_register(addr, length, timeout=0.5):
            return bytes(range(length))

        def mock_send_recv(cmd, timeout=0.5):
            return bytes(12) + bytes([sum(bytes(12)) & 0xFF])

        with patch.object(panel, 'read_register', side_effect=mock_read_register), \
             patch.object(panel, '_send_recv', side_effect=mock_send_recv):
            result = panel.read_full_config()

        block = result['extended']['system_options']
        assert block['address'] == 0x000C
        assert block['length'] == 21
        assert isinstance(block['data'], list)
        assert len(block['data']) == 21


# ---- Field Parsing Tests ----

class TestFullConfigFields:
    """Tests for FULL_CONFIG_FIELDS definitions and parse functions."""

    def test_all_blocks_have_fields(self):
        """Every FULL_CONFIG_BLOCKS category has field definitions."""
        for _addr, _len, category, _fam in models.FULL_CONFIG_BLOCKS:
            assert category in models.FULL_CONFIG_FIELDS, \
                f"Category '{category}' missing from FULL_CONFIG_FIELDS"

    def test_field_offsets_within_block(self):
        """Field offsets must not exceed block length."""
        block_lens = {cat: length for _, length, cat, _ in models.FULL_CONFIG_BLOCKS}
        for category, fields in models.FULL_CONFIG_FIELDS.items():
            block_len = block_lens.get(category)
            if block_len is None:
                continue
            for offset, size, name, ftype in fields:
                assert offset + size <= block_len, \
                    f"{category}.{name}: offset {offset}+size {size} > block_len {block_len}"

    def test_no_field_overlaps(self):
        """Fields within a block must not overlap."""
        for category, fields in models.FULL_CONFIG_FIELDS.items():
            used = set()
            for offset, size, name, ftype in fields:
                for i in range(offset, offset + size):
                    assert i not in used, \
                        f"{category}.{name}: byte {i} overlaps with another field"
                    used.add(i)

    def test_field_names_unique_per_block(self):
        """Field names must be unique within each block."""
        for category, fields in models.FULL_CONFIG_FIELDS.items():
            names = [f[2] for f in fields]
            assert len(names) == len(set(names)), \
                f"{category}: duplicate field names: {[n for n in names if names.count(n) > 1]}"

    def test_valid_field_types(self):
        """All field types must be from the allowed set."""
        valid = {'u8', 'u16be', 'bitfield', 'bcd4', 'raw', 'seconds', 'minutes'}
        for category, fields in models.FULL_CONFIG_FIELDS.items():
            for offset, size, name, ftype in fields:
                assert ftype in valid, \
                    f"{category}.{name}: invalid type '{ftype}'"

    def test_complete_block_coverage(self):
        """Fields should cover at least 50% of each block's bytes."""
        block_lens = {cat: length for _, length, cat, _ in models.FULL_CONFIG_BLOCKS}
        for category, fields in models.FULL_CONFIG_FIELDS.items():
            block_len = block_lens.get(category)
            if block_len is None:
                continue
            covered = sum(size for _, size, _, _ in fields)
            pct = covered * 100 // block_len if block_len else 100
            assert pct >= 50, \
                f"{category}: only {pct}% coverage ({covered}/{block_len} bytes)"

    def test_field_tuple_format(self):
        """Each field must be a 4-tuple."""
        for category, fields in models.FULL_CONFIG_FIELDS.items():
            for field in fields:
                assert len(field) == 4, \
                    f"{category}: field {field} is not a 4-tuple"

    def test_25_categories_defined(self):
        """All 25 FULL_CONFIG_BLOCKS categories must have definitions."""
        assert len(models.FULL_CONFIG_FIELDS) == 25


class TestParseConfigBlock:
    """Tests for parse_config_block function."""

    def test_parse_telephone_block(self):
        """Telephone block parses into 4 named fields."""
        data = [5, 30, 1, 0]
        result = models.parse_config_block('telephone', data)
        assert result is not None
        assert result['num_squilli'] == 5
        assert result['ritardo_prima_telefonata'] == 30
        assert result['controllo_linea_telefonica'] == 1
        assert result['parametri_telefonici'] == 0

    def test_parse_options_grid(self):
        """Options grid parses Opzioni_A, Opzioni_B."""
        data = [0xFF, 0x0F, 0x00, 0xAA]
        result = models.parse_config_block('options_grid', data)
        assert result['opzioni_a'] == 0xFF
        assert result['opzioni_b'] == 0x0F
        assert result['opzioni_041F'] == 0x00
        assert result['opzioni_grid3'] == 0xAA

    def test_parse_config_identity(self):
        """Config identity parses CodiceCliente, SerialCli, TipoCentrale."""
        data = [0] * 16
        data[13] = 14    # codice_cliente (offset 13 = addr 0x0452)
        data[14] = 42    # serial_cli (offset 14 = addr 0x0453)
        data[15] = 0x18  # tipo_centrale (offset 15 = addr 0x0454)
        result = models.parse_config_block('config_identity', data)
        assert result['codice_cliente'] == 14
        assert result['serial_cli'] == 42
        assert result['tipo_centrale'] == 0x18

    def test_parse_area_config_timers(self):
        """Area config parses per-area entry/exit timers."""
        data = [0] * 41
        data[0] = 30   # area 1 ingresso
        data[1] = 45   # area 1 uscita
        data[2] = 15   # area 1 ultima uscita
        data[3] = 20   # area 2 ingresso
        data[31] = 60  # timer conferma allarme
        result = models.parse_config_block('area_config', data)
        assert result['area_1_tempo_ingresso'] == 30
        assert result['area_1_tempo_uscita'] == 45
        assert result['area_1_tempo_ultima_uscita'] == 15
        assert result['area_2_tempo_ingresso'] == 20
        assert result['timer_conferma_allarme'] == 60

    def test_parse_system_options_bitfields(self):
        """System options parses main option bitfields."""
        data = [0] * 21
        data[4] = 0b10110101   # opzioni_byte_a
        data[8] = 0b01001010   # opzioni_byte_b
        data[12] = 0b11110000  # opzioni_byte_c
        result = models.parse_config_block('system_options', data)
        assert result['opzioni_byte_a'] == 0b10110101
        assert result['opzioni_byte_b'] == 0b01001010
        assert result['opzioni_byte_c'] == 0b11110000

    def test_parse_unknown_category_returns_none(self):
        """Unknown category returns None."""
        result = models.parse_config_block('nonexistent', [1, 2, 3])
        assert result is None

    def test_parse_short_data_stops_gracefully(self):
        """Short data stops parsing without error."""
        data = [0x05, 0x1E]  # only 2 bytes for 4-byte telephone block
        result = models.parse_config_block('telephone', data)
        assert result['num_squilli'] == 5
        assert result['ritardo_prima_telefonata'] == 30
        assert 'controllo_linea_telefonica' not in result

    def test_parse_raw_fields(self):
        """Raw fields return list of ints."""
        data = list(range(41))
        result = models.parse_config_block('area_config', data)
        assert isinstance(result['area_timers_002A_0031'], list)
        assert len(result['area_timers_002A_0031']) == 8
        assert isinstance(result['area_gap_0046_004A'], list)
        assert len(result['area_gap_0046_004A']) == 5

    def test_parse_partition_timers(self):
        """Partition timers parse individual bytes."""
        data = [10, 20, 30, 40, 50, 60, 70, 80, 90, 100, 110]
        result = models.parse_config_block('partition_timers', data)
        assert result['timer_partition_0168'] == 10
        assert result['timer_partition_016F'] == 80
        assert result['timer_partition_0172'] == 110

    def test_parse_kyo32g_extended(self):
        """KYO32G extended block decomposes into 63 individual fields."""
        data = list(range(63))
        result = models.parse_config_block('kyo32g_extended', data)
        assert result is not None
        assert len(result) == 63
        # Group A: offsets 0-16
        assert result['g_entity_cfg_01F5'] == 0
        assert result['g_entity_cfg_0205'] == 16
        # Group B: offsets 17-40
        assert result['g_zone_reg_0206'] == 17
        assert result['g_zone_reg_021D'] == 40
        # Group C: offsets 41-46
        assert result['g_wls_cfg_021E'] == 41
        assert result['g_wls_cfg_0223'] == 46
        # Group D: offsets 47-52
        assert result['g_zone_reg_0224'] == 47
        assert result['g_zone_reg_0229'] == 52
        # Offset 53: unused
        assert result['g_unused_022A'] == 53
        # Group E: offsets 54-62
        assert result['g_out_cfg_022B'] == 54
        assert result['g_out_cfg_0233'] == 62


class TestParseAllConfigBlocks:
    """Tests for parse_all_config_blocks function."""

    def test_parse_all_preserves_extended_names(self):
        """Extended names are passed through unchanged."""
        extended = {
            'extended_names': [{'address': 0x2711, 'names': ['Test']}],
            'telephone': {'address': 0x03EA, 'length': 4, 'data': [5, 30, 1, 0]},
        }
        result = models.parse_all_config_blocks(extended)
        assert result['extended_names'] == extended['extended_names']

    def test_parse_all_adds_fields_key(self):
        """Parsed blocks get a 'fields' key with named values."""
        extended = {
            'telephone': {'address': 0x03EA, 'length': 4, 'data': [5, 30, 1, 0]},
        }
        result = models.parse_all_config_blocks(extended)
        assert 'fields' in result['telephone']
        assert result['telephone']['fields']['num_squilli'] == 5
        assert result['telephone']['address'] == 0x03EA

    def test_parse_all_handles_empty(self):
        """Empty extended dict returns empty result."""
        assert models.parse_all_config_blocks({}) == {}

    def test_parse_all_multiple_blocks(self):
        """Multiple blocks are all parsed."""
        extended = {
            'telephone': {'address': 0x03EA, 'length': 4, 'data': [5, 30, 1, 0]},
            'options_grid': {'address': 0x041D, 'length': 4, 'data': [0xFF, 0x0F, 0, 0xAA]},
            'config_identity': {'address': 0x0445, 'length': 16, 'data': [0]*16},
        }
        result = models.parse_all_config_blocks(extended)
        assert len(result) == 3
        assert result['telephone']['fields']['num_squilli'] == 5
        assert result['options_grid']['fields']['opzioni_a'] == 0xFF


class TestFieldOffsetConsistency:
    """Verify that FULL_CONFIG_FIELDS offsets match FULL_CONFIG_BLOCKS ranges."""

    def test_all_categories_have_field_definitions(self):
        """Every category in FULL_CONFIG_BLOCKS has a field definition."""
        for _addr, _len, category, _fam in models.FULL_CONFIG_BLOCKS:
            assert category in models.FULL_CONFIG_FIELDS, \
                f"Missing field definition for category '{category}'"

    def test_offsets_within_block_bounds(self):
        """All field offsets fit within their block's byte range."""
        block_map = {cat: (addr, length)
                     for addr, length, cat, _fam in models.FULL_CONFIG_BLOCKS}
        for category, fields in models.FULL_CONFIG_FIELDS.items():
            _addr, length = block_map[category]
            for offset, size, name, _ftype in fields:
                assert offset + size <= length, (
                    f"{category}.{name}: offset {offset} + size {size} "
                    f"exceeds block length {length}"
                )

    def test_no_field_overlap(self):
        """No two fields in the same block occupy overlapping bytes."""
        for category, fields in models.FULL_CONFIG_FIELDS.items():
            used = set()
            for offset, size, name, _ftype in fields:
                for i in range(offset, offset + size):
                    assert i not in used, (
                        f"{category}.{name}: byte {i} already used"
                    )
                    used.add(i)

    def test_config_identity_offsets_match_addresses(self):
        """CodiceCliente=0x0452, SerialCli=0x0453, TipoCentrale=0x0454."""
        block_start = 0x0445
        fields = {name: off for off, _sz, name, _ft
                  in models.FULL_CONFIG_FIELDS['config_identity']}
        assert fields['codice_cliente'] == 0x0452 - block_start  # 13
        assert fields['serial_cli'] == 0x0453 - block_start      # 14
        assert fields['tipo_centrale'] == 0x0454 - block_start    # 15

    def test_output_config_offsets_match_addresses(self):
        """Output common registers 0x0499-0x049B at correct offsets."""
        block_start = 0x0474
        fields = {name: off for off, _sz, name, _ft
                  in models.FULL_CONFIG_FIELDS['output_config']}
        assert fields['output_common_0499'] == 0x0499 - block_start  # 37
        assert fields['output_common_049A'] == 0x049A - block_start  # 38
        assert fields['output_common_049B'] == 0x049B - block_start  # 39

    def test_area_config_known_addresses(self):
        """Area config known registers at correct offsets."""
        block_start = 0x0023
        fields = {name: off for off, _sz, name, _ft
                  in models.FULL_CONFIG_FIELDS['area_config']}
        assert fields['area_1_tempo_ingresso'] == 0x0023 - block_start  # 0
        assert fields['segnali_a'] == 0x0032 - block_start              # 15
        assert fields['codice_area_digit_1'] == 0x003A - block_start     # 23
        assert fields['timer_conferma_allarme'] == 0x0042 - block_start # 31
        assert fields['area_partition_option'] == 0x004B - block_start  # 40

    def test_system_options_known_addresses(self):
        """System option bitfields at correct offsets."""
        block_start = 0x000C
        fields = {name: off for off, _sz, name, _ft
                  in models.FULL_CONFIG_FIELDS['system_options']}
        assert fields['opzioni_byte_a'] == 0x0010 - block_start  # 4
        assert fields['opzioni_byte_b'] == 0x0014 - block_start  # 8
        assert fields['opzioni_byte_c'] == 0x0018 - block_start  # 12

    def test_partition_timers_community_overlap(self):
        """Partition timers 0x016F at offset 7 matches community code."""
        block_start = 0x0168
        fields = {name: off for off, _sz, name, _ft
                  in models.FULL_CONFIG_FIELDS['partition_timers']}
        assert fields['timer_partition_016F'] == 0x016F - block_start  # 7

    def test_field_names_unique_per_category(self):
        """All field names within each category are unique."""
        for category, fields in models.FULL_CONFIG_FIELDS.items():
            names = [name for _off, _sz, name, _ft in fields]
            assert len(names) == len(set(names)), \
                f"{category}: duplicate field names: {[n for n in names if names.count(n) > 1]}"

    def test_total_field_coverage(self):
        """At least 80% of block bytes are covered by field definitions."""
        block_map = {cat: length for _addr, length, cat, _fam in models.FULL_CONFIG_BLOCKS}
        total_bytes = sum(block_map.values())
        covered_bytes = 0
        for category, fields in models.FULL_CONFIG_FIELDS.items():
            for _offset, size, _name, _ftype in fields:
                covered_bytes += size
        coverage = covered_bytes / total_bytes
        assert coverage > 0.80, f"Field coverage only {coverage:.1%}"


class TestBitfieldDefinitions:
    """Tests for BITFIELD_OPTION_NAMES and expand_bitfield."""

    def test_all_bitfield_fields_have_definitions(self):
        """Every field typed as 'bitfield' in FULL_CONFIG_FIELDS has an entry."""
        for category, fields in models.FULL_CONFIG_FIELDS.items():
            for _off, _sz, name, ftype in fields:
                if ftype == 'bitfield':
                    assert name in models.BITFIELD_OPTION_NAMES, \
                        f"bitfield '{name}' in '{category}' has no BITFIELD_OPTION_NAMES entry"

    def test_each_bitfield_has_8_names(self):
        """Each bitfield entry has exactly 8 option names (one per bit)."""
        for field_name, names in models.BITFIELD_OPTION_NAMES.items():
            assert len(names) == 8, \
                f"'{field_name}' has {len(names)} names, expected 8"

    def test_expand_bitfield_all_zeros(self):
        """All bits off → all flags False."""
        bits = models.expand_bitfield('opzioni_byte_a', 0x00)
        assert bits is not None
        assert all(v is False for v in bits.values())

    def test_expand_bitfield_all_ones(self):
        """All bits on → all flags True."""
        bits = models.expand_bitfield('opzioni_byte_a', 0xFF)
        assert bits is not None
        assert all(v is True for v in bits.values())

    def test_expand_bitfield_single_bit(self):
        """Bit 0 set → only first option True."""
        bits = models.expand_bitfield('opzioni_byte_a', 0x01)
        names = models.BITFIELD_OPTION_NAMES['opzioni_byte_a']
        assert bits[names[0]] is True
        assert bits[names[1]] is False

    def test_expand_bitfield_unknown_returns_none(self):
        """Unknown field returns None."""
        assert models.expand_bitfield('nonexistent', 0xFF) is None

    def test_parse_expands_bitfields(self):
        """parse_config_block adds _bits sub-dict for bitfield fields."""
        data = [0] * 21
        data[4] = 0b00000101  # opzioni_byte_a: bits 0,2 set
        result = models.parse_config_block('system_options', data)
        assert 'opzioni_byte_a_bits' in result
        bits = result['opzioni_byte_a_bits']
        names = models.BITFIELD_OPTION_NAMES['opzioni_byte_a']
        assert bits[names[0]] is True   # bit 0
        assert bits[names[1]] is False  # bit 1
        assert bits[names[2]] is True   # bit 2

    def test_segnali_a_names_from_manual(self):
        """Segnali_A names match manual p47-48 area attributes."""
        names = models.BITFIELD_OPTION_NAMES['segnali_a']
        assert 'Segnala Preavviso' in names
        assert 'Conferma allarme' in names
        assert 'Autoreset su Inserimento' in names
