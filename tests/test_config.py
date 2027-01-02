"""Tests for save/load configuration feature."""

import json
import os
import tempfile

from bentel_kyo.panel import KyoPanel


def _make_config_dict():
    """Create a minimal valid config dict for testing."""
    return {
        'meta': {
            'tool_version': '2.3.0',
            'timestamp': '2027-01-02T15:30:00+00:00',
            'panel': {
                'model': 'KYO32',
                'firmware': 'KYO32   2.13',
                'family': 'kyo32',
                'zones': 32,
                'partitions': 8,
                'codes': 24,
            },
        },
        'config': {
            'zone_names': [
                {'number': 1, 'name': 'Ingresso'},
                {'number': 2, 'name': 'Salotto'},
            ],
            'partition_names': [
                {'number': 1, 'name': 'Esterno'},
            ],
            'timers': {
                'partitions': [
                    {'number': 1, 'entry_delay': 30, 'exit_delay': 30, 'siren': 3},
                    {'number': 2, 'entry_delay': 15, 'exit_delay': 15, 'siren': 3},
                ],
                'siren_global': None,
            },
            'access_codes': [
                {'slot': 1, 'pin': '1234', 'status': 'custom', 'raw_bytes': [0x12, 0x34, 0xFF], 'role': 'user1'},
                {'slot': 25, 'pin': '0200', 'status': 'factory', 'raw_bytes': [0x02, 0x00, 0xFF], 'role': 'installer_master'},
            ],
            'zone_config': [
                {'number': 1, 'type': 'Delayed', 'enrolled': True, 'areas': [1], 'attr': 5, 'raw_bytes': [0x01, 0x01, 0x01, 0x05]},
            ],
        },
        'snapshot': {
            'sensor_status': {'zones': [], 'warnings': [], 'partition_alarms': [], 'system_tampers': []},
        },
    }


def test_save_load_roundtrip():
    """Config saved to file and loaded back must be identical."""
    config = _make_config_dict()
    with tempfile.NamedTemporaryFile(suffix='.json', delete=False, mode='w') as f:
        tmpfile = f.name

    try:
        digest = KyoPanel.save_config_to_file(config, tmpfile)
        assert len(digest) == 64  # SHA-256 hex

        loaded, warnings = KyoPanel.load_config_from_file(tmpfile)
        assert loaded == config
        assert warnings == []
    finally:
        os.unlink(tmpfile)


def test_save_creates_checksum():
    """Saved file must contain checksum_sha256 and data keys."""
    config = _make_config_dict()
    with tempfile.NamedTemporaryFile(suffix='.json', delete=False, mode='w') as f:
        tmpfile = f.name

    try:
        KyoPanel.save_config_to_file(config, tmpfile)
        with open(tmpfile) as f:
            wrapper = json.load(f)
        assert 'checksum_sha256' in wrapper
        assert 'data' in wrapper
        assert wrapper['data'] == config
    finally:
        os.unlink(tmpfile)


def test_load_detects_corruption():
    """Loading a tampered file must raise ValueError."""
    config = _make_config_dict()
    with tempfile.NamedTemporaryFile(suffix='.json', delete=False, mode='w') as f:
        tmpfile = f.name

    try:
        KyoPanel.save_config_to_file(config, tmpfile)

        with open(tmpfile) as f:
            wrapper = json.load(f)
        wrapper['data']['meta']['tool_version'] = '9.9.9'
        with open(tmpfile, 'w') as f:
            json.dump(wrapper, f)

        try:
            KyoPanel.load_config_from_file(tmpfile)
            assert False, "Should have raised ValueError"
        except ValueError as e:
            assert 'checksum' in str(e).lower()
    finally:
        os.unlink(tmpfile)


def test_load_invalid_format():
    """Loading a file without proper structure must raise ValueError."""
    with tempfile.NamedTemporaryFile(suffix='.json', delete=False, mode='w') as f:
        json.dump({'foo': 'bar'}, f)
        tmpfile = f.name

    try:
        try:
            KyoPanel.load_config_from_file(tmpfile)
            assert False, "Should have raised ValueError"
        except ValueError as e:
            assert 'missing' in str(e).lower()
    finally:
        os.unlink(tmpfile)


def test_validate_family_mismatch():
    """Config from different family must fail validation."""
    config = _make_config_dict()

    panel = KyoPanel.__new__(KyoPanel)
    panel.model = 'KYO8'
    panel.family = 'kyo8'
    panel.firmware = 'KYO8    2.11'
    panel.model_info = {'zones': 8, 'partitions': 4, 'codes': 8}

    ok, warnings = panel.validate_config_for_load(config)
    assert ok is False
    assert any('family' in w.lower() or 'Family' in w for w in warnings)


def test_validate_same_family():
    """Config from same family must pass validation."""
    config = _make_config_dict()

    panel = KyoPanel.__new__(KyoPanel)
    panel.model = 'KYO32'
    panel.family = 'kyo32'
    panel.firmware = 'KYO32   2.13'
    panel.model_info = {'zones': 32, 'partitions': 8, 'codes': 24}

    ok, warnings = panel.validate_config_for_load(config)
    assert ok is True


def test_validate_firmware_warning():
    """Different firmware version should warn but not fail."""
    config = _make_config_dict()

    panel = KyoPanel.__new__(KyoPanel)
    panel.model = 'KYO32'
    panel.family = 'kyo32'
    panel.firmware = 'KYO32   2.14'
    panel.model_info = {'zones': 32, 'partitions': 8, 'codes': 24}

    ok, warnings = panel.validate_config_for_load(config)
    assert ok is True
    assert any('firmware' in w.lower() or 'Firmware' in w for w in warnings)


def test_validate_zone_count_mismatch():
    """Config with different zone count must fail."""
    config = _make_config_dict()
    config['meta']['panel']['zones'] = 8

    panel = KyoPanel.__new__(KyoPanel)
    panel.model = 'KYO32'
    panel.family = 'kyo32'
    panel.firmware = 'KYO32   2.13'
    panel.model_info = {'zones': 32, 'partitions': 8, 'codes': 24}

    ok, warnings = panel.validate_config_for_load(config)
    assert ok is False
