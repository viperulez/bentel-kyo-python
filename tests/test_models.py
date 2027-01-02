"""Tests for bentel_kyo.models — address maps, event types, and BGSM constants."""

from bentel_kyo import models


def test_models_all_families():
    families = {m['family'] for m in models.MODELS.values()}
    assert families == {'kyo8', 'kyo8w', 'kyo32', 'kyo32g'}


def test_all_families_have_addresses():
    for family in ['kyo8', 'kyo8w', 'kyo32', 'kyo32g']:
        assert family in models.CODE_ADDR
        assert family in models.ZONE_NAME_ADDR
        assert family in models.PART_NAME_ADDR
        assert family in models.CODE_NAME_ADDR
        assert family in models.PARTITION_ADDR
        assert family in models.ZONE_CONFIG_ADDR
        assert family in models.TIMER_ADDR
        assert family in models.EVENT_LOG_ADDR
        assert family in models.SECRET_RANGES


def test_event_log_kyo32g_offset():
    assert models.EVENT_LOG_ADDR['kyo32g'] == 0x0D3D
    assert models.EVENT_LOG_ADDR['kyo32'] == 0x0D27
    assert models.EVENT_LOG_ADDR['kyo32g'] - models.EVENT_LOG_ADDR['kyo32'] == 0x16


def test_event_types_kyo32_coverage():
    for (lo, hi), (name, _) in models.EVENT_TYPES_KYO32.items():
        assert lo <= hi
        assert isinstance(name, str)
    assert len(models.EVENT_TYPES_KYO32) == 19


def test_event_types_kyo8_coverage():
    for (lo, hi), (name, _) in models.EVENT_TYPES_KYO8.items():
        assert lo <= hi
        assert isinstance(name, str)
    assert len(models.EVENT_TYPES_KYO8) == 19


def test_tamper_bits():
    assert len(models.TAMPER_BITS_KYO8) == 4
    assert len(models.TAMPER_BITS_KYO32) == 6


def test_warning_names():
    assert len(models.WARNING_NAMES_KYO32) == 7
    assert len(models.WARNING_NAMES_KYO8) == 7


def test_bgsm_cid_constants():
    assert models.BGSM_CID_ADDR == 0x0130
    assert models.BGSM_CID_ALT_ADDR == 0x0140
    assert models.BGSM_CID_BLOCK_SIZE == 16
    assert models.BGSM_CID_ALT_ADDR - models.BGSM_CID_ADDR == 16


def test_bgsm_cid_in_event_log_range():
    base = models.EVENT_LOG_ADDR['kyo32g']
    assert base == 0x0D3D
    assert models.BGSM_CID_ADDR < base


def test_model_detect_order():
    assert models.MODEL_DETECT_ORDER[0] == 'KYO32G'
    assert 'KYO32' in models.MODEL_DETECT_ORDER
    assert models.MODEL_DETECT_ORDER.index('KYO32G') < models.MODEL_DETECT_ORDER.index('KYO32')


def test_zone_type_names():
    assert len(models.ZONE_TYPE_NAMES) == 8
    assert 'Instant' in models.ZONE_TYPE_NAMES
    assert 'Delayed' in models.ZONE_TYPE_NAMES
