"""Test that all public API imports work correctly."""


def test_import_kyo_panel():
    from bentel_kyo import KyoPanel
    assert KyoPanel is not None


def test_import_bgsm_module():
    from bentel_kyo import BgsmModule
    assert BgsmModule is not None


def test_import_firmware():
    from bentel_kyo import FirmwareUpgrader, extract_firmware_from_rfh
    assert FirmwareUpgrader is not None
    assert extract_firmware_from_rfh is not None


def test_import_constants():
    from bentel_kyo import (
        BAUD_RATE, BAUD_RATE_FAST, MODELS,
        BGSM_CID_ADDR, BGSM_CID_ALT_ADDR, BGSM_CID_BLOCK_SIZE,
    )
    assert BAUD_RATE == 9600
    assert BAUD_RATE_FAST == 38400
    assert isinstance(MODELS, dict)
    assert BGSM_CID_ADDR == 0x0130
    assert BGSM_CID_ALT_ADDR == 0x0140
    assert BGSM_CID_BLOCK_SIZE == 16


def test_version():
    from bentel_kyo import __version__
    assert __version__ == '2.6.0'
