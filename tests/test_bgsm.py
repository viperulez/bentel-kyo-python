"""Tests for bentel_kyo.bgsm — BgsmModule AT command interface."""

import io
from unittest.mock import patch, MagicMock
from bentel_kyo.bgsm import BgsmModule


def _mock_serial():
    """Create a mock serial port with configurable responses."""
    mock = MagicMock()
    mock.is_open = True
    mock.timeout = 20.0
    return mock


def _make_bgsm(responses):
    """Create a BgsmModule with mocked serial returning given response lines."""
    bgsm = BgsmModule('/dev/null')
    bgsm.ser = _mock_serial()

    lines = []
    for r in responses:
        lines.append((r + '\r\n').encode('ascii'))
    lines.append(b'')  # end of data

    bgsm.ser.readline = MagicMock(side_effect=lines)
    return bgsm


def test_identify_all_fields():
    bgsm = BgsmModule('/dev/null')
    bgsm.ser = _mock_serial()

    side_effects = [
        b'SIEMENS\r\n', b'OK\r\n',
        b'MC55i\r\n', b'OK\r\n',
        b'03.00\r\n', b'OK\r\n',
        b'123456789012345\r\n', b'OK\r\n',
        b'+CRSM: 144,0,"1234567890"\r\n', b'OK\r\n',
        b'+COPS: 0,0,"TIM"\r\n', b'OK\r\n',
    ]
    bgsm.ser.readline = MagicMock(side_effect=side_effects)

    info = bgsm.identify()
    assert info['manufacturer'] == 'SIEMENS'
    assert info['model'] == 'MC55i'
    assert info['revision'] == '03.00'
    assert info['imei'] == '123456789012345'
    assert info['sim_iccid'] == '1234567890'
    assert info['operator'] == 'TIM'


def test_at_single_value_filters_echo():
    bgsm = _make_bgsm(['AT+CGMI', 'SIEMENS', 'OK'])
    result = bgsm._at_single_value('AT+CGMI')
    assert result == 'SIEMENS'


def test_at_error_returns_none():
    bgsm = _make_bgsm(['ERROR'])
    result = bgsm._send_at('AT+BAD')
    assert result is None


def test_phonebook_parsing():
    bgsm = _make_bgsm([
        'OK',  # AT+CPBS response
    ])
    bgsm._send_at('AT+CPBS="ME"')

    bgsm2 = _make_bgsm([
        '+CPBR: 1,"+393331234567",145,"Alice"',
        '+CPBR: 5,"+393339876543",145,"Bob"',
        'OK',
    ])
    resp = bgsm2._send_at('AT+CPBR=1,100')
    assert resp is not None

    entries = []
    for line in resp:
        if not line.startswith('+CPBR:'):
            continue
        rest = line[6:].strip()
        parts = rest.split(',', 3)
        idx = int(parts[0].strip())
        number = parts[1].strip().strip('"')
        ntype = int(parts[2].strip()) if len(parts) > 2 else 0
        name = parts[3].strip().strip('"') if len(parts) > 3 else ''
        entries.append({'index': idx, 'number': number, 'type': ntype, 'name': name})

    assert len(entries) == 2
    assert entries[0]['index'] == 1
    assert entries[0]['number'] == '+393331234567'
    assert entries[0]['name'] == 'Alice'
    assert entries[1]['index'] == 5


def test_sms_parsing():
    bgsm = _make_bgsm([
        'OK',  # AT+CMGF=1
    ])
    bgsm._send_at('AT+CMGF=1')

    bgsm2 = _make_bgsm([
        '+CMGL: 1,"REC READ","+393331234567",,"27/01/02,10:30:00+04"',
        'Alarm zone 1',
        '+CMGL: 2,"REC UNREAD","+393339876543",,"27/01/02,11:00:00+04"',
        'Test message',
        'OK',
    ])
    resp = bgsm2._send_at('AT+CMGL="ALL"')
    assert resp is not None

    messages = []
    i = 0
    while i < len(resp):
        line = resp[i]
        if line.startswith('+CMGL:'):
            rest = line[6:].strip()
            parts = rest.split(',', 4)
            idx = int(parts[0].strip())
            status = parts[1].strip().strip('"')
            sender = parts[2].strip().strip('"') if len(parts) > 2 else ''
            text = resp[i + 1] if i + 1 < len(resp) and not resp[i + 1].startswith('+CMGL:') and resp[i + 1] != 'OK' else ''
            messages.append({'index': idx, 'status': status, 'sender': sender, 'text': text})
        i += 1

    assert len(messages) == 2
    assert messages[0]['index'] == 1
    assert messages[0]['status'] == 'REC READ'
    assert messages[0]['text'] == 'Alarm zone 1'
    assert messages[1]['text'] == 'Test message'


def test_context_manager():
    with patch('bentel_kyo.bgsm.serial.Serial') as mock_serial:
        mock_instance = MagicMock()
        mock_instance.is_open = True
        mock_serial.return_value = mock_instance

        with BgsmModule('/dev/null') as bgsm:
            assert bgsm.ser is not None

        mock_instance.close.assert_called_once()


def test_sim_iccid_parsing():
    bgsm = _make_bgsm(['+CRSM: 144,0,"89390100001234567890"', 'OK'])
    result = bgsm.get_sim_iccid()
    assert result == '89390100001234567890'


def test_operator_parsing():
    bgsm = _make_bgsm(['+COPS: 0,0,"Vodafone IT"', 'OK'])
    result = bgsm.get_operator()
    assert result == 'Vodafone IT'
