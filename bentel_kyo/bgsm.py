"""
Bentel BGSM-G module direct serial interface.

Communicates directly with a BGSM-G module (NXP LPC2103 + GSM modem)
via AT commands over RS-232 at 9600 baud, 8E1.

This is a SEPARATE serial connection from the KYO panel protocol.
The KYO panel uses the F0/0F register protocol; this class talks
directly to the BGSM-G module's GSM modem via standard AT commands.

Serial parameters: 9600 baud, 8E1, DTR asserted on open.

Usage:
    bgsm = BgsmModule('/dev/ttyUSB1')
    bgsm.connect()
    info = bgsm.identify()
    phonebook = bgsm.read_phonebook()
    bgsm.close()
"""

import re
import serial
import time


_PHONE_RE = re.compile(r'^\+?[0-9*#]{1,40}$')
_VALID_STORES = {'ME', 'MT', 'SM'}
_FINAL_RESULT_RE = re.compile(r'^(?:ERROR|\+CM[ES] ERROR: ?\d+)$')

BAUD_RATE = 9600
PARITY = serial.PARITY_EVEN
STOPBITS = serial.STOPBITS_ONE
BYTESIZE = serial.EIGHTBITS
AT_TIMEOUT = 20.0
RESPONSE_DELAY = 0.1


class BgsmModule:
    """Direct AT command interface to a BGSM-G module."""

    def __init__(self, port, verbose=False):
        self.port = port
        self.verbose = verbose
        self.ser = None

    def connect(self):
        self.ser = serial.Serial(
            port=self.port,
            baudrate=BAUD_RATE,
            bytesize=BYTESIZE,
            parity=PARITY,
            stopbits=STOPBITS,
            timeout=AT_TIMEOUT,
        )
        self.ser.setDTR(True)
        self.ser.reset_input_buffer()

    def close(self):
        if self.ser and self.ser.is_open:
            self.ser.close()
            self.ser = None

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, *args):
        self.close()

    @staticmethod
    def _sanitize(text):
        """Strip non-printable / terminal-dangerous characters from modem data."""
        return ''.join(c if c.isprintable() else f'\\x{ord(c):02x}' for c in text)

    def _send_at(self, command, timeout=None, raw=False):
        """Send an AT command and return the response lines.

        Args:
            command: AT command string (with or without trailing \\r)
            timeout: response timeout in seconds (default: AT_TIMEOUT)
            raw: if True, only check for result codes on standalone lines
                 (safe for commands whose data may contain ERROR-like text,
                 e.g. AT+CMGL with SMS bodies)

        Returns:
            list of response lines (strings, stripped), or None on error
        """
        if self.ser is None:
            return None

        body = command.rstrip('\r')
        if any(c in body for c in '\r\n\x1a\x1b'):
            raise ValueError(f"AT command contains forbidden control characters")

        command = body + '\r'

        self.ser.reset_input_buffer()
        self.ser.write(command.encode('ascii'))
        if self.verbose:
            print(f"  TX: {body}")

        old_timeout = self.ser.timeout
        if timeout is not None:
            self.ser.timeout = timeout

        lines = []
        deadline = time.monotonic() + (timeout or AT_TIMEOUT)

        try:
            while time.monotonic() < deadline:
                raw_bytes = self.ser.readline()
                if not raw_bytes:
                    break
                line = raw_bytes.decode('ascii', errors='replace').strip()
                if not line:
                    continue
                if self.verbose:
                    print(f"  RX: {self._sanitize(line)}")
                if line == 'OK':
                    lines.append(line)
                    return lines
                if not raw:
                    if line == 'ERROR' or line.startswith('+CME ERROR:') or line.startswith('+CMS ERROR:'):
                        lines.append(line)
                        return None
                else:
                    if _FINAL_RESULT_RE.fullmatch(line):
                        lines.append(line)
                        return None
                lines.append(line)
        finally:
            self.ser.timeout = old_timeout

        return lines if lines else None

    # ---- IDENTIFICATION ----

    def identify(self):
        """Get full module identification.

        Returns:
            dict with keys: manufacturer, model, revision, imei, sim_iccid, operator
            Values are strings or None if the command failed.
        """
        return {
            'manufacturer': self.get_manufacturer(),
            'model': self.get_model(),
            'revision': self.get_revision(),
            'imei': self.get_imei(),
            'sim_iccid': self.get_sim_iccid(),
            'operator': self.get_operator(),
        }

    def _at_single_value(self, command):
        """Send AT command, return the first non-echo, non-OK line."""
        resp = self._send_at(command)
        if resp is None:
            return None
        for line in resp:
            if line == 'OK' or line.startswith('AT'):
                continue
            return line
        return None

    def get_manufacturer(self):
        return self._at_single_value('AT+CGMI')

    def get_model(self):
        return self._at_single_value('AT+CGMM')

    def get_revision(self):
        return self._at_single_value('AT+GMR')

    def get_imei(self):
        return self._at_single_value('AT+CGSN')

    def get_sim_iccid(self):
        """Read SIM ICCID via restricted SIM access (EF_ICCID)."""
        resp = self._send_at('AT+CRSM=176,242')
        if resp is None:
            return None
        for line in resp:
            if line.startswith('+CRSM:'):
                parts = line.split(',')
                if len(parts) >= 3:
                    return parts[2].strip().strip('"')
            if line == 'OK' or line.startswith('AT'):
                continue
            return line
        return None

    def get_operator(self):
        """Get current network operator."""
        resp = self._send_at('AT+COPS?')
        if resp is None:
            return None
        for line in resp:
            if line.startswith('+COPS:'):
                parts = line.split('"')
                if len(parts) >= 2:
                    return parts[1]
                return line[6:].strip()
        return None

    # ---- PHONEBOOK ----

    def read_phonebook(self, store='ME', max_entries=200):
        """Read phonebook entries from the module.

        Args:
            store: 'ME' (module memory) or 'MT' (combined SIM+module)
            max_entries: max entry index to read (100 for ME, 200 for MT)

        Returns:
            list of dicts with keys: index, number, type, name
        """
        if store not in _VALID_STORES:
            raise ValueError(f"Invalid phonebook store '{store}', must be one of {_VALID_STORES}")
        max_entries = int(max_entries)
        if not 1 <= max_entries <= 500:
            raise ValueError(f"max_entries must be 1-500, got {max_entries}")

        self._send_at(f'AT+CPBS="{store}"')
        resp = self._send_at(f'AT+CPBR=1,{max_entries}')

        if resp is None:
            return []

        entries = []
        for line in resp:
            if not line.startswith('+CPBR:'):
                continue
            # +CPBR: <idx>,<number>,<type>,<name>
            try:
                rest = line[6:].strip()
                parts = rest.split(',', 3)
                idx = int(parts[0].strip())
                number = parts[1].strip().strip('"')
                ntype = int(parts[2].strip()) if len(parts) > 2 else 0
                name = parts[3].strip().strip('"') if len(parts) > 3 else ''
                entries.append({
                    'index': idx,
                    'number': number,
                    'type': ntype,
                    'name': name,
                })
            except (ValueError, IndexError):
                continue

        return entries

    def write_phonebook(self, index, number, name=''):
        """Write a phonebook entry.

        Args:
            index: entry index (1-200)
            number: phone number string
            name: contact name (optional)

        Returns:
            True if successful
        """
        index = int(index)
        if not 1 <= index <= 200:
            raise ValueError(f"Phonebook index must be 1-200, got {index}")
        if not _PHONE_RE.fullmatch(number):
            raise ValueError(f"Invalid phone number: {number!r}")
        if name and ('"' in name or any(ord(c) < 0x20 for c in name)):
            raise ValueError("Phonebook name must not contain quotes or control characters")

        if name:
            cmd = f'AT+CPBW={index},"{number}",129,"{name}"'
        else:
            cmd = f'AT+CPBW={index},"{number}"'
        resp = self._send_at(cmd)
        return resp is not None and any(l == 'OK' for l in resp)

    # ---- SMS ----

    def list_sms(self):
        """List all SMS messages.

        Returns:
            list of dicts with keys: index, status, sender, timestamp, text
        """
        self._send_at('AT+CMGF=1')

        resp = self._send_at('AT+CMGL="ALL"', raw=True)
        if resp is None:
            return []

        messages = []
        i = 0
        while i < len(resp):
            line = resp[i]
            if line.startswith('+CMGL:'):
                # +CMGL: <idx>,<status>,<sender>,,<timestamp>
                try:
                    rest = line[6:].strip()
                    parts = rest.split(',', 4)
                    idx = int(parts[0].strip())
                    status = parts[1].strip().strip('"')
                    sender = parts[2].strip().strip('"') if len(parts) > 2 else ''
                    timestamp = parts[4].strip().strip('"') if len(parts) > 4 else ''
                    # Next line is SMS body — always consume it, regardless of content
                    text = ''
                    if i + 1 < len(resp) and not resp[i + 1].startswith('+CMGL:') and resp[i + 1] != 'OK':
                        text = resp[i + 1]
                        i += 1
                    messages.append({
                        'index': idx,
                        'status': status,
                        'sender': sender,
                        'timestamp': timestamp,
                        'text': text,
                    })
                except (ValueError, IndexError):
                    pass
            i += 1

        return messages

    def delete_sms(self, index):
        """Delete a single SMS by index.

        Returns:
            True if successful
        """
        index = int(index)
        resp = self._send_at(f'AT+CMGD={index}')
        return resp is not None and any(l == 'OK' for l in resp)

    def delete_all_sms(self):
        """Delete all SMS messages.

        Returns:
            True if successful
        """
        self._send_at('AT+CMGF=1')
        resp = self._send_at('AT+CMGD=1,4')
        return resp is not None and any(l == 'OK' for l in resp)

    # ---- NETWORK / STATUS ----

    def close_ip(self):
        """Close any active GPRS/IP connection.

        Sends AT+MIPCLOSE=1 then AT+MIPCALL=0 (SiWi/Motorola extensions).

        Returns:
            True if both commands succeeded
        """
        r1 = self._send_at('AT+MIPCLOSE=1', timeout=5)
        r2 = self._send_at('AT+MIPCALL=0', timeout=5)
        ok1 = r1 is not None and any(l == 'OK' for l in r1)
        ok2 = r2 is not None and any(l == 'OK' for l in r2)
        return ok1 and ok2

    def set_clock(self, dt=None):
        """Set the module's real-time clock.

        Args:
            dt: datetime object (default: current time)

        Returns:
            True if successful
        """
        if dt is None:
            import datetime
            dt = datetime.datetime.now()

        clock_str = dt.strftime('%y/%m/%d,%H:%M:%S')
        resp = self._send_at(f'AT+CCLK="{clock_str}"')
        return resp is not None and any(l == 'OK' for l in resp)
