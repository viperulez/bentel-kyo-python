"""
Bentel KYO panel serial interface.

All read methods return structured data (dicts/lists).
All write methods return bool (True = success).
No print() calls — the caller decides how to display data.

Usage:
    panel = KyoPanel('/dev/ttyUSB0')
    panel.connect()
    info = panel.detect_model()       # dict or None
    status = panel.read_sensor_status()  # dict
    panel.close()
"""

import hashlib
import json
import os
import serial
import time

from . import protocol as proto
from . import models


class KyoPanel:
    """Bentel KYO panel serial interface returning structured data."""

    def __init__(self, port, verbose=False):
        self.port = port
        self.verbose = verbose
        self.ser = None
        self.model = None
        self.model_info = None
        self.family = None
        self.firmware = None

    def connect(self):
        """Open serial connection."""
        self.ser = serial.Serial(
            port=self.port,
            baudrate=proto.BAUD_RATE,
            parity=proto.PARITY,
            stopbits=proto.STOPBITS,
            bytesize=proto.BYTESIZE,
            timeout=proto.TIMEOUT,
        )
        self.ser.reset_input_buffer()
        time.sleep(0.1)

    def close(self):
        """Close serial connection."""
        if self.ser and self.ser.is_open:
            self.ser.close()

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, *args):
        self.close()

    # ---- LOW-LEVEL ----

    def _send_recv(self, cmd, timeout=0.5):
        """Send command and receive response (echo-stripped)."""
        self.ser.reset_input_buffer()
        self.ser.write(cmd)
        self.ser.flush()

        if self.verbose:
            print(f"  TX: {cmd.hex(' ')}")

        data = bytearray()
        start = time.time()
        last_byte = start

        while (time.time() - start) < timeout:
            n = self.ser.in_waiting
            if n > 0:
                data.extend(self.ser.read(n))
                last_byte = time.time()
            elif len(data) > len(cmd) and (time.time() - last_byte) > proto.INTER_BYTE_SILENCE:
                break
            else:
                time.sleep(0.005)

        if self.verbose:
            print(f"  RX: {data.hex(' ')}")

        if len(data) <= len(cmd):
            return None

        response = data[len(cmd):]

        if len(response) > 1:
            expected = sum(response[:-1]) & 0xFF
            if expected != response[-1]:
                if self.verbose:
                    print(f"  WARN: checksum mismatch (expected {expected:02X}, got {response[-1]:02X})")
                return None

        return bytes(response)

    def read_register(self, address, length, timeout=0.5):
        """Read a register. Returns data bytes (without checksum), or None."""
        cmd = proto.build_read_cmd(address, length)
        resp = self._send_recv(cmd, timeout)
        if resp is None or len(resp) < 2:
            return None
        return resp[:-1]

    # ---- MODEL DETECTION ----

    def detect_model(self):
        """Detect panel model and firmware version.

        Returns:
            dict with keys: model, firmware, zones, partitions, codes, family
            None if detection failed
        """
        resp = self._send_recv(proto.CMD_GET_VERSION, timeout=0.5)

        if resp is not None and len(resp) >= 2:
            fw_str = ''
            for b in resp[:-1]:
                fw_str += chr(b) if 0x20 <= b <= 0x7E else '.'

            self.firmware = fw_str.strip()

            for name in models.MODEL_DETECT_ORDER:
                if fw_str.startswith(name):
                    self.model = name
                    self.model_info = models.MODELS[name]
                    self.family = self.model_info['family']
                    return {
                        'model': self.model,
                        'firmware': self.firmware,
                        'zones': self.model_info['zones'],
                        'partitions': self.model_info['partitions'],
                        'codes': self.model_info['codes'],
                        'family': self.family,
                    }

        # Fallback: detect from sensor response length
        resp2 = self._send_recv(proto.CMD_GET_SENSOR, timeout=0.5)
        if resp2 is not None:
            rlen = len(resp2)
            if rlen == 6:
                self.model = 'KYO8'
                self.model_info = models.MODELS['KYO8']
                self.family = 'kyo8'
            elif rlen == 12:
                self.model = 'KYO32'
                self.model_info = models.MODELS['KYO32']
                self.family = 'kyo32'

            if self.model:
                return {
                    'model': self.model,
                    'firmware': self.firmware or '(unknown)',
                    'zones': self.model_info['zones'],
                    'partitions': self.model_info['partitions'],
                    'codes': self.model_info['codes'],
                    'family': self.family,
                }

        return None

    # ---- READ COMMANDS ----

    def read_sensor_status(self):
        """Read real-time zone and partition status.

        Returns:
            dict with keys:
                zones: list of dicts {number, alarm: bool, tamper: bool}
                warnings: list of warning name strings
                partition_alarms: list of partition numbers in alarm
                system_tampers: list of system tamper name strings
            None if read failed
        """
        if not self.family:
            return None

        resp = self._send_recv(proto.CMD_GET_SENSOR, timeout=0.5)
        if resp is None:
            return None

        # Dynamic format detection from response length (community cpp:572-591).
        # KYO8 format: 6 bytes (5 data + 1 cksum). KYO32 format: 12 bytes (11 data + 1 cksum).
        # KYO8W may return either format depending on firmware.
        is_kyo8 = len(resp) <= 6
        num_zones = self.model_info['zones']

        zones = []
        if is_kyo8:
            zone_state = resp[0]
            zone_tamper = resp[1]
            for i in range(num_zones):
                zones.append({
                    'number': i + 1,
                    'alarm': bool((zone_state >> i) & 1),
                    'tamper': bool((zone_tamper >> i) & 1),
                })
        else:
            zone_bytes = resp[0:4]
            tamper_bytes = resp[4:8]
            for i in range(num_zones):
                byte_idx = 3 - (i // 8)
                bit_idx = i % 8
                zones.append({
                    'number': i + 1,
                    'alarm': bool((zone_bytes[byte_idx] >> bit_idx) & 1),
                    'tamper': bool((tamper_bytes[byte_idx] >> bit_idx) & 1),
                })

        warn_byte = resp[2] if is_kyo8 else resp[8]
        warn_names = models.WARNING_NAMES_KYO8 if is_kyo8 else models.WARNING_NAMES_KYO32
        warnings = []
        for i, name in enumerate(warn_names):
            if (warn_byte >> i) & 1:
                warnings.append(name)

        part_byte = resp[3] if is_kyo8 else resp[9]
        partition_alarms = []
        for i in range(self.model_info['partitions']):
            if (part_byte >> i) & 1:
                partition_alarms.append(i + 1)

        tamper_byte = resp[4] if is_kyo8 else resp[10] if len(resp) > 10 else None
        system_tampers = []
        if tamper_byte is not None:
            bits = models.TAMPER_BITS_KYO8 if is_kyo8 else models.TAMPER_BITS_KYO32
            for bit_pos, name in bits:
                if (tamper_byte >> bit_pos) & 1:
                    system_tampers.append(name)

        return {
            'zones': zones,
            'warnings': warnings,
            'partition_alarms': partition_alarms,
            'system_tampers': system_tampers,
        }

    def read_partition_status(self):
        """Read partition arming status, outputs, and zone memory.

        Returns:
            dict with keys:
                partitions: list of dicts {number, state: str}
                siren: bool or None
                outputs: list of output numbers currently active
                zone_bypass: list of zone numbers currently bypassed
                zone_alarm_memory: list of zone numbers with alarm memory
                zone_tamper_memory: list of zone numbers with tamper memory
            None if read failed
        """
        if not self.family:
            return None

        addr = models.PARTITION_ADDR[self.family]
        is_kyo8 = self.family == 'kyo8'
        length = 10 if is_kyo8 else 19

        data = self.read_register(addr, length, timeout=0.5)
        if data is None:
            return None

        partitions = []
        for i in range(self.model_info['partitions']):
            total = (data[0] >> i) & 1
            partial = (data[1] >> i) & 1
            partial_d0 = (data[2] >> i) & 1
            disarmed = (data[3] >> i) & 1

            if total:
                state = "ARMED_TOTAL"
            elif partial:
                state = "ARMED_PARTIAL"
            elif partial_d0:
                state = "ARMED_NIGHT"
            elif disarmed:
                state = "DISARMED"
            else:
                state = "UNKNOWN"

            partitions.append({'number': i + 1, 'state': state})

        siren = None
        outputs = []
        zone_bypass = []
        zone_alarm_memory = []
        zone_tamper_memory = []
        num_zones = self.model_info['zones']

        if is_kyo8 and len(data) > 4:
            siren_bit = 6 if self.family == 'kyo8w' else 5
            siren = bool((data[4] >> siren_bit) & 1)
            if self.family == 'kyo8w':
                if len(data) > 6:
                    for i in range(8):
                        if (data[6] >> i) & 1:
                            outputs.append(i + 1)
            else:
                for i in range(5):
                    if (data[4] >> i) & 1:
                        outputs.append(i + 1)
            if len(data) > 5:
                for i in range(num_zones):
                    if (data[5] >> i) & 1:
                        zone_bypass.append(i + 1)
            if len(data) > 6:
                for i in range(num_zones):
                    if (data[6] >> i) & 1:
                        zone_alarm_memory.append(i + 1)
            if len(data) > 7:
                for i in range(num_zones):
                    if (data[7] >> i) & 1:
                        zone_tamper_memory.append(i + 1)
        elif not is_kyo8:
            if len(data) > 4:
                siren = bool((data[4] >> 5) & 1)
            if len(data) > 6:
                for i in range(8):
                    if (data[6] >> i) & 1:
                        outputs.append(i + 1)
            if len(data) > 5:
                for i in range(8):
                    if (data[5] >> i) & 1:
                        outputs.append(i + 9)
            if len(data) > 10:
                for i in range(num_zones):
                    byte_idx = 3 - (i // 8)
                    bit_idx = i % 8
                    if (data[7 + byte_idx] >> bit_idx) & 1:
                        zone_bypass.append(i + 1)
            if len(data) > 14:
                for i in range(num_zones):
                    byte_idx = 3 - (i // 8)
                    bit_idx = i % 8
                    if (data[11 + byte_idx] >> bit_idx) & 1:
                        zone_alarm_memory.append(i + 1)
            if len(data) > 18:
                for i in range(num_zones):
                    byte_idx = 3 - (i // 8)
                    bit_idx = i % 8
                    if (data[15 + byte_idx] >> bit_idx) & 1:
                        zone_tamper_memory.append(i + 1)

        return {
            'partitions': partitions,
            'siren': siren,
            'outputs': outputs,
            'zone_bypass': zone_bypass,
            'zone_alarm_memory': zone_alarm_memory,
            'zone_tamper_memory': zone_tamper_memory,
        }

    def read_access_codes(self):
        """Read all access codes (PINs).

        Returns:
            list of dicts: {slot, pin, status, raw_bytes, role}
            None if read failed
        """
        if not self.family:
            return None

        if self.family == 'kyo8':
            return self._read_codes_kyo8()
        else:
            return self._read_codes_kyo32()

    def _read_codes_kyo32(self):
        base_addr = models.CODE_ADDR[self.family]
        num_codes = self.model_info['codes']
        total_bytes = num_codes * 3

        all_data = bytearray()
        offset = 0
        while offset < total_bytes:
            chunk_len = min(64, total_bytes - offset)
            data = self.read_register(base_addr + offset, chunk_len, timeout=0.5)
            if data is None:
                return None
            all_data.extend(data)
            offset += len(data)

        codes = []
        for i in range(num_codes):
            idx = i * 3
            if idx + 2 >= len(all_data):
                break

            b0, b1, b2 = all_data[idx], all_data[idx+1], all_data[idx+2]

            digits = []
            for byte in [b0, b1, b2]:
                hi = (byte >> 4) & 0xF
                lo = byte & 0xF
                if hi == 0xF:
                    break
                digits.append(str(hi))
                if lo == 0xF:
                    break
                digits.append(str(lo))

            pin = ''.join(digits) if digits else ''
            raw = [b0, b1, b2]

            factory_pin = f"{i+1:04d}"
            if b2 == 0xFF and pin == factory_pin:
                status = "factory"
            elif (b0 == 0xFF and b1 == 0xFF and b2 == 0xFF) or \
                 (b0 == 0x00 and b1 == 0x00 and b2 == 0x00):
                status = "empty"
                pin = ''
            else:
                status = "custom"

            role = ''
            if 20 <= i <= 24:
                role = 'installer_master' if i == 24 else 'installer'
            elif i == 0:
                role = 'user1'

            codes.append({
                'slot': i + 1,
                'pin': pin,
                'status': status,
                'raw_bytes': raw,
                'role': role,
            })

        return codes

    def _read_codes_kyo8(self):
        base_addr = models.CODE_ADDR['kyo8']
        data = self.read_register(base_addr, 0x2F, timeout=0.5)
        if data is None:
            return None
        return [{'slot': 1, 'pin': '', 'status': 'raw', 'raw_bytes': list(data), 'role': ''}]

    def read_names(self, name_type='zone'):
        """Read name table.

        Args:
            name_type: 'zone', 'partition', 'code', 'output', or 'keyfob'

        Returns:
            list of dicts: {number, name}
            None if read failed
        """
        if not self.family:
            return None

        addr_map = {
            'zone': (models.ZONE_NAME_ADDR, self.model_info['zones']),
            'partition': (models.PART_NAME_ADDR, self.model_info['partitions']),
            'code': (models.CODE_NAME_ADDR, self.model_info['codes']),
            'output': (models.OUTPUT_NAME_ADDR, models.OUTPUT_MAX.get(self.family, 16)),
            'keyfob': (models.KEYFOB_NAME_ADDR, models.KEYFOB_MAX),
        }
        if name_type not in addr_map:
            return None

        addrs_dict, count = addr_map[name_type]
        addrs = addrs_dict[self.family]

        result = []
        idx = 0
        for addr in addrs:
            if idx >= count:
                break

            data = self.read_register(addr, 0x40, timeout=0.5)
            if data is None:
                idx += 4
                continue

            for n in range(4):
                if idx >= count:
                    break
                offset = n * 16
                if offset + 16 > len(data):
                    break

                name_bytes = data[offset:offset+16]
                name = models.decode_panel_name(name_bytes)

                result.append({'number': idx + 1, 'name': name})
                idx += 1

        return result

    def read_zone_config(self):
        """Read zone configuration.

        Returns:
            list of dicts: {number, type, enrolled, areas, attr, balance, raw_bytes}
            None if read failed
        """
        if not self.family:
            return None

        base = models.ZONE_CONFIG_ADDR[self.family]
        num_zones = self.model_info['zones']
        is_kyo8 = self.family == 'kyo8'

        total_bytes = num_zones * 4
        data = bytearray()
        offset = 0
        while offset < total_bytes:
            chunk = min(64, total_bytes - offset)
            d = self.read_register(base + offset, chunk, timeout=0.5)
            if d is None:
                return None
            data.extend(d)
            offset += len(d)

        zones = []
        for i in range(num_zones):
            off = i * 4
            if off + 4 > len(data):
                break
            b0, b1, b2, b3 = data[off], data[off+1], data[off+2], data[off+3]

            if self.family == 'kyo32g':
                type_idx = b0 & 0x07
                zone_type = models.ZONE_TYPE_NAMES[type_idx] if type_idx < len(models.ZONE_TYPE_NAMES) else f"0x{b0:02X}"
            else:
                zone_type = models.ZONE_TYPE_RAW.get(b0, f"0x{b0:02X}")

            areas = [a + 1 for a in range(8) if (b2 >> a) & 1]

            if is_kyo8:
                enrolled = b2 != 0x00
                balance = "BAL" if (b0 & 0x08) else "NC"
                attr = b1
            else:
                enrolled = bool(b1)
                balance = ''
                attr = b3

            zones.append({
                'number': i + 1,
                'type': zone_type,
                'enrolled': enrolled,
                'areas': areas,
                'attr': attr,
                'balance': balance,
                'raw_bytes': [b0, b1, b2, b3],
            })

        return zones

    def read_timers(self):
        """Read partition timers.

        Returns:
            dict with keys:
                partitions: list of dicts {number, entry_delay, exit_delay, siren}
                siren_global: int or None (global siren, KYO8 only)
            None if read failed
        """
        if not self.family:
            return None

        is_kyo8 = self.family == 'kyo8'

        if is_kyo8:
            data = self.read_register(0x00DC, 32, timeout=0.5)
            if data is None:
                return None
            num_parts = self.model_info['partitions']
            siren_offset = 0x00FA - 0x00DC
            siren_global = data[siren_offset] if siren_offset < len(data) else 0
            parts = []
            for i in range(num_parts):
                parts.append({
                    'number': i + 1,
                    'exit_delay': data[i],
                    'entry_delay': data[4 + i],
                    'siren': 0,
                })
            return {'partitions': parts, 'siren_global': siren_global}
        else:
            data = self.read_register(0x016F, 27, timeout=0.5)
            if data is None:
                return None
            parts = []
            for i in range(8):
                parts.append({
                    'number': i + 1,
                    'entry_delay': data[i * 2],
                    'exit_delay': data[i * 2 + 1],
                    'siren': data[16 + i],
                })
            return {'partitions': parts, 'siren_global': None}

    def read_zone_esn(self):
        """Read zone ESN (wireless serial numbers) from EEPROM.

        Returns:
            list of dicts: {number, esn} (esn is hex string or None)
            None if not supported or read failed completely
        """
        if not self.family:
            return None

        if self.family == 'kyo8':
            return None

        num_zones = self.model_info['zones']
        result = []

        for i in range(num_zones):
            addr = proto.ZONE_ESN_BASE + (i * proto.ZONE_ESN_BYTES_PER_ZONE)
            data = self.read_register(addr, 3, timeout=2.0)
            if data is None:
                if i == 0:
                    return None
                result.append({'number': i + 1, 'esn': None})
                continue

            if len(data) < 3:
                result.append({'number': i + 1, 'esn': None})
                continue

            if data[0] == 0 and data[1] == 0 and data[2] == 0:
                result.append({'number': i + 1, 'esn': None})
            else:
                esn = f"{data[0]:02X}{data[1]:02X}{data[2]:02X}"
                result.append({'number': i + 1, 'esn': esn})

        return result

    def read_keyfob_esn(self):
        """Read keyfob ESN (wireless serial numbers) from EEPROM.

        Returns:
            list of dicts: {number, esn} (esn is hex string or None)
            None if not supported or read failed completely
        """
        if not self.family:
            return None

        if self.family == 'kyo8':
            return None

        result = []
        for i in range(models.KEYFOB_MAX):
            addr = models.KEYFOB_ESN_BASE + (i * models.KEYFOB_ESN_BYTES)
            data = self.read_register(addr, 3, timeout=2.0)
            if data is None:
                if i == 0:
                    return None
                result.append({'number': i + 1, 'esn': None})
                continue

            if len(data) < 3:
                result.append({'number': i + 1, 'esn': None})
                continue

            if data[0] == 0 and data[1] == 0 and data[2] == 0:
                result.append({'number': i + 1, 'esn': None})
            else:
                esn = f"{data[0]:02X}{data[1]:02X}{data[2]:02X}"
                result.append({'number': i + 1, 'esn': esn})

        return result

    def read_event_log(self, max_events=256):
        """Read event log (ring buffer).

        Returns:
            list of dicts: {date, time, event, code, entity}
            sorted by timestamp, limited to max_events most recent
            None if read failed
        """
        base = models.EVENT_LOG_ADDR[self.family]
        num_slots = 128 if self.family == 'kyo8' else models.EVENT_LOG_SLOTS
        total_bytes = num_slots * models.EVENT_LOG_RECORD_SIZE
        all_data = bytearray()

        for chunk_start in range(0, total_bytes, 64):
            addr = base + chunk_start
            chunk_len = min(64, total_bytes - chunk_start)
            data = self.read_register(addr, chunk_len, timeout=0.5)
            if data is None:
                return None
            all_data.extend(data)
            time.sleep(0.05)

        events = []
        for slot in range(num_slots):
            off = slot * models.EVENT_LOG_RECORD_SIZE
            if off + 6 >= len(all_data):
                break
            code_hi = all_data[off]
            code_lo = all_data[off + 1]
            day = all_data[off + 2]
            month = all_data[off + 3]
            year = all_data[off + 4]
            hour = all_data[off + 5]
            minute = all_data[off + 6]

            if code_hi == 0x00 and code_lo == 0x00 and day == 0x00 and month == 0x00:
                continue

            event_code = (code_hi << 8) | code_lo
            event_name = f"Unknown 0x{event_code:04X}"
            entity = 0
            evt_table = models.EVENT_TYPES_KYO8 if self.family in ('kyo8', 'kyo8w') else models.EVENT_TYPES_KYO32
            for (lo, hi), (name, has_entity) in evt_table.items():
                if lo <= event_code <= hi:
                    if has_entity:
                        entity = event_code - lo + 1
                        event_name = f"{name} #{entity}"
                    else:
                        event_name = name
                    break

            events.append({
                'date': f"{day:02d}/{month:02d}/{2000 + year:4d}",
                'time': f"{hour:02d}:{minute:02d}",
                'event': event_name,
                'code': event_code,
                'entity': entity,
                'year': 2000 + year, 'month': month, 'day': day,
                'hour': hour, 'minute': minute,
            })

        events.sort(key=lambda e: (e['year'], e['month'], e['day'], e['hour'], e['minute']))
        if max_events and len(events) > max_events:
            events = events[-max_events:]

        return events

    def read_partition_flags(self):
        """Read real-time partition arm/system status flags (sub-register F003).

        Reads 6 bytes from on-chip RAM at FF09-FF0E. These are runtime flags
        reflecting the current arm/disarm state, different from the EEPROM
        partition status at 0x14EC/0x1502 read by read_partition_status().

        Returns:
            dict with keys:
                raw: list of 6 ints (byte values)
                hex: hex string representation
            None if read failed
        """
        resp = self._send_recv(proto.CMD_GET_PARTITION_STATUS, timeout=0.5)
        if resp is None or len(resp) < 2:
            return None
        data = resp[:-1]
        return {
            'raw': list(data),
            'hex': data.hex(' '),
        }

    def read_bnet_status(self):
        """Read BNet bus device activity status (sub-register F007).

        Returns 1 byte from the BNet device table at EA1A+n*20, where
        the device index comes from the panel's internal state (@0x2D).
        Returns 0x00 or 0xFF if no BNet device is active (PBDDR bit 1 clear).

        Returns:
            dict with keys:
                activity: int (0-255, activity counter)
                active: bool (True if device is active, i.e. not 0x00/0xFF)
            None if read failed
        """
        resp = self._send_recv(proto.CMD_GET_BNET_STATUS, timeout=0.5)
        if resp is None or len(resp) < 2:
            return None
        data = resp[:-1]
        value = data[0]
        return {
            'activity': value,
            'active': value not in (0x00, 0xFF),
        }

    def read_output_activity(self):
        """Read output/activity status byte (sub-register F008).

        Returns 1 byte from RAM at FF25. When PFDDR bit 3 is set, the
        value is computed from output state subroutines; otherwise
        returns the default 0x03.

        Returns:
            dict with keys:
                status: int (0-255)
                hex: hex string
            None if read failed
        """
        resp = self._send_recv(proto.CMD_GET_OUTPUT_ACTIVITY, timeout=0.5)
        if resp is None or len(resp) < 2:
            return None
        data = resp[:-1]
        return {
            'status': data[0],
            'hex': f"0x{data[0]:02X}",
        }

    def read_fw_config(self):
        """Read firmware configuration block (sub-register F009).

        Returns 12 bytes from flash at FD10-FD1B. This block is adjacent
        to the firmware version strings at FD2C and contains firmware
        configuration parameters.

        Returns:
            dict with keys:
                raw: list of 12 ints (byte values)
                hex: hex string representation
            None if read failed
        """
        resp = self._send_recv(proto.CMD_GET_FW_CONFIG, timeout=0.5)
        if resp is None or len(resp) < 2:
            return None
        data = resp[:-1]
        return {
            'raw': list(data),
            'hex': data.hex(' '),
        }

    def read_bgsm_cid(self, alternate=False):
        """Read BGSM Contact ID configuration registers.

        The KYO panel stores BGSM CID event reporting config at addresses
        0x0130-0x013F (primary) and 0x0140-0x014F (alternate, for dual-BGSM).
        These overlay the per-device event log area at 0x0D3D + device_index * 7.

        Args:
            alternate: if True, read the alternate block (0x0140) instead
                       of the primary (0x0130). Only relevant for dual-BGSM
                       configurations (firmware selects via I/O reg 0x5D bit 3).

        Returns:
            dict with keys:
                raw: list of 16 ints (byte values)
                hex: hex string
                address: base address read (0x0130 or 0x0140)
                block: 'primary' or 'alternate'
            None if read failed
        """
        addr = models.BGSM_CID_ALT_ADDR if alternate else models.BGSM_CID_ADDR
        data = self.read_register(addr, models.BGSM_CID_BLOCK_SIZE)
        if data is None:
            return None
        return {
            'raw': list(data),
            'hex': data.hex(' '),
            'address': addr,
            'block': 'alternate' if alternate else 'primary',
        }

    def session_reset(self):
        """Reset the serial monitoring session.

        Writes data byte 0x00 to address 0xF000. The firmware routes this
        to the arm/disarm handler, which resets the session state. Safe to
        call at any time.

        Returns:
            True if the panel responded, False otherwise
        """
        cmd = proto.build_session_reset_cmd()
        return self._send_recv(cmd, timeout=1.0) is not None

    def memory_scan(self, start=0x0000, end=0x03FF, mask_codes=True):
        """Scan memory region.

        Returns:
            list of dicts: {address, data: bytes}
            None if scan produced no data
        """
        secret_ranges = []
        if mask_codes and self.family:
            secret_ranges = models.SECRET_RANGES.get(self.family, [])

        blocks = []
        addr = start
        while addr <= end:
            chunk_size = min(64, end - addr + 1)
            data = self.read_register(addr, chunk_size, timeout=0.5)

            if data is not None:
                if secret_ranges:
                    masked = bytearray(data)
                    for i in range(len(masked)):
                        byte_addr = addr + i
                        if any(s <= byte_addr <= e for s, e in secret_ranges):
                            masked[i] = 0x00
                    blocks.append({'address': addr, 'data': bytes(masked), 'masked': True})
                else:
                    blocks.append({'address': addr, 'data': bytes(data), 'masked': False})
            addr += chunk_size if data is None else len(data)
            time.sleep(0.05)

        return blocks if blocks else None

    # ---- CONFIG SAVE/LOAD ----

    def save_config(self, include_esn=False, include_raw=False, progress_cb=None):
        """Read full panel configuration and return as a structured dict.

        This performs ONLY read operations — zero risk to the panel.

        Args:
            include_esn: if True, read wireless zone ESN (slow, ~1s per zone)
            include_raw: if True, include raw memory dump (0x0000-0x03FF)
            progress_cb: optional callback(step_name, current, total)

        Returns:
            dict with meta, config, snapshot sections (see docs/SAVE_LOAD_CONFIG_PLAN.md)
            None if panel detection failed
        """
        if not self.model_info:
            info = self.detect_model()
            if info is None:
                return None

        total_steps = 10 + (2 if include_esn else 0) + (1 if include_raw else 0)
        step = 0

        def _progress(name):
            nonlocal step
            step += 1
            if progress_cb:
                progress_cb(name, step, total_steps)

        from datetime import datetime, timezone
        from . import __version__

        result = {
            'meta': {
                'tool_version': __version__,
                'timestamp': datetime.now(timezone.utc).isoformat(),
                'panel': {
                    'model': self.model,
                    'firmware': self.firmware or '(unknown)',
                    'family': self.family,
                    'zones': self.model_info['zones'],
                    'partitions': self.model_info['partitions'],
                    'codes': self.model_info['codes'],
                },
            },
            'config': {},
            'snapshot': {},
        }

        _progress('access_codes')
        codes = self.read_access_codes()
        if codes is not None:
            result['config']['access_codes'] = codes

        _progress('zone_names')
        zone_names = self.read_names('zone')
        if zone_names is not None:
            result['config']['zone_names'] = zone_names

        _progress('partition_names')
        part_names = self.read_names('partition')
        if part_names is not None:
            result['config']['partition_names'] = part_names

        _progress('code_names')
        code_names = self.read_names('code')
        if code_names is not None:
            result['config']['code_names'] = code_names

        _progress('output_names')
        output_names = self.read_names('output')
        if output_names is not None:
            result['config']['output_names'] = output_names

        _progress('keyfob_names')
        keyfob_names = self.read_names('keyfob')
        if keyfob_names is not None:
            result['config']['keyfob_names'] = keyfob_names

        _progress('zone_config')
        zone_config = self.read_zone_config()
        if zone_config is not None:
            result['config']['zone_config'] = zone_config

        _progress('timers')
        timers = self.read_timers()
        if timers is not None:
            result['config']['timers'] = timers

        _progress('bgsm_cid')
        bgsm_primary = self.read_bgsm_cid(alternate=False)
        bgsm_alt = self.read_bgsm_cid(alternate=True)
        bgsm = {}
        if bgsm_primary is not None:
            bgsm['primary'] = bgsm_primary
        if bgsm_alt is not None:
            bgsm['alternate'] = bgsm_alt
        if bgsm:
            result['config']['bgsm_cid'] = bgsm

        if include_esn:
            _progress('zone_esn')
            esn = self.read_zone_esn()
            if esn is not None:
                result['config']['zone_esn'] = esn
            _progress('keyfob_esn')
            kf_esn = self.read_keyfob_esn()
            if kf_esn is not None:
                result['config']['keyfob_esn'] = kf_esn

        _progress('snapshot')
        sensor = self.read_sensor_status()
        if sensor is not None:
            result['snapshot']['sensor_status'] = sensor
        part_status = self.read_partition_status()
        if part_status is not None:
            result['snapshot']['partition_status'] = part_status
        part_flags = self.read_partition_flags()
        if part_flags is not None:
            result['snapshot']['partition_flags'] = part_flags
        bnet = self.read_bnet_status()
        if bnet is not None:
            result['snapshot']['bnet_status'] = bnet
        output = self.read_output_activity()
        if output is not None:
            result['snapshot']['output_activity'] = output
        fw_config = self.read_fw_config()
        if fw_config is not None:
            result['snapshot']['fw_config'] = fw_config

        if include_raw:
            import base64
            _progress('raw_memory')
            blocks = self.memory_scan(0x0000, 0x03FF, mask_codes=False)
            if blocks is not None:
                raw_data = bytearray(0x0400)
                for block in blocks:
                    addr = block['address']
                    for i, b in enumerate(block['data']):
                        if addr + i < len(raw_data):
                            raw_data[addr + i] = b
                result['raw_memory'] = {
                    'range': '0x0000-0x03FF',
                    'data_base64': base64.b64encode(bytes(raw_data)).decode('ascii'),
                }

        return result

    def read_full_config(self, include_esn=False, progress_cb=None):
        """Read complete panel configuration for backup.

        Reads all config registers discovered from Kyo_Unit.exe reverse
        engineering (~350 registers), plus everything from save_config().
        Returns the most complete panel configuration snapshot possible.

        Safe: performs only read operations.

        Args:
            include_esn: if True, include wireless ESN (slow, ~1.5s/zone)
            progress_cb: optional callback(step_name, current, total)

        Returns:
            dict with meta, config, extended, snapshot sections
            None if panel detection failed
        """
        if not self.model_info:
            info = self.detect_model()
            if info is None:
                return None

        ext_blocks = [
            b for b in models.FULL_CONFIG_BLOCKS
            if b[3] is None or self.family in b[3]
        ]
        base_steps = 10 + (2 if include_esn else 0)
        ext_steps = len(ext_blocks) + 1  # +1 for name blocks
        combined_total = base_steps + ext_steps

        def _wrapped_progress(name, current, _total):
            if progress_cb:
                progress_cb(name, current, combined_total)

        result = self.save_config(
            include_esn=include_esn, include_raw=False,
            progress_cb=_wrapped_progress,
        )
        if result is None:
            return None

        extended = {}
        for i, (start, length, category, _fam) in enumerate(ext_blocks):
            if progress_cb:
                progress_cb(f'ext:{category}', base_steps + i + 1, combined_total)
            data = self.read_register(start, length, timeout=0.5)
            if data is not None:
                extended[category] = {
                    'address': start,
                    'length': length,
                    'data': list(data),
                }

        if progress_cb:
            progress_cb('ext:extended_names', combined_total, combined_total)
        ext_names = []
        for addr in models.EXTENDED_NAME_ADDRS:
            read_len = 32 if addr >= 0x2AF0 else 64
            data = self.read_register(addr, read_len, timeout=0.5)
            if data is None:
                continue
            names = []
            for j in range(read_len // 16):
                name_bytes = data[j * 16:(j + 1) * 16]
                names.append(models.decode_panel_name(name_bytes))
            ext_names.append({
                'address': addr,
                'names': names,
                'raw': list(data),
            })
        if ext_names:
            extended['extended_names'] = ext_names

        result['extended'] = extended
        result['parsed'] = models.parse_all_config_blocks(extended)
        return result

    @staticmethod
    def parse_extended_config(config_dict):
        """Parse raw extended config blocks into structured named fields.

        Takes the dict returned by read_full_config() and replaces the raw
        byte arrays in 'extended' with parsed field dicts.

        Args:
            config_dict: dict from read_full_config()

        Returns:
            New dict (shallow copy) with 'parsed' section added alongside
            'extended'. Original raw data is preserved unchanged.
            Returns None if config_dict has no 'extended' section.
        """
        extended = config_dict.get('extended')
        if not extended:
            return None
        result = dict(config_dict)
        result['parsed'] = models.parse_all_config_blocks(extended)
        return result

    @staticmethod
    def save_config_to_file(config_dict, filepath):
        """Write config dict to a JSON file with integrity checksum.

        Args:
            config_dict: dict from save_config()
            filepath: output file path

        Returns:
            SHA-256 hex digest of the JSON content
        """
        json_str = json.dumps(config_dict, indent=2, ensure_ascii=False)
        digest = hashlib.sha256(json_str.encode('utf-8')).hexdigest()

        wrapper = {
            'checksum_sha256': digest,
            'data': config_dict,
        }
        tmp = filepath + '.tmp'
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, 'w', encoding='utf-8') as f:
                json.dump(wrapper, f, indent=2, ensure_ascii=False)
                f.write('\n')
            os.replace(tmp, filepath)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

        return digest

    @staticmethod
    def load_config_from_file(filepath):
        """Load and validate a config file.

        Args:
            filepath: path to JSON config file

        Returns:
            tuple (config_dict, warnings) where warnings is a list of strings

        Raises:
            ValueError: if file is corrupted or format is invalid
        """
        with open(filepath, 'r', encoding='utf-8') as f:
            wrapper = json.load(f)

        if 'checksum_sha256' not in wrapper or 'data' not in wrapper:
            raise ValueError("Invalid config file format (missing checksum or data)")

        config = wrapper['data']
        stored_checksum = wrapper['checksum_sha256']
        computed = hashlib.sha256(
            json.dumps(config, indent=2, ensure_ascii=False).encode('utf-8')
        ).hexdigest()

        if computed != stored_checksum:
            raise ValueError(
                f"Checksum mismatch: file may be corrupted or manually edited\n"
                f"  stored:   {stored_checksum}\n"
                f"  computed: {computed}"
            )

        warnings = []

        if 'meta' not in config:
            raise ValueError("Invalid config: missing 'meta' section")
        if 'config' not in config:
            raise ValueError("Invalid config: missing 'config' section")

        return config, warnings

    def validate_config_for_load(self, config):
        """Check if a saved config is compatible with the connected panel.

        Args:
            config: dict from load_config_from_file()

        Returns:
            tuple (ok, warnings) where ok is bool, warnings is list of strings
        """
        warnings = []
        meta = config.get('meta', {})
        panel_meta = meta.get('panel', {})

        saved_family = panel_meta.get('family', '')
        if saved_family != self.family:
            return False, [f"Family mismatch: saved={saved_family}, panel={self.family}"]

        saved_model = panel_meta.get('model', '')
        if saved_model != self.model:
            warnings.append(f"Model differs: saved={saved_model}, panel={self.model}")

        saved_fw = panel_meta.get('firmware', '')
        if saved_fw and self.firmware and saved_fw != self.firmware:
            warnings.append(f"Firmware differs: saved={saved_fw}, panel={self.firmware}")

        saved_zones = panel_meta.get('zones', 0)
        if saved_zones != self.model_info['zones']:
            return False, [f"Zone count mismatch: saved={saved_zones}, panel={self.model_info['zones']}"]

        return True, warnings

    # ---- WRITE COMMANDS ----

    def write_register(self, address, data, verify=True, timeout=1.0):
        """Write data bytes to an EEPROM address.

        Uses the raw EEPROM write protocol (same addressing as read_register).

        Args:
            address: 16-bit EEPROM address
            data: bytes to write (1-64 per call)
            verify: if True, read back and compare after writing
            timeout: serial timeout in seconds

        Returns:
            True if write succeeded (and verified if verify=True)
            False if write failed or verification mismatch
        """
        data = bytes(data)
        if len(data) < 1 or len(data) > 64:
            raise ValueError(f"Data length must be 1-64, got {len(data)}")

        cmd = proto.build_eeprom_write_cmd(address, data)
        resp = self._send_recv(cmd, timeout)
        if resp is None:
            return False

        if verify:
            time.sleep(0.1)
            readback = self.read_register(address, len(data), timeout)
            if readback is None:
                if self.verbose:
                    print(f"  WARN: write verify read-back failed at 0x{address:04X}")
                return False
            if readback != data:
                if self.verbose:
                    print(f"  WARN: write verify mismatch at 0x{address:04X}")
                    print(f"    wrote: {data.hex(' ')}")
                    print(f"    read:  {readback.hex(' ')}")
                return False

        return True

    def arm_partitions(self, total_mask=0, partial_mask=0, partial_d0_mask=0):
        """Arm/disarm partitions with explicit masks (low-level).

        WARNING: This sends the masks as-is. Partitions not included in any
        mask are implicitly disarmed. Use arm_partition() or disarm_partition()
        for safe single-partition operations that preserve other partitions.
        """
        cmd = proto.build_arm_cmd(total_mask, partial_mask, partial_d0_mask)
        return self._send_recv(cmd, timeout=1.0) is not None

    def arm_partition(self, partition, mode='total'):
        """Arm a single partition, preserving other partitions' state.

        Args:
            partition: 1-8
            mode: 'total', 'partial', or 'night'

        Returns:
            True if command succeeded, False otherwise
        """
        status = self.read_partition_status()
        if status is None:
            return False

        total_mask = 0
        partial_mask = 0
        pd0_mask = 0
        for p in status['partitions']:
            bit = 1 << (p['number'] - 1)
            if p['state'] == 'ARMED_TOTAL':
                total_mask |= bit
            elif p['state'] == 'ARMED_PARTIAL':
                partial_mask |= bit
            elif p['state'] == 'ARMED_NIGHT':
                pd0_mask |= bit

        bit = 1 << (partition - 1)
        total_mask &= ~bit
        partial_mask &= ~bit
        pd0_mask &= ~bit
        if mode == 'total':
            total_mask |= bit
        elif mode == 'partial':
            partial_mask |= bit
        elif mode == 'night':
            pd0_mask |= bit

        return self.arm_partitions(total_mask, partial_mask, pd0_mask)

    def disarm_partition(self, partition):
        """Disarm a single partition, preserving other partitions' state.

        Args:
            partition: 1-8

        Returns:
            True if command succeeded, False otherwise
        """
        status = self.read_partition_status()
        if status is None:
            return False

        total_mask = 0
        partial_mask = 0
        pd0_mask = 0
        for p in status['partitions']:
            bit = 1 << (p['number'] - 1)
            if p['state'] == 'ARMED_TOTAL':
                total_mask |= bit
            elif p['state'] == 'ARMED_PARTIAL':
                partial_mask |= bit
            elif p['state'] == 'ARMED_NIGHT':
                pd0_mask |= bit

        clear = ~(1 << (partition - 1)) & 0xFF
        total_mask &= clear
        partial_mask &= clear
        pd0_mask &= clear

        return self.arm_partitions(total_mask, partial_mask, pd0_mask)

    def reset_alarms(self):
        """Reset alarm memory."""
        return self._send_recv(proto.CMD_RESET_ALARMS, timeout=1.0) is not None

    def activate_output(self, output_num):
        """Activate output N (1-8)."""
        cmd = proto.build_output_cmd(output_num, activate=True)
        return self._send_recv(cmd, timeout=1.0) is not None

    def deactivate_output(self, output_num):
        """Deactivate output N (1-8)."""
        cmd = proto.build_output_cmd(output_num, activate=False)
        return self._send_recv(cmd, timeout=1.0) is not None

    def pulse_output(self, output_num, duration_ms):
        """Activate output for duration_ms, then deactivate."""
        if output_num < 1 or output_num > 8:
            return False
        if duration_ms < 50 or duration_ms > 30000:
            return False
        if not self.activate_output(output_num):
            return False
        try:
            time.sleep(duration_ms / 1000.0)
        finally:
            self.deactivate_output(output_num)
        return True

    def update_datetime(self, day, month, year, hour, minute, second):
        """Update panel date/time. Year is offset from 2000."""
        cmd = proto.build_datetime_cmd(day, month, year, hour, minute, second)
        return self._send_recv(cmd, timeout=1.0) is not None

    def exclude_zone(self, zone_num):
        """Bypass a zone (1-32)."""
        cmd = proto.build_zone_bypass_cmd(zone_num, bypass=True)
        return self._send_recv(cmd, timeout=1.0) is not None

    def include_zone(self, zone_num):
        """Re-enable a bypassed zone (1-32)."""
        cmd = proto.build_zone_bypass_cmd(zone_num, bypass=False)
        return self._send_recv(cmd, timeout=1.0) is not None

    def sync_time(self):
        """Sync panel time to current system time."""
        from datetime import datetime
        now = datetime.now()
        return self.update_datetime(
            now.day, now.month, now.year - 2000,
            now.hour, now.minute, now.second
        )

    def firmware_upgrader(self, progress_cb=None):
        """Create a FirmwareUpgrader using this panel's serial connection.

        The upgrader takes over the serial port: it changes baud rate
        and closes/reopens the connection during the upgrade sequence.
        Do not use KyoPanel methods until the upgrade is finished.

        After upgrade, call panel.connect() to re-establish the
        normal 9600/8E1 connection.

        Args:
            progress_cb: Optional callback(step_name, current, total)

        Returns:
            FirmwareUpgrader instance
        """
        from .firmware import FirmwareUpgrader
        if self.ser is None or not self.ser.is_open:
            raise RuntimeError("Panel not connected — call connect() first")
        return FirmwareUpgrader(self.ser, progress_cb=progress_cb)
