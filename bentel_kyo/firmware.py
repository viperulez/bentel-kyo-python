"""
Bentel KYO firmware upgrade protocol.

Reverse-engineered from RFH_Kyo32_213_Ita.exe (Delphi PE32).
Uses the same serial frame format as the programming protocol,
with additional raw 128-byte block transfer for the main firmware.

Target MCU: Renesas H8S/2373 (16-bit, big-endian)
Flash: external NOR 0x2000-0xFFFF (56KB application area)
"""

import time
import logging

from .protocol import (
    CMD_READ, CMD_WRITE, BAUD_RATE, BAUD_RATE_FAST, PARITY, STOPBITS, BYTESIZE,
)

log = logging.getLogger(__name__)

FIRMWARE_FLASH_SIZE = 0xE000  # 56KB (0x2000-0xFFFF)

# Memory addresses used by the upgrade protocol
ADDR_ENTER_PROG = 0xF00A
ADDR_SYSTEM_FILES = 0xF780
ADDR_CONSTANTS = 0x6140
ADDR_EEPROM_CODE = 0x6830
ADDR_VECTORS = 0x7E70
ADDR_OPTIONS_1 = 0x7FFF
ADDR_OPTIONS_2 = 0x0113
ADDR_OPTIONS_3 = 0x7FFB
ADDR_FACTORY_TRIGGER = 0x8000

ADDR_PROG_FLAG_B = 0xF00B

CHUNK_SIZE = 64        # data_helper sends in 64-byte chunks
RAW_BLOCK_SIZE = 128   # firmware flash uses 128-byte raw blocks
RAW_FRAME_SIZE = 130   # 128 data + 0x00 + end_flag
FLASH_PAD_BYTE = 0xFF  # NOR flash erased state
FLASH_BASE = 0x2000    # Application flash starts at 0x2000

# Timing constants cross-verified from Kyo_Unit.exe (Bentel official tool)
INTER_CHUNK_DELAY_S = 0.05   # 50ms between write chunks (SleepEx(0x32))
POST_WRITE_DELAY_S = 0.1     # 100ms after each successful write (FUN_00547be4: SleepEx(100))
POST_RECONNECT_DELAY_S = 0.25  # 250ms after successful reconnect (SleepEx(0xFA))
WRITE_RETRIES = 3             # Kyo_Unit retries up to PTR_DAT_00604984 times
RETRY_DELAY_S = 2.0           # between retries; Kyo_Unit uses PTR_DAT_006044b0 (configurable)

RESET_WAIT_S = 4.0
RESET_POLL_INTERVAL_S = 0.5
RESET_POLL_MAX = 30    # original aborts at attempt 29 (0x1D)
RESET_POLL_COUNT = 10  # original reads 10 bytes during poll

SYSTEM_FILES_SIZE = 0xA2       # 162 bytes from firmware at 0xF780
EEPROM_RAW_SIZE = 0x52E        # 1326 bytes from firmware at 0xE800
EEPROM_RAW_SEND_SIZE = 2000    # zero-padded to 2000 for raw transfer
CONSTANTS_SIZE = 0x407         # 1031 bytes written to 0x6140
EEPROM_CODE_SIZE = 0x5BE       # 1470 bytes written to 0x6830
VECTORS_SIZE = 0x186           # 390 bytes written to 0x7E70
ADDR_EEPROM_RAW_SRC = 0xE800  # source flash address for pre-flash EEPROM code

# RFH exe firmware payload offsets (file offsets, not virtual addresses)
RFH_PAYLOADS = {
    'kyo8':  {'offset': 0x095FD6, 'size': 57344, 'version': '2.11'},
    'kyo32': {'offset': 0x0A3FBA, 'size': 57344, 'version': '2.13'},
}


def extract_firmware_from_rfh(rfh_path, model='kyo32'):
    """Extract firmware binary from an RFH exe file.

    Args:
        rfh_path: Path to RFH_Kyo*.exe
        model: 'kyo8' or 'kyo32'

    Returns:
        bytes: Raw firmware image
    """
    if model not in RFH_PAYLOADS:
        raise ValueError(f"Unknown model {model!r}, expected: {list(RFH_PAYLOADS)}")

    info = RFH_PAYLOADS[model]
    with open(rfh_path, 'rb') as f:
        f.seek(info['offset'])
        data = f.read(info['size'])

    if len(data) != info['size']:
        raise ValueError(
            f"Short read: got {len(data)}, expected {info['size']}"
        )
    return data


def extract_upgrade_payloads(firmware_data):
    """Extract all sub-payloads needed for upgrade from a firmware image.

    The firmware image maps directly to flash (0x2000-0xFFFF).
    Each sub-payload is a slice at the corresponding flash address.

    Args:
        firmware_data: Raw firmware binary (56KB)

    Returns:
        dict with keys matching upgrade() parameters:
            system_files_data, eeprom_raw_data, constants_data,
            eeprom_code_data, vectors_data
    """
    def _slice(flash_addr, size):
        offset = flash_addr - FLASH_BASE
        end = offset + size
        if end > len(firmware_data):
            raise ValueError(
                f"Firmware too small to extract 0x{flash_addr:04X} "
                f"(need {end}, have {len(firmware_data)})"
            )
        return firmware_data[offset:end]

    return {
        'system_files_data': _slice(ADDR_SYSTEM_FILES, SYSTEM_FILES_SIZE),
        'eeprom_raw_data': _slice(ADDR_EEPROM_RAW_SRC, EEPROM_RAW_SIZE),
        'constants_data': _slice(ADDR_CONSTANTS, CONSTANTS_SIZE),
        'eeprom_code_data': _slice(ADDR_EEPROM_CODE, EEPROM_CODE_SIZE),
        'vectors_data': _slice(ADDR_VECTORS, VECTORS_SIZE),
    }


def _checksum_byte(data):
    """Simple additive byte checksum."""
    return sum(data) & 0xFF


def _build_write_frame(address, data):
    """Build a write frame for the upgrade protocol.

    Frame: 0F ADDR_LO ADDR_HI (LEN-1)_LO (LEN-1)_HI HDR_CHK DATA... PAYLOAD_CHK

    Returns the complete frame bytes.
    """
    count = len(data)
    hdr = bytearray(6)
    hdr[0] = CMD_WRITE  # 0x0F
    hdr[1] = address & 0xFF
    hdr[2] = (address >> 8) & 0xFF
    hdr[3] = (count - 1) & 0xFF
    hdr[4] = ((count - 1) >> 8) & 0xFF
    hdr[5] = sum(hdr[:5]) & 0xFF

    payload_chk = _checksum_byte(data)
    return bytes(hdr) + bytes(data) + bytes([payload_chk])


def _build_read_frame(address, count):
    """Build a read frame for the upgrade protocol.

    Frame: F0 ADDR_LO ADDR_HI (LEN-1)_LO (LEN-1)_HI HDR_CHK
    """
    hdr = bytearray(6)
    hdr[0] = CMD_READ  # 0xF0
    hdr[1] = address & 0xFF
    hdr[2] = (address >> 8) & 0xFF
    hdr[3] = (count - 1) & 0xFF
    hdr[4] = ((count - 1) >> 8) & 0xFF
    hdr[5] = sum(hdr[:5]) & 0xFF
    return bytes(hdr)


def _build_handshake(cmd1, cmd2):
    """Build a 6-byte handshake frame.

    Frame: CMD1 CMD2 00 00 00 (CMD1+CMD2)
    """
    return bytes([cmd1 & 0xFF, cmd2 & 0xFF, 0, 0, 0, (cmd1 + cmd2) & 0xFF])


class FirmwareUpgrader:
    """Handles the firmware upgrade protocol over serial.

    Uses an existing serial.Serial connection. The upgrade sequence
    is modeled on the Delphi RFH tool's upgrade_path_1 flow.
    """

    def __init__(self, ser, progress_cb=None):
        """
        Args:
            ser: An open serial.Serial instance (9600, 8E1)
            progress_cb: Optional callback(step_name, current, total)
        """
        self.ser = ser
        self.progress_cb = progress_cb
        self._timeout_s = 5.0

    @classmethod
    def from_port(cls, port, progress_cb=None):
        """Create a FirmwareUpgrader from a serial port path.

        Opens the port at 9600/8E1 (the protocol starting speed).

        Args:
            port: Serial port path (e.g. '/dev/ttyUSB0', 'COM3')
            progress_cb: Optional callback(step_name, current, total)
        """
        import serial
        ser = serial.Serial(
            port=port,
            baudrate=BAUD_RATE,
            parity=PARITY,
            stopbits=STOPBITS,
            bytesize=BYTESIZE,
            timeout=0.5,
        )
        return cls(ser, progress_cb=progress_cb)

    def _progress(self, step, current=0, total=0):
        if self.progress_cb:
            self.progress_cb(step, current, total)

    def _flush_input(self):
        """Discard any pending input bytes."""
        self.ser.reset_input_buffer()

    def _send(self, data):
        """Send raw bytes."""
        self.ser.write(data)
        self.ser.flush()

    def _recv(self, count, timeout=None):
        """Receive exactly `count` bytes with timeout."""
        old_timeout = self.ser.timeout
        if timeout is not None:
            self.ser.timeout = timeout
        try:
            data = self.ser.read(count)
            return data
        finally:
            self.ser.timeout = old_timeout

    def _wait_for_bytes(self, count, timeout=None):
        """Wait until `count` bytes are available, return True if found."""
        if timeout is None:
            timeout = self._timeout_s
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.ser.in_waiting >= count:
                return True
            time.sleep(0.01)
        return False

    def handshake(self, cmd1, cmd2):
        """Send a 6-byte handshake and verify echo.

        Returns True if the panel echoed the command correctly.
        """
        frame = _build_handshake(cmd1, cmd2)
        self._flush_input()
        self._send(frame)

        if not self._wait_for_bytes(6):
            log.warning("Handshake timeout (cmd1=0x%02X cmd2=0x%02X)", cmd1, cmd2)
            return False

        resp = self._recv(6)
        if resp == frame:
            return True

        log.warning("Handshake mismatch: sent %s, got %s",
                    frame.hex(), resp.hex())
        return False

    def write_data(self, address, data, retries=WRITE_RETRIES):
        """Write data using the standard protocol frame.

        Sends a single write frame (max 64 bytes) and waits for 6-byte echo.
        Retries up to `retries` times on failure (from Kyo_Unit.exe RE).
        On success, waits POST_WRITE_DELAY_S (FUN_00547be4: SleepEx(100) serial).
        Returns True on success.
        """
        if len(data) > 64:
            raise ValueError(f"write_data max 64 bytes, got {len(data)}")

        frame = _build_write_frame(address, data)
        for attempt in range(1, retries + 1):
            self._flush_input()
            self._send(frame)

            if self._wait_for_bytes(6, timeout=self._timeout_s):
                self._recv(6)
                time.sleep(POST_WRITE_DELAY_S)
                return True

            if attempt < retries:
                log.warning("Write timeout at addr 0x%04X (attempt %d/%d, retrying)",
                            address, attempt, retries)
                time.sleep(RETRY_DELAY_S)
            else:
                log.warning("Write failed at addr 0x%04X after %d attempts",
                            address, retries)
        return False

    def write_data_chunked(self, address, data):
        """Write data in 64-byte chunks (like data_helper/FUN_00474ec8).

        Uses inter-chunk delay and post-write delay from Kyo_Unit.exe RE.
        Returns True on success.
        """
        offset = 0
        total = len(data)
        num_chunks = total // CHUNK_SIZE
        remainder = total % CHUNK_SIZE

        for i in range(num_chunks):
            chunk = data[offset:offset + CHUNK_SIZE]
            if not self.write_data(address + offset, chunk):
                log.error("Chunk write failed at offset %d (addr 0x%04X)",
                         offset, address + offset)
                return False
            offset += CHUNK_SIZE
            self._progress("write_chunked", offset, total)
            if offset < total:
                time.sleep(INTER_CHUNK_DELAY_S)

        if remainder > 0:
            chunk = data[offset:offset + remainder]
            if not self.write_data(address + offset, chunk):
                log.error("Final chunk write failed at addr 0x%04X",
                         address + offset)
                return False
            self._progress("write_chunked", total, total)

        return True

    def read_data(self, address, count, retries=WRITE_RETRIES):
        """Read data using the standard protocol frame.

        Retries up to `retries` times on failure (from Kyo_Unit.exe RE).
        Returns bytes on success, None on failure.
        """
        frame = _build_read_frame(address, count)
        expected = count + 7  # header echo (6) + data (count) + checksum (1)

        for attempt in range(1, retries + 1):
            self._flush_input()
            self._send(frame)

            if not self._wait_for_bytes(expected, timeout=self._timeout_s):
                if attempt < retries:
                    log.warning("Read timeout at addr 0x%04X (attempt %d/%d, retrying)",
                                address, attempt, retries)
                    time.sleep(RETRY_DELAY_S)
                    continue
                log.warning("Read failed at addr 0x%04X after %d attempts",
                            address, retries)
                return None

            resp = self._recv(expected)
            if len(resp) < expected:
                if attempt < retries:
                    log.warning("Read short response at addr 0x%04X (attempt %d/%d)",
                                address, attempt, retries)
                    time.sleep(RETRY_DELAY_S)
                    continue
                return None

            payload = resp[6:6 + count]
            payload_chk = resp[6 + count]
            if _checksum_byte(payload) != payload_chk:
                if attempt < retries:
                    log.warning("Read checksum mismatch at addr 0x%04X (attempt %d/%d)",
                                address, attempt, retries)
                    time.sleep(RETRY_DELAY_S)
                    continue
                log.warning("Read checksum mismatch at addr 0x%04X after %d attempts",
                            address, retries)
                return None

            return bytes(payload)
        return None

    def send_raw_data(self, data, size):
        """Send raw data and verify 1-byte checksum echo.

        Used for pre-flash EEPROM code transfer (step before firmware).
        Frame: raw bytes, no protocol framing.
        Response: 1 byte = additive checksum of the data.
        """
        chk = _checksum_byte(data[:size])
        self._flush_input()
        self._send(data)

        resp = self._recv(1, timeout=self._timeout_s)
        if not resp or resp[0] != chk:
            log.error("Raw data checksum mismatch (expected 0x%02X, got %s)",
                     chk, resp.hex() if resp else "timeout")
            return False
        return True

    def send_firmware_raw(self, firmware_data, firmware_size):
        """Send firmware using 128-byte raw block transfer.

        Each block is 130 bytes: [128 data bytes] [0x00] [end_flag]
        end_flag = 0 for data blocks, 1 for the final (end) block.
        The checksum is NOT in the frame — the panel echoes back its
        own checksum of the 128 data bytes, and we verify the match.
        """
        # Pre-pad firmware to full size with 0xFF (flash erased state)
        padded = bytearray([FLASH_PAD_BYTE] * firmware_size)
        padded[:len(firmware_data)] = firmware_data

        offset = 0
        self._progress("firmware", 0, firmware_size)

        while offset < firmware_size:
            block = padded[offset:offset + RAW_BLOCK_SIZE]
            if len(block) < RAW_BLOCK_SIZE:
                block = block + bytes([FLASH_PAD_BYTE] * (RAW_BLOCK_SIZE - len(block)))

            chk = _checksum_byte(block)
            # Frame: [128 data][0x00][0x00] — checksum is NOT embedded
            frame = bytes(block) + bytes([0x00, 0x00])

            self._flush_input()
            self._send(frame)

            resp = self._recv(1, timeout=self._timeout_s)
            if not resp or resp[0] != chk:
                log.error("Firmware block error at offset 0x%04X "
                         "(expected echo 0x%02X, got %s)",
                         offset, chk, resp.hex() if resp else "timeout")
                return False

            offset += RAW_BLOCK_SIZE
            self._progress("firmware", min(offset, firmware_size), firmware_size)

        # End marker: [128 zeros][0x00][0x01]
        end_block = bytes(RAW_BLOCK_SIZE) + bytes([0x00, 0x01])
        self._flush_input()
        self._send(end_block)

        resp = self._recv(1, timeout=self._timeout_s)
        if not resp or resp[0] != 0x01:
            log.error("Firmware end marker not acknowledged")
            return False

        return True

    def close_serial(self):
        """Close the serial port (like serial_cmd/FUN_004759dc)."""
        if self.ser and self.ser.is_open:
            self.ser.close()

    def _reopen_serial(self, baudrate=None):
        """Close (if open), optionally change baud rate, and reopen.

        serial_init uses 9600 baud (BAUD_RATE), serial_setup_2 uses
        38400 baud (BAUD_RATE_FAST). Both use 8E1.
        Post-reconnect delay from Kyo_Unit.exe RE (SleepEx(0xFA)).
        """
        self.close_serial()
        if baudrate is not None:
            self.ser.baudrate = baudrate
        self.ser.open()
        time.sleep(POST_RECONNECT_DELAY_S)

    def wait_for_panel_reset(self):
        """Wait for the panel to reset and become responsive.

        Matches the original Delphi flow:
        - Poll with read_data(0x0001, 10) up to 30 times
        - After attempt 15, try handshake recovery (0x3C,0xC4 then 0x3C,0x03)
        - Abort with error at attempt 29 (0x1D)
        """
        self._progress("reset_wait", 0, RESET_POLL_MAX)

        for attempt in range(RESET_POLL_MAX):
            self._progress("reset_wait", attempt, RESET_POLL_MAX)
            resp = self.read_data(0x0001, RESET_POLL_COUNT, retries=1)
            if resp is not None:
                return True

            time.sleep(RESET_POLL_INTERVAL_S)

            if attempt >= 29:
                log.error("Panel did not respond after %d attempts", attempt + 1)
                return False

            if attempt > 15:
                if self.handshake(0x3C, 0xC4):
                    self.handshake(0x3C, 0x03)

        log.error("Panel did not respond after reset (%d attempts)",
                 RESET_POLL_MAX)
        return False

    def upgrade(self, firmware_data, constants_data=None,
                eeprom_code_data=None, vectors_data=None,
                system_files_data=None, eeprom_raw_data=None):
        """Execute the full firmware upgrade sequence.

        Matches the Delphi RFH tool's upgrade_path_1 (FUN_004717f8):
        1. Enter programming (write to 0xF00A)
        2. Send system files (write to 0xF780)
        3. Write flag to 0xF00B
        4. Close/reopen serial
        5. Send EEPROM code raw (1326 bytes padded to 2000, raw serial)
        6. Close/reopen serial
        7. Transfer firmware in 128-byte raw blocks
        8. End marker, wait for panel reset
        9. Transfer constants (1031 bytes to 0x6140)
        10. Transfer EEPROM code (1470 bytes to 0x6830)
        11. Transfer vectors (390 bytes to 0x7E70)
        12. Transfer options
        13. Exit programming

        Args:
            firmware_data: Raw firmware binary (up to 56KB)
            constants_data: Constants block for step 9
            eeprom_code_data: EEPROM code for step 10
            vectors_data: Interrupt vectors for step 11
            system_files_data: System files for step 2 (162 bytes from fw offset 0xF780)
            eeprom_raw_data: Pre-flash EEPROM code for step 5 (1326 bytes from fw offset 0xE800)

        Returns:
            True on success, False on any error.
        """
        fw_size = len(firmware_data)
        if fw_size > FIRMWARE_FLASH_SIZE:
            log.error("Firmware too large: %d > %d", fw_size, FIRMWARE_FLASH_SIZE)
            return False

        # --- Step 1: Enter programming mode ---
        self._progress("enter_prog", 0, 1)
        log.info("Step 1: Entering programming mode...")
        if not self.write_data(ADDR_ENTER_PROG, b'\x01'):
            log.error("Failed to enter programming mode")
            return False
        self._progress("enter_prog", 1, 1)

        # --- Step 2: Send system files (162 bytes to 0xF780) ---
        if system_files_data:
            log.info("Step 2: Sending system files (%d bytes)...",
                    len(system_files_data))
            if not self.write_data_chunked(ADDR_SYSTEM_FILES, system_files_data):
                log.error("System files transfer failed")
                return False

        # --- Step 3: Write programming flag to 0xF00B ---
        log.info("Step 3: Writing programming flag...")
        if not self.write_data(ADDR_PROG_FLAG_B, b'\x01'):
            log.error("Failed to write programming flag 0xF00B")
            return False

        # --- Step 4: Close and reopen serial at 38400 baud ---
        log.info("Step 4: Switching to 38400 baud for raw transfer...")
        self._reopen_serial(BAUD_RATE_FAST)

        # --- Step 5: Send EEPROM code raw (pre-flash, 2000 bytes) ---
        if eeprom_raw_data:
            log.info("Step 5: Sending pre-flash EEPROM code (%d bytes)...",
                    len(eeprom_raw_data))
            raw_buf = bytearray(EEPROM_RAW_SEND_SIZE)
            raw_buf[:len(eeprom_raw_data)] = eeprom_raw_data
            if not self.send_raw_data(bytes(raw_buf), len(eeprom_raw_data)):
                log.error("Pre-flash EEPROM code transfer failed")
                self.close_serial()
                return False

        # --- Step 6: Sleep, close, sleep, reopen at 38400 baud ---
        # Disassembly at 0x471f60: SleepEx(3000) before close, SleepEx(2000) after
        log.info("Step 6: Waiting before serial reopen...")
        time.sleep(3.0)
        self.close_serial()
        time.sleep(2.0)
        self.ser.baudrate = BAUD_RATE_FAST
        self.ser.open()

        # --- Step 7: Transfer firmware in 128-byte raw blocks ---
        # Always send full 56KB (original always uses FIRMWARE_FLASH_SIZE)
        log.info("Step 7: Transferring firmware (%d bytes, padded to %d)...",
                 fw_size, FIRMWARE_FLASH_SIZE)
        if not self.send_firmware_raw(firmware_data, FIRMWARE_FLASH_SIZE):
            log.error("Firmware transfer failed")
            self.close_serial()
            return False

        # --- Step 8: Wait for panel reset, reopen at 9600 baud ---
        log.info("Step 8: Waiting for panel reset...")
        self.close_serial()
        time.sleep(RESET_WAIT_S)

        self._reopen_serial(BAUD_RATE)
        time.sleep(1.0)

        if not self.wait_for_panel_reset():
            log.error("Panel did not come back after reset")
            return False

        time.sleep(1.0)

        # --- Step 9: Transfer constants (1031 bytes to 0x6140) ---
        if constants_data:
            log.info("Step 9: Transferring constants (%d bytes)...",
                    len(constants_data))
            self._progress("constants", 0, len(constants_data))
            if not self.write_data_chunked(ADDR_CONSTANTS, constants_data):
                log.error("Constants transfer failed")
                return False

        # --- Step 10: Transfer EEPROM code (1470 bytes to 0x6830) ---
        if eeprom_code_data:
            log.info("Step 10: Transferring EEPROM code (%d bytes)...",
                    len(eeprom_code_data))
            self._progress("eeprom_code", 0, len(eeprom_code_data))
            if not self.write_data_chunked(ADDR_EEPROM_CODE, eeprom_code_data):
                log.error("EEPROM code transfer failed")
                return False

        # --- Step 11: Transfer vectors (390 bytes to 0x7E70) ---
        if vectors_data:
            log.info("Step 11: Transferring vectors (%d bytes)...",
                    len(vectors_data))
            self._progress("vectors", 0, len(vectors_data))
            if not self.write_data_chunked(ADDR_VECTORS, vectors_data):
                log.error("Vectors transfer failed")
                return False

        # --- Step 12: Transfer options ---
        # Values extracted from RFH_Kyo32_213_Ita.exe decompilation
        log.info("Step 12: Transferring options...")
        if not self.write_data(ADDR_OPTIONS_1, b'\x00'):
            log.error("Options write to 0x7FFF failed")
            return False
        if not self.write_data(ADDR_OPTIONS_2, b'\x00\x25\xFF'):
            log.error("Options write to 0x0113 failed")
            return False
        if not self.write_data(ADDR_OPTIONS_3, b'\xF0'):
            log.error("Options write to 0x7FFB failed")
            return False

        # --- Step 13: Factory parameters trigger + exit programming ---
        # Disassembly at 0x472842: SleepEx(2000), then mov byte [buf], 0xFF
        log.info("Step 13: Factory parameters trigger...")
        time.sleep(2.0)
        if not self.write_data(ADDR_FACTORY_TRIGGER, b'\xFF'):
            log.warning("Factory trigger write returned no echo (may be normal during reset)")

        log.info("Step 14: Exiting programming mode...")
        self._progress("exit_prog", 0, 1)
        if not self.handshake(0x3C, 0x03):
            log.error("Failed to exit programming mode")
            return False
        self._progress("exit_prog", 1, 1)

        self.close_serial()
        log.info("Firmware upgrade completed successfully!")
        return True
