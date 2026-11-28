# pn532_i2c.py - Lightweight PN532 I2C Driver for MicroPython (ESP32-C3)
import time
from machine import Pin

PN532_I2C_ADDRESS = 0x24

PN532_PREAMBLE = 0x00
PN532_STARTCODE1 = 0x00
PN532_STARTCODE2 = 0xFF
PN532_POSTAMBLE = 0x00

PN532_HOSTTOPN532 = 0xD4
PN532_PN532TOHOST = 0xD5

PN532_COMMAND_GETFIRMWAREVERSION = 0x02
PN532_COMMAND_SAMCONFIGURATION = 0x14
PN532_COMMAND_INLISTPASSIVETARGET = 0x4A
PN532_COMMAND_INDATAEXCHANGE = 0x40

NTAG_CMD_READ = 0x30
NTAG_CMD_WRITE = 0xA2

PN532_ACK = b'\x00\x00\xff\x00\xff\x00'

class PN532_I2C:
    def __init__(self, i2c, irq_pin=None, rst_pin=None, addr=PN532_I2C_ADDRESS):
        self.i2c = i2c
        self.addr = addr
        self.irq = Pin(irq_pin, Pin.IN, Pin.PULL_UP) if irq_pin is not None else None
        self.rst = Pin(rst_pin, Pin.OUT) if rst_pin is not None else None
        if self.rst:
            self.reset()

    def reset(self):
        self.rst.value(0)
        time.sleep_ms(100)
        self.rst.value(1)
        time.sleep_ms(400)

    def _wait_ready(self, timeout_ms=1000):
        start = time.ticks_ms()
        while time.ticks_diff(time.ticks_ms(), start) < timeout_ms:
            if self.irq is not None:
                if self.irq.value() == 0:
                    return True
            else:
                try:
                    status = self.i2c.readfrom(self.addr, 1)
                    if status and (status[0] & 0x01):
                        return True
                except OSError:
                    pass
            time.sleep_ms(10)
        return False

    def _write_frame(self, data):
        length = len(data)
        lcs = (~length + 1) & 0xFF
        frame = bytearray([
            PN532_PREAMBLE,
            PN532_STARTCODE1,
            PN532_STARTCODE2,
            length,
            lcs
        ])
        frame.extend(data)
        dcs = (~sum(data) + 1) & 0xFF
        frame.append(dcs)
        frame.append(PN532_POSTAMBLE)
        self.i2c.writeto(self.addr, frame)

    def _read_frame(self, length):
        # First byte over I2C is status byte (0x01 = ready)
        raw = self.i2c.readfrom(self.addr, length + 2)
        if raw[0] != 0x01:
            raise RuntimeError("PN532 not ready during read")
        data = raw[1:]
        if data[0:3] != b'\x00\x00\xff':
            raise RuntimeError("Invalid preamble")
        frame_len = data[3]
        if ((frame_len + data[4]) & 0xFF) != 0:
            raise RuntimeError("Invalid length checksum")
        payload = data[5:5 + frame_len]
        if ((sum(payload) + data[5 + frame_len]) & 0xFF) != 0:
            raise RuntimeError("Invalid data checksum")
        return payload

    def call_function(self, command, params=b'', response_len=32, timeout_ms=1000):
        data = bytearray([PN532_HOSTTOPN532, command]) + bytearray(params)
        self._write_frame(data)
        if not self._wait_ready(timeout_ms):
            return None
        ack = self.i2c.readfrom(self.addr, 7)
        if ack[1:7] != PN532_ACK:
            raise RuntimeError("Missing ACK from PN532")
        if not self._wait_ready(timeout_ms):
            return None
        res = self._read_frame(response_len + 8)
        if res[0] != PN532_PN532TOHOST or res[1] != (command + 1):
            raise RuntimeError("Unexpected command response")
        return res[2:]

    def get_firmware_version(self):
        res = self.call_function(PN532_COMMAND_GETFIRMWAREVERSION, response_len=4)
        if not res:
            return None
        return (res[0], res[1], res[2], res[3])

    def SAM_configuration(self):
        # Normal mode (0x01), timeout 50ms*20=1s (0x14), use IRQ (0x01)
        res = self.call_function(PN532_COMMAND_SAMCONFIGURATION, b'\x01\x14\x01', response_len=2)
        return res is not None

    def read_passive_target(self, timeout_ms=500):
        # Max 1 target, 106 kbps type A (ISO14443A)
        res = self.call_function(PN532_COMMAND_INLISTPASSIVETARGET, b'\x01\x00', response_len=24, timeout_ms=timeout_ms)
        if not res or res[0] < 1:
            return None
        uid_len = res[5]
        uid = bytes(res[6:6 + uid_len])
        return uid

    def ntag2xx_read_block(self, block_number):
        # Reads 16 bytes (4 pages starting at block_number)
        res = self.call_function(PN532_COMMAND_INDATAEXCHANGE, bytes([0x01, NTAG_CMD_READ, block_number]), response_len=18)
        if not res or res[0] != 0x00:
            return None
        return bytes(res[1:17])

    def ntag2xx_write_block(self, block_number, data4):
        if len(data4) != 4:
            raise ValueError("NTAG write requires exactly 4 bytes")
        cmd = bytes([0x01, NTAG_CMD_WRITE, block_number]) + bytes(data4)
        res = self.call_function(PN532_COMMAND_INDATAEXCHANGE, cmd, response_len=4)
        return res is not None and res[0] == 0x00
