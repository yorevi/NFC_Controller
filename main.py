# main.py - ESP32-C3 Super Mini BLE + PN532 NDEF Bridge
import bluetooth
import json
import struct
import time
from machine import Pin, SoftI2C
from micropython import const
from pn532_i2c import PN532_I2C

# Wiring Pinout (Avoids GPIO 8 onboard LED)
PIN_SDA = 4
PIN_SCL = 5
PIN_IRQ = 6
PIN_RST = 7

# Nordic UART Service (NUS) UUIDs
_NUS_UUID = bluetooth.UUID("6E400001-B5A3-F393-E0A9-E50E24DCCA9E")
_NUS_RX = (bluetooth.UUID("6E400002-B5A3-F393-E0A9-E50E24DCCA9E"), bluetooth.FLAG_WRITE | bluetooth.FLAG_WRITE_NO_RESPONSE)
_NUS_TX = (bluetooth.UUID("6E400003-B5A3-F393-E0A9-E50E24DCCA9E"), bluetooth.FLAG_NOTIFY)
_NUS_SERVICE = (_NUS_UUID, (_NUS_TX, _NUS_RX))

_IRQ_CENTRAL_CONNECT = const(1)
_IRQ_CENTRAL_DISCONNECT = const(2)
_IRQ_GATTS_WRITE = const(3)

class BLENFCBridge:
    def __init__(self, pn532):
        self.pn532 = pn532
        self.ble = bluetooth.BLE()
        self.ble.active(True)
        self.ble.irq(self._irq)
        ((self.tx_handle, self.rx_handle),) = self.ble.gatts_register_services((_NUS_SERVICE,))
        self.connections = set()
        self.rx_buffer = ""
        self._advertise()

    def _advertise(self, name="ESP32-NFC-Bridge"):
        name_bytes = name.encode("utf-8")
        adv = bytearray(b'\x02\x01\x06') + bytearray([len(name_bytes) + 1, 0x09]) + name_bytes
        self.ble.gap_advertise(100_000, adv_data=adv)

    def _irq(self, event, data):
        if event == _IRQ_CENTRAL_CONNECT:
            conn_handle, _, _ = data
            self.connections.add(conn_handle)
        elif event == _IRQ_CENTRAL_DISCONNECT:
            conn_handle, _, _ = data
            self.connections.discard(conn_handle)
            self._advertise()
        elif event == _IRQ_GATTS_WRITE:
            conn_handle, value_handle = data
            if value_handle == self.rx_handle:
                chunk = self.ble.gatts_read(self.rx_handle).decode("utf-8", "ignore")
                self.rx_buffer += chunk
                while "\n" in self.rx_buffer:
                    line, self.rx_buffer = self.rx_buffer.split("\n", 1)
                    if line.strip():
                        self._handle_command(line.strip())

    def send_json(self, obj):
        msg = (json.dumps(obj) + "\n").encode("utf-8")
        # Chunk into 20-byte BLE MTU-safe packets
        for conn in self.connections:
            for i in range(0, len(msg), 20):
                self.ble.gatts_notify(conn, self.tx_handle, msg[i:i+20])
                time.sleep_ms(12)

    def _detect_tag_info(self):
        uid = self.pn532.read_passive_target(timeout_ms=600)
        if not uid:
            return None, None, None
        cc = self.pn532.ntag2xx_read_block(3)
        if not cc:
            return uid, "Unknown", 0
        # CC[2] * 8 gives user memory size: 0x12 -> 144B (NTAG213), 0x3E -> 496B (NTAG215)
        mem_size = cc[2] * 8
        if cc[2] == 0x12:
            tag_type = "NTAG213 (144B)"
            max_page = 39
        elif cc[2] == 0x3E:
            tag_type = "NTAG215 (504B)"
            max_page = 129
        elif cc[2] == 0x6D:
            tag_type = "NTAG216 (888B)"
            max_page = 225
        else:
            tag_type = "NTAG/Mifare (" + str(mem_size) + "B)"
            max_page = 39
        return uid, tag_type, max_page

    def _read_ndef_tlv(self, max_page):
        raw = bytearray()
        for page in range(4, min(max_page + 1, 130), 4):
            block = self.pn532.ntag2xx_read_block(page)
            if not block:
                break
            raw.extend(block)
            if 0xFE in block:
                break
        idx = 0
        while idx < len(raw):
            t = raw[idx]
            if t == 0x00:
                idx += 1
                continue
            if t == 0xFE:
                break
            if idx + 1 >= len(raw):
                break
            length = raw[idx + 1]
            idx += 2
            if length == 0xFF:
                if idx + 2 > len(raw):
                    break
                length = (raw[idx] << 8) | raw[idx + 1]
                idx += 2
            if t == 0x03:
                return bytes(raw[idx:idx + length])
            idx += length
        return b""

    def _write_ndef_tlv(self, ndef_bytes, max_page):
        tlv = bytearray([0x03])
        nlen = len(ndef_bytes)
        if nlen < 0xFF:
            tlv.append(nlen)
        else:
            tlv.append(0xFF)
            tlv.extend(struct.pack(">H", nlen))
        tlv.extend(ndef_bytes)
        tlv.append(0xFE)
        while len(tlv) % 4 != 0:
            tlv.append(0x00)
        pages_needed = len(tlv) // 4
        if 4 + pages_needed - 1 > max_page:
            return False, "Payload exceeds tag capacity"
        for i in range(pages_needed):
            chunk = tlv[i*4:(i+1)*4]
            if not self.pn532.ntag2xx_write_block(4 + i, chunk):
                return False, "Write failed at page " + str(4 + i)
        return True, "OK"

    def _handle_command(self, line):
        try:
            req = json.loads(line)
        except Exception as e:
            self.send_json({"status": "error", "msg": "Invalid JSON"})
            return

        cmd = req.get("cmd", "")
        if cmd == "ping":
            fw = self.pn532.get_firmware_version()
            self.send_json({"status": "ok", "cmd": "ping", "fw": list(fw) if fw else None})

        elif cmd == "scan":
            uid, tag_type, max_page = self._detect_tag_info()
            if not uid:
                self.send_json({"status": "error", "cmd": "scan", "msg": "No tag detected"})
                return
            ndef_raw = self._read_ndef_tlv(max_page)
            self.send_json({
                "status": "ok",
                "cmd": "scan",
                "uid": ":".join("{:02X}".format(b) for b in uid),
                "tag_type": tag_type,
                "ndef_hex": ndef_raw.hex()
            })

        elif cmd == "write":
            uid, tag_type, max_page = self._detect_tag_info()
            if not uid:
                self.send_json({"status": "error", "cmd": "write", "msg": "No tag detected"})
                return
            ndef_hex = req.get("ndef_hex", "")
            ndef_bytes = bytes.fromhex(ndef_hex)
            ok, msg = self._write_ndef_tlv(ndef_bytes, max_page)
            if ok:
                self.send_json({"status": "ok", "cmd": "write", "msg": "NDEF written successfully"})
            else:
                self.send_json({"status": "error", "cmd": "write", "msg": msg})

        elif cmd == "erase":
            uid, tag_type, max_page = self._detect_tag_info()
            if not uid:
                self.send_json({"status": "error", "cmd": "erase", "msg": "No tag detected"})
                return
            # Write empty NDEF TLV (03 00 FE 00) to page 4
            ok = self.pn532.ntag2xx_write_block(4, b'\x03\x00\xFE\x00')
            self.send_json({"status": "ok" if ok else "error", "cmd": "erase", "msg": "Tag erased" if ok else "Erase failed"})

        elif cmd == "set_password":
            uid, tag_type, max_page = self._detect_tag_info()
            if not uid:
                self.send_json({"status": "error", "cmd": "set_password", "msg": "No tag detected"})
                return
            pwd_hex = req.get("pwd_hex", "")
            pack_hex = req.get("pack_hex", "0000")
            if len(pwd_hex) != 8 or len(pack_hex) != 4:
                self.send_json({"status": "error", "cmd": "set_password", "msg": "PWD must be 4 bytes (8 hex) & PACK 2 bytes (4 hex)"})
                return
            # NTAG213 config starts at page 41 (PWD=43, PACK=44, CFG0=41, CFG1=42)
            # NTAG215 config starts at page 131 (PWD=133, PACK=134, CFG0=131, CFG1=132)
            cfg_base = 131 if "215" in tag_type else 41
            pwd_bytes = bytes.fromhex(pwd_hex)
            pack_bytes = bytes.fromhex(pack_hex) + b'\x00\x00'
            ok1 = self.pn532.ntag2xx_write_block(cfg_base + 2, pwd_bytes)
            ok2 = self.pn532.ntag2xx_write_block(cfg_base + 3, pack_bytes)
            # Set AUTH0 in CFG0 (byte 3) to page 0x04 so user memory requires password
            cfg0 = self.pn532.ntag2xx_read_block(cfg_base)
            ok3 = False
            if cfg0:
                new_cfg0 = bytes([cfg0[0], cfg0[1], cfg0[2], 0x04])
                ok3 = self.pn532.ntag2xx_write_block(cfg_base, new_cfg0)
            if ok1 and ok2 and ok3:
                self.send_json({"status": "ok", "cmd": "set_password", "msg": "Password protection enabled from page 4"})
            else:
                self.send_json({"status": "error", "cmd": "set_password", "msg": "Failed writing config pages"})

        elif cmd == "lock_permanent":
            uid, tag_type, max_page = self._detect_tag_info()
            if not uid:
                self.send_json({"status": "error", "cmd": "lock_permanent", "msg": "No tag detected"})
                return
            # Static lock bytes are in page 2 (bytes 2 and 3)
            p2 = self.pn532.ntag2xx_read_block(2)
            if not p2:
                self.send_json({"status": "error", "cmd": "lock_permanent", "msg": "Failed reading page 2"})
                return
            locked_p2 = bytes([p2[0], p2[1], 0xFF, 0xFF])
            ok = self.pn532.ntag2xx_write_block(2, locked_p2)
            self.send_json({"status": "ok" if ok else "error", "cmd": "lock_permanent", "msg": "Tag permanently locked (read-only)" if ok else "Lock failed"})

        else:
            self.send_json({"status": "error", "msg": "Unknown command"})

def main():
    print("Initializing I2C & PN532...")
    i2c = SoftI2C(scl=Pin(PIN_SCL), sda=Pin(PIN_SDA), freq=100000)
    nfc = PN532_I2C(i2c, irq_pin=PIN_IRQ, rst_pin=PIN_RST)
    fw = nfc.get_firmware_version()
    if fw:
        print("PN532 Found! Firmware:", fw)
        nfc.SAM_configuration()
    else:
        print("ERROR: PN532 not detected on I2C! Check wiring & DIP switch.")
    bridge = BLENFCBridge(nfc)
    print("BLE Advertising as 'ESP32-NFC-Bridge'...")
    while True:
        time.sleep_ms(200)

if __name__ == "__main__":
    main()
