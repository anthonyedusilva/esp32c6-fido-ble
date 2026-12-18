#!/usr/bin/env python3
"""
Bridge FIDO2 BLE (ESP32C6-FIDO2) -> Linux Virtual USB HID (/dev/uhid)
Permite usar a chave FIDO2 BLE no Chrome/Firefox/libfido2/SSH no Linux.
Uso: sudo python3 fido2_ble_uhid.py
"""
import asyncio
import glob
import os
import struct
import sys
import threading
import time

# Permite que `sudo python3` encontre pacotes instalados com `pip install --user`
if os.environ.get("SUDO_USER"):
    user_site = glob.glob(f"/home/{os.environ['SUDO_USER']}/.local/lib/python*/site-packages")
    for p in user_site:
        if p not in sys.path:
            sys.path.insert(0, p)

from bleak import BleakClient, BleakScanner

FIDO_SVC_UUID     = "0000fffd-0000-1000-8000-00805f9b34fb"
FIDO_CTRL_PT_UUID = "f1d0fff1-deaa-ecee-b42f-c9ba7ed623bb"
FIDO_STATUS_UUID  = "f1d0fff2-deaa-ecee-b42f-c9ba7ed623bb"

# UHID constants
UHID_CREATE2  = 11
UHID_DESTROY  = 1
UHID_OUTPUT   = 6
UHID_INPUT2   = 12

BUS_USB = 0x03

# Standard FIDO2 HID Report Descriptor (64 bytes IN, 64 bytes OUT)
FIDO_REPORT_DESC = bytes([
    0x06, 0xD0, 0xF1,  # Usage Page (FIDO Alliance)
    0x09, 0x01,        # Usage (U2F Authenticator Device)
    0xA1, 0x01,        # Collection (Application)
    0x09, 0x20,        #   Usage (Input Report Data)
    0x15, 0x00,        #   Logical Minimum (0)
    0x26, 0xFF, 0x00,  #   Logical Maximum (255)
    0x75, 0x08,        #   Report Size (8)
    0x95, 0x40,        #   Report Count (64)
    0x81, 0x02,        #   Input (Data, Var, Abs)
    0x09, 0x21,        #   Usage (Output Report Data)
    0x15, 0x00,        #   Logical Minimum (0)
    0x26, 0xFF, 0x00,  #   Logical Maximum (255)
    0x75, 0x08,        #   Report Size (8)
    0x95, 0x40,        #   Report Count (64)
    0x91, 0x02,        #   Output (Data, Var, Abs)
    0xC0               # End Collection
])

# CTAPHID commands
CTAPHID_PING      = 0x81
CTAPHID_MSG       = 0x83
CTAPHID_INIT      = 0x86
CTAPHID_CBOR      = 0x90
CTAPHID_KEEPALIVE = 0xBB
CTAPHID_ERROR     = 0xBF
BROADCAST_CID     = 0xFFFFFFFF

# FIDO BLE commands
BLE_CMD_PING      = 0x81
BLE_CMD_KEEPALIVE = 0x82
BLE_CMD_MSG       = 0x83


class FidoBleBridge:
    def __init__(self, uhid_fd: int, client: BleakClient):
        self.uhid_fd = uhid_fd
        self.client = client
        self.next_cid = 0x00000001
        self.loop = asyncio.get_running_loop()
        self.ble_lock = asyncio.Lock()

        # CTAPHID RX state
        self.hid_rx_cid = 0
        self.hid_rx_cmd = 0
        self.hid_rx_len = 0
        self.hid_rx_buf = bytearray()
        self.hid_rx_seq = 0

        # BLE RX state
        self.ble_rx_cmd = 0
        self.ble_rx_len = 0
        self.ble_rx_buf = bytearray()
        self.ble_rx_seq = 0
        self.ble_rx_active = False
        self.active_cid = 0

    def send_hid_packet(self, cid: int, cmd: int, payload: bytes):
        # Send 64-byte CTAPHID packets via UHID_INPUT2
        offset = 0
        first = min(len(payload), 64 - 7)
        pkt = struct.pack(">IBH", cid, cmd, len(payload)) + payload[:first]
        pkt = pkt.ljust(64, b"\x00")
        self._uhid_input(pkt)
        offset += first

        seq = 0
        while offset < len(payload):
            chunk = min(len(payload) - offset, 64 - 5)
            pkt = struct.pack(">IB", cid, seq) + payload[offset:offset + chunk]
            pkt = pkt.ljust(64, b"\x00")
            self._uhid_input(pkt)
            offset += chunk
            seq += 1

    def _uhid_input(self, report: bytes):
        # struct uhid_event { uint32_t type; struct uhid_input2_req { uint16_t size; uint8_t data[4096]; } }
        ev = struct.pack("<IH", UHID_INPUT2, len(report)) + report.ljust(4096, b"\x00")
        os.write(self.uhid_fd, ev)

    def on_ble_notify(self, _sender, data: bytearray):
        if not data:
            return
        if data[0] & 0x80:
            if len(data) < 3:
                return
            self.ble_rx_cmd = data[0]
            self.ble_rx_len = (data[1] << 8) | data[2]
            self.ble_rx_buf = bytearray(data[3:3 + self.ble_rx_len])
            self.ble_rx_seq = 0
            self.ble_rx_active = len(self.ble_rx_buf) < self.ble_rx_len
        else:
            if not self.ble_rx_active:
                return
            seq = data[0] & 0x7F
            if seq != self.ble_rx_seq:
                self.ble_rx_active = False
                return
            self.ble_rx_seq += 1
            rem = self.ble_rx_len - len(self.ble_rx_buf)
            self.ble_rx_buf.extend(data[1:1 + rem])
            self.ble_rx_active = len(self.ble_rx_buf) < self.ble_rx_len

        if not self.ble_rx_active and len(self.ble_rx_buf) == self.ble_rx_len:
            cmd = self.ble_rx_cmd
            payload = bytes(self.ble_rx_buf)
            sub = f" status=0x{payload[0]:02X}" if (cmd == BLE_CMD_MSG and payload) else ""
            print(f"[BLE -> HID] cmd=0x{cmd:02X} len={len(payload)}{sub}")
            if cmd == BLE_CMD_KEEPALIVE:
                self.send_hid_packet(self.active_cid, CTAPHID_KEEPALIVE, payload)
            elif cmd == BLE_CMD_MSG:
                self.send_hid_packet(self.active_cid, CTAPHID_CBOR, payload)
            elif cmd == BLE_CMD_PING:
                self.send_hid_packet(self.active_cid, CTAPHID_PING, payload)

    async def send_ble_frame(self, cmd: int, payload: bytes):
        async with self.ble_lock:
            mtu = min(max(20, self.client.mtu_size - 3), 64)
            sub = f" ctap=0x{payload[0]:02X}" if payload else ""
            print(f"[HID -> BLE] cmd=0x{cmd:02X} len={len(payload)}{sub} mtu={self.client.mtu_size}")
            first = min(len(payload), mtu - 3)
            pkt = struct.pack(">BH", cmd, len(payload)) + payload[:first]
            await self.client.write_gatt_char(FIDO_CTRL_PT_UUID, pkt, response=True)
            offset = first
            seq = 0
            while offset < len(payload):
                await asyncio.sleep(0.002)
                chunk = min(len(payload) - offset, mtu - 1)
                pkt = bytes([seq & 0x7F]) + payload[offset:offset + chunk]
                await self.client.write_gatt_char(FIDO_CTRL_PT_UUID, pkt, response=True)
                offset += chunk
                seq += 1

    def on_hid_output(self, report: bytes):
        if len(report) < 7:
            return
        cid, cmd_or_seq = struct.unpack(">IB", report[:5])
        if cmd_or_seq & 0x80:
            self.hid_rx_cid = cid
            self.hid_rx_cmd = cmd_or_seq
            self.hid_rx_len = struct.unpack(">H", report[5:7])[0]
            self.hid_rx_buf = bytearray(report[7:7 + min(57, self.hid_rx_len)])
            self.hid_rx_seq = 0
        else:
            if cid != self.hid_rx_cid:
                return
            rem = self.hid_rx_len - len(self.hid_rx_buf)
            self.hid_rx_buf.extend(report[5:5 + min(59, rem)])
            self.hid_rx_seq += 1

        if len(self.hid_rx_buf) < self.hid_rx_len:
            return

        payload = bytes(self.hid_rx_buf[:self.hid_rx_len])
        if self.hid_rx_cmd == CTAPHID_INIT and self.hid_rx_cid == BROADCAST_CID:
            new_cid = self.next_cid
            self.next_cid += 1
            # Nonce(8) + CID(4) + Proto(1=2) + Maj(1) + Min(1) + Build(1) + Caps(1=0x04 CBOR)
            rsp = payload[:8] + struct.pack(">IBBBBB", new_cid, 2, 1, 0, 0, 0x04)
            self.send_hid_packet(BROADCAST_CID, CTAPHID_INIT, rsp)
        elif self.hid_rx_cmd == CTAPHID_CBOR:
            self.active_cid = self.hid_rx_cid
            fut = asyncio.run_coroutine_threadsafe(self.send_ble_frame(BLE_CMD_MSG, payload), self.loop)
            fut.add_done_callback(lambda f: f.exception() and print(f"[ERRO BLE] {f.exception()}"))
        elif self.hid_rx_cmd == CTAPHID_PING:
            self.active_cid = self.hid_rx_cid
            fut = asyncio.run_coroutine_threadsafe(self.send_ble_frame(BLE_CMD_PING, payload), self.loop)
            fut.add_done_callback(lambda f: f.exception() and print(f"[ERRO BLE] {f.exception()}"))


def create_uhid_device(fd: int):
    name = b"ESP32C6-FIDO2-Virtual".ljust(128, b"\x00")
    phys = b"".ljust(64, b"\x00")
    uniq = b"ESP32C6FIDO2".ljust(64, b"\x00")
    rd_size = len(FIDO_REPORT_DESC)
    # uhid_create2_req: name[128], phys[64], uniq[64], rd_size(u16), bus(u16), vendor(u32), product(u32), version(u32), country(u32), rd_data[4096]
    req = (
        struct.pack("<I", UHID_CREATE2)
        + name + phys + uniq
        + struct.pack("<HHIIII", rd_size, BUS_USB, 0x1209, 0xF1D0, 1, 0)
        + FIDO_REPORT_DESC.ljust(4096, b"\x00")
    )
    os.write(fd, req)


async def run_once():
    print("Procurando dispositivo BLE 'ESP32C6-FIDO2'...")
    device = await BleakScanner.find_device_by_filter(
        lambda d, ad: (d.name and "ESP32C6-FIDO2" in d.name) or FIDO_SVC_UUID in (ad.service_uuids or []),
        timeout=10.0
    )
    if not device:
        return

    print(f"Conectando a {device.name} ({device.address})...")
    async with BleakClient(device, timeout=20.0) as client:
        try:
            await client.pair()
            print("Pareamento BLE OK!")
        except Exception as e:
            print(f"Aviso pair(): {e}")

        uhid_fd = os.open("/dev/uhid", os.O_RDWR)
        create_uhid_device(uhid_fd)
        print("Dispositivo virtual FIDO2 HID criado em /dev/uhid!")

        try:
            bridge = FidoBleBridge(uhid_fd, client)
            await client.start_notify(FIDO_STATUS_UUID, bridge.on_ble_notify)
            try:
                await client._backend._acquire_mtu()
            except Exception:
                pass
            print(f"Ponte ativa! (MTU={client.mtu_size}) Agora voce pode usar o Chrome/Firefox/fido2-token no Linux.")

            def uhid_reader():
                while True:
                    try:
                        data = os.read(uhid_fd, 4380)
                        if len(data) >= 4:
                            ev_type = struct.unpack("<I", data[:4])[0]
                            if ev_type == UHID_OUTPUT and len(data) >= 4 + 4096 + 3:
                                size = struct.unpack("<H", data[4 + 4096:4 + 4096 + 2])[0]
                                report = data[4:4 + size]
                                if len(report) == 65 and report[0] == 0x00:
                                    report = report[1:]
                                bridge.on_hid_output(report)
                    except OSError:
                        break

            t = threading.Thread(target=uhid_reader, daemon=True)
            t.start()

            while client.is_connected:
                await asyncio.sleep(1)
        finally:
            os.write(uhid_fd, struct.pack("<I", UHID_DESTROY))
            os.close(uhid_fd)


async def main():
    if os.geteuid() != 0:
        print("Execute com sudo: sudo python3 fido2_ble_uhid.py")
        sys.exit(1)

    while True:
        try:
            await run_once()
        except Exception as e:
            print(f"Conexao BLE encerrada/erro: {e}")
        await asyncio.sleep(3)


if __name__ == "__main__":
    asyncio.run(main())
