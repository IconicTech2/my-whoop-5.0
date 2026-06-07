#!/usr/bin/env python3
"""WHOOP 5.0 bond + raw-bytes probe — whoop5_bond_probe.py

Answers two questions:
  1. Does bonding complete? (confirmed write → wait → see if notifications arrive)
  2. What do raw bytes from the 5.0 look like? (SOF byte, length, framing)

Captures raw hex for EVERY notification byte — no frame parser applied,
so nothing is filtered out even if the framing changed.

Usage:
  python whoop5_bond_probe.py <device-UUID>
"""

import asyncio
import struct
import sys
import time
import zlib
from datetime import datetime, timezone

from bleak import BleakClient, BleakScanner

DEVICE = sys.argv[1] if len(sys.argv) > 1 else None

# 5.0 UUIDs (confirmed from GATT dump)
SVC      = "fd4b0001-cce1-4033-93ce-002d5875f58a"
CMD_TO   = "fd4b0002-cce1-4033-93ce-002d5875f58a"
CMD_FROM = "fd4b0003-cce1-4033-93ce-002d5875f58a"
EVENTS   = "fd4b0004-cce1-4033-93ce-002d5875f58a"
DATA     = "fd4b0005-cce1-4033-93ce-002d5875f58a"
MF       = "fd4b0007-cce1-4033-93ce-002d5875f58a"
STD_HR   = "00002a37-0000-1000-8000-00805f9b34fb"
STD_BATT = "00002a19-0000-1000-8000-00805f9b34fb"

raw_log = []   # (ts, char_name, hex_str)
total   = [0]


def _now():
    return datetime.now(timezone.utc).isoformat()


def make_handler(name):
    def handler(_, data):
        raw = bytes(data)
        ts  = _now()
        hex_str = raw.hex()
        raw_log.append((ts, name, hex_str))
        total[0] += 1
        sof = f"SOF=0x{raw[0]:02x}" if raw else "empty"
        print(f"  [{time.strftime('%H:%M:%S')}] {name:12s} len={len(raw):4d}  {sof}  {hex_str[:60]}", flush=True)
    return handler


# ---- inline frame builder (same as discovery script) ----
_CRC8 = [0] * 256
for _i in range(256):
    _b = _i
    for _ in range(8):
        _b = ((_b << 1) ^ 0x07) & 0xFF if _b & 0x80 else (_b << 1) & 0xFF
    _CRC8[_i] = _b


def crc8(data):
    c = 0
    for b in data:
        c = _CRC8[c ^ b]
    return c


def build_frame(cmd_num, payload=b"\x00", seq=10):
    inner  = struct.pack("<BBB", 35, seq, cmd_num) + payload
    length = struct.pack("<H", len(inner) + 4)
    return b"\xaa" + length + struct.pack("<B", crc8(length)) + inner + struct.pack("<L", zlib.crc32(inner) & 0xFFFFFFFF)


async def main():
    if not DEVICE:
        print("Usage: python whoop5_bond_probe.py <device-UUID>"); return

    dev = await BleakScanner.find_device_by_address(DEVICE, timeout=15.0)
    if dev is None:
        print("Device not found"); return

    print(f"Connecting to {dev.name} ({dev.address})...", flush=True)
    async with BleakClient(dev) as client:
        print("Connected.\n", flush=True)

        # Subscribe to everything — custom + standard chars
        for uuid, name in [
            (CMD_FROM, "cmd_from"),
            (EVENTS,   "events"),
            (DATA,     "data"),
            (MF,       "memfault"),
            (STD_HR,   "std_hr"),
            (STD_BATT, "std_batt"),
        ]:
            try:
                await client.start_notify(uuid, make_handler(name))
                print(f"  subscribed: {name}", flush=True)
            except Exception as e:
                print(f"  subscribe {name} FAILED: {e}", flush=True)

        print("\n--- Phase 1: listen 5s before any write (baseline) ---", flush=True)
        await asyncio.sleep(5)
        print(f"  packets received so far: {total[0]}", flush=True)

        print("\n--- Phase 2: confirmed write to trigger bond/encryption ---", flush=True)
        # Write with response=True forces an encrypted link on some devices
        frame = build_frame(26, b"\x00")  # GET_BATTERY_LEVEL
        print(f"  writing frame (response=True): {frame.hex()}", flush=True)
        try:
            await client.write_gatt_char(CMD_TO, frame, response=True)
            print("  write succeeded", flush=True)
        except Exception as e:
            print(f"  write failed: {e}", flush=True)

        print("\n--- Phase 3: wait 10s for bond + data ---", flush=True)
        await asyncio.sleep(10)
        print(f"  packets received so far: {total[0]}", flush=True)

        print("\n--- Phase 4: try GET_CLOCK (cmd 11) ---", flush=True)
        await client.write_gatt_char(CMD_TO, build_frame(11, b"\x00"), response=False)
        await asyncio.sleep(3)

        print("\n--- Phase 5: try GET_HELLO_HARVARD (cmd 35) ---", flush=True)
        await client.write_gatt_char(CMD_TO, build_frame(35, b"\x00"), response=False)
        await asyncio.sleep(3)

        print("\n--- Phase 6: try GET_HELLO (cmd 145) ---", flush=True)
        await client.write_gatt_char(CMD_TO, build_frame(145, b"\x00"), response=False)
        await asyncio.sleep(3)

        print("\n--- Phase 7: write-without-response variant ---", flush=True)
        # Some devices only respond when written without-response
        try:
            await client.write_gatt_char(CMD_TO, build_frame(26, b"\x00"), response=False)
            print("  write-no-response succeeded", flush=True)
        except Exception as e:
            print(f"  write-no-response failed: {e}", flush=True)
        await asyncio.sleep(5)

        print(f"\n=== SUMMARY ===")
        print(f"  Total raw notifications received: {total[0]}")
        if raw_log:
            print(f"\n  All captures:")
            for ts, name, hex_str in raw_log:
                print(f"    [{ts}] {name}: {hex_str}")
        else:
            print("\n  ZERO bytes received — device is either:")
            print("    (a) not bonded / not encrypted with this host")
            print("    (b) waiting for a different handshake trigger")
            print("    (c) requires the official WHOOP app to establish the session first")

asyncio.run(main())
