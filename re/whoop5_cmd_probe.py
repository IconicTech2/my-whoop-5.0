#!/usr/bin/env python3
"""WHOOP 5.0 command probe — whoop5_cmd_probe.py

Now that we know the 5.0 uses an 8-byte header instead of 4-byte:
  4.0: [0xAA][len_lo][len_hi][crc8(len)][type][seq][cmd][payload...][crc32]
  5.0: [0xAA][0x01][len_lo][len_hi][4B ?][type][seq][cmd][payload...][crc32]

This script tries multiple variants of the 4 unknown header bytes to find
which one the strap responds to, then probes the command surface.

Also collects all raw notifications to see if bytes 4-7 are constant.

Usage:  python whoop5_cmd_probe.py DAEE19B6-FCFF-19DB-8651-FC4B07B9405D
"""

import asyncio, struct, sys, time, zlib, json
from datetime import datetime, timezone

from bleak import BleakClient, BleakScanner

DEVICE = sys.argv[1] if len(sys.argv) > 1 else None

CMD_TO   = "fd4b0002-cce1-4033-93ce-002d5875f58a"
CMD_FROM = "fd4b0003-cce1-4033-93ce-002d5875f58a"
EVENTS   = "fd4b0004-cce1-4033-93ce-002d5875f58a"
DATA     = "fd4b0005-cce1-4033-93ce-002d5875f58a"
MF       = "fd4b0007-cce1-4033-93ce-002d5875f58a"

capture   = []
resp_q    = asyncio.Queue()
total     = [0]

PACKET_TYPES = {35:"COMMAND",36:"COMMAND_RESPONSE",37:"PUFFIN_CMD",38:"PUFFIN_RESP",
                40:"REALTIME_DATA",43:"REALTIME_RAW",47:"HISTORICAL",48:"EVENT",
                49:"METADATA",50:"CONSOLE",51:"IMU_STREAM",52:"HIST_IMU",
                53:"PUFFIN_EVENTS",54:"PUFFIN_FROM_STRAP",55:"PUFFIN_CONSOLE",56:"PUFFIN_META"}

def _now():
    return datetime.now(timezone.utc).isoformat()


def parse_5x(raw: bytes):
    """Parse using 5.0 format: [0xAA][ver][len u16 LE][4B hdr][inner...][crc32]"""
    if len(raw) < 12 or raw[0] != 0xAA:
        return None
    ver     = raw[1]
    length  = struct.unpack_from("<H", raw, 2)[0]
    hdr_ext = raw[4:8]
    if len(raw) < 8 + length:
        return None
    inner   = raw[8:8 + length - 4]
    crc32v  = struct.unpack_from("<L", raw, 8 + length - 4)[0]
    actual  = zlib.crc32(inner) & 0xFFFFFFFF
    if crc32v != actual:
        return None  # CRC mismatch
    if len(inner) < 3:
        return None
    return {
        "ver": ver,
        "length": length,
        "hdr_ext": hdr_ext.hex(),
        "type": inner[0],
        "seq":  inner[1],
        "cmd":  inner[2],
        "payload": inner[3:].hex(),
        "crc_ok": True,
    }


def make_handler(name):
    def handler(_, data):
        raw  = bytes(data)
        ts   = _now()
        parsed = parse_5x(raw)
        capture.append({"ts": ts, "char": name, "hex": raw.hex(), "parsed": parsed})
        total[0] += 1
        sof = f"0x{raw[0]:02x}" if raw else "?"
        pname = ""
        if parsed:
            t = parsed["type"]
            pname = f" [{PACKET_TYPES.get(t, f'TYPE_{t}')} seq={parsed['seq']} cmd={parsed['cmd']} ext={parsed['hdr_ext']}]"
            if name == "cmd_from":
                resp_q.put_nowait((raw, parsed))
        print(f"  [{time.strftime('%H:%M:%S')}] {name:12s} len={len(raw):4d} sof={sof}{pname}", flush=True)
    return handler


# ---- Frame builders ----

_CRC8 = [0]*256
for _i in range(256):
    _b = _i
    for _ in range(8):
        _b = ((_b<<1)^0x07)&0xFF if _b&0x80 else (_b<<1)&0xFF
    _CRC8[_i] = _b

def crc8(d):
    c = 0
    for b in d: c = _CRC8[c^b]
    return c


def build_4x(cmd_num, payload=b"\x00", seq=10):
    """Original 4.0 frame format."""
    inner  = struct.pack("<BBB", 35, seq, cmd_num) + payload
    length = struct.pack("<H", len(inner) + 4)
    return b"\xaa" + length + struct.pack("B", crc8(length)) + inner + struct.pack("<L", zlib.crc32(inner)&0xFFFFFFFF)


def build_5x(cmd_num, payload=b"\x00", seq=10, hdr_ext=bytes(4)):
    """5.0 frame: 8-byte header with version + extended 4B."""
    inner  = struct.pack("<BBB", 35, seq, cmd_num) + payload
    length = len(inner) + 4
    hdr    = bytes([0xAA, 0x01]) + struct.pack("<H", length) + hdr_ext
    return hdr + inner + struct.pack("<L", zlib.crc32(inner)&0xFFFFFFFF)


async def wait_resp(cmd_num, timeout=2.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            _, p = await asyncio.wait_for(resp_q.get(), timeout=deadline-time.monotonic())
            if p and p["cmd"] == cmd_num:
                return p
        except asyncio.TimeoutError:
            break
    return None


async def probe_cmd(client, label, frame, cmd_num, wait=2.0):
    while not resp_q.empty():
        resp_q.get_nowait()
    await client.write_gatt_char(CMD_TO, frame, response=False)
    resp = await wait_resp(cmd_num, timeout=wait)
    status = "no_resp"
    if resp:
        pay = bytes.fromhex(resp["payload"])
        status = {1:"ok",3:"unsupported",0:"empty"}.get(pay[1] if len(pay)>1 else None, f"0x{pay[1]:02x}" if len(pay)>1 else "?")
    print(f"    {label:50s} -> {status}", flush=True)
    return resp


async def main():
    if not DEVICE:
        print("Usage: python whoop5_cmd_probe.py <device-UUID>"); return

    dev = await BleakScanner.find_device_by_address(DEVICE, timeout=15.0)
    if dev is None:
        print("Device not found"); return

    print(f"Connecting to {dev.name}...", flush=True)
    async with BleakClient(dev) as client:
        print("Connected.\n", flush=True)

        for uuid, name in [(CMD_FROM,"cmd_from"),(EVENTS,"events"),(DATA,"data"),(MF,"memfault")]:
            try:
                await client.start_notify(uuid, make_handler(name))
            except Exception as e:
                print(f"  subscribe {name} failed: {e}", flush=True)

        # Trigger bond via confirmed write
        print("=== Bond trigger ===")
        await client.write_gatt_char(CMD_TO, build_4x(26), response=True)
        await asyncio.sleep(3)
        print(f"  packets so far: {total[0]}\n")

        # ----------------------------------------------------------------
        # Phase 1: find which header format the 5.0 accepts
        # ----------------------------------------------------------------
        print("=== Phase 1: Identify working header format (GET_BATTERY_LEVEL) ===")

        HDR_VARIANTS = [
            ("zeros",         bytes(4)),
            ("obs 01002081",  bytes([0x01,0x00,0x20,0x81])),
            ("obs 00012081",  bytes([0x00,0x01,0x20,0x81])),
            ("obs 81200100",  bytes([0x81,0x20,0x01,0x00])),
            ("FF FF FF FF",   bytes([0xFF,0xFF,0xFF,0xFF])),
            ("01 00 00 00",   bytes([0x01,0x00,0x00,0x00])),
        ]

        working_ext = None
        for label, ext in HDR_VARIANTS:
            frame = build_5x(26, b"\x00", hdr_ext=ext)
            resp = await probe_cmd(client, f"5.0 GET_BATTERY_LEVEL hdr={label}", frame, 26, wait=2.0)
            if resp:
                working_ext = ext
                print(f"  *** WORKING header extension: {ext.hex()} ***", flush=True)
                break
            await asyncio.sleep(0.3)

        # Also try 4.0 format
        resp_4x = await probe_cmd(client, "4.0 GET_BATTERY_LEVEL (original format)", build_4x(26), 26, wait=2.0)
        if resp_4x:
            print("  *** 4.0 format ALSO works! ***", flush=True)

        if working_ext is None:
            print("\n  No response to any format yet — trying longer observation.\n", flush=True)

        # ----------------------------------------------------------------
        # Phase 2: listen passively for 30s to collect more packet samples
        # ----------------------------------------------------------------
        print(f"\n=== Phase 2: passive observation 30s (collect hdr_ext samples) ===")
        await asyncio.sleep(30)

        # Analyze hdr_ext values seen across all captured packets
        hdr_exts_seen = {}
        for entry in capture:
            p = entry.get("parsed")
            if p:
                ext = p["hdr_ext"]
                hdr_exts_seen[ext] = hdr_exts_seen.get(ext, 0) + 1
        print(f"  hdr_ext values observed: {hdr_exts_seen}", flush=True)

        # If we found a pattern, use it; otherwise try 00000000
        if not working_ext and hdr_exts_seen:
            # Use the most common hdr_ext from observed strap→phone packets
            best = max(hdr_exts_seen, key=lambda k: hdr_exts_seen[k])
            working_ext = bytes.fromhex(best)
            print(f"  Using most-observed hdr_ext: {best}", flush=True)
        elif not working_ext:
            working_ext = bytes(4)

        # ----------------------------------------------------------------
        # Phase 3: safe command surface probe with working format
        # ----------------------------------------------------------------
        print(f"\n=== Phase 3: command surface probe (hdr_ext={working_ext.hex()}) ===")
        CMDS = [
            ("LINK_VALID",                1,  b"\x00"),
            ("GET_MAX_PROTOCOL_VERSION",  2,  b"\x00"),
            ("REPORT_VERSION_INFO",       7,  b"\x00"),
            ("GET_CLOCK",                11,  b"\x00"),
            ("GET_BATTERY_LEVEL",        26,  b"\x00"),
            ("GET_DATA_RANGE",           34,  b"\x00"),
            ("GET_HELLO_HARVARD",        35,  b"\x00"),
            ("GET_ALARM_TIME",           67,  b"\x01"),
            ("GET_ADVERTISING_NAME_HARVARD", 76, b"\x00"),
            ("GET_ALL_HAPTICS_PATTERN",  80,  b"\x00"),
            ("GET_BODY_LOCATION_STATUS", 84,  b"\x00"),
            ("GET_EXTENDED_BATTERY_INFO",98,  b"\x00"),
            ("GET_HELLO",               145,  b"\x00"),
            ("GET_BATTERY_PACK_INFO",   151,  b"\x00"),
            ("TOGGLE_R20_OFF",          153,  b"\x01\x00"),
            ("TOGGLE_R21_OFF",          154,  b"\x01\x00"),
        ]
        results = {}
        for name, num, pay in CMDS:
            frame = build_5x(num, pay, hdr_ext=working_ext)
            resp = await probe_cmd(client, name, frame, num, wait=2.0)
            results[name] = bool(resp)
            await asyncio.sleep(0.3)

        # ----------------------------------------------------------------
        # Write outputs
        # ----------------------------------------------------------------
        print(f"\n=== Summary ===")
        print(f"  Total packets received: {total[0]}")
        print(f"  hdr_ext values seen:    {hdr_exts_seen}")
        print(f"  Commands that responded: {[k for k,v in results.items() if v]}")
        print(f"  Commands no response:    {[k for k,v in results.items() if not v]}")

        with open("whoop5_cmd_probe.jsonl", "w") as f:
            for e in capture:
                f.write(json.dumps(e) + "\n")
        print(f"\n  Capture saved: whoop5_cmd_probe.jsonl ({len(capture)} entries)")


asyncio.run(main())
