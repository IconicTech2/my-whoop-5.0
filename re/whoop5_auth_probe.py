#!/usr/bin/env python3
"""WHOOP 5.0 auth + historical sync probe (corrected frame format).

Root causes fixed over the previous probe
------------------------------------------
Previous probes used the 4.0 frame builder for a 5.0 device, which explains
why zero packets were ever received.

5.0 frame format  (vs 4.0):
  4.0: [AA][len u16 LE][CRC-8(len)][inner][CRC-32]          header = 4 B
  5.0: [AA][01][declared_len u16 LE][00][01][CRC-16/Modbus(hdr 6B)][4B-aligned inner][CRC-32]
                                                              header = 8 B

Key protocol fixes
------------------
1. Correct frame builder: CRC-16/Modbus header + 4-byte-aligned payload + CRC-32 trailer
2. CLIENT_HELLO (cmd 145, payload=[0x01], seq=1) is the FIRST command — no bond write needed
3. Historical sync: GET_DATA_RANGE (cmd 34, seq=57) → SEND_HISTORICAL_DATA (cmd 22, seq=58)
4. HISTORICAL_DATA_RESULT (cmd 23) ACK must be sent after HISTORY_END metadata
5. Sequence counters are per-family: historical starts at 57, sensor at 180, clock at 96

Pre-flight checklist
--------------------
• Turn off Bluetooth on iPhone OR force-quit the WHOOP app
  (the strap only runs one authenticated session at a time)
• The strap must be paired in macOS Bluetooth Settings first
  (System Settings → Bluetooth → pair to "WHOOP …" if not already done)

Usage
-----
    cd re/
    source .venv-discovery/bin/activate   # pip install bleak
    python whoop5_auth_probe.py                  # auto-scan, picks first WHOOP found
    python whoop5_auth_probe.py <device-UUID>    # or specify address directly

Outputs
-------
    whoop5_auth_probe.jsonl   raw capture for post-analysis
"""

import asyncio
import json
import struct
import sys
import time
import zlib
from datetime import datetime, timezone
from typing import Optional

from bleak import BleakClient, BleakScanner

# ── Service / characteristic UUIDs ──────────────────────────────────────────

SVC_5      = "fd4b0001-cce1-4033-93ce-002d5875f58a"
CMD_TO_5   = "fd4b0002-cce1-4033-93ce-002d5875f58a"
CMD_FROM_5 = "fd4b0003-cce1-4033-93ce-002d5875f58a"
EVENTS_5   = "fd4b0004-cce1-4033-93ce-002d5875f58a"
DATA_5     = "fd4b0005-cce1-4033-93ce-002d5875f58a"
MF_5       = "fd4b0007-cce1-4033-93ce-002d5875f58a"

SVC_4      = "61080001-8d6d-82b8-614a-1c8cb0f8dcc6"
CMD_TO_4   = "61080002-8d6d-82b8-614a-1c8cb0f8dcc6"
CMD_FROM_4 = "61080003-8d6d-82b8-614a-1c8cb0f8dcc6"
EVENTS_4   = "61080004-8d6d-82b8-614a-1c8cb0f8dcc6"
DATA_4     = "61080005-8d6d-82b8-614a-1c8cb0f8dcc6"
MF_4       = "61080007-8d6d-82b8-614a-1c8cb0f8dcc6"

# Resolved at runtime based on detected generation
CMD_TO     = CMD_TO_5
generation = "unknown"

# ── CRC helpers ─────────────────────────────────────────────────────────────

_CRC8_TABLE = [0] * 256
for _i in range(256):
    _b = _i
    for _ in range(8):
        _b = ((_b << 1) ^ 0x07) & 0xFF if _b & 0x80 else (_b << 1) & 0xFF
    _CRC8_TABLE[_i] = _b


def _crc8(data: bytes) -> int:
    c = 0
    for b in data:
        c = _CRC8_TABLE[c ^ b]
    return c


def _crc16_modbus(data: bytes) -> int:
    """CRC-16/Modbus (poly 0xA001, init 0xFFFF) — used in 5.0 header."""
    crc = 0xFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA001 if crc & 1 else crc >> 1
    return crc


def _crc32(data: bytes) -> int:
    return zlib.crc32(data) & 0xFFFFFFFF


# ── Frame builders ───────────────────────────────────────────────────────────

def build_5x(cmd_num: int, payload: bytes = b"", seq: int = 10,
             pkt_type: int = 35) -> bytes:
    """Build a WHOOP 5.0 frame.

    Layout:
      [AA][01][declared_len u16 LE][00][01][CRC16-Modbus of bytes 0-5]
      [inner zero-padded to 4-byte boundary][CRC32 of padded inner]

    declared_len = len(padded inner) + 4
    inner        = [pkt_type][seq][cmd_num][payload...]
    """
    inner = bytes([pkt_type, seq, cmd_num]) + payload
    pad   = (4 - len(inner) % 4) % 4
    inner = inner + bytes(pad)

    declared_len = len(inner) + 4                                        # +4 for CRC32
    hdr_pre      = bytes([0xAA, 0x01]) + struct.pack("<H", declared_len) + bytes([0x00, 0x01])
    hdr_crc      = _crc16_modbus(hdr_pre)

    return hdr_pre + struct.pack("<H", hdr_crc) + inner + struct.pack("<L", _crc32(inner))


def build_4x(cmd_num: int, payload: bytes = b"\x00", seq: int = 10) -> bytes:
    """Build a WHOOP 4.0 frame (kept for 4.0 device fallback)."""
    inner  = bytes([35, seq, cmd_num]) + payload
    length = struct.pack("<H", len(inner) + 4)
    return b"\xaa" + length + bytes([_crc8(length)]) + inner + struct.pack("<L", _crc32(inner))


# Verification: CLIENT_HELLO for 5.0 should equal this exact hex string
# aa 01 08 00 00 01 e6 71 23 01 91 01 36 3e 5c 8d
# (cmd=145=0x91, payload=[0x01], seq=1, pkt_type=35=0x23)
CLIENT_HELLO_5 = build_5x(cmd_num=145, payload=b"\x01", seq=1)

# ── Packet type names ────────────────────────────────────────────────────────

PACKET_TYPES = {
    35: "COMMAND",         36: "CMD_RESPONSE",    37: "PUFFIN_CMD",
    38: "PUFFIN_RESP",     40: "REALTIME",         43: "REALTIME_RAW",
    47: "HISTORICAL",      48: "EVENT",             49: "METADATA",
    50: "CONSOLE",         51: "IMU_STREAM",        52: "HIST_IMU",
    53: "PUFFIN_EVENTS",   54: "PUFFIN_FROM_STRAP", 55: "PUFFIN_CONSOLE",
    56: "PUFFIN_META",
}

METADATA_KINDS = {1: "HISTORY_START", 2: "HISTORY_END", 3: "HISTORY_COMPLETE"}


# ── Frame parsers ────────────────────────────────────────────────────────────

def parse_5x(raw: bytes) -> Optional[dict]:
    """Parse a 5.0 frame. Returns dict or None on bad/too-short data."""
    if len(raw) < 12 or raw[0] != 0xAA or raw[1] != 0x01:
        return None
    declared_len = struct.unpack_from("<H", raw, 2)[0]
    if len(raw) < 8 + declared_len:
        return None
    hdr_crc_ok  = _crc16_modbus(raw[:6]) == struct.unpack_from("<H", raw, 6)[0]
    inner        = raw[8: 8 + declared_len - 4]        # padded payload (strip CRC32)
    stored_crc32 = struct.unpack_from("<L", raw, 8 + declared_len - 4)[0]
    crc_ok       = _crc32(inner) == stored_crc32
    if len(inner) < 3:
        return None
    return {
        "format":      "5x",
        "hdr_crc_ok":  hdr_crc_ok,
        "type":        inner[0],
        "seq":         inner[1],
        "cmd":         inner[2],
        "payload":     bytes(inner[3:]),
        "crc_ok":      crc_ok,
    }


def parse_4x(raw: bytes) -> Optional[dict]:
    """Parse a 4.0 frame. Returns dict or None."""
    if len(raw) < 8 or raw[0] != 0xAA or raw[1] == 0x01:
        return None
    length = struct.unpack_from("<H", raw, 1)[0]
    if len(raw) < 4 + length:
        return None
    inner        = raw[4: length]
    stored_crc32 = struct.unpack_from("<L", raw, length)[0]
    crc_ok       = _crc32(inner) == stored_crc32
    if len(inner) < 3:
        return None
    return {
        "format":  "4x",
        "type":    inner[0],
        "seq":     inner[1],
        "cmd":     inner[2],
        "payload": bytes(inner[3:]),
        "crc_ok":  crc_ok,
    }


def parse_frame(raw: bytes) -> Optional[dict]:
    return parse_5x(raw) if (len(raw) > 1 and raw[1] == 0x01) else parse_4x(raw)


# ── Metadata helpers ─────────────────────────────────────────────────────────

def metadata_kind(parsed: dict) -> Optional[str]:
    """Extract HISTORY_START / HISTORY_END / HISTORY_COMPLETE from a parsed metadata frame.

    For METADATA(49) and PUFFIN_META(56) the kind integer is the cmd byte of the frame
    (inner[2]), which our parser already surfaces as parsed["cmd"].
    """
    if parsed.get("type") not in (49, 56):
        return None
    return METADATA_KINDS.get(parsed.get("cmd"))


def historical_data_result_payload(history_end_payload: bytes) -> Optional[bytes]:
    """Build the HISTORICAL_DATA_RESULT payload from the HISTORY_END metadata payload.

    history_end_payload = parsed["payload"] = inner[3:]
    Goose uses inner[13:21] = our payload[10:18] (trim u32 LE + next u32 LE).
    ACK layout: [0x01] + payload[10:18]
    """
    if len(history_end_payload) < 18:
        return None
    return bytes([0x01]) + history_end_payload[10:18]


# ── Shared capture state ─────────────────────────────────────────────────────

capture            = []                    # every raw notification, for JSONL output
resp_q             = asyncio.Queue()       # routing queue for responses during sync
ack_q              = asyncio.Queue()       # HISTORY_END payloads needing immediate ACK
total              = [0]                   # packet counter
history_complete   = [False]              # set True when we see HISTORY_COMPLETE


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def make_handler(char_name: str):
    def _handler(_, data):
        raw    = bytes(data)
        ts     = _now()
        parsed = parse_frame(raw)
        total[0] += 1

        # Serialisable snapshot for JSONL
        snap = {
            "ts":   ts,
            "char": char_name,
            "hex":  raw.hex(),
            "parsed": {
                "format":  parsed.get("format"),
                "type":    parsed.get("type"),
                "cmd":     parsed.get("cmd"),
                "crc_ok":  parsed.get("crc_ok"),
                "payload": parsed["payload"].hex() if parsed else None,
            } if parsed else None,
        }
        capture.append(snap)

        # Human-readable log line
        annotation = ""
        if parsed:
            t      = parsed["type"]
            tname  = PACKET_TYPES.get(t, f"TYPE_{t}")
            crc    = "ok" if parsed.get("crc_ok") else "BAD"
            annotation = f" [{tname} seq={parsed['seq']} cmd={parsed['cmd']} crc={crc}]"

            # Metadata detection
            kind = metadata_kind(parsed)
            if kind:
                annotation += f" <{kind}>"
                if kind == "HISTORY_END":
                    pay = bytes(parsed["payload"])
                    print(f"  *** HISTORY_END — queuing ACK (payload {len(pay)}B) ***",
                          flush=True)
                    ack_q.put_nowait(pay)   # signal the receive loop to ACK immediately
                elif kind == "HISTORY_COMPLETE":
                    history_complete[0] = True
                    print("  *** HISTORY_COMPLETE — sync done! ***", flush=True)

            # Route frames that carry command responses or historical content
            if char_name in ("cmd_from", "data") and t in (36, 38, 47, 48, 49, 56):
                resp_q.put_nowait((raw, parsed))

        sof = f"0x{raw[0]:02x}" if raw else "?"
        print(f"  [{time.strftime('%H:%M:%S')}] {char_name:10s}"
              f"  len={len(raw):4d}  sof={sof}{annotation}", flush=True)

    return _handler


# ── Command send helper ───────────────────────────────────────────────────────

async def send_frame(client: BleakClient, label: str, frame: bytes,
                     wait_s: float = 2.0,
                     confirmed: bool = False) -> Optional[dict]:
    """Write a frame, optionally wait for a response packet."""
    while not resp_q.empty():
        resp_q.get_nowait()

    await client.write_gatt_char(CMD_TO, frame, response=confirmed)
    print(f"  >>> {label}  ({len(frame)}B  {frame.hex()[:32]}...)", flush=True)

    if wait_s <= 0:
        return None

    deadline = time.monotonic() + wait_s
    while time.monotonic() < deadline:
        try:
            remaining = deadline - time.monotonic()
            _, p = await asyncio.wait_for(resp_q.get(), timeout=max(remaining, 0.1))
            if p:
                t     = p["type"]
                tname = PACKET_TYPES.get(t, f"TYPE_{t}")
                print(f"      <- {tname}  cmd={p['cmd']}"
                      f"  payload={p['payload'].hex()[:32]}", flush=True)
            return p
        except asyncio.TimeoutError:
            break
        except Exception:
            pass

    print(f"      <- (no response in {wait_s:.1f}s)", flush=True)
    return None


# ── Device finder ─────────────────────────────────────────────────────────────

async def find_whoop(address: Optional[str] = None) -> Optional[object]:
    if address:
        print(f"  Looking up: {address}", flush=True)
        return await BleakScanner.find_device_by_address(address, timeout=15.0)

    print("  Auto-scanning for WHOOP (5.0 or 4.0)...", flush=True)
    found = None

    def _detect(device, adv):
        nonlocal found
        if found:
            return
        name  = (device.name or "").upper()
        uuids = [str(u).lower() for u in (adv.service_uuids or [])]
        if (name.startswith("WHOOP")
                or SVC_5.lower() in uuids
                or SVC_4.lower() in uuids):
            found = device
            print(f"  Found: {device.name} ({device.address})", flush=True)

    async with BleakScanner(detection_callback=_detect):
        for _ in range(40):          # 20 s scan window
            await asyncio.sleep(0.5)
            if found:
                break

    return found


# ── Main ──────────────────────────────────────────────────────────────────────

async def main():
    global CMD_TO, generation

    # Print CLIENT_HELLO bytes for verification at startup
    print(f"CLIENT_HELLO frame: {CLIENT_HELLO_5.hex()}")
    print(f"  expected:         aa0108000001e67123019101363e5c8d  (from goose reference)")
    print()

    address = sys.argv[1] if len(sys.argv) > 1 else None

    print("=" * 62)
    print("WHOOP 5.0 Auth + Historical Sync Probe")
    print("=" * 62)

    dev = await find_whoop(address)
    if dev is None:
        print("\nERROR: No WHOOP device found.")
        print("  - Tap the band to wake it")
        print("  - Kill the WHOOP app on your iPhone / turn off iPhone BT")
        print("  - Or pass device UUID as: python whoop5_auth_probe.py <UUID>")
        return

    print(f"\nConnecting to {dev.name} ({dev.address})...", flush=True)

    async with BleakClient(dev) as client:
        print("Connected.\n", flush=True)

        # ── 1. Detect generation ─────────────────────────────────────────────
        print("=== 1. GENERATION DETECTION ===")
        svc_uuids = {s.uuid.lower() for s in client.services}

        if SVC_5.lower() in svc_uuids:
            generation = "5.0"
            CMD_TO = CMD_TO_5
            notify_chars = [
                (CMD_FROM_5, "cmd_from"),
                (EVENTS_5,   "events"),
                (DATA_5,     "data"),
                (MF_5,       "memfault"),
            ]
        elif SVC_4.lower() in svc_uuids:
            generation = "4.0"
            CMD_TO = CMD_TO_4
            notify_chars = [
                (CMD_FROM_4, "cmd_from"),
                (EVENTS_4,   "events"),
                (DATA_4,     "data"),
                (MF_4,       "memfault"),
            ]
        else:
            generation = "unknown"
            CMD_TO = CMD_TO_5
            notify_chars = []
            print("  [!] Unknown service UUID family — cannot probe.", flush=True)

        print(f"  Detected: WHOOP {generation}", flush=True)

        if not notify_chars:
            return

        # ── 2. Subscribe to all notify characteristics ───────────────────────
        print("\n=== 2. SUBSCRIBE ===")
        subscribed = []
        for uuid, name in notify_chars:
            try:
                await client.start_notify(uuid, make_handler(name))
                subscribed.append(uuid)
                print(f"  subscribed: {name} ({uuid})", flush=True)
            except Exception as e:
                print(f"  subscribe {name} FAILED: {e}", flush=True)

        # ── 3. Baseline: listen before writing anything ──────────────────────
        print("\n=== 3. BASELINE (3s — any unsolicited packets?) ===")
        await asyncio.sleep(3)
        print(f"  Packets received: {total[0]}", flush=True)

        # ── 4. CLIENT_HELLO ──────────────────────────────────────────────────
        print("\n=== 4. CLIENT_HELLO (cmd 145, seq 1, payload [0x01]) ===")
        if generation == "5.0":
            hello_frame = build_5x(cmd_num=145, payload=b"\x01", seq=1)
        else:
            # 4.0 GET_HELLO_HARVARD (cmd 35)
            hello_frame = build_4x(cmd_num=35, payload=b"\x00", seq=1)

        await send_frame(client, "CLIENT_HELLO / GET_HELLO", hello_frame, wait_s=3.0)

        # If still silent, try a confirmed write to trigger OS-level bonding
        if total[0] == 0:
            print("\n  [!] Still silent — attempting confirmed write (bond trigger)...",
                  flush=True)
            bond_frame = (build_5x(cmd_num=26, payload=b"\x00", seq=2)
                          if generation == "5.0"
                          else build_4x(cmd_num=26, payload=b"\x00", seq=2))
            try:
                await client.write_gatt_char(CMD_TO, bond_frame, response=True)
                print("  Confirmed write sent — waiting 3s...", flush=True)
            except Exception as e:
                print(f"  Confirmed write failed: {e}", flush=True)
            await asyncio.sleep(3)

            # Retry CLIENT_HELLO
            print("  Retrying CLIENT_HELLO...", flush=True)
            await send_frame(client, "CLIENT_HELLO (retry)", hello_frame, wait_s=3.0)

        # ── 5. Historical sync sequence ───────────────────────────────────────
        print("\n=== 5. HISTORICAL SYNC ===")
        # Per-family sequence counter — historical starts at 57
        hist_seq = [57]

        def next_seq():
            s = hist_seq[0]
            hist_seq[0] = 57 if hist_seq[0] >= 255 else hist_seq[0] + 1
            return s

        # SET_CLOCK (cmd 10) — strap RTC must be synced before type-47 offload works
        now_sec = int(time.time())
        clock_payload = struct.pack("<II", now_sec, 0)   # seconds u32 LE + subseconds u32 LE
        print("\n  SET_CLOCK (cmd 10)...", flush=True)
        if generation == "5.0":
            clock_frame = build_5x(cmd_num=10, payload=clock_payload, seq=next_seq())
        else:
            clock_frame = build_4x(cmd_num=10, payload=clock_payload, seq=next_seq())
        await send_frame(client, "SET_CLOCK(10)", clock_frame, wait_s=1.5)

        # GET_DATA_RANGE (cmd 34)
        print("\n  GET_DATA_RANGE (cmd 34)...", flush=True)
        if generation == "5.0":
            dr_frame = build_5x(cmd_num=34, payload=b"", seq=next_seq())
        else:
            dr_frame = build_4x(cmd_num=34, payload=b"\x00", seq=next_seq())

        dr_resp = await send_frame(client, "GET_DATA_RANGE(34)", dr_frame, wait_s=3.0)
        if dr_resp:
            print(f"  Data range payload: {dr_resp['payload'].hex()}", flush=True)

        # SEND_HISTORICAL_DATA (cmd 22, NOT cmd 19 — that was the 4.0 mistake)
        print("\n  SEND_HISTORICAL_DATA (cmd 22, fire-and-forget)...", flush=True)
        if generation == "5.0":
            hist_frame = build_5x(cmd_num=22, payload=b"", seq=next_seq())
        else:
            hist_frame = build_4x(cmd_num=22, payload=b"\x00", seq=next_seq())

        await send_frame(client, "SEND_HISTORICAL_DATA(22)", hist_frame, wait_s=0)

        # ── 6. Receive loop (120 s) ───────────────────────────────────────────
        print("\n=== 6. HISTORICAL DATA RECEIVE LOOP (120s) ===")
        print("  Watching for HISTORY_START → type-47 records → HISTORY_END"
              " → HISTORY_COMPLETE...", flush=True)

        t_start      = time.time()
        last_count   = total[0]
        next_report  = t_start + 5          # progress line every 5s

        while time.time() - t_start < 120:
            await asyncio.sleep(0.2)        # short tick so we catch HISTORY_END fast

            # Drain pending HISTORY_END ACKs immediately (put there by the handler)
            while not ack_q.empty():
                end_pay = ack_q.get_nowait()
                ack_payload = historical_data_result_payload(end_pay)
                if ack_payload:
                    print("\n  Sending HISTORICAL_DATA_RESULT ACK (cmd 23)...", flush=True)
                    if generation == "5.0":
                        ack_frame = build_5x(cmd_num=23, payload=ack_payload,
                                             seq=next_seq())
                    else:
                        ack_frame = build_4x(cmd_num=23, payload=ack_payload,
                                             seq=next_seq())
                    await send_frame(client, "HISTORICAL_DATA_RESULT(23)",
                                     ack_frame, wait_s=0, confirmed=True)
                else:
                    print(f"\n  [!] HISTORY_END payload too short ({len(end_pay)}B) — skip ACK",
                          flush=True)

            if history_complete[0]:
                print("  HISTORY_COMPLETE — breaking out of receive loop", flush=True)
                break

            # Progress report every 5s
            if time.time() >= next_report:
                delta      = total[0] - last_count
                elapsed    = int(time.time() - t_start)
                print(f"  [{elapsed:3d}s] +{delta} pkts  (total {total[0]})", flush=True)
                last_count  = total[0]
                next_report += 5

        # ── 7. Summary ────────────────────────────────────────────────────────
        print(f"\n{'='*62}")
        print("SUMMARY")
        print(f"  Generation:              WHOOP {generation}")
        print(f"  Total packets received:  {total[0]}")

        if total[0] == 0:
            print("\n  *** ZERO packets received ***")
            print("  Possible causes:")
            print("  (a) iPhone WHOOP app still holds the session")
            print("      → Fully kill it (swipe up from App Switcher) and retry")
            print("  (b) iPhone Bluetooth still on")
            print("      → Toggle off in Control Center and retry")
            print("  (c) Device not paired to this Mac")
            print("      → Pair in System Settings → Bluetooth first")
        else:
            by_type: dict = {}
            for e in capture:
                p = e.get("parsed")
                if p and p.get("type") is not None:
                    tname = PACKET_TYPES.get(p["type"], f"TYPE_{p['type']}")
                    by_type[tname] = by_type.get(tname, 0) + 1
            print(f"  Packet types seen:       {by_type}")
            if history_complete[0]:
                print("  Historical sync:         COMPLETE ✓")
            elif any(t.startswith("HIST") for t in by_type):
                print("  Historical sync:         PARTIAL (no HISTORY_COMPLETE yet)")
            else:
                print("  Historical sync:         no historical frames received")

        print(f"{'='*62}")

    # ── Save capture ─────────────────────────────────────────────────────────
    out_path = "whoop5_auth_probe.jsonl"
    with open(out_path, "w") as f:
        for e in capture:
            f.write(json.dumps(e) + "\n")
    print(f"\nCapture saved: {out_path}  ({len(capture)} entries)")


if __name__ == "__main__":
    asyncio.run(main())
