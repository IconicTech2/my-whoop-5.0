#!/usr/bin/env python3
"""WHOOP 5.0 BLE Discovery — whoop5_discovery.py

Scans for any WHOOP device in range, runs a structured probe, and writes
a JSON report that drives the 5.0 port effort. Non-destructive throughout:
no trim, no reboot, no firmware operations, no alarm triggers.

Probe sequence
--------------
  1. GATT table dump — services, characteristics, descriptors
  2. Bond trigger — confirmed write to 61080002
  3. Standard BLE reads — battery %, manufacturer, device info chars
  4. Frame-format verification — validates 0xAA/CRC8/CRC32 framing
  5. Command surface — safe 4.0 commands + 5.0-specific additions
  6. Feature-flag / device-config key enumeration
  7. Passive packet-type observation — 60 s, counts every type number
  8. Raw-stream enable attempt — observe what packet types appear
  9. Report generation — whoop5_discovery_report.json + raw capture JSONL

Usage
-----
  python whoop5_discovery.py                    # auto-scan: first WHOOP in range
  python whoop5_discovery.py <UUID-or-MAC>      # specify device address directly

Outputs
-------
  whoop5_capture.jsonl          raw hex + metadata for every notification
  whoop5_discovery_report.json  structured summary for the port effort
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

# ---------------------------------------------------------------------------
# BLE characteristic UUIDs — auto-detected from GATT dump at runtime.
# Known families (slot numbers 0001-0007 are identical across generations):
#   WHOOP 4.0:  61080001-8d6d-82b8-614a-1c8cb0f8dcc6
#   WHOOP 5.0:  fd4b0001-cce1-4033-93ce-002d5875f58a
# ---------------------------------------------------------------------------
KNOWN_WHOOP_SERVICES = {
    "61080001-8d6d-82b8-614a-1c8cb0f8dcc6": "4.0",
    "fd4b0001-cce1-4033-93ce-002d5875f58a": "5.0",
}

# Resolved at runtime by detect_whoop_service(); defaults to 4.0 family
WHOOP_SERVICE = "61080001-8d6d-82b8-614a-1c8cb0f8dcc6"
CMD_TO        = "61080002-8d6d-82b8-614a-1c8cb0f8dcc6"
CMD_FROM      = "61080003-8d6d-82b8-614a-1c8cb0f8dcc6"
EVENTS_CHAR   = "61080004-8d6d-82b8-614a-1c8cb0f8dcc6"
DATA_CHAR     = "61080005-8d6d-82b8-614a-1c8cb0f8dcc6"
MEMFAULT_CHAR = "61080007-8d6d-82b8-614a-1c8cb0f8dcc6"


def detect_whoop_service(client: "BleakClient") -> Optional[str]:
    """
    Walk the GATT table to find which WHOOP service family this device uses.
    Returns the detected generation string ("4.0", "5.0", or None).
    Updates the module-level UUID globals so the rest of the script just works.
    """
    global WHOOP_SERVICE, CMD_TO, CMD_FROM, EVENTS_CHAR, DATA_CHAR, MEMFAULT_CHAR

    for svc in client.services:
        uuid = svc.uuid.lower()
        gen = KNOWN_WHOOP_SERVICES.get(uuid)
        if gen:
            # Service UUID suffix is everything after the first 8 hex chars
            suffix = uuid[8:]   # e.g. "-8d6d-82b8-614a-1c8cb0f8dcc6"
            prefix = uuid[:4]   # e.g. "6108" or "fd4b"
            WHOOP_SERVICE = f"{prefix}0001{suffix}"
            CMD_TO        = f"{prefix}0002{suffix}"
            CMD_FROM      = f"{prefix}0003{suffix}"
            EVENTS_CHAR   = f"{prefix}0004{suffix}"
            DATA_CHAR     = f"{prefix}0005{suffix}"
            MEMFAULT_CHAR = f"{prefix}0007{suffix}"
            return gen

    # Unknown family — try to auto-detect by scanning all services for the slot pattern
    for svc in client.services:
        char_uuids = [c.uuid.lower() for c in svc.characteristics]
        # Look for a service that has both a write char and a notify char
        # where the last 4 hex digits of the service UUID + 1 = write char
        svc_uuid = svc.uuid.lower()
        if len(svc_uuid) != 36:
            continue
        suffix = svc_uuid[8:]
        prefix = svc_uuid[:4]
        candidate_write = f"{prefix}0002{suffix}"
        if any(c == candidate_write for c in char_uuids):
            WHOOP_SERVICE = f"{prefix}0001{suffix}"
            CMD_TO        = f"{prefix}0002{suffix}"
            CMD_FROM      = f"{prefix}0003{suffix}"
            EVENTS_CHAR   = f"{prefix}0004{suffix}"
            DATA_CHAR     = f"{prefix}0005{suffix}"
            MEMFAULT_CHAR = f"{prefix}0007{suffix}"
            return "unknown"

    return None

# Standard BLE
STD_HR          = "00002a37-0000-1000-8000-00805f9b34fb"
STD_BATTERY     = "00002a19-0000-1000-8000-00805f9b34fb"
STD_MANUF       = "00002a29-0000-1000-8000-00805f9b34fb"
STD_MODEL       = "00002a24-0000-1000-8000-00805f9b34fb"
STD_FW_REV      = "00002a26-0000-1000-8000-00805f9b34fb"
STD_HW_REV      = "00002a27-0000-1000-8000-00805f9b34fb"
STD_SERIAL      = "00002a25-0000-1000-8000-00805f9b34fb"

# ---------------------------------------------------------------------------
# Known packet type names — 4.0 confirmed + 5.0 expected (Puffin)
# ---------------------------------------------------------------------------
PACKET_TYPE_NAMES = {
    35: "COMMAND",
    36: "COMMAND_RESPONSE",
    37: "PUFFIN_COMMAND",           # newer-gen only
    38: "PUFFIN_COMMAND_RESPONSE",  # newer-gen only
    40: "REALTIME_DATA",
    43: "REALTIME_RAW_DATA",
    47: "HISTORICAL_DATA",
    48: "EVENT",
    49: "METADATA",
    50: "CONSOLE_LOGS",
    51: "REALTIME_IMU_DATA_STREAM",
    52: "HISTORICAL_IMU_DATA_STREAM",
    53: "RELATIVE_PUFFIN_EVENTS",   # newer-gen only
    54: "PUFFIN_EVENTS_FROM_STRAP", # newer-gen only
    55: "RELATIVE_BATTERY_PACK_CONSOLE_LOGS", # newer-gen only
    56: "PUFFIN_METADATA",          # newer-gen only
}

# Types that have never been seen on a 4.0 and indicate 5.0 hardware
PUFFIN_TYPES = {37, 38, 53, 54, 55, 56}

# ---------------------------------------------------------------------------
# Commands — raw int codes so we don't need whoomp to know about new ones
# ---------------------------------------------------------------------------
CMD = {
    # 4.0 safe reads
    "LINK_VALID":                   (1,   b"\x00"),
    "GET_MAX_PROTOCOL_VERSION":     (2,   b"\x00"),
    "REPORT_VERSION_INFO":          (7,   b"\x00"),
    "GET_CLOCK":                    (11,  b"\x00"),
    "GET_BATTERY_LEVEL":            (26,  b"\x00"),
    "GET_DATA_RANGE":               (34,  b"\x00"),
    "GET_HELLO_HARVARD":            (35,  b"\x00"),
    "GET_ALARM_TIME":               (67,  b"\x01"),
    "GET_ADVERTISING_NAME_HARVARD": (76,  b"\x00"),
    "GET_ALL_HAPTICS_PATTERN":      (80,  b"\x00"),
    "GET_BODY_LOCATION_AND_STATUS": (84,  b"\x00"),
    "GET_EXTENDED_BATTERY_INFO":    (98,  b"\x00"),
    # 5.0 candidates — return UNSUPPORTED(0a03) on 4.0
    "GET_HELLO":                    (145, b"\x00"),
    "GET_BATTERY_PACK_INFO":        (151, b"\x00"),
    # R20/R21 — unsupported on 4.0 firmware, may be active on 5.0
    # [01 00] = disable variant (safest; doesn't permanently enable)
    "TOGGLE_PERSISTENT_R20_OFF":    (153, b"\x01\x00"),
    "TOGGLE_PERSISTENT_R21_OFF":    (154, b"\x01\x00"),
}

# Commands whose status byte tells us something definitive about generation
GENERATION_SIGNALS = {
    "GET_HELLO":             "ok_means_5x",
    "GET_BATTERY_PACK_INFO": "ok_means_5x_with_pack",
    "TOGGLE_PERSISTENT_R20_OFF": "ok_means_r20_controllable",
    "TOGGLE_PERSISTENT_R21_OFF": "ok_means_r21_controllable",
    "GET_MAX_PROTOCOL_VERSION": "ok_means_new_protocol",
}

METADATA_TYPES = {1: "HISTORY_START", 2: "HISTORY_END", 3: "HISTORY_COMPLETE"}
EVENT_NAMES = {
    3: "BATTERY_LEVEL", 7: "CHARGING_ON", 8: "CHARGING_OFF",
    9: "WRIST_ON", 10: "WRIST_OFF", 15: "BOOT", 23: "BLE_BONDED",
    29: "STRAP_CONDITION_REPORT", 33: "BLE_REALTIME_HR_ON", 34: "BLE_REALTIME_HR_OFF",
    46: "RAW_DATA_COLLECTION_ON", 47: "RAW_DATA_COLLECTION_OFF",
    57: "STRAP_DRIVEN_ALARM_EXECUTED", 58: "APP_DRIVEN_ALARM_EXECUTED",
    63: "EXTENDED_BATTERY_INFORMATION",
}

OUTPUT_JSONL = "whoop5_capture.jsonl"
OUTPUT_JSON  = "whoop5_discovery_report.json"

# ---------------------------------------------------------------------------
# Inline frame builder — no whoomp dependency needed
# ---------------------------------------------------------------------------

_CRC8_TABLE = [0] * 256
for _i in range(256):
    _b = _i
    for _ in range(8):
        _b = ((_b << 1) ^ 0x07) & 0xFF if _b & 0x80 else (_b << 1) & 0xFF
    _CRC8_TABLE[_i] = _b


def _crc8(data: bytes) -> int:
    crc = 0
    for byte in data:
        crc = _CRC8_TABLE[crc ^ byte]
    return crc


def _crc32(data: bytes) -> int:
    return zlib.crc32(data) & 0xFFFFFFFF


def build_frame(cmd_num: int, payload: bytes, seq: int = 10) -> bytes:
    """Build a complete WHOOP COMMAND frame ready to write to 61080002."""
    inner = struct.pack("<BBB", 35, seq, cmd_num) + payload  # type=35 COMMAND
    length = struct.pack("<H", len(inner) + 4)               # +4 for trailing CRC32
    header = b"\xaa" + length + struct.pack("<B", _crc8(length))
    trailer = struct.pack("<L", _crc32(inner))
    return header + inner + trailer


def parse_frame(raw: bytes) -> Optional[dict]:
    """Attempt to parse a WHOOP frame. Returns dict or None on failure."""
    if len(raw) < 8 or raw[0] != 0xAA:
        return None
    length = struct.unpack_from("<H", raw, 1)[0]
    if len(raw) < 3 + length:
        return None
    hdr_crc8 = raw[3]
    if hdr_crc8 != _crc8(raw[1:3]):
        return None
    pkt_type = raw[4]
    seq      = raw[5]
    cmd      = raw[6]
    payload  = raw[7:3 + length - 4]
    trailer_crc32 = struct.unpack_from("<L", raw, 3 + length - 4)[0]
    inner = raw[4:3 + length - 4]
    if _crc32(inner) != trailer_crc32:
        return None
    return {
        "type":    pkt_type,
        "seq":     seq,
        "cmd":     cmd,
        "payload": payload,
    }


def parse_standard_hr(data: bytes) -> dict:
    flags = data[0]
    idx = 1
    if flags & 0x01:
        hr = int.from_bytes(data[idx:idx+2], "little"); idx += 2
    else:
        hr = data[idx]; idx += 1
    rrs = []
    if (flags >> 4) & 0x01:
        while idx + 2 <= len(data):
            rrs.append(round(int.from_bytes(data[idx:idx+2], "little") / 1024 * 1000, 1))
            idx += 2
    return {"hr_bpm": hr, "rr_ms": rrs}


# ---------------------------------------------------------------------------
# Shared state populated by notification callbacks
# ---------------------------------------------------------------------------

capture_log   = []                  # every raw notification
cmd_responses = asyncio.Queue()     # (raw_bytes, parsed_or_None) from CMD_FROM
type_counts   = {}                  # packet_type_int -> count
events_seen   = []                  # (event_id, hex_str)
bond_event    = False               # True when BLE_BONDED(23) event arrives


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _record(char: str, raw: bytes, parsed: Optional[dict] = None, note: str = ""):
    entry = {
        "ts":   _now(),
        "char": char,
        "len":  len(raw),
        "hex":  raw.hex(),
    }
    if parsed:
        entry["parsed"] = parsed
    if note:
        entry["note"] = note
    capture_log.append(entry)

    if parsed and "type" in parsed:
        t = parsed["type"]
        type_counts[t] = type_counts.get(t, 0) + 1
        if t == 48:  # EVENT
            ev_id = parsed["cmd"]
            events_seen.append((ev_id, raw.hex()))
            if ev_id == 23:
                global bond_event
                bond_event = True


def _make_notify_handler(char_name: str):
    def _handler(_, data):
        raw = bytes(data)
        parsed = parse_frame(raw)
        _record(char_name, raw, parsed)
        if char_name == "cmd_from" and parsed is not None:
            cmd_responses.put_nowait((raw, parsed))
        if parsed:
            t = parsed["type"]
            tname = PACKET_TYPE_NAMES.get(t, f"UNKNOWN_{t}")
            if t in PUFFIN_TYPES:
                print(f"  [!] PUFFIN PACKET OBSERVED: type={t} ({tname}) len={len(raw)}", flush=True)
    return _handler


# ---------------------------------------------------------------------------
# Command helper
# ---------------------------------------------------------------------------

async def send_cmd(client, name: str, cmd_num: int, payload: bytes,
                   wait_s: float = 1.0) -> dict:
    """Send one command and collect the matching response."""
    # drain stale responses
    while not cmd_responses.empty():
        cmd_responses.get_nowait()

    frame = build_frame(cmd_num, payload)
    await client.write_gatt_char(CMD_TO, frame, response=False)
    print(f"  >>> {name} (cmd={cmd_num} payload={payload.hex()})", flush=True)

    deadline = time.monotonic() + wait_s
    while time.monotonic() < deadline:
        try:
            _, parsed = await asyncio.wait_for(cmd_responses.get(),
                                               timeout=deadline - time.monotonic())
            if parsed and parsed["cmd"] == cmd_num:
                status = parsed["payload"][1] if len(parsed["payload"]) > 1 else None
                status_str = {1: "ok", 3: "unsupported", 0: "empty"}.get(status, f"0x{status:02x}" if status is not None else "none")
                print(f"       <- status={status_str} data_len={len(parsed['payload'])} hex={parsed['payload'].hex()[:40]}", flush=True)
                return {
                    "cmd": cmd_num,
                    "status": status_str,
                    "status_byte": status,
                    "payload_hex": parsed["payload"].hex(),
                    "ok": status == 1,
                }
        except asyncio.TimeoutError:
            break
        except Exception:
            pass

    print(f"       <- no response", flush=True)
    return {"cmd": cmd_num, "status": "no_response", "status_byte": None,
            "payload_hex": "", "ok": False}


# ---------------------------------------------------------------------------
# Device discovery
# ---------------------------------------------------------------------------

async def find_whoop(address: Optional[str] = None, timeout: float = 20.0):
    """Find any WHOOP device in range. Returns BLEDevice or None."""
    if address:
        print(f"Looking up device by address: {address}", flush=True)
        dev = await BleakScanner.find_device_by_address(address, timeout=timeout)
        if dev:
            print(f"Found: {dev.name} ({dev.address})", flush=True)
        return dev

    print("Scanning for any WHOOP device (no address given)...", flush=True)
    found = None

    def _detect(device, _adv):
        nonlocal found
        if found:
            return
        name = device.name or ""
        if name.upper().startswith("WHOOP"):
            found = device
            print(f"  Detected: {device.name} ({device.address})", flush=True)

    async with BleakScanner(detection_callback=_detect):
        for _ in range(int(timeout / 0.5)):
            await asyncio.sleep(0.5)
            if found:
                break

    return found


# ---------------------------------------------------------------------------
# GATT dump
# ---------------------------------------------------------------------------

def gatt_summary(client: BleakClient) -> dict:
    """Called AFTER detect_whoop_service() so WHOOP_SERVICE is already resolved."""
    services = []
    has_whoop_custom = False
    extra_chars = []

    known_whoop = {CMD_TO, CMD_FROM, EVENTS_CHAR, DATA_CHAR, MEMFAULT_CHAR}
    expected_std = {STD_HR, STD_BATTERY, STD_MANUF, STD_MODEL, STD_FW_REV, STD_HW_REV, STD_SERIAL}

    for svc in client.services:
        svc_entry = {"uuid": svc.uuid, "description": svc.description, "characteristics": []}
        if svc.uuid.lower() == WHOOP_SERVICE.lower():
            has_whoop_custom = True
        for char in svc.characteristics:
            props = list(char.properties)
            char_entry = {
                "uuid":        char.uuid,
                "description": char.description,
                "properties":  props,
            }
            svc_entry["characteristics"].append(char_entry)
            uuid_lower = char.uuid.lower()
            if (uuid_lower not in {c.lower() for c in known_whoop | expected_std}
                    and svc.uuid.lower() == WHOOP_SERVICE.lower()):
                extra_chars.append(char.uuid)
        services.append(svc_entry)

    return {
        "services": services,
        "has_whoop_custom_service": has_whoop_custom,
        "whoop_service_uuid": WHOOP_SERVICE,
        "extra_characteristics_in_whoop_service": extra_chars,
    }


# ---------------------------------------------------------------------------
# Standard BLE reads
# ---------------------------------------------------------------------------

async def read_standard_ble(client: BleakClient) -> dict:
    result = {}
    for label, uuid in [
        ("battery_pct",       STD_BATTERY),
        ("manufacturer",      STD_MANUF),
        ("model_number",      STD_MODEL),
        ("firmware_revision", STD_FW_REV),
        ("hardware_revision", STD_HW_REV),
        ("serial_number",     STD_SERIAL),
    ]:
        try:
            raw = await client.read_gatt_char(uuid)
            if label == "battery_pct":
                result[label] = int(raw[0])
            else:
                result[label] = raw.decode("utf-8", errors="replace").strip("\x00")
            print(f"  {label}: {result[label]}", flush=True)
        except Exception as e:
            result[label] = f"error: {e}"
    return result


# ---------------------------------------------------------------------------
# Feature-flag / device-config key enumeration
# ---------------------------------------------------------------------------

async def enumerate_key_store(client, start_cmd: int, next_cmd: int,
                               store_name: str) -> dict:
    """
    Protocol: send START(01) → get count, then send NEXT(01) repeatedly
    until response starts with 0a 01 01 ff (cursor exhausted).
    Keys are NUL-terminated UTF-8 strings after a 5-byte header.
    """
    result = {"store": store_name, "count": None, "keys": [], "error": None}

    # START
    frame = build_frame(start_cmd, b"\x01")
    await client.write_gatt_char(CMD_TO, frame, response=False)
    await asyncio.sleep(0.8)
    try:
        _, parsed = await asyncio.wait_for(cmd_responses.get(), timeout=3.0)
        if parsed and parsed["cmd"] == start_cmd and len(parsed["payload"]) >= 5:
            count = struct.unpack_from("<H", parsed["payload"], 3)[0]
            result["count"] = count
            print(f"  {store_name}: {count} key(s)", flush=True)
        else:
            result["error"] = "unexpected start response"
            return result
    except asyncio.TimeoutError:
        result["error"] = "start timeout"
        return result

    # NEXT — repeat until ff (exhausted)
    for _ in range(64):  # hard cap to prevent infinite loop
        while not cmd_responses.empty():
            cmd_responses.get_nowait()
        frame = build_frame(next_cmd, b"\x01")
        await client.write_gatt_char(CMD_TO, frame, response=False)
        await asyncio.sleep(0.5)
        try:
            _, parsed = await asyncio.wait_for(cmd_responses.get(), timeout=3.0)
            if not parsed or parsed["cmd"] != next_cmd:
                continue
            pay = parsed["payload"]
            if len(pay) >= 4 and pay[3] == 0xFF:
                break  # cursor exhausted
            if len(pay) >= 5:
                raw_name = pay[5:]
                name = raw_name.split(b"\x00")[0].decode("utf-8", errors="replace")
                if name:
                    result["keys"].append(name)
                    print(f"    {store_name} key: {name}", flush=True)
        except asyncio.TimeoutError:
            break

    return result


# ---------------------------------------------------------------------------
# Passive packet-type observation
# ---------------------------------------------------------------------------

async def observe_passive(duration_s: float) -> dict:
    before = dict(type_counts)
    print(f"\n  [passive observe {duration_s:.0f}s — watching for all packet types]", flush=True)
    await asyncio.sleep(duration_s)
    delta = {}
    for t, cnt in type_counts.items():
        diff = cnt - before.get(t, 0)
        if diff > 0:
            tname = PACKET_TYPE_NAMES.get(t, f"UNKNOWN_{t}")
            delta[tname] = diff
    return delta


# ---------------------------------------------------------------------------
# Raw-stream enable attempt
# ---------------------------------------------------------------------------

async def probe_raw_stream(client: BleakClient, duration_s: float = 15.0) -> dict:
    before = dict(type_counts)
    print("\n  [raw stream: sending 4.0 enable sequence]", flush=True)

    for cmd_num, payload, label in [
        (107, b"\x01", "ENABLE_OPTICAL_DATA"),
        (106, b"\x01", "TOGGLE_IMU_MODE"),
        # START_RAW_DATA with 30-min timeout (1800000 ms) — auto-expires
        (81,  struct.pack("<L", 1_800_000), "START_RAW_DATA(30min)"),
    ]:
        await client.write_gatt_char(CMD_TO, build_frame(cmd_num, payload), response=False)
        print(f"    sent cmd={cmd_num} ({label})", flush=True)
        await asyncio.sleep(0.4)

    print(f"  [observing raw stream for {duration_s:.0f}s — move your arm]", flush=True)
    await asyncio.sleep(duration_s)

    # Stop raw stream
    for cmd_num, payload, label in [
        (82, b"\x01", "STOP_RAW_DATA"),
        (106, b"\x00", "TOGGLE_IMU_MODE off"),
    ]:
        try:
            await client.write_gatt_char(CMD_TO, build_frame(cmd_num, payload), response=False)
        except Exception:
            pass

    delta = {}
    for t, cnt in type_counts.items():
        diff = cnt - before.get(t, 0)
        if diff > 0:
            tname = PACKET_TYPE_NAMES.get(t, f"UNKNOWN_{t}")
            delta[tname] = diff
    return delta


# ---------------------------------------------------------------------------
# Generation assessment
# ---------------------------------------------------------------------------

def assess_generation(cmd_results: dict, type_obs: dict, raw_obs: dict,
                       gatt: dict) -> dict:
    indicators_5x = []
    indicators_4x = []
    unknowns = []

    for sig_name, meaning in GENERATION_SIGNALS.items():
        r = cmd_results.get(sig_name, {})
        if r.get("ok"):
            indicators_5x.append(f"{sig_name} returned OK ({meaning})")
        elif r.get("status") == "unsupported":
            indicators_4x.append(f"{sig_name} returned UNSUPPORTED (same as 4.0)")
        else:
            unknowns.append(f"{sig_name} gave: {r.get('status', 'no data')}")

    for t in PUFFIN_TYPES:
        tname = PACKET_TYPE_NAMES[t]
        if tname in {**type_obs, **raw_obs}:
            indicators_5x.append(f"Puffin packet type {t} ({tname}) observed")

    if gatt.get("extra_characteristics_in_whoop_service"):
        indicators_5x.append(
            f"Extra characteristics in WHOOP service: {gatt['extra_characteristics_in_whoop_service']}"
        )

    score = len(indicators_5x) * 2 - len(indicators_4x)
    verdict = "likely_5x" if score > 0 else ("ambiguous" if score == 0 else "likely_4x")

    return {
        "verdict": verdict,
        "score": score,
        "indicators_5x": indicators_5x,
        "indicators_4x": indicators_4x,
        "unknowns": unknowns,
    }


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

async def main():
    address = sys.argv[1] if len(sys.argv) > 1 else None
    print("=" * 60)
    print("WHOOP 5.0 BLE Discovery")
    print("=" * 60)

    dev = await find_whoop(address)
    if dev is None:
        print("\nERROR: No WHOOP device found in range.")
        print("  - Make sure the band is awake (tap it or open the WHOOP app briefly).")
        print("  - Or pass the device UUID/MAC as a command-line argument.")
        return

    report = {
        "discovery_ts":  _now(),
        "device_name":   dev.name,
        "device_address": dev.address,
    }

    print(f"\nConnecting to {dev.name} ({dev.address})...", flush=True)

    async with BleakClient(dev) as client:
        print(f"Connected.\n", flush=True)

        # --- 1. GATT dump ---------------------------------------------------
        print("=== 1. GATT TABLE DUMP ===")
        for svc in client.services:
            print(f"  [Service] {svc.uuid}  ({svc.description})")
            for char in svc.characteristics:
                props = ",".join(char.properties)
                print(f"    [Char] {char.uuid}  ({props})")

        # Auto-detect which WHOOP service UUID family this device uses
        detected_gen = detect_whoop_service(client)
        print(f"\n  Detected WHOOP service family: {detected_gen or 'UNKNOWN'}")
        print(f"  Using service : {WHOOP_SERVICE}")
        print(f"  CMD write char: {CMD_TO}")
        print(f"  CMD notify    : {CMD_FROM}")
        print(f"  Data notify   : {DATA_CHAR}")

        gatt = gatt_summary(client)
        report["gatt"] = gatt
        report["detected_generation_from_uuid"] = detected_gen
        if detected_gen is None:
            print("\n  [!] Could not identify WHOOP service — cannot proceed with command probing.")
        if gatt["extra_characteristics_in_whoop_service"]:
            print(f"\n  [!] NEW characteristics in WHOOP service: {gatt['extra_characteristics_in_whoop_service']}")

        # --- 2. Subscribe to all known notify characteristics ---------------
        print("\n=== 2. SUBSCRIBING ===")
        subscribed = []
        for uuid, name in [
            (CMD_FROM,     "cmd_from"),
            (EVENTS_CHAR,  "events"),
            (DATA_CHAR,    "data"),
            (MEMFAULT_CHAR,"memfault"),
        ]:
            try:
                await client.start_notify(uuid, _make_notify_handler(name))
                subscribed.append(uuid)
                print(f"  subscribed: {name} ({uuid})", flush=True)
            except Exception as e:
                print(f"  subscribe {name} failed: {e}", flush=True)

        # Also try to subscribe to any extra unknown characteristics
        for svc in client.services:
            for char in svc.characteristics:
                if "notify" in char.properties and char.uuid.lower() not in {c.lower() for c in subscribed}:
                    try:
                        await client.start_notify(char.uuid, _make_notify_handler(f"extra_{char.uuid[:8]}"))
                        subscribed.append(char.uuid)
                        print(f"  subscribed (extra): {char.uuid}", flush=True)
                    except Exception:
                        pass

        # --- 3. Bond --------------------------------------------------------
        print("\n=== 3. BOND ===")
        print("  Sending confirmed write (GET_BATTERY_LEVEL) to trigger bonding...", flush=True)
        try:
            frame = build_frame(26, b"\x00")  # GET_BATTERY_LEVEL
            await client.write_gatt_char(CMD_TO, frame, response=True)
            await asyncio.sleep(1.5)
            if bond_event:
                print("  BLE_BONDED event received — bond confirmed.", flush=True)
            else:
                print("  No BLE_BONDED event (may already be bonded, or diff mechanism).", flush=True)
        except Exception as e:
            print(f"  Bond write failed: {e}", flush=True)
        report["bond"] = {"triggered": True, "bond_event_received": bond_event}

        # --- 4. Standard BLE reads ------------------------------------------
        print("\n=== 4. STANDARD BLE READS ===")
        std = await read_standard_ble(client)
        report["standard_ble"] = std

        # --- 5. Frame format verification -----------------------------------
        print("\n=== 5. FRAME FORMAT VERIFICATION ===")
        # GET_CLOCK is a safe, always-works command on both 4.0 and 5.0
        while not cmd_responses.empty():
            cmd_responses.get_nowait()
        await client.write_gatt_char(CMD_TO, build_frame(11, b"\x00"), response=False)
        await asyncio.sleep(1.0)
        frame_ok = False
        try:
            _, parsed = await asyncio.wait_for(cmd_responses.get(), timeout=3.0)
            if parsed and parsed["type"] == 36:  # COMMAND_RESPONSE
                frame_ok = True
                dev_clock = struct.unpack_from("<L", parsed["payload"], 2)[0] if len(parsed["payload"]) >= 6 else None
                print(f"  Frame format VERIFIED (same 0xAA/CRC8/CRC32 as 4.0)", flush=True)
                print(f"  Device clock: {dev_clock}", flush=True)
                report["frame_format"] = {"verified": True, "same_as_4_0": True, "device_clock": dev_clock}
            else:
                print(f"  Response parsed but unexpected type {parsed}", flush=True)
                report["frame_format"] = {"verified": True, "same_as_4_0": False, "notes": str(parsed)}
        except asyncio.TimeoutError:
            print("  No response to GET_CLOCK — frame format may differ!", flush=True)
            report["frame_format"] = {"verified": False, "same_as_4_0": False}

        # --- 6. Command surface probe ----------------------------------------
        print("\n=== 6. COMMAND SURFACE PROBE ===")
        cmd_results = {}
        for name, (num, payload) in CMD.items():
            result = await send_cmd(client, name, num, payload, wait_s=1.5)
            cmd_results[name] = result
            await asyncio.sleep(0.3)
        report["command_probe"] = cmd_results

        # --- 7. Feature-flag / device-config enumeration --------------------
        print("\n=== 7. FEATURE FLAG + DEVICE CONFIG ENUMERATION ===")
        ff = await enumerate_key_store(client,
                                        start_cmd=117, next_cmd=118,
                                        store_name="feature_flags")
        dc = await enumerate_key_store(client,
                                        start_cmd=115, next_cmd=116,
                                        store_name="device_config")
        report["feature_flags"] = ff
        report["device_config"] = dc

        # --- 8. Passive observation ------------------------------------------
        print("\n=== 8. PASSIVE PACKET-TYPE OBSERVATION (60s) ===")
        print("  Leave the band on your wrist and wait...", flush=True)
        passive_obs = await observe_passive(60.0)
        report["passive_observation"] = passive_obs
        if passive_obs:
            print("\n  Packet types observed:")
            for t, n in sorted(passive_obs.items()):
                flag = " <-- PUFFIN (5.0 indicator)" if any(
                    PACKET_TYPE_NAMES.get(pt) == t for pt in PUFFIN_TYPES
                ) else ""
                print(f"    {t}: {n}{flag}", flush=True)
        else:
            print("  No typed packets received during observation.", flush=True)

        # --- 9. Raw-stream probe --------------------------------------------
        print("\n=== 9. RAW STREAM PROBE (15s — move your arm!) ===")
        raw_obs = await probe_raw_stream(client, duration_s=15.0)
        report["raw_stream_observation"] = raw_obs
        if raw_obs:
            print("\n  Packet types during raw stream:")
            for t, n in sorted(raw_obs.items()):
                print(f"    {t}: {n}", flush=True)

        # --- 10. Generation assessment ---------------------------------------
        print("\n=== 10. GENERATION ASSESSMENT ===")
        assessment = assess_generation(cmd_results, passive_obs, raw_obs, gatt)
        report["generation_assessment"] = assessment
        print(f"\n  Verdict: {assessment['verdict'].upper()}")
        for msg in assessment["indicators_5x"]:
            print(f"  [5.0] {msg}")
        for msg in assessment["indicators_4x"]:
            print(f"  [4.0] {msg}")
        for msg in assessment["unknowns"]:
            print(f"  [?]   {msg}")

    # --- Write outputs -------------------------------------------------------
    print(f"\n=== WRITING OUTPUTS ===")

    with open(OUTPUT_JSONL, "w") as f:
        for entry in capture_log:
            f.write(json.dumps(entry) + "\n")
    print(f"  Raw capture: {OUTPUT_JSONL}  ({len(capture_log)} entries)")

    report["total_packets_captured"] = len(capture_log)
    report["all_type_counts"] = {
        PACKET_TYPE_NAMES.get(t, f"UNKNOWN_{t}"): cnt
        for t, cnt in type_counts.items()
    }

    with open(OUTPUT_JSON, "w") as f:
        json.dump(report, f, indent=2)
    print(f"  Discovery report: {OUTPUT_JSON}")

    print("\n=== DONE ===")
    print(f"  Open {OUTPUT_JSON} to see the full structured report.")
    print(f"  Share this file (it contains no personal biometrics — only protocol metadata).\n")


if __name__ == "__main__":
    asyncio.run(main())
