#!/usr/bin/env python3
# @starter payload_harvester.py
"""payload_harvester.py — read every application payload out of a capture.

Walk the capture slot by slot, follow the chain each frame declares
(EtherType -> protocol -> ports), carve the payload out at the offsets the
headers give, and print whatever the application put there. No decryption, no
cleverness: plaintext travels as plaintext, and this is all it takes to read it.

Usage:  python3 payload_harvester.py [capture.bin]

Run it from artifacts/ (it reads the current directory):
    cd artifacts && python3 ../src/payload_harvester.py
"""
import base64
import os
import struct
import sys

import signature

TITLE = "Task 4 — Cleartext Payloads"

SLOT = 128
PROTOCOLS = {1: "ICMP", 6: "TCP", 17: "UDP"}
INTERESTING = (b"USER ", b"PASS ", b"Authorization:", b"password", b"login")


def ipv4(raw):
    return ".".join(str(b) for b in raw)


def carve(s):
    """Return (summary, payload) for one slot, or (summary, None) if not IPv4."""
    ethertype = struct.unpack("!H", s[12:14])[0]
    if ethertype != 0x0800:
        return f"EtherType 0x{ethertype:04x} — not IPv4", None

    ihl = s[14] & 0x0F
    total_length = struct.unpack("!H", s[16:18])[0]
    proto = s[23]
    src, dst = ipv4(s[26:30]), ipv4(s[30:34])
    transport = 14 + ihl * 4

    # TODO 1: read the two ports (both TCP and UDP start with src/dst port, so
    #         struct.unpack('!HH', s[transport:transport+4]) works for either),
    #         and work out where the PAYLOAD starts:
    #           - TCP (proto 6): transport + data_offset*4, where the data
    #             offset is the HIGH nibble of s[transport + 12]
    #           - UDP (proto 17): transport + 8 (its header is a fixed 8 bytes)
    #           - anything else: return f"protocol {proto} — no ports to read", None
    src_port, dst_port = struct.unpack("!HH", s[transport:transport + 4])
    if proto == 6:
        start = transport + (s[transport + 12] >> 4) * 4   # TCP data offset
    elif proto == 17:
        start = transport + 8                              # UDP: fixed 8 bytes
    else:
        return f"protocol {proto} — no ports to read", None

    # TODO 2: the payload ENDS at 14 + total_length, never at len(s) — the rest
    #         of the slot is buffer slack. Slice it out and return it with a
    #         summary line, e.g.  f"{src}:{src_port} -> {dst}:{dst_port}  TCP"
    end = 14 + total_length
    if end > len(s):
        # A packet longer than its slot would be silently cut by the slice.
        return (f"total length {total_length} runs past the {len(s)}-byte slot "
                "— corrupt frame"), None
    summary = f"{src}:{src_port} -> {dst}:{dst_port}  {PROTOCOLS[proto]}"
    return summary, s[start:end]


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "lab_capture.bin"
    signature.banner(TITLE)
    if not os.path.isfile(path):
        raise SystemExit(f"[!] {path} not found — run: scripts/run.sh gen")
    with open(path, "rb") as fh:
        blob = fh.read()
    if len(blob) < SLOT:
        raise SystemExit(f"[!] {path}: a capture needs at least one {SLOT}-byte "
                         f"slot, the file has {len(blob)} bytes")

    for n in range(len(blob) // SLOT):
        summary, payload = carve(blob[n * SLOT:(n + 1) * SLOT])
        print(f"\n[slot {n}] {summary}")
        if payload is None:
            continue
        for line in payload.splitlines() or [b""]:
            shown = "".join(chr(b) if 0x20 <= b < 0x7F else "." for b in line)
            print(f"    | {shown}")

        for marker in INTERESTING:
            if marker in payload:
                print(f"    [!] contains {marker.decode().strip()!r} — in the clear")

        # HTTP Basic authentication is not encryption; it is base64 of user:pass.
        if b"Authorization: Basic " in payload:
            token = payload.split(b"Authorization: Basic ")[1].split(b"\r\n")[0]
            try:
                decoded = base64.b64decode(token, validate=True).decode()
            except (ValueError, UnicodeDecodeError):
                # binascii.Error is a ValueError; a mangled token is reported,
                # not allowed to crash the walk over the remaining slots.
                print(f"    [!] Basic token {token!r} does not decode")
            else:
                print(f"    [!] decoded credentials: {decoded!r}")

    if len(blob) % SLOT:
        print(f"\n[!] {len(blob) % SLOT} trailing byte(s) do not fill a "
              f"{SLOT}-byte slot and were not read")
    print("\n[*] Every byte above came off the wire exactly as the application sent "
          "it. Reading it took the headers, and nothing else.")
    signature.footer(TITLE)


if __name__ == "__main__":
    main()
