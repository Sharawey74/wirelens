#!/usr/bin/env python3
# @starter build_frame.py
"""build_frame.py — build the reference frame inside-out with struct.pack.

Three packs and a concatenation produce the 59 bytes on the wire:

    payload  ->  + TCP  ->  + IPv4  ->  + Ethernet

Each header is one struct.pack with that header's format string. The leading
'!' on every format string means network byte order (big-endian) — the wire's
law, not your CPU's habit.

Run it from artifacts/ (it reads and writes the current directory):
    cd artifacts && python3 ../src/build_frame.py
"""
import os
import struct

import signature

TITLE = "Task 1 — Build the Frame"
REF_FILE = "ref_frame.bin"

# --- the values that go in each field ----------------------------------------
DST_MAC = bytes.fromhex("080027abcdef")   # 08:00:27:ab:cd:ef
SRC_MAC = bytes.fromhex("080027123456")   # 08:00:27:12:34:56
ETHERTYPE_IPV4 = 0x0800                   # "inside me: IPv4"

SRC_IP = bytes([10, 0, 0, 4])
DST_IP = bytes([10, 0, 2, 5])
PROTO_TCP = 6                             # "inside me: TCP"
IP_CHECKSUM = 0x087D                      # given here, computed in Exercise 3

SRC_PORT, DST_PORT = 50000, 80
SEQ, ACK = 0x001A2B3C, 0x00E5F6A7
FLAGS = 0x18                              # PSH + ACK
WINDOW = 0xFFFF
TCP_CHECKSUM = 0x6F69                     # covers a pseudo-header, beyond this session

PAYLOAD = b"hello"

def build():
    # --- innermost first: TCP over the payload -------------------------------
    # TODO 1: pack the TCP header with '!HHLLBBHHH' — nine fields, in this order:
    #   source port, destination port, sequence, acknowledgment,
    #   data_offset, FLAGS, WINDOW, TCP_CHECKSUM, urgent pointer 0
    # `data_offset` below is the high nibble of one byte (5 four-byte words = a
    # 20-byte header), and the low nibble is reserved and stays 0.
    # Put your packed header in `tcp` below — it starts empty as b"".

    data_offset = (5 << 4)  #It's a TCP field that tells the receiver how long the TCP header is
    tcp = struct.pack(

        # struct.pack turns Python numbers into raw bytes. The text in quotes is its recipe: one letter per field, in order, and each letter says how many bytes that field takes.

        "!HHLLBBHHH",
        SRC_PORT, DST_PORT,                # H, H : 50000 -> 80
        SEQ, ACK,                          # L, L : stream positions
        data_offset, FLAGS,                # B, B : 0x50, 0x18 (PSH + ACK)
        WINDOW, TCP_CHECKSUM, 0,           # H, H, H : window, checksum, urgent
    )

    # --- wrap that in IPv4 ---------------------------------------------------
    # TODO 2: build the two fields that are computed rather than given:
    #   version_ihl  — version 4 in the high nibble, IHL 5 in the low nibble
    #                  (shift the version up 4 bits and OR the IHL in)
    #   total_length — the IPv4 header plus everything it carries: 20 + the TCP
    #                  header you just built + the payload
    version_ihl = (4 << 4) | 5                    # 0100 0101 = 0x45
    total_length = 20 + len(tcp) + len(PAYLOAD)   # 20 + 20 + 5 = 45
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        version_ihl, 0x00,                 # version/IHL, DSCP and ECN
        total_length,                      # this header + everything it carries
        0x1C46, 0x4000,                    # identification, flags (DF) + offset
        64, PROTO_TCP,                     # time to live, next-layer pointer
        IP_CHECKSUM,                       # header checksum
        SRC_IP, DST_IP,                    # '4s' = four raw bytes, not a number
    )

    # --- and Ethernet around all of it ---------------------------------------
    # Ethernet: "!6s6sH" is 6 (destination MAC) + 6 (source MAC) + 2 (EtherType) = 14 bytes

    eth = struct.pack("!6s6sH", DST_MAC, SRC_MAC, ETHERTYPE_IPV4)

    # TODO 3: every wrap prepends, so the frame is the four pieces in wire
    #         order. Return them concatenated in place of the empty b"" below.
    return eth + ip + tcp + PAYLOAD

def main():
    signature.banner(TITLE)
    # Fail before writing anything, with the one command that fixes it.
    if not os.path.isfile(REF_FILE):
        raise SystemExit(f"[!] {REF_FILE} not found — run: scripts/run.sh gen")

    frame = build()
    print(f"[*] built {len(frame)} bytes")
    print(f"    {frame.hex(' ')}")

    with open("built_frame.bin", "wb") as fh:
        fh.write(frame)

    # The proof: byte-for-byte against the frame the card handed up.
    with open("ref_frame.bin", "rb") as fh:
        reference = fh.read()
    if frame == reference:
        print("[+] MATCH: built_frame.bin is byte-for-byte identical to ref_frame.bin")
    else:
        print("[!] MISMATCH — first differing offset:")
        for i, (a, b) in enumerate(zip(frame, reference)):
            if a != b:
                print(f"    offset {i}: built {a:#04x} != reference {b:#04x}")
                break
        else:
            # zip() stops at the shorter file, so equal prefixes hide a
            # length mismatch; name it instead of printing nothing.
            print(f"    lengths differ: built {len(frame)} != reference {len(reference)}")

    signature.footer(TITLE)

if __name__ == "__main__":
    main()
