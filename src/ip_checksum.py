#!/usr/bin/env python3
"""ip_checksum.py — compute and verify the IPv4 header checksum by hand.

Written from scratch to the Practical Guide's Exercise 3 requirements:

  1. zero the checksum field and add the header as 16-bit big-endian words,
     folding every carry back into the low 16 bits (one's-complement sum);
  2. the checksum is the complement of that sum, and must equal the packet's;
  3. the receiver sums the header unmodified, checksum included, and gets
     0xffff, whose complement is 0x0000;
  4. lower the TTL to 63 and recompute: the edited header is valid again.

The last step is the point: a checksum is arithmetic anyone can redo, so it
catches a flipped bit on the wire and proves nothing about who wrote the bytes.

Usage:  python3 ip_checksum.py [frame.bin]      (default: ref_frame.bin)
Run it from artifacts/ (it reads the current directory).
"""
import os
import struct
import sys

import signature

TITLE = "Task 3 — IPv4 Checksum"
ETH_LEN = 14
CHECKSUM_AT = 10          # checksum field: bytes 10-11 of the IPv4 header
TTL_AT = 8                # time to live: byte 8 of the IPv4 header

# What each 16-bit word of a 20-byte header holds; options come after.
WORD_NAMES = [
    "version/IHL, DSCP/ECN",
    "total length",
    "identification",
    "flags, fragment offset",
    "TTL, protocol",
    "header checksum (zeroed)",
    "source IP, high half",
    "source IP, low half",
    "destination IP, high half",
    "destination IP, low half",
]


def ones_complement_sum(data):
    """Add `data` as 16-bit big-endian words, folding each carry back in.

    An odd length is padded with one zero byte, as the algorithm requires.
    """
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
        total = (total & 0xFFFF) + (total >> 16)
    return total


def checksum(data):
    return ~ones_complement_sum(data) & 0xFFFF


def zero_checksum(header):
    """The header as the sender sums it: checksum field set to 00 00."""
    return header[:CHECKSUM_AT] + b"\x00\x00" + header[CHECKSUM_AT + 2:]


def read_ip_header(path):
    """Return the IPv4 header from a frame file, its length taken from IHL."""
    if not os.path.isfile(path):
        raise SystemExit(f"[!] {path} not found — run: scripts/run.sh gen")
    with open(path, "rb") as fh:
        frame = fh.read()
    if len(frame) < ETH_LEN + 20:
        raise SystemExit(f"[!] {path}: an IPv4 header needs {ETH_LEN + 20} bytes, "
                         f"the file has {len(frame)}")
    ethertype = struct.unpack("!H", frame[12:14])[0]
    if ethertype != 0x0800:
        raise SystemExit(f"[!] {path}: EtherType 0x{ethertype:04x} is not IPv4")

    ihl = frame[ETH_LEN] & 0x0F
    header_len = ihl * 4                       # never a hard-coded 20
    if ihl < 5 or len(frame) < ETH_LEN + header_len:
        raise SystemExit(f"[!] {path}: IHL {ihl} needs a {header_len}-byte header "
                         f"at [{ETH_LEN}:{ETH_LEN + header_len}], "
                         f"the file has {len(frame)} bytes")
    print(f"[*] {path}: IPv4 header at [{ETH_LEN}:{ETH_LEN + header_len}], "
          f"IHL {ihl} -> {header_len} bytes")
    return frame[ETH_LEN:ETH_LEN + header_len]


def show_words(header):
    """Print each 16-bit word with the checksum zeroed, and the running sum."""
    zeroed = zero_checksum(header)
    words = struct.unpack(f"!{len(zeroed) // 2}H", zeroed)
    print(f"\nthe {len(words)} 16-bit words, checksum field zeroed:")
    print("  " + " ".join(f"{w:04x}" for w in words))
    print("\n  word  value  running sum  field")
    total = 0
    for n, word in enumerate(words):
        total += word
        total = (total & 0xFFFF) + (total >> 16)
        name = WORD_NAMES[n] if n < len(WORD_NAMES) else "option"
        print(f"  {n:>4}  {word:04x}   {total:04x}         {name}")
    print()
    return ones_complement_sum(zeroed)


def receiver_check(header):
    """Sum the header as received, checksum included; valid sums to 0xffff."""
    total = ones_complement_sum(header)
    print(f"receiver's sum over the whole header: 0x{total:04x}  ->  "
          f"complement 0x{~total & 0xFFFF:04x}")
    return total


def tamper_ttl(header, ttl=63):
    """Rewrite the TTL and recompute: the edited header checks out again."""
    edited = bytearray(header)
    edited[TTL_AT] = ttl
    new = checksum(zero_checksum(bytes(edited)))
    print(f"after lowering the TTL to {ttl}       : 0x{new:04x}")
    struct.pack_into("!H", edited, CHECKSUM_AT, new)
    return new, bytes(edited)


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "ref_frame.bin"
    signature.banner(TITLE)
    header = read_ip_header(path)

    total = show_words(header)
    computed = ~total & 0xFFFF
    carried = struct.unpack("!H", header[CHECKSUM_AT:CHECKSUM_AT + 2])[0]
    note = "(the value in the packet)" if computed == carried else "(NOT the value in the packet)"
    print(f"sum with the checksum field zeroed : 0x{total:04x}")
    print(f"computed checksum                  : 0x{computed:04x}      {note}")
    print(f"checksum carried in the packet     : 0x{carried:04x}  -> "
          f"{'match' if computed == carried else 'MISMATCH'}")

    receiver_check(header)
    _, edited = tamper_ttl(header)
    print(f"the edited header, received        : complement "
          f"0x{~ones_complement_sum(edited) & 0xFFFF:04x}  -> valid again")

    print("\n[*] A valid checksum only means the bytes were not damaged in transit. "
          "Anyone who edits the header can recompute it.")
    signature.footer(TITLE)


if __name__ == "__main__":
    main()
