#!/usr/bin/env python3
# @starter parse_frame.py
"""parse_frame.py — parse a frame outside-in, following the next-layer pointers.

Usage:  python3 parse_frame.py [frame.bin]

Run it from artifacts/ (it reads the current directory):
    cd artifacts && python3 ../src/parse_frame.py ref_frame_padded.bin

Read the bytes back into fields, outside-in, following each header's next-layer pointer.
"""
import os
import struct
import sys

import signature

TITLE = "Task 2 — Parse the Frame"

def need(frame, upto, what, path):
    """Stop with a clear message if the file is too short for the next slice.

    struct.unpack on a short slice raises an opaque "requires a buffer of N
    bytes"; this names the header and both lengths instead.
    """
    if len(frame) < upto:
        raise SystemExit(f"[!] {path}: {what} needs {upto} bytes, "
                         f"the file has {len(frame)}")

ETHERTYPES = {0x0800: "IPv4", 0x0806: "ARP", 0x86DD: "IPv6"}
PROTOCOLS = {1: "ICMP", 6: "TCP", 17: "UDP"}
TCP_FLAGS = [(0x20, "URG"), (0x10, "ACK"), (0x08, "PSH"),
             (0x04, "RST"), (0x02, "SYN"), (0x01, "FIN")]

def mac(raw):
    """Six raw bytes -> the printed form 08:00:27:ab:cd:ef."""
    return ":".join(f"{b:02x}" for b in raw)

def ipv4(raw):
    """Four raw bytes -> dotted decimal."""
    return ".".join(str(b) for b in raw)

def parse_ethernet(frame):
    """Read frame[0:14]. Returns (ethertype, offset of the next header).

    This one is done for you — it is the pattern the other two follow.
    """
    dst, src, ethertype = struct.unpack("!6s6sH", frame[0:14])
    print("Link  [0:14]  Ethernet")
    print(f"  destination MAC : {mac(dst)}")
    print(f"  source MAC      : {mac(src)}")
    print(f"  EtherType       : 0x{ethertype:04x}  -> "
          f"{ETHERTYPES.get(ethertype, 'unknown — look it up in the IANA registry')}")
    return ethertype, 14

def parse_ipv4(frame, off):
    """Read the IPv4 header at `off`. Returns (protocol, transport offset, end)."""
    (version_ihl, tos, total_length, ident, flags_frag,
     ttl, proto, checksum, src, dst) = struct.unpack("!BBHHHBBH4s4s", frame[off:off + 20])

    # TODO 1: byte 14 packs two 4-bit fields. Split it:
    #   version    = the HIGH nibble  (shift right by 4) = 4
    #   ihl        = the LOW nibble   (mask with 0x0F) = 5
    #   header_len = ihl x 4, because IHL counts 32-bit words
    version = version_ihl >> 4         # 0x45 -> 4
    ihl = version_ihl & 0x0F           # 0x45 -> 5
    header_len = ihl * 4               # 5 words -> 20 bytes (5 x 4 = 20)

    print(f"\nInternet  [{off}:{off + header_len}]  IPv4")
    print(f"  version / IHL   : {version} / {ihl}  -> header is {header_len} bytes")
    print(f"  DSCP and ECN    : 0x{tos:02x}")
    print(f"  total length    : {total_length}  -> this header + everything it carries")
    print(f"  identification  : 0x{ident:04x}")
    print(f"  flags / offset  : 0x{flags_frag:04x}"
          f"{'  (DF)' if flags_frag & 0x4000 else ''}")
    print(f"  time to live    : {ttl}")
    print(f"  protocol        : {proto}  -> "
          f"{PROTOCOLS.get(proto, 'unknown — look it up in the IANA registry')}")
    print(f"  header checksum : 0x{checksum:04x}")
    print(f"  source          : {ipv4(src)}")
    print(f"  destination     : {ipv4(dst)}")

    # TODO 2: where does the transport header start, and where does the IPv4
    #         packet end? Both come from fields you just read — not from 20,
    #         and not from len(frame).
    transport_off = off + header_len   # 14 + 20 = 34
    end = off + total_length           # 14 + 45 = 59, padding excluded
    return proto, transport_off, end

def parse_tcp(frame, off):
    """Read the TCP header at `off`. Returns the offset where the payload starts."""
    (src_port, dst_port, seq, ack, offset_reserved,
     flags, window, checksum, urgent) = struct.unpack("!HHLLBBHHH", frame[off:off + 20])

    # TODO 3: `offset_reserved` packs TCP's own header length in its HIGH
    #         nibble, counted in 32-bit words exactly like IHL. Split it out,
    #         and build `named` from TCP_FLAGS: every bit set in `flags`, joined
    #         with "+" (so 0x18 reads ACK+PSH), or "none" if no bit is set.
    data_offset = offset_reserved >> 4   # 0x50 -> 5
    header_len = data_offset * 4         # 5 words -> 20 bytes
    named = "+".join(name for bit, name in TCP_FLAGS if flags & bit) or "none"

    print(f"\nTransport  [{off}:{off + header_len}]  TCP")
    print(f"  source port     : {src_port}")
    print(f"  destination port: {dst_port}  -> hand the data to whatever listens there")
    print(f"  sequence        : 0x{seq:08x}")
    print(f"  acknowledgment  : 0x{ack:08x}")
    print(f"  data offset     : {data_offset}  -> header is {header_len} bytes")
    print(f"  flags           : 0x{flags:02x}  -> {named}")
    print(f"  window          : 0x{window:04x}")
    print(f"  checksum        : 0x{checksum:04x}")
    print(f"  urgent pointer  : 0x{urgent:04x}")
    return off + header_len

def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "ref_frame.bin"
    signature.banner(TITLE)
    if not os.path.isfile(path):
        raise SystemExit(f"[!] {path} not found — run: scripts/run.sh gen")
    with open(path, "rb") as fh:
        frame = fh.read()
    print(f"[*] {path}: {len(frame)} bytes captured\n")

    need(frame, 14, "the Ethernet header", path)
    ethertype, off = parse_ethernet(frame)
    if ethertype != 0x0800:
        print("\n[!] not IPv4 — the chain stops here.")
        signature.footer(TITLE)
        return

    need(frame, off + 20, "the IPv4 header", path)
    proto, transport_off, end = parse_ipv4(frame, off)
    # The packet's own length must fit in the file; less means a cut-off capture.
    need(frame, end, "the IPv4 total length", path)
    if proto == 6:
        need(frame, transport_off + 20, "the TCP header", path)
        start = parse_tcp(frame, transport_off)
    else:
        print(f"\n[!] protocol {proto} is not one this parser reads yet — "
              "the chain stops here.")
        signature.footer(TITLE)
        return

    # TODO 4: slice the payload out into `payload` below, between the two
    #         boundaries you computed; then report anything after `end` as
    #         padding rather than payload.
    payload = frame[start:end]         # frame[54:59] = b'hello'
    print(f"\nApplication  [{start}:{end}]  payload")
    print(f"  {len(payload)} bytes: {payload!r}")
    if end < len(frame):
        print(f"  ({len(frame) - end} trailing byte(s) at [{end}:{len(frame)}] are "
              "padding, not payload)")
    signature.footer(TITLE)

if __name__ == "__main__":
    main()
