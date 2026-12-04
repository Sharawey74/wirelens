#!/usr/bin/env python3
# @starter header_forger.py
"""header_forger.py — edit a header, then make the checksum agree with the lie.

A checksum is arithmetic over the bytes, so anyone who can change a field can
recompute it. This writes four versions of the reference frame:

  forged_ttl.bin     time to live lowered, checksum recomputed
  forged_sloppy.bin  source address rewritten, checksum NOT recomputed
  forged_spoof.bin   source address rewritten, checksum recomputed
  forged_length.bin  payload extended, total length left as it was

Then audit all four with packet_auditor.py and see which ones a defender can
actually catch.

Optional Task 3 demo in WireLens. Run it from artifacts/ (it reads and writes
the current directory):  cd artifacts && python3 ../src/header_forger.py
"""
import os
import struct

import signature

TITLE = "Task 3 — Header Forger (optional)"


def ones_complement_sum(data):
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
        total = (total & 0xFFFF) + (total >> 16)
    return total


def checksum(data):
    return ~ones_complement_sum(data) & 0xFFFF


def recompute(frame):
    """Zero the checksum field, sum the header, write the complement back."""
    frame = bytearray(frame)
    ihl = frame[14] & 0x0F
    header = bytes(frame[14:14 + ihl * 4])
    # TODO 1: make this header check out. Zero its two checksum bytes
    #         (header[10:12]), run checksum() over that, and write the result
    #         back with struct.pack('!H', ...) into frame[24:26] — the IPv4
    #         checksum field's real position in the frame.
    zeroed = header[:10] + b"\x00\x00" + header[12:]
    frame[24:26] = struct.pack("!H", checksum(zeroed))
    return bytes(frame)


def save(name, frame, note):
    with open(name, "wb") as fh:
        fh.write(frame)
    report(name, frame, note)


def report(name, frame, note):
    ihl = frame[14] & 0x0F
    print(f"[+] {name:<20} {len(frame):>3} bytes  ttl {frame[22]:>3}  "
          f"src {'.'.join(str(b) for b in frame[26:30])}  "
          f"len {struct.unpack('!H', frame[16:18])[0]:>3}  "
          f"cksum 0x{struct.unpack('!H', frame[24:26])[0]:04x}  "
          f"{'valid' if checksum(frame[14:14 + ihl * 4]) == 0 else 'INVALID'}  {note}")


def main():
    signature.banner(TITLE)
    if not os.path.isfile("ref_frame.bin"):
        raise SystemExit("[!] ref_frame.bin not found — run: scripts/run.sh gen")
    with open("ref_frame.bin", "rb") as fh:
        original = fh.read()
    report("ref_frame.bin", original, "the frame as captured")

    # 1. Lower the TTL, exactly as every router on the path does, and make the
    #    checksum agree. Nothing distinguishes this from legitimate forwarding.
    ttl = bytearray(original)
    ttl[22] = 63
    save("forged_ttl.bin", recompute(bytes(ttl)), "TTL rewritten, checksum fixed")

    # 2. Claim to be a different host — and forget the checksum. Careless.
    sloppy = bytearray(original)
    sloppy[26:30] = bytes([10, 0, 0, 99])
    save("forged_sloppy.bin", bytes(sloppy), "source spoofed, checksum stale")

    # TODO 2: tell the same lie properly. Take `sloppy` (source already
    #         rewritten), recompute its checksum, and save it as
    #         "forged_spoof.bin" with a note. This is the frame the defender
    #         cannot catch on arithmetic alone.
    save("forged_spoof.bin", recompute(bytes(sloppy)),
         "source spoofed, checksum recomputed")

    # TODO 3: extend the payload but leave the IP header's total length alone.
    #         Copy `original`, replace frame[54:] with these 61 bytes:
    #           b"hello, plus a great many extra bytes the header never counted"
    #         and save it as "forged_length.bin" WITHOUT recomputing anything —
    #         the header still checksums; it is the frame that now disagrees
    #         with what the header claims it carries.
    extra = b"hello, plus a great many extra bytes the header never counted"
    save("forged_length.bin", original[:54] + extra,
         "payload extended, total length stale")

    print("\n[*] Three of these carry a header that verifies perfectly. Verifying is "
          "all a checksum does.")
    signature.footer(TITLE)


if __name__ == "__main__":
    main()
