"""PLAN §5 test matrix, test_ip_checksum.py row.

zeroed sum 0xf782; checksum 0x087d; receiver complement 0x0000; TTL 63 ->
0x097d; odd-length input padded. Plus the guide's four expected lines read
straight from the Practical Guide, the golden output, IHL-based length and
the failure paths. Everything runs in a temporary folder.
"""
import contextlib
import io
import os
import struct
import unittest
from unittest import mock

from tests.helpers import REPO_ROOT, guide_block, read_bytes, temp_workspace

import ip_checksum

EXPECTED = os.path.join(REPO_ROOT, "tests", "expected", "task3_checksum.txt")


def quiet(fn, *args):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        result = fn(*args)
    return result, buf.getvalue()


def run_main(*argv, banner=False):
    env = {"PACKET_LAB_NO_BANNER": "0" if banner else "1"}
    with mock.patch.dict(os.environ, env), \
            mock.patch("sys.argv", ["ip_checksum.py"] + list(argv)):
        _, out = quiet(ip_checksum.main)
    return out


def write(name, data):
    with open(name, "wb") as fh:
        fh.write(data)


class ArithmeticTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        with temp_workspace():
            cls.header = read_bytes("ref_frame.bin")[14:34]

    def test_zeroed_sum_is_f782(self):
        zeroed = ip_checksum.zero_checksum(self.header)
        self.assertEqual(ip_checksum.ones_complement_sum(zeroed), 0xF782)

    def test_checksum_is_087d(self):
        zeroed = ip_checksum.zero_checksum(self.header)
        self.assertEqual(ip_checksum.checksum(zeroed), 0x087D)

    def test_receiver_sum_ffff_complement_0000(self):
        total, _ = quiet(ip_checksum.receiver_check, self.header)
        self.assertEqual(total, 0xFFFF)
        self.assertEqual(~total & 0xFFFF, 0x0000)

    def test_ttl_63_gives_097d_and_still_verifies(self):
        (new, edited), _ = quiet(ip_checksum.tamper_ttl, self.header)
        self.assertEqual(new, 0x097D)
        self.assertEqual(edited[8], 63)
        self.assertEqual(ip_checksum.checksum(edited), 0x0000)

    def test_odd_length_is_padded_with_zero(self):
        self.assertEqual(ip_checksum.ones_complement_sum(b"\x12\x34\x56"),
                         ip_checksum.ones_complement_sum(b"\x12\x34\x56\x00"))
        self.assertEqual(ip_checksum.ones_complement_sum(b"\xab"), 0xAB00)

    def test_carry_is_folded_back_in(self):
        # 0xffff + 0x0001 = 0x10000 -> fold -> 0x0001, never 0x0000 or 0x10000
        self.assertEqual(ip_checksum.ones_complement_sum(b"\xff\xff\x00\x01"), 0x0001)

    def test_show_words_returns_the_sum(self):
        total, out = quiet(ip_checksum.show_words, self.header)
        self.assertEqual(total, 0xF782)
        self.assertIn("4500 002d 1c46 4000 4006 0000 0a00 0004 0a00 0205", out)


class MainTests(unittest.TestCase):

    def test_guide_expected_lines_verbatim(self):
        expected = guide_block("Module1_Session1_Practical_Guide.md",
                               "Your run must reproduce these exactly:")
        self.assertEqual(len(expected), 4)
        with temp_workspace():
            lines = run_main().splitlines()
        for line in expected:
            self.assertIn(line, lines)

    def test_golden_output(self):
        with open(EXPECTED, encoding="utf-8") as fh:
            expected = fh.read()
        with temp_workspace():
            self.assertEqual(run_main(), expected)

    def test_match_reported(self):
        with temp_workspace():
            out = run_main()
        self.assertIn("checksum carried in the packet     : 0x087d  -> match", out)

    def test_stale_checksum_reported_as_mismatch(self):
        with temp_workspace():
            frame = bytearray(read_bytes("ref_frame.bin"))
            frame[26:30] = bytes([10, 0, 0, 99])          # spoof, no recompute
            write("sloppy.bin", bytes(frame))
            out = run_main("sloppy.bin")
        self.assertIn("(NOT the value in the packet)", out)
        self.assertIn("-> MISMATCH", out)

    def test_header_length_follows_ihl(self):
        # IHL 6: four option bytes, so the header is 24 bytes and 12 words.
        with temp_workspace():
            f = read_bytes("ref_frame.bin")
            ip = bytearray(f[14:34] + b"\x01\x01\x01\x00")
            ip[0] = 0x46
            struct.pack_into("!H", ip, 2, 49)
            struct.pack_into("!H", ip, 10, 0)
            struct.pack_into("!H", ip, 10, ip_checksum.checksum(bytes(ip)))
            write("options.bin", f[:14] + bytes(ip) + f[34:])
            out = run_main("options.bin")
        self.assertIn("IHL 6 -> 24 bytes", out)
        self.assertIn("the 12 16-bit words", out)
        self.assertIn("-> match", out)
        self.assertIn("complement 0x0000", out)

    def test_banner_wraps_output_when_on(self):
        with temp_workspace():
            out = run_main(banner=True)
        self.assertIn("Task 3 — IPv4 Checksum", out)
        self.assertIn("end of Task 3", out)

    def test_missing_file_exits_with_hint(self):
        with temp_workspace(generate=False):
            with self.assertRaises(SystemExit) as ctx:
                run_main()
        self.assertIn("ref_frame.bin not found", str(ctx.exception))
        self.assertIn("run.sh gen", str(ctx.exception))

    def test_short_file_exits(self):
        with temp_workspace():
            write("short.bin", read_bytes("ref_frame.bin")[:20])
            with self.assertRaises(SystemExit) as ctx:
                run_main("short.bin")
        self.assertIn("needs 34 bytes, the file has 20", str(ctx.exception))

    def test_non_ipv4_exits(self):
        with temp_workspace():
            frame = bytearray(read_bytes("ref_frame.bin"))
            frame[12:14] = b"\x08\x06"
            write("arp.bin", bytes(frame))
            with self.assertRaises(SystemExit) as ctx:
                run_main("arp.bin")
        self.assertIn("EtherType 0x0806 is not IPv4", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
