"""PLAN §5 test matrix, test_parse_frame.py row.

parse_ipv4 returns (6, 34, 59); payload b'hello' for both files; padding note
for the 60-byte file; flags text ACK+PSH. Plus the golden outputs, boundaries
that follow IHL instead of a hard-coded 34, and the failure paths. Everything
runs in a temporary folder.
"""
import contextlib
import io
import os
import struct
import unittest
from unittest import mock

from tests.helpers import REPO_ROOT, read_bytes, temp_workspace

import parse_frame

EXPECTED_DIR = os.path.join(REPO_ROOT, "tests", "expected")
PADDING_NOTE = "(1 trailing byte(s) at [59:60] are padding, not payload)"


def quiet(fn, *args):
    """Call fn with stdout captured; return (result, printed text)."""
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        result = fn(*args)
    return result, buf.getvalue()


def run_main(*argv, banner=False):
    """Run parse_frame.main() as if from the command line; return stdout."""
    env = {"PACKET_LAB_NO_BANNER": "0" if banner else "1"}
    with mock.patch.dict(os.environ, env), \
            mock.patch("sys.argv", ["parse_frame.py"] + list(argv)):
        _, out = quiet(parse_frame.main)
    return out


def write(name, data):
    with open(name, "wb") as fh:
        fh.write(data)


class ParseFunctionTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls._ws = temp_workspace()
        cls._ws.__enter__()
        cls.ref = read_bytes("ref_frame.bin")
        cls.padded = read_bytes("ref_frame_padded.bin")

    @classmethod
    def tearDownClass(cls):
        cls._ws.__exit__(None, None, None)

    def test_parse_ethernet_returns_ipv4_and_14(self):
        result, _ = quiet(parse_frame.parse_ethernet, self.ref)
        self.assertEqual(result, (0x0800, 14))

    def test_parse_ipv4_returns_6_34_59(self):
        result, _ = quiet(parse_frame.parse_ipv4, self.ref, 14)
        self.assertEqual(result, (6, 34, 59))

    def test_parse_ipv4_end_ignores_padding(self):
        result, _ = quiet(parse_frame.parse_ipv4, self.padded, 14)
        self.assertEqual(result, (6, 34, 59))

    def test_parse_ipv4_prints_version_and_ihl(self):
        _, out = quiet(parse_frame.parse_ipv4, self.ref, 14)
        self.assertIn("version / IHL   : 4 / 5  -> header is 20 bytes", out)
        self.assertIn("Internet  [14:34]  IPv4", out)

    def test_parse_tcp_returns_payload_start_54(self):
        start, _ = quiet(parse_frame.parse_tcp, self.ref, 34)
        self.assertEqual(start, 54)

    def test_parse_tcp_flags_ack_psh(self):
        _, out = quiet(parse_frame.parse_tcp, self.ref, 34)
        self.assertIn("flags           : 0x18  -> ACK+PSH", out)

    def test_parse_tcp_no_flags_reads_none(self):
        frame = bytearray(self.ref)
        frame[47] = 0x00
        _, out = quiet(parse_frame.parse_tcp, bytes(frame), 34)
        self.assertIn("0x00  -> none", out)

    def test_parse_tcp_syn_fin_order(self):
        frame = bytearray(self.ref)
        frame[47] = 0x03                                   # SYN + FIN
        _, out = quiet(parse_frame.parse_tcp, bytes(frame), 34)
        self.assertIn("0x03  -> SYN+FIN", out)

    def test_ip_options_move_the_boundaries(self):
        # IHL 6: a 24-byte IPv4 header. Insert 4 option bytes and fix the
        # total length, so a hard-coded 34 would read TCP from the wrong place.
        f = self.ref
        ip = bytearray(f[14:34])
        ip[0] = 0x46
        struct.pack_into("!H", ip, 2, 49)
        frame = f[:14] + bytes(ip) + b"\x01\x01\x01\x00" + f[34:]
        (proto, transport, end), _ = quiet(parse_frame.parse_ipv4, frame, 14)
        self.assertEqual((proto, transport, end), (6, 38, 63))
        start, _ = quiet(parse_frame.parse_tcp, frame, transport)
        self.assertEqual(frame[start:end], b"hello")


class MainTests(unittest.TestCase):

    def test_both_files_give_hello(self):
        with temp_workspace():
            out59 = run_main()
            out60 = run_main("ref_frame_padded.bin")
        for out in (out59, out60):
            self.assertIn("5 bytes: b'hello'", out)
            self.assertIn("Application  [54:59]  payload", out)

    def test_padding_noted_only_for_60_byte_file(self):
        with temp_workspace():
            out59 = run_main()
            out60 = run_main("ref_frame_padded.bin")
        self.assertNotIn("padding", out59)
        self.assertIn(PADDING_NOTE, out60)

    def test_golden_outputs(self):
        cases = [((), "task2_parse.txt"),
                 (("ref_frame_padded.bin",), "task2_parse_padded.txt")]
        with temp_workspace():
            for argv, name in cases:
                with open(os.path.join(EXPECTED_DIR, name), encoding="utf-8") as fh:
                    expected = fh.read()
                self.assertEqual(run_main(*argv), expected, name)

    def test_banner_wraps_output_when_on(self):
        with temp_workspace():
            out = run_main(banner=True)
        self.assertIn("Task 2 — Parse the Frame", out)
        self.assertIn("end of Task 2", out)

    def test_missing_file_exits_with_hint(self):
        with temp_workspace(generate=False):
            with self.assertRaises(SystemExit) as ctx:
                run_main()
        self.assertIn("ref_frame.bin not found", str(ctx.exception))
        self.assertIn("run.sh gen", str(ctx.exception))

    def test_truncated_ethernet_header(self):
        with temp_workspace():
            write("short.bin", read_bytes("ref_frame.bin")[:10])
            with self.assertRaises(SystemExit) as ctx:
                run_main("short.bin")
        self.assertIn("Ethernet header needs 14 bytes, the file has 10",
                      str(ctx.exception))

    def test_truncated_packet_against_total_length(self):
        with temp_workspace():
            write("cut.bin", read_bytes("ref_frame.bin")[:40])
            with self.assertRaises(SystemExit) as ctx:
                run_main("cut.bin")
        self.assertIn("IPv4 total length needs 59 bytes, the file has 40",
                      str(ctx.exception))

    def test_non_ipv4_stops_the_chain(self):
        with temp_workspace():
            frame = bytearray(read_bytes("ref_frame.bin"))
            frame[12:14] = b"\x08\x06"                     # ARP
            write("arp.bin", bytes(frame))
            out = run_main("arp.bin", banner=True)
        self.assertIn("0x0806  -> ARP", out)
        self.assertIn("[!] not IPv4", out)
        self.assertIn("end of Task 2", out)                # footer still printed

    def test_unknown_protocol_stops_the_chain(self):
        with temp_workspace():
            frame = bytearray(read_bytes("ref_frame.bin"))
            frame[23] = 17                                 # UDP
            write("udp.bin", bytes(frame))
            out = run_main("udp.bin")
        self.assertIn("17  -> UDP", out)
        self.assertIn("protocol 17 is not one this parser reads yet", out)


if __name__ == "__main__":
    unittest.main()
