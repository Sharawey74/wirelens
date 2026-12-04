"""PLAN §5 test matrix, test_payload_harvester.py row.

slot 0-2 TCP summaries; slot 3 UDP; credentials in slots 0, 1, 2; Basic
decodes to admin:s3cr3t; slot 4 contains no marker. Plus the Home Task's exact
expected output read from docs/reference/, payload boundaries taken from the
headers, and the failure paths. Everything runs in a temporary folder.
"""
import contextlib
import io
import os
import struct
import unittest
from unittest import mock

from tests.helpers import REPO_ROOT, guide_block, read_bytes, temp_workspace

import payload_harvester as ph

EXPECTED = os.path.join(REPO_ROOT, "tests", "expected", "task4_harvest.txt")
SLOT = ph.SLOT


def run_main(*argv, banner=False):
    buf = io.StringIO()
    env = {"PACKET_LAB_NO_BANNER": "0" if banner else "1"}
    with mock.patch.dict(os.environ, env), \
            mock.patch("sys.argv", ["payload_harvester.py"] + list(argv)), \
            contextlib.redirect_stdout(buf):
        ph.main()
    return buf.getvalue()


def write(name, data):
    with open(name, "wb") as fh:
        fh.write(data)


def slot_block(out, n):
    """The printed lines belonging to slot n."""
    block = out.split(f"[slot {n}]", 1)[1]
    return block.split("\n[slot ", 1)[0].split("\n[*]", 1)[0]


class CarveTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        with temp_workspace():
            blob = read_bytes("lab_capture.bin")
        cls.slots = [blob[n * SLOT:(n + 1) * SLOT] for n in range(len(blob) // SLOT)]
        cls.carved = [ph.carve(s) for s in cls.slots]

    def test_five_slots(self):
        self.assertEqual(len(self.slots), 5)

    def test_slots_0_to_2_tcp_summaries(self):
        self.assertEqual(self.carved[0][0], "10.0.0.4:50101 -> 10.0.0.9:21  TCP")
        self.assertEqual(self.carved[1][0], "10.0.0.4:50101 -> 10.0.0.9:21  TCP")
        self.assertEqual(self.carved[2][0], "10.0.0.4:50102 -> 10.0.0.9:80  TCP")

    def test_slot_3_is_udp_dns(self):
        self.assertEqual(self.carved[3][0], "10.0.0.4:50103 -> 10.0.0.53:53  UDP")
        self.assertIn(b"\x05vault\x03lab\x05local\x00", self.carved[3][1])

    def test_slot_4_is_tls_on_443(self):
        summary, payload = self.carved[4]
        self.assertEqual(summary, "10.0.0.4:50104 -> 10.0.0.9:443  TCP")
        self.assertEqual(payload[:3], b"\x17\x03\x03")     # TLS application data

    def test_credentials_in_slots_0_1_2(self):
        self.assertEqual(self.carved[0][1], b"USER admin\r\n")
        self.assertEqual(self.carved[1][1], b"PASS Sup3rS3cr3t!\r\n")
        self.assertIn(b"Authorization: Basic YWRtaW46czNjcjN0", self.carved[2][1])

    def test_slot_4_contains_no_marker(self):
        payload = self.carved[4][1]
        for marker in ph.INTERESTING:
            self.assertNotIn(marker, payload)

    def test_payload_ends_at_total_length_not_slot(self):
        # Every slot is zero-padded to 128; no payload may include that slack.
        for s, (_, payload) in zip(self.slots, self.carved):
            total_length = struct.unpack("!H", s[16:18])[0]
            self.assertLess(14 + total_length, SLOT)
            self.assertFalse(payload.endswith(b"\x00\x00\x00\x00"))

    def test_tcp_options_move_the_payload_start(self):
        # Data offset 6: a 24-byte TCP header. Insert 4 option bytes and fix
        # the total length, so a hard-coded 20 would read option bytes as data.
        s = bytearray(self.slots[0][:66])
        s[46] = 0x60
        frame = bytes(s[:54]) + b"\x01\x01\x01\x01" + bytes(s[54:])
        frame = frame[:16] + struct.pack("!H", 56) + frame[18:]
        summary, payload = ph.carve(frame.ljust(SLOT, b"\x00"))
        self.assertEqual(payload, b"USER admin\r\n")

    def test_non_ipv4_slot(self):
        s = bytearray(self.slots[0])
        s[12:14] = b"\x86\xdd"
        self.assertEqual(ph.carve(bytes(s)), ("EtherType 0x86dd — not IPv4", None))

    def test_protocol_without_ports(self):
        s = bytearray(self.slots[0])
        s[23] = 1                                          # ICMP
        self.assertEqual(ph.carve(bytes(s)), ("protocol 1 — no ports to read", None))

    def test_total_length_past_slot_is_reported(self):
        s = bytearray(self.slots[0])
        s[16:18] = struct.pack("!H", 200)
        summary, payload = ph.carve(bytes(s))
        self.assertIsNone(payload)
        self.assertIn("runs past the 128-byte slot", summary)


class MainTests(unittest.TestCase):

    def test_output_matches_home_task_exactly(self):
        expected = guide_block("Module1_Session1_Home_Task.md",
                               "(.venv) $ python3 payload_harvester.py")
        with temp_workspace():
            self.assertEqual(run_main().splitlines(), expected)

    def test_golden_file_matches_home_task(self):
        expected = guide_block("Module1_Session1_Home_Task.md",
                               "(.venv) $ python3 payload_harvester.py")
        with open(EXPECTED, encoding="utf-8") as fh:
            self.assertEqual(fh.read().splitlines(), expected)

    def test_basic_auth_decodes_to_admin_s3cr3t(self):
        with temp_workspace():
            out = run_main()
        self.assertIn("[!] decoded credentials: 'admin:s3cr3t'", slot_block(out, 2))

    def test_findings_per_slot(self):
        with temp_workspace():
            out = run_main()
        self.assertIn("contains 'USER'", slot_block(out, 0))
        self.assertIn("contains 'PASS'", slot_block(out, 1))
        self.assertIn("contains 'Authorization:'", slot_block(out, 2))
        self.assertIn("vault.lab.local", slot_block(out, 3))
        self.assertNotIn("[!]", slot_block(out, 3))
        self.assertNotIn("[!]", slot_block(out, 4))

    def test_banner_wraps_output_when_on(self):
        with temp_workspace():
            out = run_main(banner=True)
        self.assertIn("Task 4 — Cleartext Payloads", out)
        self.assertIn("end of Task 4", out)

    def test_missing_file_exits_with_hint(self):
        with temp_workspace(generate=False):
            with self.assertRaises(SystemExit) as ctx:
                run_main()
        self.assertIn("lab_capture.bin not found", str(ctx.exception))
        self.assertIn("run.sh gen", str(ctx.exception))

    def test_capture_shorter_than_a_slot_exits(self):
        with temp_workspace():
            write("tiny.bin", read_bytes("lab_capture.bin")[:100])
            with self.assertRaises(SystemExit) as ctx:
                run_main("tiny.bin")
        self.assertIn("at least one 128-byte slot, the file has 100", str(ctx.exception))

    def test_trailing_partial_slot_is_reported(self):
        with temp_workspace():
            write("extra.bin", read_bytes("lab_capture.bin") + b"\x00" * 10)
            out = run_main("extra.bin")
        self.assertIn("10 trailing byte(s) do not fill a 128-byte slot", out)
        self.assertIn("[slot 4]", out)

    def test_mangled_basic_token_does_not_crash(self):
        with temp_workspace():
            blob = bytearray(read_bytes("lab_capture.bin"))
            at = blob.index(b"YWRtaW46czNjcjN0")
            blob[at:at + 4] = b"!!!!"                      # not base64
            write("mangled.bin", bytes(blob))
            out = run_main("mangled.bin")
        self.assertIn("does not decode", slot_block(out, 2))
        self.assertIn("[slot 4]", out)                     # the walk went on


if __name__ == "__main__":
    unittest.main()
