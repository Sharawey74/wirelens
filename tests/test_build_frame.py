"""PLAN §5 test matrix, test_build_frame.py row.

build() equals ref_frame.bin; length 59; byte 14 = 0x45; bytes 16-17 = 45;
byte 46 = 0x50; byte 47 = 0x18. Plus main()'s MATCH run, its golden output,
and the missing-input message. Everything runs in a temporary folder.
"""
import contextlib
import io
import os
import struct
import unittest
from unittest import mock

from tests.helpers import REPO_ROOT, read_bytes, temp_workspace

import build_frame

EXPECTED = os.path.join(REPO_ROOT, "tests", "expected", "task1_build.txt")


def run_main(env_banner_off=True):
    """Run build_frame.main() in the current folder; return its stdout."""
    buf = io.StringIO()
    env = {"PACKET_LAB_NO_BANNER": "1" if env_banner_off else "0"}
    with mock.patch.dict(os.environ, env), contextlib.redirect_stdout(buf):
        build_frame.main()
    return buf.getvalue()


class BuildTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls._ws = temp_workspace()
        cls.path, _ = cls._ws.__enter__()
        cls.ref = read_bytes(os.path.join(cls.path, "ref_frame.bin"))
        cls.frame = build_frame.build()

    @classmethod
    def tearDownClass(cls):
        cls._ws.__exit__(None, None, None)

    def test_build_equals_reference_file(self):
        self.assertEqual(self.frame, self.ref)

    def test_length_is_59(self):
        self.assertEqual(len(self.frame), 59)

    def test_version_ihl_byte_14(self):
        self.assertEqual(self.frame[14], 0x45)

    def test_total_length_bytes_16_17(self):
        self.assertEqual(struct.unpack("!H", self.frame[16:18])[0], 45)

    def test_tcp_data_offset_byte_46(self):
        self.assertEqual(self.frame[46], 0x50)

    def test_tcp_flags_byte_47_ack_psh(self):
        self.assertEqual(self.frame[47], 0x18)

    def test_layers_in_wire_order(self):
        self.assertEqual(self.frame[12:14], b"\x08\x00")   # EtherType IPv4
        self.assertEqual(self.frame[23], 6)                # protocol TCP
        self.assertEqual(self.frame[-5:], b"hello")        # payload last


class MainTests(unittest.TestCase):

    def test_main_writes_built_frame_and_reports_match(self):
        with temp_workspace() as (path, _):
            out = run_main()
            built = read_bytes(os.path.join(path, "built_frame.bin"))
            ref = read_bytes(os.path.join(path, "ref_frame.bin"))
        self.assertEqual(built, ref)
        self.assertIn("[+] MATCH", out)

    def test_main_output_matches_golden_file(self):
        with open(EXPECTED, encoding="utf-8") as fh:
            expected = fh.read()
        with temp_workspace():
            out = run_main()
        self.assertEqual(out, expected)

    def test_banner_wraps_output_when_on(self):
        with temp_workspace():
            out = run_main(env_banner_off=False)
        self.assertIn("Task 1 — Build the Frame", out)
        self.assertIn("231027247", out)
        self.assertIn("end of Task 1", out)

    def test_missing_reference_exits_with_hint(self):
        with temp_workspace(generate=False) as (path, _):
            with self.assertRaises(SystemExit) as ctx:
                run_main()
            self.assertFalse(os.path.exists(os.path.join(path, "built_frame.bin")))
        self.assertIn("ref_frame.bin not found", str(ctx.exception))
        self.assertIn("run.sh gen", str(ctx.exception))

    def test_mismatch_names_first_offset(self):
        with temp_workspace() as (path, _):
            ref = bytearray(read_bytes("ref_frame.bin"))
            ref[14] = 0x46                                  # wrong version/IHL
            with open("ref_frame.bin", "wb") as fh:
                fh.write(bytes(ref))
            out = run_main()
        self.assertIn("[!] MISMATCH", out)
        self.assertIn("offset 14", out)


if __name__ == "__main__":
    unittest.main()
