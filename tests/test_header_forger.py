"""header_forger.py, the optional Task 3 demo (Home Task, Task 1).

Its output must equal the Home Task's printed run exactly, read straight from
the reference file. Plus the four files it writes and what each one proves.
Everything runs in a temporary folder.
"""
import contextlib
import io
import os
import unittest
from unittest import mock

from tests.helpers import REPO_ROOT, guide_block, read_bytes, temp_workspace

import header_forger

EXPECTED = os.path.join(REPO_ROOT, "tests", "expected", "task3_forge.txt")


def run_main(banner=False):
    buf = io.StringIO()
    env = {"PACKET_LAB_NO_BANNER": "0" if banner else "1"}
    with mock.patch.dict(os.environ, env), contextlib.redirect_stdout(buf):
        header_forger.main()
    return buf.getvalue()


def valid(frame):
    ihl = frame[14] & 0x0F
    return header_forger.checksum(frame[14:14 + ihl * 4]) == 0


class ForgerTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls._ws = temp_workspace()
        cls._ws.__enter__()
        cls.out = run_main()
        cls.files = {name: read_bytes(name) for name in (
            "ref_frame.bin", "forged_ttl.bin", "forged_sloppy.bin",
            "forged_spoof.bin", "forged_length.bin")}

    @classmethod
    def tearDownClass(cls):
        cls._ws.__exit__(None, None, None)

    def test_output_matches_home_task_exactly(self):
        expected = guide_block("Module1_Session1_Home_Task.md",
                               "(.venv) $ python3 header_forger.py")
        self.assertEqual(self.out.splitlines(), expected)

    def test_golden_file_matches_home_task(self):
        expected = guide_block("Module1_Session1_Home_Task.md",
                               "(.venv) $ python3 header_forger.py")
        with open(EXPECTED, encoding="utf-8") as fh:
            self.assertEqual(fh.read().splitlines(), expected)

    def test_recompute_makes_any_edit_valid(self):
        frame = bytearray(self.files["ref_frame.bin"])
        frame[22] = 1                                       # TTL 1
        frame[30:34] = bytes([192, 168, 1, 1])              # new destination
        self.assertFalse(valid(bytes(frame)))
        self.assertTrue(valid(header_forger.recompute(bytes(frame))))

    def test_ttl_forgery_is_valid(self):
        f = self.files["forged_ttl.bin"]
        self.assertEqual(f[22], 63)
        self.assertTrue(valid(f))

    def test_sloppy_spoof_is_invalid(self):
        f = self.files["forged_sloppy.bin"]
        self.assertEqual(f[26:30], bytes([10, 0, 0, 99]))
        self.assertFalse(valid(f))

    def test_proper_spoof_is_valid(self):
        f = self.files["forged_spoof.bin"]
        self.assertEqual(f[26:30], bytes([10, 0, 0, 99]))
        self.assertEqual(f[24:26], b"\x08\x1e")
        self.assertTrue(valid(f))

    def test_length_forgery_keeps_a_valid_header(self):
        f = self.files["forged_length.bin"]
        self.assertEqual(len(f), 115)
        self.assertEqual(f[16:18], b"\x00\x2d")             # still claims 45
        self.assertTrue(valid(f))

    def test_original_is_untouched(self):
        with temp_workspace():
            fresh = read_bytes("ref_frame.bin")
        self.assertEqual(self.files["ref_frame.bin"], fresh)


class ForgerMainTests(unittest.TestCase):

    def test_banner_wraps_output_when_on(self):
        with temp_workspace():
            out = run_main(banner=True)
        self.assertIn("Header Forger (optional)", out)
        self.assertIn("end of Task 3", out)

    def test_missing_file_exits_with_hint(self):
        with temp_workspace(generate=False):
            with self.assertRaises(SystemExit) as ctx:
                run_main()
        self.assertIn("ref_frame.bin not found", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
