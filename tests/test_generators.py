"""PLAN §5 test matrix, test_generators.py row, plus the signature banner switch.

ref 59 B; padded 60 B with last byte 00; capture 640 B; slot frame sizes
66/73/116/75/91. The generators run in a temporary folder, never artifacts/.
"""
import contextlib
import io
import os
import re
import struct
import unittest
from unittest import mock

from tests.helpers import ARTIFACTS_DIR, read_bytes, temp_workspace

import signature

SLOT = 128
SLOT_FRAME_SIZES = [66, 73, 116, 75, 91]


class GeneratorTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls._ws = temp_workspace()
        cls.path, cls.outputs = cls._ws.__enter__()
        cls.ref = read_bytes(os.path.join(cls.path, "ref_frame.bin"))
        cls.padded = read_bytes(os.path.join(cls.path, "ref_frame_padded.bin"))
        cls.capture = read_bytes(os.path.join(cls.path, "lab_capture.bin"))

    @classmethod
    def tearDownClass(cls):
        cls._ws.__exit__(None, None, None)

    def test_workspace_is_not_artifacts(self):
        self.assertNotEqual(os.path.normcase(self.path),
                            os.path.normcase(ARTIFACTS_DIR))

    def test_ref_frame_is_59_bytes(self):
        self.assertEqual(len(self.ref), 59)

    def test_padded_frame_is_60_bytes(self):
        self.assertEqual(len(self.padded), 60)

    def test_padded_frame_last_byte_is_zero(self):
        self.assertEqual(self.padded[-1], 0x00)

    def test_padded_frame_starts_with_ref_frame(self):
        self.assertEqual(self.padded[:59], self.ref)

    def test_capture_is_640_bytes(self):
        self.assertEqual(len(self.capture), 640)
        self.assertEqual(len(self.capture) // SLOT, 5)

    def test_slot_frame_sizes_from_bytes(self):
        # A frame's length is the 14-byte Ethernet header + IPv4 total length.
        sizes = []
        for n in range(len(self.capture) // SLOT):
            s = self.capture[n * SLOT:(n + 1) * SLOT]
            total_length = struct.unpack("!H", s[16:18])[0]
            sizes.append(14 + total_length)
        self.assertEqual(sizes, SLOT_FRAME_SIZES)

    def test_slot_frame_sizes_as_printed(self):
        out = self.outputs["make_lab_capture.py"]
        printed = [int(m) for m in re.findall(r"slot \d: (\d+)-byte frame", out)]
        self.assertEqual(printed, SLOT_FRAME_SIZES)

    def test_slot_slack_is_zero(self):
        for n, size in enumerate(SLOT_FRAME_SIZES):
            s = self.capture[n * SLOT:(n + 1) * SLOT]
            self.assertEqual(s[size:], b"\x00" * (SLOT - size), "slot %d" % n)

    def test_ref_generator_output_matches_guide(self):
        self.assertEqual(
            self.outputs["make_ref_frame.py"].splitlines(),
            ["[+] ref_frame.bin        59 bytes",
             "[+] ref_frame_padded.bin 60 bytes (padded to the 60-byte minimum)",
             "[*] Read them with:  hexdump -C ref_frame.bin"])


class SignatureTests(unittest.TestCase):

    TITLE = "Task 1 — Build the Frame"

    def capture(self, fn, env):
        buf = io.StringIO()
        with mock.patch.dict(os.environ, env), contextlib.redirect_stdout(buf):
            returned = fn(self.TITLE)
        return buf.getvalue(), returned

    def test_banner_contains_name_id_and_course(self):
        printed, _ = self.capture(signature.banner, {"PACKET_LAB_NO_BANNER": "0"})
        self.assertIn("Abdelrhman Mohamed", printed)
        self.assertIn("ID 231027247", printed)
        self.assertIn(signature.COURSE, printed)
        self.assertIn(self.TITLE, printed)

    def test_banner_has_live_timestamp(self):
        printed, _ = self.capture(signature.banner, {"PACKET_LAB_NO_BANNER": "0"})
        self.assertRegex(printed, r"run \d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}")

    def test_footer_names_task_and_student(self):
        printed, _ = self.capture(signature.footer, {"PACKET_LAB_NO_BANNER": "0"})
        self.assertIn("end of Task 1 · Abdelrhman Mohamed", printed)

    def test_banner_silent_when_switched_off(self):
        printed, returned = self.capture(signature.banner,
                                         {"PACKET_LAB_NO_BANNER": "1"})
        self.assertEqual(printed, "")
        self.assertEqual(returned, "")

    def test_footer_silent_when_switched_off(self):
        printed, returned = self.capture(signature.footer,
                                         {"PACKET_LAB_NO_BANNER": "1"})
        self.assertEqual(printed, "")
        self.assertEqual(returned, "")

    def test_constants(self):
        self.assertEqual(signature.STUDENT, "Abdelrhman Mohamed")
        self.assertEqual(signature.STUDENT_ID, "231027247")


if __name__ == "__main__":
    unittest.main()
