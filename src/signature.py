"""signature.py — the identity banner printed by every WireLens task script.

Each task script calls banner() before its output and footer() after it, so
every run carries the student's name, ID and a live timestamp. The banner never
touches data or comparisons; it only prints.

Set PACKET_LAB_NO_BANNER=1 to turn it off, so a run can be compared against the
guide's exact output.

Standard library only; runs on Python 3.8+.
"""
import os
import sys
from datetime import datetime

STUDENT = "Abdelrhman Mohamed"
STUDENT_ID = "231027247"
COURSE = "Security in SE"
PROJECT = "WireLens"

WIDTH = 62
HEAVY = "═" * WIDTH   # ═
LIGHT = "─" * WIDTH   # ─
DOT = " · "           # ·
DASH = " — "          # —


def _use_utf8_stdout():
    """Make box-drawing characters safe on a legacy Windows code page or a pipe.

    stderr too: a task's SystemExit message ("... not found — run: ...")
    is printed there, and its dash would otherwise turn into a '?' box.
    """
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            try:
                reconfigure(encoding="utf-8")
            except (ValueError, OSError):
                pass


_use_utf8_stdout()


def enabled():
    """False when PACKET_LAB_NO_BANNER=1; checked on every call, not at import."""
    return os.environ.get("PACKET_LAB_NO_BANNER", "") != "1"


def _short(task_title):
    """'Task 1 — Build the Frame' -> 'Task 1'."""
    return task_title.split(DASH, 1)[0].strip()


def banner(task_title):
    """Print the opening banner and return it; print and return '' when off."""
    if not enabled():
        return ""
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    text = "\n".join([
        HEAVY,
        "  " + COURSE + DOT + PROJECT + DOT + task_title,
        "  " + STUDENT + DOT + "ID " + STUDENT_ID + DOT + "run " + stamp,
        HEAVY,
    ])
    print(text)
    return text


def footer(task_title):
    """Print the closing line and return it; print and return '' when off."""
    if not enabled():
        return ""
    text = "\n".join([
        LIGHT,
        "  end of " + _short(task_title) + DOT + STUDENT,
    ])
    print(text)
    return text


if __name__ == "__main__":
    banner("Task 0" + DASH + "Banner self-test")
    print("  ... the task's output goes here ...")
    footer("Task 0" + DASH + "Banner self-test")
