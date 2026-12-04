"""Shared test helpers: a throwaway workspace so tests never touch artifacts/.

Every lab script reads and writes its .bin files in the current directory
(PLAN §3.3). temp_workspace() makes a fresh temporary folder, changes into it,
runs the generators there, and on exit changes back and deletes it, so the
real artifacts/ folder is never read or overwritten.

Standard library only; runs on Python 3.8+.
"""
import contextlib
import os
import subprocess
import sys
import tempfile

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(TESTS_DIR)
SRC_DIR = os.path.join(REPO_ROOT, "src")
ARTIFACTS_DIR = os.path.join(REPO_ROOT, "artifacts")

GENERATORS = ("make_ref_frame.py", "make_lab_capture.py")

# Let tests `import signature` (and later the task scripts) from src/.
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)


def run_script(name, *args):
    """Run src/<name> in the current directory; return its stdout as text.

    Raises subprocess.CalledProcessError if the script exits non-zero.
    """
    env = dict(os.environ, PYTHONUTF8="1", PACKET_LAB_NO_BANNER="1")
    result = subprocess.run(
        [sys.executable, os.path.join(SRC_DIR, name)] + list(args),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        check=True,
    )
    return result.stdout.decode("utf-8")


@contextlib.contextmanager
def temp_workspace(generate=True):
    """Change into a fresh temporary folder for the duration of the block.

    With generate=True (the default) both generators run there first. Yields
    (path, outputs), where outputs maps each generator's name to its stdout.
    The previous working directory is always restored and the folder deleted.
    """
    previous = os.getcwd()
    with tempfile.TemporaryDirectory(prefix="wirelens-test-") as path:
        if os.path.normcase(os.path.abspath(path)).startswith(
                os.path.normcase(ARTIFACTS_DIR)):
            raise RuntimeError("temp workspace must not live inside artifacts/")
        os.chdir(path)
        try:
            outputs = {}
            if generate:
                for name in GENERATORS:
                    outputs[name] = run_script(name)
            yield path, outputs
        finally:
            # Leave the folder before it is deleted (Windows refuses otherwise).
            os.chdir(previous)


def read_bytes(path):
    with open(path, "rb") as fh:
        return fh.read()


def guide_block(guide, after):
    """Lines of the ``` block in docs/reference/<guide> that follow line `after`.

    Tests compare against the TA's own expected output, read straight from
    the reference file, so a golden value can never drift from the guide.
    `after` may be a line inside the block (a shell prompt) or the prose just
    before it; in that case blank lines and the opening fence are skipped.
    Reading stops at the closing fence.
    """
    path = os.path.join(REPO_ROOT, "docs", "reference", guide)
    with open(path, encoding="utf-8") as fh:
        lines = fh.read().splitlines()
    start = lines.index(after) + 1
    # Skip blank lines only if a fence follows them: inside a block, a blank
    # line is real output (the harvester prints one before every slot).
    first = start
    while lines[first] == "":
        first += 1
    if lines[first].startswith("```"):
        start = first + 1
    end = lines.index("```", start)
    return lines[start:end]
