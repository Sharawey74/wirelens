# Changelog

One entry per phase of [docs/PLAN.md](docs/PLAN.md) §9, newest first. Until Phase 7 (when CI arrives), phases reach `main` without pull requests, so this file is the record of what each phase delivered and how it was verified.

## Phase 3: Task 1, build the frame

Branch `feat/phase-3-build-frame`.

- `src/build_frame.py` is the TA's starter, extracted byte-for-byte, with the 3 TODOs filled in:
  - TCP `struct.pack('!HHLLBBHHH', …)`
  - `version_ihl = (4 << 4) | 5` and `total_length = 20 + len(tcp) + len(PAYLOAD)`
  - `eth + ip + tcp + PAYLOAD`
- It also has the banner/footer, a `ref_frame.bin not found — run: scripts/run.sh gen` exit, and a length-mismatch line for when the starter's offset loop finds no differing byte.
- `tests/expected/task1_build.txt` is built from the TA's `REF_HEX`, not from this script's own output.
- `tests/test_build_frame.py` covers the PLAN §5 row (`build()` == ref, 59 B, byte 14 `0x45`, bytes 16–17 = 45, byte 46 `0x50`, byte 47 `0x18`), plus `MATCH`, the golden output, the banner, the missing input and a first-offset mismatch.
- Fix: `signature.py` now switches stderr to UTF-8 too. Before this, the `—` in an error message printed as `�` on Windows.
- Verified:
  - `run.sh task1` prints `[*] built 59 bytes`, `[+] MATCH`, `IDENTICAL`, and a hexdump that ends in `hello`.
  - `run.sh verify` → `task1_build.txt` PASS.
  - `run.sh test` → `Ran 28 tests … OK`.

## Phase 2: Runner

Branch `build/phase-2-runner`.

- `scripts/run.sh` (bash, committed executable) has all the PLAN §4 commands: `doctor`, `setup`, `gen`, `task1`–`task4`, `forge`, `all`, `test`, `verify`, `clean` and `help`.
- It picks the project `.venv` first, then `python3.12`/`python3`/`python`. Each candidate is actually run, because on Windows `python3` can be the Store stub.
- When `hexdump` or `strings` is missing (Git Bash has no `hexdump`), a Python stand-in takes its place. The `hexdump -C` stand-in output was diffed against the guide's sample and is identical.
- Task scripts that don't exist yet print `[SKIP]` with the phase that adds them. `verify` strips Windows CRLF before diffing against the LF golden files.
- Pull requests now start at Phase 7, when CI arrives (`CLAUDE.md` updated).
- Verified in Git Bash:
  - `doctor` passes, with a `[WARN]` for `hexdump`.
  - `gen` prints the guide's output.
  - `test` → `Ran 16 tests … OK`.
  - `all` writes a log without colour codes and exits 1 when `doctor` fails.
  - `verify` passes or fails correctly against a temporary stub.
  - A `task1` `cmp` mismatch exits 1.

## Phase 1: Generators and signature banner

Branch `feat/phase-1-generators`.

- `src/make_ref_frame.py` and `src/make_lab_capture.py` added, byte-identical to the `@generator` blocks in `docs/reference/`. Checked by `cmp` and sha256 against a `sed` slice of the same lines.
- `src/signature.py`: `banner()`/`footer()` per PLAN §3.5, live timestamp, UTF-8 stdout, silent with `PACKET_LAB_NO_BANNER=1`.
- `tests/helpers.py`: temp workspace that runs the generators outside `artifacts/`.
- `tests/test_generators.py`: 59/60/640 B, padded last byte `00`, slot frames 66/73/116/75/91, banner switch.
- Verified: generators run in `artifacts/` print the guide's output; `python3.12 -m unittest discover -s tests -v` → `Ran 16 tests … OK`.

## Phase 0: Repository scaffold

- Root files, folder layout, `.venv`, `STUDY_GUIDE.md`, `docs/PLAN.md`, and the TA's 4 reference files in `docs/reference/`.
