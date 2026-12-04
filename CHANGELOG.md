# Changelog

One entry per phase of [docs/PLAN.md](docs/PLAN.md) §9, newest first. Until Phase 7 (when CI arrives), phases reach `main` without pull requests, so this file is the record of what each phase delivered and how it was verified.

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
