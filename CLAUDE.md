# CLAUDE.md

Guidance for Claude Code in this repository. `PLAN.md` is the source of truth: when a request conflicts with it, stop and ask.

## Project

WireLens is a Security in SE coursework lab. Python scripts build, parse and inspect Ethernet/IPv4/TCP frames as raw bytes. It has 4 tasks: Build, Parse, Checksum and Cleartext. The work moves through the phases in PLAN §9, one phase at a time.

## Environment (Windows)

- Run Python as `python3.12` or `.venv\Scripts\python.exe`. Never use plain `python`, which is 3.10. There is no `py` launcher.
- Code must run on **Python ≥ 3.8**, with the **standard library only**. Nothing 3.9+: no `str.removeprefix`, no `list[int]` hints, no `match`, no `zoneinfo`.
- Avast sets `SSLKEYLOGFILE` system-wide, which crashes pip/ssl with "no OPENSSL_Applink". Clear it for that one command only: `Remove-Item Env:SSLKEYLOGFILE`.
- Git identity is set globally. Don't change it.

## Working-directory rule (PLAN §3.3)

Scripts read and write `.bin` files in the **current directory**. Run them from `artifacts/` and call the code in `src/`:

```bash
cd artifacts
python3.12 ../src/make_ref_frame.py
python3.12 ../src/make_lab_capture.py
```

Expected output: `ref_frame.bin` 59 B, `ref_frame_padded.bin` 60 B, `lab_capture.bin` 640 B (slot frames 66/73/116/75/91).

## Code rules

- `src/` stays flat, not a package, so each script runs like in the guide.
- `src/make_ref_frame.py` and `src/make_lab_capture.py` are the TA's code, **byte-identical** to the `@generator` blocks in `docs/reference/`. Never edit them, not even comments. They don't use the banner.
- Task scripts (and the optional forger) call `signature.banner(title)` first and `signature.footer(title)` last. `PACKET_LAB_NO_BANNER=1` silences both, for golden-output comparison.
- Error handling only touches failure paths. Expected output must match the guide exactly.
- Don't edit `STUDY_GUIDE.md`, `PLAN.md` or anything in `docs/reference/` unless the user asks. When the user asks for a plan update, tick the finished checklist items in §9 and keep the layout, runner and test sections true to what was built.
- `STUDY_GUIDE.md` is git-ignored and exists only on the Windows machine. Clones (WSL, VM, CI) don't have it, so nothing may depend on it.
- Don't commit `.bin` files, `.venv/`, secrets, recordings or the built PDF. `.gitignore` already covers them.

## Tests

```bash
python3.12 -m unittest discover -s tests -v
```

- Run from the repo root.
- Tests use `tests/helpers.temp_workspace()`, which runs the generators in a temp folder and never touches `artifacts/`.
- One `test_<script>.py` per script, following the PLAN §5 matrix.
- Golden outputs (banner off) go in `tests/expected/`.

## Git

- Use the **git-workflow** skill. One branch per phase, `feat/phase-<n>-<topic>`, cut from `main`.
- Commits: Conventional Commits, staged by path, one commit per file (or up to 4 when one identical change spans them).
- **No AI attribution**: no `Co-Authored-By`, no "Generated with", in any commit.
- Run `gitflow.sh lint main` before handing over.
- **Pull requests (PLAN §9):** Phases 2–6 went straight to `main` (`git push origin <branch>:main`). From Phase 7, `main` changes only through a PR, and only phases that change files get one:
  - **PR #1:** Phase 7 (CI).
  - **PR #2:** Phases 10–12 together on `docs/phase-10-12-report` (screenshots, recording script, report), carrying the PLAN/CHANGELOG ticks for Phases 8–9 too.
  - **No PR:** Phases 8–9 (they only run what's on `main`) and Phase 13 (a tag).
  - **A `fix/<topic>` PR** only if WSL or the VM finds a real bug.
  Use the skill's PR handover (`gitflow.sh pr`). Don't open a PR for a phase that changes no files.
- Never push, merge or delete a branch yourself.
- CI (`.github/workflows/ci.yml`) runs `run.sh` on Python 3.12 and in a `python:3.8-slim` container. Its job names ("Lab on Python 3.12", "Unit tests on Python 3.8") are the required checks, so renaming a job means updating the branch ruleset too. The 3.8 job is the real guard on the `>= 3.8` rule above.
- Add an entry per finished phase to `CHANGELOG.md`, and tick that phase in `PLAN.md` §9, in the same branch.

## Map

| Path | What |
|------|------|
| `PLAN.md` | Plan: layout §3.2, files §3.4, banner §3.5, runner §4, tests §5, phases and checklists §9 |
| `docs/reference/` | The TA's 4 source files, unedited |
| `STUDY_GUIDE.md` | Concepts and every task explained (local only, git-ignored) |
| `src/` | Generators, `signature.py`, task scripts |
| `tests/` | `unittest` suite, `helpers.py`, `expected/` golden outputs |
| `scripts/` | `run.sh` (Phase 2) |
| `artifacts/` | Generated `.bin` files and logs (git-ignored) |
| `CHANGELOG.md` | One entry per phase. It replaces PR descriptions until Phase 7 |
