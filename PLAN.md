# Project Plan — WireLens: Byte-Level Packet Analysis Lab (Security in SE)

**Student:** Abdelrhman Mohamed · **ID:** 231027247
**Course:** Security in SE (AASTMT) · assigned on Google Classroom
**Due:** Sunday 6 December 2026 · work is organized by tasks, not by dates
**Hand-in:** one PDF report + one screen-recording link
**Plan version:** 4 · **Status:** Phases 0–12 done (Phase 7 merged as PR #1); next is PR #2, then Phase 13 (submit)

---

## 1. Overview

| Item | Detail |
|------|--------|
| **What** | Use Python to build, parse and inspect network frames as raw bytes, and demonstrate two protocol weaknesses: a forgeable checksum and cleartext credentials |
| **Scope** | The 4 tasks in the TA's Classroom post: Build · Parse · Checksum · Cleartext |
| **Source docs** | `Module1_Session1_Practical_Guide.md` (Ex 1, 2, 3) · `Module1_Session1_Home_Task.md` (Task 3) |
| **Background docs** | `Module0_Session5_Practical_Guide.md` (Python reference) · `Module0_Session5_Home_Task.md` (context only) |
| **Learning reference** | `STUDY_GUIDE.md` (kept local: git-ignored, not in the repo) |

### Success criteria (definition of done)

- [x] `build_frame.py` prints `MATCH`; `cmp` prints `IDENTICAL`
- [x] `parse_frame.py` prints `b'hello'` for both reference files and flags 1 padding byte in the 60-byte file
- [x] `ip_checksum.py` prints `0xf782`, `0x087d`, `0xffff → 0x0000`, `0x097d`
- [x] `payload_harvester.py` recovers `USER admin`, `PASS Sup3rS3cr3t!`, `admin:s3cr3t`, shows `vault.lab.local`, and the TLS slot stays unreadable
- [x] Every task script prints the signature banner (name, ID, live timestamp) — all four tasks and the forger
- [x] `scripts/run.sh test` and `scripts/run.sh verify` pass on Windows (Git Bash), WSL and the Ubuntu VM — and in CI on Python 3.12 and 3.8
- [x] Recording 7–10 min (target ≈ 8), with voice, every TA-required segment present — recorded, uploaded to Google Drive, linked on the report cover
- [x] PDF report with name + ID, outputs, screenshots, explanations, diagrams, and the GitHub and recording links. No code blocks, by the student's choice: the code is in the linked repository
- [ ] Submitted on Classroom before Sunday 6 Dec

---

## 2. Environment decisions

### 2.1 Python version: **3.12**

| Reason | Detail |
|--------|--------|
| Same version on every stage | Ubuntu 24.04 (WSL and VM) ships **3.12** as `python3`, so Windows, WSL and the VM all run the identical interpreter |
| Meets the code's minimum | The guide's code needs **3.8+** (`bytes.hex(' ')`) |
| Mature and supported | Security support until 2028; no new-version surprises |

Pinned in `.python-version` (`3.12`) and declared in `pyproject.toml` (`requires-python = ">=3.8"`, so it still runs on any newer or older-but-supported Python).

| Stage | Command |
|-------|---------|
| Windows | `python3.12` (uv-managed 3.12.12 in `~\.local\bin`; **not** `python`, which is 3.10) |
| WSL / Ubuntu VM | `python3` (3.12 on Ubuntu 24.04) |

### 2.2 Workflow: Windows → WSL → Ubuntu VM

```
 ┌──────── 1. Windows ────────┐      ┌── GitHub ──┐      ┌──── 2. WSL (Ubuntu 24.04) ────┐
 │ write code · python3.12    │ push │  private   │clone │ run.sh doctor/setup/test/all  │
 │ unit tests · Git Bash run  │ ───► │  repo      │ ───► │ Linux checks (cmp/hexdump)    │
 └────────────────────────────┘      │  wirelens  │      └───────────────────────────────┘
              ▲                      │            │      ┌──── 3. Ubuntu VM (later) ─────┐
              │      fixes           │            │clone │ run.sh all · screenshots      │
              └──────────────────────┤            │ ───► │ recording                     │
                                     └────────────┘      └───────────────────────────────┘
                     (+ GitHub Actions runs the tests on every push)
```

- **WSL:** clone from GitHub into the Linux home (`~/wirelens`), **not** from `/mnt/c/...`. Working on `/mnt/c` is slow and brings back Windows line-ending and permission problems; cloning also rehearses exactly what the VM will do.
- **Ubuntu VM:** identical steps to WSL. If WSL passes, the VM will too (confirmed in Phases 8–9).

### 2.3 Pitfalls of this route and their fixes

| Pitfall | Why it happens | Fix (built into the plan) |
|---------|----------------|---------------------------|
| `bad interpreter: /usr/bin/env python3^M` / `$'\r': command not found` | Windows saves CRLF line endings | `.gitattributes` forces LF for `*.py`, `*.sh`; `.editorconfig` sets LF |
| `Permission denied` on `./scripts/run.sh` | Windows doesn't record the execute bit | `git update-index --chmod=+x scripts/run.sh` once; or call `bash scripts/run.sh` |
| `UnicodeEncodeError` on Windows, or `—` printed as `�` | Box-drawing (`═`) and `—` characters when output is piped/redirected with a legacy code page | `run.sh` exports `PYTHONUTF8=1`; `signature.py` reconfigures stdout **and stderr** to UTF-8 (stderr carries the `SystemExit` messages) |
| `.bin` files missing or stale | Generated data must not travel through git | `.gitignore` excludes `artifacts/*`; generators recreate them |
| `.venv` committed | Thousands of OS-specific files | `.gitignore` `.venv/`; fresh venv per machine |
| Classmates see the solution | Public repo | **Private** repo |
| `git clone` asks for a password | GitHub doesn't accept account passwords over HTTPS | Personal access token, or `gh auth login` |
| `ensurepip is not available` | Ubuntu splits `venv` into a separate package | `sudo apt install python3-venv` (checked by `run.sh doctor`) |
| `hexdump: command not found` in Git Bash | Git for Windows ships `cmp` and `diff`, not `hexdump` | `run.sh` falls back to a Python stand-in whose output is identical to `hexdump -C` (same for `strings -n 4`) |
| `verify` reports every line as different on Windows | Python writes CRLF to a pipe; golden files are LF | `verify` strips `\r` before `diff` |
| `python3` opens the Microsoft Store | `python3` on Windows can be the Store stub | `run.sh` runs each candidate before using it, and tries `.venv` first |
| `bash scripts/run.sh` in PowerShell runs inside WSL | `bash.exe` on the Windows PATH is WSL's | On Windows, run `run.sh` from Git Bash |
| VM very slow | VM files on a hard disk (`D:`), 8 GB of graphics memory, and WSL2's hypervisor underneath VMware | Copied the VM to the NVMe SSD (robocopy, every file SHA-256-verified); graphics memory 1 GB; 4 cores; `wsl --shutdown` while the VM runs |
| `apt` waits forever: "Could not get lock … held by unattended-upgr" | A VM booted after months downloads hundreds of updates in the background (`unattended-upgrade --download-only`) | `sudo systemctl stop apt-daily.service apt-daily.timer apt-daily-upgrade.timer`; a download-only run is safe to stop. Never `kill -9` dpkg or delete lock files |
| VM login password unknown | The VM's and WSL's passwords are separate, each set at install | Power On to Firmware → Exit → hold Shift → GRUB → recovery mode → root shell → `mount -o remount,rw /` → `passwd <user>` |

---

## 3. Architecture

### 3.1 Data flow

```
 generators (TA's, unchanged)              task scripts (completed)              output
 ────────────────────────────              ────────────────────────              ──────
 make_ref_frame.py ──► ref_frame.bin ───────► build_frame.py ─► built_frame.bin   MATCH
                    └► ref_frame_padded.bin ► parse_frame.py                      field dump
                       ref_frame.bin ───────► ip_checksum.py                      checksums
 make_lab_capture.py ► lab_capture.bin ─────► payload_harvester.py                credentials
                                                    ▲
                        signature.py ───────────────┘  banner for all 4 task scripts

 everything above lives in src/ ; every .bin file is written to and read from artifacts/
```

### 3.2 Repository layout

```
wirelens/
├── PLAN.md                         this file: the plan and its checklists
├── STUDY_GUIDE.md                  concepts + every task explained (local only, git-ignored)
├── README.md                       what it is, requirements, setup, how to run, academic notice
├── SECURITY.md                     lab-only scope, data is fake, safe-use rules
├── CLAUDE.md                       rules for the coding assistant in this repo
├── CHANGELOG.md                    one entry per phase (stands in for PR descriptions until Phase 7)
├── pyproject.toml                  project metadata, requires-python >= 3.8, no dependencies
├── requirements.txt                "# standard library only" (explicit: nothing to install)
├── .python-version                 3.12
├── .gitignore                      venv, artifacts, caches, recordings, report build, secrets, study guide
├── .gitattributes                  LF for .py/.sh/.md, CRLF for .ps1, binary for .bin/.png/.pdf
├── .editorconfig                   UTF-8, LF, 4-space indent for Python
│
├── .github/
│   └── workflows/
│       └── ci.yml                  push to main + every PR: "Lab on Python 3.12" (doctor, test, verify, all)
│                                   and "Unit tests on Python 3.8" (test, verify in python:3.8-slim)
│
├── src/                            all lab code (flat, exactly like the guide)
│   ├── signature.py                banner(), footer(), UTF-8 stdout, PACKET_LAB_NO_BANNER switch
│   ├── make_ref_frame.py           generator — TA's code, unchanged
│   ├── make_lab_capture.py         generator — TA's code, unchanged
│   ├── build_frame.py              Task 1
│   ├── parse_frame.py              Task 2
│   ├── ip_checksum.py              Task 3
│   ├── payload_harvester.py        Task 4
│   └── header_forger.py            optional Task 3 spoofing demo
│
├── tests/
│   ├── __init__.py
│   ├── helpers.py                  temp workspace (generators run in a temp dir); guide_block() reads
│   │                               the TA's expected output straight from docs/reference/
│   ├── test_generators.py          sizes 59/60/640, slot frame sizes 66/73/116/75/91
│   ├── test_build_frame.py         build() == ref bytes; length 59; field bytes at key offsets
│   ├── test_parse_frame.py         boundaries 34/59, payload b'hello', padding detected, flags ACK+PSH
│   ├── test_ip_checksum.py         0xf782, 0x087d, receiver 0x0000, TTL63 → 0x097d, odd-length padding
│   ├── test_header_forger.py       output equals the Home Task's run; which forgeries still verify
│   ├── test_payload_harvester.py   each slot's summary/payload, credentials found, TLS has no marker
│   └── expected/                   golden outputs (banner off) the guide says each run must print
│       ├── task1_build.txt
│       ├── task2_parse.txt
│       ├── task2_parse_padded.txt
│       ├── task3_checksum.txt
│       ├── task3_forge.txt
│       └── task4_harvest.txt
│
├── scripts/
│   ├── run.sh                      main runner (bash): doctor · setup · gen · task1–4 · forge · all · test · verify · clean · help
│   └── run.ps1                     thin Windows wrapper (optional, added later)
│
├── artifacts/                      generated at run time (git-ignored)
│   ├── .gitkeep
│   └── logs/                       one log file per run.sh all
│
├── docs/
│   ├── RECORDING_SCRIPT.md         talking points per recording segment
│   └── reference/                  the TA's 4 source markdown files, unedited
│
└── report/
    ├── report.html                 report source (Arial, black; code pulled in from src/ at build time)
    ├── make_report.py              builds the PDF: fills the code, prints with headless Chrome/Edge
    ├── screenshots/                env-setup.png, t1-build.png, t2-parse.png, t2-parse-padded.png,
    │                               t3-checksum.png, t4-harvest.png, t3-forger.png, tests-pass.png
    └── build/                      git-ignored: WireLens_Report_Abdelrhman_Mohamed_231027247.pdf
```

**Naming decisions**

| Name | Why |
|------|-----|
| `src/` | The standard name for source code. Kept **flat** (no package) so each file still runs as `python3 build_frame.py` like the guide, and the TA's starters need no restructuring |
| `artifacts/` | Standard name for generated build output. Keeps data out of the code folder and out of git |
| `tests/`, `scripts/`, `docs/`, `report/` | Conventional top-level names any reviewer recognizes |
| `test_*.py` | The naming `unittest` discovery expects |
| `make_*`, `*_frame.py` | Kept exactly as the guide names them, so the report and recording match the guide |

### 3.3 How the code runs (working directory rule)

Every script reads and writes its `.bin` files in the **current directory**. So all runs happen inside `artifacts/`, and the code is referenced from `src/`:

```bash
cd artifacts
python3 ../src/make_ref_frame.py        # writes artifacts/ref_frame.bin
python3 ../src/build_frame.py           # reads it, writes artifacts/built_frame.bin
```

`import signature` still works because Python adds the script's own folder (`src/`) to the import path. `run.sh` does all of this for you.

### 3.4 Files, purpose and functions

| File | Purpose | Functions / main parts | Reads → Writes |
|------|---------|------------------------|----------------|
| `signature.py` | One shared identity banner | `banner(task_title)`, `footer(task_title)`; constants `STUDENT = "Abdelrhman Mohamed"`, `STUDENT_ID = "231027247"`, `COURSE`; switches stdout and stderr to UTF-8; silent when `PACKET_LAB_NO_BANNER=1` | — |
| `make_ref_frame.py` | Answer key, Tasks 1–3 | `main()` | → `ref_frame.bin`, `ref_frame_padded.bin` |
| `make_lab_capture.py` | Fake capture, Task 4 | `ones_complement_sum`, `checksum`, `frame`, `slot`, `dns_query`, `tls_record`, `main` | → `lab_capture.bin` |
| `build_frame.py` | **Task 1** | `build()` (TODO 1–3), `main()` | `ref_frame.bin` → `built_frame.bin` |
| `parse_frame.py` | **Task 2** | `mac`, `ipv4`, `parse_ethernet`, `parse_ipv4` (TODO 1–2), `parse_tcp` (TODO 3), `main` (TODO 4) | `ref_frame*.bin` → screen |
| `ip_checksum.py` | **Task 3** | `ones_complement_sum`, `checksum`, `zero_checksum`, `read_ip_header`, `show_words`, `receiver_check`, `tamper_ttl`, `main` | `ref_frame.bin` → screen |
| `payload_harvester.py` | **Task 4** | `ipv4`, `carve` (TODO 1–2), `main` | `lab_capture.bin` → screen |
| `header_forger.py` | Optional Task 3 demo | `recompute` (TODO 1), `save`, `report`, `main` (TODO 2–3) | `ref_frame.bin` → `forged_*.bin` |

**Error handling added to the task scripts** (affects only failure paths, never the expected output):
missing input file → `SystemExit("<file> not found — run: scripts/run.sh gen")`; file shorter than the headers need, or than the IPv4 total length claims → `SystemExit` naming the header and the required vs actual length; unknown EtherType/protocol → reported, not crashed (already in the starters); `ip_checksum.py` exits with a message on a non-IPv4 frame or an IHL below 5.

### 3.5 Signature banner (spec)

```
══════════════════════════════════════════════════════════════
  Security in SE · WireLens · Task 1 — Build the Frame
  Abdelrhman Mohamed · ID 231027247 · run 2026-12-05 21:14:07
══════════════════════════════════════════════════════════════
  ... the guide's exact output ...
──────────────────────────────────────────────────────────────
  end of Task 1 · Abdelrhman Mohamed
```

- Printed only by the 4 task scripts (and the optional forger); the generators stay identical to the TA's.
- Never touches data or comparisons; `MATCH` compares file bytes.
- Timestamp from `datetime.now()` proves every run is live.
- `PACKET_LAB_NO_BANNER=1` turns it off, so `verify` can compare against the guide's exact output.

---

## 4. Runner — `scripts/run.sh`

Written to the **launcher** skill's preflight and console-output rules, as a bash script; the skill's service, port and readiness parts don't apply to a task runner. Runs on WSL, the Ubuntu VM, GitHub Actions and Windows Git Bash.

| Command | What it does |
|---------|--------------|
| `run.sh doctor` | Checks Python ≥ 3.8 (expects 3.12), `venv` module, `cmp`, `hexdump`, `strings`, git; prints a pass/fail table |
| `run.sh setup` | Creates `.venv` with the chosen Python and activates it for the run |
| `run.sh gen` | Runs both generators inside `artifacts/` |
| `run.sh task1` | Build frame → `cmp` → `hexdump -C` (Python stand-in when `hexdump` is missing) |
| `run.sh task2` | Parse `ref_frame.bin`, then `ref_frame_padded.bin` |
| `run.sh task3` | Checksum inspection |
| `run.sh task4` | Payload harvester (+ `strings -n 4` cross-check, stand-in when missing) |
| `run.sh forge` | Optional `header_forger.py` |
| `run.sh all` | `doctor → gen → task1 → task2 → task3 → task4`, output also saved to `artifacts/logs/run-<timestamp>.log` |
| `run.sh test` | `python3 -m unittest discover -s tests -v`, then a short note on what each test file checks |
| `run.sh verify` | Runs every task, and the forger, with the banner off and `diff`s against `tests/expected/` |
| `run.sh clean` | Empties `artifacts/` (keeps `.gitkeep`) |
| `run.sh help` | Usage |

**Script behaviors:** `set -euo pipefail`; all paths resolved from the script's own location (works from any folder); `PYTHONUTF8=1`; refuses to run as root; coloured `[PASS]/[FAIL]` lines (plain when not a terminal, and in the log); non-zero exit on any failure so CI fails loudly. Picks `.venv`'s Python first, then `python3.12`, `python3`, `python`, running each to confirm it (override with `PYTHON=`). A task whose script isn't written yet prints `[SKIP]` with the phase that adds it; task commands generate missing `.bin` inputs first.

---

## 5. Testing strategy

| Layer | Tool | What it proves | Runs on |
|-------|------|----------------|---------|
| Unit tests | `unittest` (standard library — nothing to install) | Each function returns the right bytes/values | Windows, WSL, VM, CI |
| Golden-output tests | `run.sh verify` + `diff` vs `tests/expected/` | Each script prints **exactly** what the guide shows | WSL, VM, CI |
| Independent byte checks | `cmp`, `hexdump -C`, `strings -n 4` | Results confirmed by tools you didn't write | WSL, VM |
| Continuous integration | GitHub Actions `ci.yml` | Nothing breaks on push; proves it runs on clean Linux, and on a real Python 3.8 | Every push to `main`, every PR |

### Test matrix

| Test file | Cases |
|-----------|-------|
| `test_generators.py` | ref 59 B, padded 60 B with last byte `00`, capture 640 B, slot frame sizes 66/73/116/75/91; banner shows name + ID, silent with `PACKET_LAB_NO_BANNER=1` |
| `test_build_frame.py` | `build()` equals `ref_frame.bin`; length 59; byte 14 = `0x45`; bytes 16–17 = 45; byte 46 = `0x50`; byte 47 = `0x18` |
| `test_parse_frame.py` | `parse_ipv4` returns `(6, 34, 59)`; payload `b'hello'` for both files; padding note printed for the 60-byte file; flags text `ACK+PSH` |
| `test_ip_checksum.py` | zeroed sum `0xf782`; checksum `0x087d`; receiver complement `0x0000`; TTL 63 → `0x097d`; odd-length input padded |
| `test_payload_harvester.py` | slot 0–2 TCP summaries; slot 3 UDP; credentials in slots 0, 1, 2; Basic decodes to `admin:s3cr3t`; slot 4 contains no marker |
| `test_header_forger.py` | output equals the Home Task's printed run; `forged_spoof.bin` verifies, `forged_sloppy.bin` doesn't; `recompute()` makes any edit valid |

Tests run the generators in a **temporary folder**, so they never depend on, or overwrite, your real `artifacts/`. Where a guide prints the expected output itself, the test reads it from `docs/reference/` at run time (`tests/helpers.guide_block`), so it can't drift from the TA's text. Each task test also covers its golden file, the banner and the failure paths.

---

## 6. Security behaviours

| Area | Behaviour |
|------|-----------|
| Scope | Tools read only local, generated files; nothing is sent or captured from a network. Stated in `SECURITY.md` and the README |
| Data | All credentials in the capture are **fake lab values**; documented as such |
| Privileges | No `sudo` / root needed; `run.sh` refuses to run as root |
| Repository | **Private**; no tokens, `.env` or personal data committed (`.gitignore` covers `.env`, `*.key`, `*.pem`) |
| Large/private media | Recordings (`*.mp4`, `*.mkv`) and the built PDF are git-ignored; the video lives on Drive |
| Shell safety | `set -euo pipefail`, quoted variables, no `eval`, paths anchored to the repo |
| Input safety | Scripts check file existence and minimum length before slicing; clear `SystemExit` messages |
| Screen hygiene | Before screenshots/recording: no tokens, passwords, emails or notifications visible |
| Academic integrity | README states the work is individual coursework; repo stays private until grading ends |

---

## 7. Tools, technologies and libraries

| Category | Choice | Used for |
|----------|--------|----------|
| Language | **Python 3.12** (compatible ≥ 3.8) | All scripts and tests |
| Libraries | Standard library only: `struct`, `sys`, `os`, `base64`, `hashlib`, `datetime`, `unittest`, `tempfile`, `contextlib`, `io` | Packing, CLI, decoding, generator data, timestamps, tests |
| Version control | Git + **private** GitHub repo | Transfer Windows → WSL → VM, history |
| CI | GitHub Actions (`ubuntu-latest`, Python 3.12; `python:3.8-slim` container) | Automatic test run on every push to `main` and every PR |
| Shell | Bash (`run.sh`) · Git Bash on Windows | Running everything |
| Linux test OS | WSL with Ubuntu 24.04 | Linux verification before the VM |
| Final run OS | Ubuntu 24.04 in VMware Workstation Pro | Final runs, screenshots, recording |
| Linux tools | `cmp` (diffutils), `hexdump` (`bsdextrautils`), `strings` (`binutils`), `diff` | Independent checks, golden tests (Git Bash: `run.sh` uses Python stand-ins for `hexdump`/`strings`) |
| Recording | **Windows Snipping Tool** (see §10) | Screen + voice |
| Hosting | Google Drive (same account as Classroom) | Recording link |
| Report | Markdown → PDF (see §11) | Final PDF |

---

## 8. Prerequisites checklist

### Windows
- [x] Python 3.12 — `python3.12 --version` (installed via uv; there is no `py` launcher)
- [x] Git (includes Git Bash) — `git --version`
- [x] GitHub account; private repo `wirelens` created; token or `gh` login ready
- [x] Snipping Tool up to date (Microsoft Store) — the record button with microphone is available

### WSL
- [x] `wsl --install -d Ubuntu-24.04` (if not already installed)
- [x] `sudo apt update && sudo apt install -y python3 python3-venv git bsdextrautils binutils diffutils`
- [x] `python3 --version` → 3.12.x
- [x] Git sign-in ready inside WSL

### Ubuntu VM
- [x] Ubuntu 24.04 in VMware Workstation Pro (`open-vm-tools-desktop`); 4 GB RAM, 1 × 4 cores, 1 GB graphics memory; VM files on the NVMe SSD at `C:\VMs\Ubuntu`
- [x] Same `apt` packages as WSL, plus `gh` (private-repo clone) and `open-vm-tools-desktop` (copy-paste)
- [x] Terminal font 14–16 pt for readable video (terminal zoom)

---

## 9. Task breakdown with checklists

**Git:** each phase gets its own branch cut from `main` and follows the git-workflow skill: Conventional Commits, one commit per file. So a phase's "Commit" line names its main commit, not its only one. Phases 1–6 reached `main` by a direct fast-forward push (`git push origin <branch>:main`). From Phase 7, `main` changes only through a pull request, but **only phases that change files get one**:

| PR | Phases | Branch | What it carries |
|---|---|---|---|
| #1 | 7 | `ci/phase-7-quality-gate` | CI, finished README |
| #2 | 10 + 11 + 12, with the results of 8 and 9 | `docs/phase-10-12-report` | screenshots, recording script, report source; PLAN/CHANGELOG ticks for 8–12 |
| only if needed | a bug found in 8 or 9 | `fix/<topic>` | the code fix, so CI checks it before WSL/VM `git pull` it |

Phases 8 and 9 only run what is already on `main`, and Phase 13 is a tag, so none of them gets a PR of its own. `CHANGELOG.md` records each phase.

### Phase 0 — Repository scaffold (Windows)
- [x] Create private repo `wirelens`; clone on Windows
- [x] Add root files: `README.md`, `SECURITY.md`, `pyproject.toml`, `requirements.txt`, `.python-version`, `.gitignore`, `.gitattributes`, `.editorconfig`
- [x] Create folders: `src/`, `tests/expected/`, `scripts/`, `artifacts/` (+ `.gitkeep`), `docs/reference/`, `report/screenshots/`, `.github/workflows/`
- [x] `STUDY_GUIDE.md` at the repo root; `PLAN.md` in `docs/`; the 4 TA files in `docs/reference/` (later: `PLAN.md` moved to the root, `STUDY_GUIDE.md` git-ignored)
- [x] `python3.12 -m venv .venv` → `.venv\Scripts\Activate.ps1`
- [x] Commit `chore: project scaffold` → push

### Phase 1 — Generators + signature
- [x] `src/make_ref_frame.py`, `src/make_lab_capture.py` copied **unchanged**
- [x] `src/signature.py` (`banner`, `footer`, UTF-8, `PACKET_LAB_NO_BANNER`)
- [x] Run generators in `artifacts/`: 59 B, 60 B, 640 B with slots 66/73/116/75/91
- [x] `tests/helpers.py`, `tests/test_generators.py` pass
- [x] Committed on `feat/phase-1-generators` as 6 commits, one per file (`feat(generators): add the ta's two generators unchanged`, `feat(signature): …`, tests); pushed to `main`

### Phase 2 — Runner
- [x] Write `scripts/run.sh` to the launcher skill's rules (bash): all commands in §4
- [x] `git update-index --chmod=+x scripts/run.sh`
- [x] `bash scripts/run.sh doctor` and `gen` work in Git Bash (`hexdump` missing → Python stand-in, identical output)
- [x] Committed on `build/phase-2-runner` (`build(runner): add run.sh for generators, tasks, tests and checks`); pushed to `main`

### Phase 3 — Task 1: Build the frame
- [x] `src/build_frame.py` from the starter; TODO 1 (TCP pack), TODO 2 (`version_ihl`, `total_length`), TODO 3 (concatenate)
- [x] Banner/footer + file-missing handling
- [x] `run.sh task1` → `built 59 bytes`, `MATCH`
- [x] `tests/test_build_frame.py` passes; `tests/expected/task1_build.txt` added
- [x] Committed on `feat/phase-3-build-frame` (`feat(task1): build the reference frame with struct.pack`, tests, golden file); pushed to `main`

### Phase 4 — Task 2: Parse the frame
- [x] `src/parse_frame.py` from the starter; TODO 1 (nibbles), TODO 2 (boundaries), TODO 3 (data offset + flag names), TODO 4 (payload slice)
- [x] Banner/footer + error handling
- [x] `run.sh task2` → `b'hello'` twice, padding line on the 60-byte file
- [x] Every printed field checked against STUDY_GUIDE §A3 (26 checks per file, 0 mismatches)
- [x] `tests/test_parse_frame.py` passes; both expected files added
- [x] Committed on `feat/phase-4-parse-frame` (`feat(task2): parse the frame outside-in from its headers`, tests, golden files); pushed to `main`

### Phase 5 — Task 3: Checksum inspection
- [x] `src/ip_checksum.py` written from scratch to the STUDY_GUIDE Task 3 requirements (IHL-based length, 10 words, sum, match, receiver check, TTL 63)
- [x] Banner/footer
- [x] `run.sh task3` → `0xf782`, `0x087d`, `0xffff → 0x0000`, `0x097d`
- [x] `tests/test_ip_checksum.py` passes; expected file added
- [x] *(Optional)* `src/header_forger.py` → `forged_spoof.bin  src 10.0.0.99 … valid`; `run.sh forge`
- [x] Committed on `feat/phase-5-ip-checksum` (`feat(task3): compute and verify the ipv4 checksum by hand`, `feat(forge): add the optional header forger demo`, tests, golden files)

### Phase 6 — Task 4: Cleartext detection
- [x] `src/payload_harvester.py` from the starter; TODO 1 (ports + payload start), TODO 2 (end at `14 + total_length`, summary)
- [x] Banner/footer + error handling
- [x] `run.sh task4` → `USER admin`, `PASS Sup3rS3cr3t!`, `admin:s3cr3t`, `vault.lab.local`, TLS unreadable (output identical to the Home Task's)
- [x] `tests/test_payload_harvester.py` passes; expected file added
- [x] Committed on `feat/phase-6-payload-harvester` (`feat(task4): carve cleartext payloads out of the capture`, tests, golden file)

### Phase 7 — Quality gate (Windows)
- [x] `run.sh test` — all green (92 tests)
- [x] `run.sh verify` — no diff (6 golden files)
- [x] `run.sh all` — completes, log written
- [x] `.github/workflows/ci.yml` added (two jobs, see §3.2); push → Actions tab shows green. On the first run, "Lab on Python 3.12" was green (92 tests, 6/6 golden, real `hexdump`/`strings`). "Unit tests on Python 3.8" stopped at run.sh's root refusal (containers run as root), so it now runs as an unprivileged user. Rerun green on the PR and on `main`: both jobs `Ran 92 tests … OK`, `6 checked, 0 failed`, so Python 3.8 is proven
- [x] README finished (setup for Windows/WSL/VM, run commands, test commands, CI badge)
- [x] Commit `ci: add GitHub Actions`; open PR #1 and merge it (merge commit) once both jobs are green. PR #1 merged as `64bb1a0`

### Phase 8 — WSL verification
- [x] `git clone` into `~/wirelens` (Linux home, not `/mnt/c`). Ubuntu 24.04.5, Python 3.12.3, at `64bb1a0`; `run.sh` kept its execute bit, no CRLF files
- [x] `bash scripts/run.sh doctor` → all pass (real `hexdump` and `strings`, no warnings)
- [x] `run.sh setup` → `run.sh test` → `run.sh verify` → `run.sh all`: `.venv` created and picked up, `Ran 92 tests … OK`, `6 checked, 0 failed`, `all` exit 0 with its log
- [x] `cmp` prints `IDENTICAL`; `hexdump -C` and `strings -n 4` show the expected text. The real `hexdump -C` output is byte-identical to `run.sh`'s Windows stand-in
- [x] Any fix → on Windows: a `fix/<topic>` branch and PR, CI green, merge → `git pull` in WSL. None needed, so no fix PR
- [x] **No PR for this phase.** Results go into PR #2 (PLAN ticks + CHANGELOG)

### Phase 9 — Ubuntu VM verification
- [x] Same steps as Phase 8 inside the VM: `doctor` with no warnings, `.venv` after `setup`, `Ran 92 tests … OK`, `6 checked, 0 failed`, `all` with every expected value, `cmp` → `IDENTICAL`, `strings -n 4` as expected
- [x] Fresh `run.sh clean && run.sh gen` before screenshots and recording
- [x] **No PR for this phase**, same as Phase 8. Nothing to fix

### Phase 10 — Screenshots (VM; WSL if the VM isn't ready)
- [x] Start branch `docs/phase-10-12-report` from `main`; Phases 10–12 all commit to it (PR #2)
- [x] `env-setup.png` — `run.sh doctor` table + `python3 --version`
- [x] `t1-build.png` — banner, `MATCH`, `IDENTICAL`
- [x] `t2-parse.png` — full parse of `ref_frame.bin`
- [x] `t2-parse-padded.png` — padded run with the padding line
- [x] `t3-checksum.png` — all four values
- [x] `t4-harvest.png` — credentials and decoded Basic auth
- [x] *(Optional)* `t3-forger.png`, `tests-pass.png` (`run.sh test`)
- [x] Each task screenshot shows the banner with name, ID and timestamp (`doctor` and `test` are not task scripts, so `env-setup.png` and `tests-pass.png` have none)

### Phase 11 — Recording (see §10)
- [x] Write `docs/RECORDING_SCRIPT.md`
- [x] Rehearse once; time each segment
- [x] Record → review audio and readability
- [x] Upload to Drive → share "Anyone with the link" → put the link on the report cover

### Phase 12 — Report PDF (see §11)
- [x] `report/report.html` following §11.1, in the structured-register layout (WL-RPT-001)
- [x] Insert outputs, screenshots, explanations, diagrams, and the GitHub and recording links (code blocks left out on request; the repository is linked instead)
- [x] Export PDF into `report/build/` (`python3 report/make_report.py` → `WireLens_Report_Abdelrhman_Mohamed_231027247.pdf`, 17 pages); every page checked, and the builder fails if a page overflows
- [ ] Tick Phases 8–12 here and add their CHANGELOG entries; open PR #2, CI green, merge

### Phase 13 — Submit
- [ ] Upload the PDF to Classroom; paste the recording link
- [ ] **Turn in**; status shows "Turned in"
- [ ] Tag the submitted state on `main`: `git tag -a v1.0-submitted -m "submitted"` → `git push origin v1.0-submitted`. **No PR**: a tag changes no files

---

## 10. Recording plan

### 10.1 Approach
Record the **walkthrough and runs**, not the typing. For each task: scroll through the finished script giving a short overview of what it does and which TODOs were filled, run it, and explain the key lines of the output. This meets the TA's rule against "only final results", because the code and the reasoning are on screen.

### 10.2 Time budget — target ≈ 8 minutes, hard cap 10

| # | Segment (TA's required order) | On screen | Target | Max |
|---|-------------------------------|-----------|-------:|----:|
| 1 | Introduction | Repo tree, one line on what will be shown | 0:30 | 0:45 |
| 2 | Task 1 — Build | Overview of `build_frame.py` → run → `MATCH` → `cmp` | 1:30 | 2:00 |
| 3 | Task 2 — Parse + main fields | Overview of `parse_frame.py` → both runs → key fields and the header chain | 2:00 | 2:30 |
| 4 | Task 3 — Checksum + what it verifies | Overview of `ip_checksum.py` → run → checksum, receiver check, TTL edit → valid ≠ trustworthy | 1:30 | 2:00 |
| 5 | Task 4 — Payload analysis | Overview of `payload_harvester.py` → run → what each slot reveals | 1:30 | 1:45 |
| 6 | Why cleartext is a risk | The password and decoded Basic auth vs the unreadable TLS slot | 0:30 | 0:30 |
| 7 | Summary (required by the TA) | One or two sentences in your own words on what you learned | 0:30 | 0:30 |
| | **Total** | | **≈ 8:00** | **10:00** |

Keeping it short: show code as an overview (scroll + one sentence per TODO), don't read every printed line, and skip `hexdump` on camera (it is in the screenshots). If the TA gives a length, scale every segment by the same ratio.

### 10.3 Recording tools (no OBS)

| Tool | Where | Voice | Pros | Cons |
|------|-------|:-----:|------|------|
| **Windows Snipping Tool** (Record) | Windows 11, built in | ✅ mic | Zero install; select any region (the VM or WSL terminal window); saves MP4 | Basic: no pause/edit |
| Clipchamp (Win 11 built in) | Windows | ✅ mic | Records screen + mic and lets you trim, join and export 1080p free | Screen recordings capped at 30 min each; more steps |
| Xbox Game Bar (`Win + Alt + R`) | Windows | ✅ mic | Built in, one shortcut | Records one app window only; can't capture the desktop |
| ShareX | Windows, free install | ✅ mic | Region recording, hotkeys, MP4 | Needs setup (FFmpeg, audio device) |
| SimpleScreenRecorder | Inside Ubuntu VM | ⚠️ | Native Linux | VM audio passthrough must be configured; slows the VM |
| Loom (free) | Browser | ✅ | Instant link | Free plan limited to 5-minute videos — too short |

**Recommendation: Windows Snipping Tool** to record, and **Clipchamp** only if you need to trim or join segments afterwards. Both are already on Windows 11, and recording from Windows keeps the VM fast.

**Steps (Snipping Tool):**
1. Open Snipping Tool → switch to the **video camera** (Record) mode.
2. Turn the **microphone** on (and system audio off).
3. **New** → drag a box around the VM window (or the WSL terminal).
4. Make a 10-second test → play it back → check voice and text readability.
5. Record each segment (stop/start between segments is fine; join them in Clipchamp if needed).
6. Upload the MP4 to Google Drive → **Share** → *Anyone with the link* → *Viewer* → copy the link.

### 10.4 Recording checklist
- [x] `run.sh clean && run.sh gen` just before recording
- [x] `clear` the terminal before each task
- [x] Banner visible at the start of every run
- [x] Speak in your own words; don't read the study guide aloud
- [x] No tokens, passwords, emails or notifications on screen

---

## 11. Report plan (PDF)

### 11.1 Layout

1. **Cover** — course, assignment title, Abdelrhman Mohamed, ID 231027247, date, recording link
2. **Objective** — the five skills from the TA's post
3. **Environment** — OS (Windows → WSL → Ubuntu VM), Python 3.12, tools, repo tree
4. **Background** — frame diagram, header tables, next-layer chain (short)
5. **Task 1 — Build** — approach · code · output · screenshot · `cmp` result
6. **Task 2 — Parse** — approach · code · both outputs · screenshots · header chain and padding explained
7. **Task 3 — Checksum** — algorithm · code · output · screenshot · *why valid ≠ trustworthy*
8. **Task 4 — Cleartext** — approach · code · output · screenshot · *cleartext vs encrypted, why HTTPS/TLS*
9. **Testing** — test matrix, `run.sh test` / `verify` results, CI badge/screenshot
10. **Conclusion** — what was learned
11. **Appendix** — run instructions, optional `header_forger.py` output

**As built (WL-RPT-001):** the structured-register layout: cover, summary with the numbers, naming convention (TASK / FIND / REC IDs), an at-a-glance table, then the sections above. Five diagrams (architecture, frame to scale, header chain, checksum trust, capture slots) and all 8 screenshots. Arial only, pure black text, no code blocks; the GitHub repository and the Drive recording are linked on the cover and the summary page. Page layout from the technical-notes-pdf style: one A4 page per section block, page badges, section labels, intro boxes, numbered cards for the written answers, a contents table with page numbers; its colour accents replaced by black and grey.

**Must include (from the Classroom brief: written answers, not just output):**

- [x] Task 2: a written explanation of how each header names the next protocol (EtherType `0x0800` → IPv4, protocol `6` → TCP, port `80` → the application)
- [x] Task 3: what the checksum verifies, what happens when a field is modified (TTL 63 → `0x097d`), and why a valid checksum is not proof of trust
- [x] Task 4: the exposed credentials found (FTP `USER`/`PASS`, Basic auth → `admin:s3cr3t`, DNS name), cleartext vs encrypted traffic, and why HTTPS/TLS matters
- [x] Name and student ID on the cover, plus the recording link
- [ ] Ask the TA for the expected recording length (the brief leaves it blank; the plan targets ≈ 8 min)

### 11.2 PDF tool — options

| Option | Pros | Cons |
|--------|------|------|
| **Markdown → PDF with Pandoc** | Report lives in the repo next to the code; clean code blocks; rebuild any time | One-time install (Pandoc + a PDF engine) |
| Word / Google Docs → Export PDF | Familiar; easy screenshot placement | Code formatting is manual; lives outside the repo |

| **HTML → PDF with headless Chrome** (chosen) | No install (Chrome/Edge already present); exact control of Arial, black-only styling and page footers; code pulled from `src/` at build time | Needs a Chromium browser |

**Built with:** `report/report.html` + `report/make_report.py` (standard library), printed by headless Chrome. Rebuild after any fix with `python3 report/make_report.py`.

---

## 12. Risks and mitigations

| Risk | Impact | Mitigation |
|------|--------|------------|
| Output differs from the guide | Task looks wrong | `run.sh verify` golden diff before every recording |
| CRLF / execute-bit issues on Linux | Scripts fail on WSL/VM | `.gitattributes`, `.editorconfig`, `git update-index --chmod=+x` |
| Unicode error on Windows | Banner crashes when piped | `PYTHONUTF8=1` + UTF-8 stdout in `signature.py` |
| No voice in the recording | TA requires voice | Snipping Tool mic on; 10-second test first |
| Recording too long or unbalanced | Weak presentation | Per-segment targets and caps in §10.2; one timed rehearsal |
| Drive link not accessible | TA can't open it | "Anyone with the link"; test in a private window |
| Public repo | Others copy the work | Private repo |
| VM not ready in time | No VM screenshots | WSL is a full Ubuntu 24.04; record and screenshot there instead |

---

## 13. Open questions for the TA
- [ ] Recording length (blank in the post) — default 7–10 min (target ≈ 8)
- [ ] Should the `.py` files also be attached separately, or only inside the PDF?
