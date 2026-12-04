# WireLens: Byte-Level Packet Analysis Lab

[![CI](https://github.com/Sharawey74/wirelens/actions/workflows/ci.yml/badge.svg)](https://github.com/Sharawey74/wirelens/actions/workflows/ci.yml)

Security in Software Engineering (AASTMT). Python scripts that build, parse and
inspect network frames as raw bytes, and demonstrate two protocol weaknesses:
a forgeable IPv4 checksum and credentials sent in cleartext.

**Student:** Abdelrhman Mohamed · **ID:** 231027247

## Tasks

| # | Task | What it shows |
|---|------|---------------|
| 1 | **Build** | Assemble an Ethernet + IPv4 + TCP frame byte by byte and match a reference file |
| 2 | **Parse** | Decode the same frame outside-in, header by header, and spot Ethernet padding |
| 3 | **Checksum** | Compute and verify the IPv4 header checksum, and show that a valid checksum is not proof of trust |
| 4 | **Cleartext** | Carve payloads from a fake capture and recover plaintext credentials; the TLS slot stays unreadable |

## Requirements

- Python 3.12 (any Python ≥ 3.8 works)
- Standard library only, nothing to install
- Linux tools for the independent byte checks: `cmp`, `hexdump`, `strings`
  (Git Bash has no `hexdump`; `run.sh` then uses a Python stand-in with identical output)

## Layout

```
wirelens/
├── PLAN.md               project plan, phases and checklists
├── CHANGELOG.md          what each phase delivered and how it was verified
├── README.md
├── SECURITY.md           lab-only scope and safe-use rules
├── pyproject.toml        project metadata (no dependencies)
├── requirements.txt      standard library only
├── CLAUDE.md             rules for the coding assistant in this repo
├── .github/workflows/    CI: ci.yml runs the lab on every push to main and every PR
├── src/                  generators (TA's code, unchanged), signature.py, the four task scripts,
│                         header_forger.py (optional demo)
├── tests/                unit tests and golden outputs in tests/expected/
├── scripts/              run.sh runner
├── artifacts/            generated .bin files and logs (git-ignored)
├── docs/                 the TA's reference files (docs/reference/)
└── report/               report source, screenshots, built PDF (git-ignored)
```

## Setup

### Windows

Use `python3.12`, not plain `python` (which may be an older version).

```powershell
git clone https://github.com/<your-account>/wirelens.git
cd wirelens
python3.12 -m venv .venv
.venv\Scripts\Activate.ps1
python --version   # 3.12.x
```

Then run everything from **Git Bash** (see [Run](#run)).

### WSL (Ubuntu 24.04)

Clone into the Linux home (`~/wirelens`), not under `/mnt/c`.

```bash
sudo apt update && sudo apt install -y python3 python3-venv git bsdextrautils binutils diffutils
git clone https://github.com/<your-account>/wirelens.git ~/wirelens
cd ~/wirelens
bash scripts/run.sh doctor   # every line should read [PASS]
bash scripts/run.sh setup    # creates .venv
```

### Ubuntu VM

Same steps as WSL. Before screenshots or a recording, start from fresh files:
`bash scripts/run.sh clean && bash scripts/run.sh gen`.

## Run

Everything goes through `scripts/run.sh`, which works from any folder. On
Windows, run it in **Git Bash**: in PowerShell, `bash` starts WSL instead.

```bash
bash scripts/run.sh doctor    # check Python, venv and the byte tools
bash scripts/run.sh setup     # create .venv (later runs use it automatically)
bash scripts/run.sh gen       # write the .bin files into artifacts/
bash scripts/run.sh task1     # task1..task4, plus forge for the optional demo
bash scripts/run.sh all       # doctor, gen, task1-4, with a log in artifacts/logs/
bash scripts/run.sh test      # unit tests
bash scripts/run.sh verify    # compare each task's output with tests/expected/
bash scripts/run.sh clean     # empty artifacts/
bash scripts/run.sh help      # every command
```

Each task prints a banner with the student's name, ID and a live timestamp. Set
`PACKET_LAB_NO_BANNER=1` to turn it off. `PYTHON=python3.12` forces an interpreter,
and `NO_COLOR=1` turns colour off.

To run one script by hand, run it from `artifacts/`, because the scripts read and
write their `.bin` files in the current folder:

```bash
cd artifacts
python3 ../src/make_ref_frame.py
python3 ../src/build_frame.py
```

## Tests

```bash
bash scripts/run.sh test      # python3 -m unittest discover -s tests -v
bash scripts/run.sh verify    # golden-output diff, banner off
```

- **Unit tests** (`tests/test_*.py`) run the generators in a temporary folder and
  never touch `artifacts/`. Where a guide prints the expected output, the test reads
  it from `docs/reference/` directly.
- **`verify`** runs each task with the banner off and diffs it against
  `tests/expected/`.
- **CI** ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) runs on every push
  to `main` and every pull request, in two jobs:
  - **Lab on Python 3.12:** `doctor`, `test`, `verify` and `all` on Ubuntu, with the
    run log kept as an artifact.
  - **Unit tests on Python 3.8:** `test` and `verify` in the official 3.8 image, to
    prove the `>= 3.8` minimum.

## Documentation

- [PLAN.md](PLAN.md): project plan, environment decisions, phases and their checklists
- [CHANGELOG.md](CHANGELOG.md): what each phase delivered and how it was verified
- `STUDY_GUIDE.md`: background and a walkthrough of every task. A personal study
  file, kept local and git-ignored, so it isn't in the repository
- [SECURITY.md](SECURITY.md): scope and safe-use rules

## Academic integrity

This is individual coursework for the Security in SE course. The repository is
private and stays private until grading ends. Please do not copy or redistribute it.
