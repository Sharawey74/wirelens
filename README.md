# WireLens: Byte-Level Packet Analysis Lab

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

## Layout

```
wirelens/
├── PLAN.md               project plan, phases and checklists
├── CHANGELOG.md          what each phase delivered and how it was verified
├── README.md
├── SECURITY.md           lab-only scope and safe-use rules
├── pyproject.toml        project metadata (no dependencies)
├── requirements.txt      standard library only
├── .github/workflows/    CI (coming later)
├── src/                  lab code (generators + task scripts)
├── tests/                unit tests and golden outputs in tests/expected/
├── scripts/              run.sh runner
├── artifacts/            generated .bin files and logs (git-ignored)
├── docs/                 the TA's reference files (docs/reference/)
└── report/               report source, screenshots, built PDF (git-ignored)
```

## Setup

### Windows

```powershell
python3.12 -m venv .venv
.venv\Scripts\activate
python --version   # 3.12.x
```

### WSL (Ubuntu 24.04)

Clone into the Linux home (`~/wirelens`), not under `/mnt/c`.

```bash
sudo apt update && sudo apt install -y python3 python3-venv git bsdextrautils binutils diffutils
git clone https://github.com/<your-account>/wirelens.git ~/wirelens
cd ~/wirelens
python3 -m venv .venv
source .venv/bin/activate
```

### Ubuntu VM

Same steps as WSL.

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

A task whose script isn't written yet prints `[SKIP]` and the phase that adds it.

## Documentation

- [PLAN.md](PLAN.md): project plan, environment decisions, phases and their checklists
- [CHANGELOG.md](CHANGELOG.md): what each phase delivered and how it was verified
- `STUDY_GUIDE.md`: background and a walkthrough of every task. A personal study
  file, kept local and git-ignored, so it isn't in the repository
- [SECURITY.md](SECURITY.md): scope and safe-use rules

## Academic integrity

This is individual coursework for the Security in SE course. The repository is
private and stays private until grading ends. Please do not copy or redistribute it.
