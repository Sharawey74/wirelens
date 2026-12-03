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
├── STUDY_GUIDE.md        concepts and every task explained (start here)
├── README.md
├── SECURITY.md           lab-only scope and safe-use rules
├── pyproject.toml        project metadata (no dependencies)
├── requirements.txt      standard library only
├── .github/workflows/    CI (coming later)
├── src/                  lab code (generators + task scripts)
├── tests/                unit tests and golden outputs in tests/expected/
├── scripts/              run.sh runner
├── artifacts/            generated .bin files and logs (git-ignored)
├── docs/                 PLAN.md and the TA's reference files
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

The runner arrives in Phase 2. Planned commands:

```bash
bash scripts/run.sh doctor    # coming in Phase 2
bash scripts/run.sh all       # coming in Phase 2
bash scripts/run.sh test      # coming in Phase 2
bash scripts/run.sh verify    # coming in Phase 2
```

## Documentation

- [STUDY_GUIDE.md](STUDY_GUIDE.md): background and a walkthrough of every task
- [docs/PLAN.md](docs/PLAN.md): project plan, environment decisions and phases
- [SECURITY.md](SECURITY.md): scope and safe-use rules

## Academic integrity

This is individual coursework for the Security in SE course. The repository is
private and stays private until grading ends. Please do not copy or redistribute it.
