<div align="center">

# WireLens

**Byte-level packet analysis lab: build, parse and inspect network frames as raw bytes.**

[![CI](https://github.com/Sharawey74/wirelens/actions/workflows/ci.yml/badge.svg)](https://github.com/Sharawey74/wirelens/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/Python-3.8%2B%20(3.12)-3776AB?logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/dependencies-stdlib%20only-success)
![Platforms](https://img.shields.io/badge/runs%20on-Windows%20%7C%20WSL%20%7C%20Ubuntu-informational)

</div>

---

## Overview

WireLens is a Security in Software Engineering lab (AASTMT). It works below the
level of packet-capture libraries: every Ethernet, IPv4 and TCP header is
assembled and decoded by hand with `struct`, then checked against reference
files with independent Linux tools.

It also shows two classic protocol weaknesses:

- **The IPv4 checksum is not a security control.** A header with a forged
  source address still passes it.
- **Cleartext protocols leak credentials.** FTP and HTTP Basic logins are read
  straight out of a capture, while the TLS payload stays unreadable.

## Tasks

| # | Task | Script | Result |
|---|------|--------|--------|
| 1 | **Build** | `build_frame.py` | Ethernet + IPv4 + TCP frame assembled byte by byte; `cmp` reports it identical to the reference |
| 2 | **Parse** | `parse_frame.py` | Frame decoded outside-in, header by header; Ethernet padding detected in the 60-byte capture |
| 3 | **Checksum** | `ip_checksum.py` | One's-complement checksum computed and verified; TTL change shown to alter it |
| 4 | **Cleartext** | `payload_harvester.py` | Payloads carved from a 5-packet capture; `USER` / `PASS` and Basic auth recovered |
| ★ | **Forge** (optional) | `header_forger.py` | Spoofed source IP with a recomputed, valid checksum |

## Quick start

Python 3.8+ and the standard library only; nothing to install.

```bash
git clone https://github.com/Sharawey74/wirelens.git
cd wirelens
bash scripts/run.sh doctor    # check Python, venv and byte tools
bash scripts/run.sh setup     # create .venv
bash scripts/run.sh all       # generate inputs, run tasks 1-4, save a log
```

> On Windows, run the commands in **Git Bash** (in PowerShell, `bash` starts WSL).

## Runner commands

| Command | What it does |
|---------|--------------|
| `doctor` | Checks Python, venv, `git`, `cmp`, `diff`, `hexdump`, `strings` |
| `setup` | Creates `.venv`; later runs pick it up automatically |
| `gen` | Writes the reference frames and lab capture into `artifacts/` |
| `task1` … `task4`, `forge` | Runs one task with its independent cross-check |
| `all` | Full run, logged to `artifacts/logs/` |
| `test` | Unit tests (`unittest`) |
| `verify` | Diffs every task's output against golden files |
| `clean` | Empties `artifacts/` |

Set `NO_COLOR=1` to turn colour off, `PYTHON=python3.12` to force an
interpreter, or `PACKET_LAB_NO_BANNER=1` to hide the signature banner.

## Project structure

```text
wirelens/
├── src/                 task scripts, generators and the signature banner
├── tests/               unit tests and golden outputs (tests/expected/)
├── scripts/run.sh       single entry point for every command
├── artifacts/           generated .bin files and run logs (git-ignored)
├── report/              report source, screenshots and PDF builder
├── docs/reference/      lab guides from the course
└── .github/workflows/   CI pipeline
```

## Testing and CI

- **Unit tests** run every script in a temporary folder and check fields,
  checksums and recovered credentials against the course guides.
- **Golden outputs** compare each task's console output line by line.
- **GitHub Actions** runs on every push and pull request, in two jobs:
  the full lab on Python 3.12, and the unit tests on Python 3.8 to prove the
  minimum version.

## Security note

All captures are generated locally, and every credential in them is a fake lab
value. Nothing is sniffed from a network interface and nothing is sent. The
runner refuses to run as root. See [SECURITY.md](SECURITY.md).

## Documentation

- [PLAN.md](PLAN.md): phases, environment decisions and checklists
- [CHANGELOG.md](CHANGELOG.md): what each phase delivered and how it was verified
- [SECURITY.md](SECURITY.md): scope and safe-use rules

---

<div align="center">

**Abdelrhman Mohamed** · Security in Software Engineering · AASTMT

<sub>Individual coursework. Please don't copy or redistribute it.</sub>

</div>
