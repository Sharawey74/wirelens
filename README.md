<div align="center">

# WireLens

**Byte-level network packet analysis toolkit in pure Python.**

Build, decode and inspect Ethernet, IPv4 and TCP frames at the raw-byte level,
and expose the protocol weaknesses that higher-level tools hide.

[![CI](https://github.com/Sharawey74/wirelens/actions/workflows/ci.yml/badge.svg)](https://github.com/Sharawey74/wirelens/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/Python-3.8%2B-3776AB?logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/dependencies-zero-success)
![Platforms](https://img.shields.io/badge/platforms-Windows%20%7C%20WSL%20%7C%20Linux-informational)

</div>

---

## Why WireLens

Packet libraries such as Scapy hide the bytes. WireLens shows them. Every
header field is packed and unpacked by hand with Python's `struct` module, and
each result is checked against reference frames with standard Unix tools
(`cmp`, `hexdump`, `strings`).

The toolkit also demonstrates two real-world protocol risks:

- **Integrity is not authenticity.** The IPv4 header checksum only catches
  accidental corruption. A header with a spoofed source address and a
  recomputed checksum is accepted as valid.
- **Cleartext protocols leak credentials.** FTP logins and HTTP Basic
  authentication can be recovered straight from captured traffic, while a TLS
  payload in the same capture stays unreadable.

## Capabilities

| Module | Script | What it does |
|---|---|---|
| **Frame builder** | `build_frame.py` | Assembles a complete Ethernet + IPv4 + TCP frame byte by byte and verifies it against a reference frame |
| **Frame parser** | `parse_frame.py` | Decodes a frame layer by layer, prints every header field and detects Ethernet padding |
| **Checksum engine** | `ip_checksum.py` | Computes and verifies the IPv4 header checksum (RFC 1071) and shows how a single field change affects it |
| **Payload harvester** | `payload_harvester.py` | Walks a multi-packet capture, follows the protocol chain to each payload and extracts cleartext credentials |
| **Header forger** | `header_forger.py` | Spoofs a source IP and recomputes the checksum to show the header still passes validation |

## Quick start

Requires Python 3.8 or later. No third-party packages.

```bash
git clone https://github.com/Sharawey74/wirelens.git
cd wirelens
bash scripts/run.sh doctor    # check the environment
bash scripts/run.sh setup     # create a virtual environment
bash scripts/run.sh all       # generate sample traffic and run every module
```

> On Windows, use **Git Bash** (in PowerShell, `bash` starts WSL).

## Command reference

| Command | Description |
|---|---|
| `doctor` | Checks Python, the virtual environment and the byte tools |
| `setup` | Creates `.venv`, which later runs use automatically |
| `gen` | Generates the reference frames and sample capture |
| `task1` … `task4` | Runs one module with its independent cross-check |
| `forge` | Runs the header-forging demonstration |
| `all` | Runs everything end to end and writes a timestamped log |
| `test` | Runs the unit test suite |
| `verify` | Compares each module's output with known-good results |
| `clean` | Removes generated files |

Options: `NO_COLOR=1` turns colour off, and `PYTHON=python3.12` forces a specific interpreter.

## Project structure

```text
wirelens/
├── src/                 core modules and sample-traffic generators
├── tests/               unit tests and expected outputs
├── scripts/run.sh       single entry point for every command
├── artifacts/           generated frames, captures and run logs
├── report/              technical report and PDF builder
├── docs/reference/      protocol reference material
└── .github/workflows/   CI pipeline
```

## Quality and CI

- **Unit tests** check every parsed field, checksum value and recovered
  credential, and run in isolated temporary folders.
- **Output tests** compare each module's console output line by line against
  known-good results.
- **GitHub Actions** runs on every push and pull request: a full end-to-end run
  on Python 3.12, and the test suite on Python 3.8 in a container to guarantee
  backward compatibility.
- **Cross-platform:** tested on Windows (Git Bash), WSL and Ubuntu, with LF line
  endings enforced through `.gitattributes`.

## Security

WireLens works only on traffic it generates itself, and every credential in that
traffic is synthetic. It never captures from a live network interface, never
sends packets, and refuses to run as root. See [SECURITY.md](SECURITY.md).

## Documentation

- [PLAN.md](PLAN.md): architecture, environment decisions and milestones
- [CHANGELOG.md](CHANGELOG.md): what each milestone delivered and how it was verified
- [SECURITY.md](SECURITY.md): scope and safe-use policy

---

<div align="center">

Built by **Abdelrhman Mohamed**

</div>
