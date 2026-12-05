# Changelog

One entry per phase of [PLAN.md](PLAN.md) §9, newest first. Until Phase 7 (when CI arrives), phases reach `main` without pull requests, so this file is the record of what each phase delivered and how it was verified.

## Phase 12: Report PDF

On `docs/phase-10-12-report` (PR #2).

- `report/report.html`: the report as WL-RPT-001, in the structured-register layout: cover (name, ID, date, recording link), summary with the numbers, naming convention (TASK / FIND / REC), at-a-glance table, objective, environment, background, one section per task, findings and recommendations, testing, conclusion, references, appendices (how to run, header forger). Laid out page by page in the technical-notes-pdf style (page badges, section labels, intro boxes, numbered cards, contents with page numbers), monochrome; content unchanged.
- Five diagrams drawn as SVG: architecture, the frame to scale, the header chain, why a valid checksum isn't trust, and the capture's five slots. All 8 screenshots included.
- Written answers the brief asks for: how each header names the next protocol (Task 2); what the checksum verifies, the TTL edit and why valid ≠ trustworthy (Task 3); the exposed credentials, cleartext vs encrypted and why TLS matters (Task 4).
- Styling: Arial only, pure black text (checked in the PDF: one text colour, Arial regular/bold/italic only), A4, footer with name, ID and page numbers. No code blocks, at the student's request: the GitHub repository is linked instead.
- `report/make_report.py` (standard library): writes `report/build/report.html` and prints `report/build/WireLens_Report_Abdelrhman_Mohamed_231027247.pdf` with headless Chrome or Edge, then checks that every page div printed as exactly one page. 17 pages; every page checked.
- Links on the cover and the summary page: the GitHub repository and the Google Drive recording.
- `PLAN.md`: Phases 11–12 ticked; §11 records the layout and the HTML → PDF tool actually used; the remaining environment and recording checklists ticked.

## Phase 11: Recording

On `docs/phase-10-12-report` (PR #2).

- `docs/RECORDING_SCRIPT.md`: talking points, commands and time cues per segment.
- Recorded in the Ubuntu VM with the Windows Snipping Tool. Uploaded to Google Drive; the link is on the report cover.
- `scripts/run.sh test` now ends with a short note on what each test file checks, for the recording. The exit status is unchanged, so a failing test still fails the command and CI.

## Phase 10: Screenshots

On `docs/phase-10-12-report` (PR #2). Taken in the Ubuntu VM after `clean` and `gen`; saved unedited in `report/screenshots/`. Some keep the VMware window frame, some are the maximised terminal only.

- `env-setup.png`: `doctor`, every line `[PASS]`, Python 3.12.3.
- `t1-build.png`: banner, `built 59 bytes`, `MATCH`, `IDENTICAL`, the hexdump ending in `hello`.
- `t2-parse.png`, `t2-parse-padded.png`: all four layers, `b'hello'`, and for the 60-byte frame the padding line.
- `t3-checksum.png`: `0xf782`, `0x087d`, `0xffff -> 0x0000`, `0x097d`.
- `t4-harvest.png`: `USER admin`, `PASS Sup3rS3cr3t!`, `decoded credentials: 'admin:s3cr3t'`, `vault.lab.local`, the unreadable TLS slot, and the `strings -n 4` cross-check.
- Optional: `t3-forger.png` (`forged_spoof.bin`, source `10.0.0.99`, checksum valid) and `tests-pass.png` (`Ran 92 tests … OK`).
- Every task screenshot carries the banner with name, ID and run timestamp. The `.gitkeep` placeholder is gone.
- `PLAN.md`: Phase 10 ticked.

## Phase 9: Ubuntu VM verification

No branch and no PR: it ran `main` as-is and found nothing to fix. Recorded on `docs/phase-10-12-report` (PR #2).

- VM: Ubuntu 24.04 in VMware Workstation Pro, Python 3.12.3. Cloned into `~/wirelens` via `gh auth login`.
- `doctor`: no `[WARN]`/`[FAIL]` (the real `hexdump` and `strings`).
- `setup` → the project `.venv`.
- `test` → `Ran 92 tests … OK`.
- `verify` → `6 checked, 0 failed`.
- `all`: `MATCH`, `IDENTICAL`, `b'hello'` ×2, `0x097d`, `admin:s3cr3t`, `vault.lab.local`, "all steps that exist ran without errors".
- Independent tools: `cmp` → `IDENTICAL`. `strings -n 4` → the FTP lines, the HTTP request and Basic header, `vault`, `local`.
- The lab now passes on all four targets: Windows (Git Bash), WSL, the VM and CI (3.12 + 3.8).
- Getting the VM usable (now in the PLAN §2.3 pitfalls):
  - Copied from the hard disk `D:\VM` to the NVMe SSD `C:\VMs\Ubuntu` with robocopy. The copy was verified: 19 files, 9,205,278,095 bytes, identical SHA-256 for every file. `D:\VM` stays as a backup.
  - Graphics memory cut to 1 GB, 1 × 4 cores, the stale installer drives disconnected.
  - The forgotten login password was reset from GRUB recovery mode.
  - A background `unattended-upgrade --download-only` holding the apt lock was stopped.
- `PLAN.md`: Phase 9 and the "passes on all machines" criterion ticked. The VM is now VMware Workstation Pro, not VirtualBox.

## Phase 8: WSL verification

No branch of its own and no PR: it only ran what's on `main`, and it found nothing to fix. Recorded on `docs/phase-10-12-report` (PR #2).

- WSL Ubuntu 24.04.5, Python 3.12.3. `git clone` into `~/wirelens` at `64bb1a0` (PR #1's merge), signed in through `gh`.
- `run.sh` kept its execute bit (`./scripts/run.sh` runs directly), and no file came out with CRLF.
- `doctor`: every line `[PASS]`, with the real `hexdump` and `strings` and no warnings.
- `setup` created `.venv`, and later runs used it automatically.
- `test` → `Ran 92 tests … OK`.
- `verify` → `6 checked, 0 failed`.
- `all` exit 0, log written: `MATCH`, `IDENTICAL`, `b'hello'` ×2 plus the padding line, `0xf782`/`0x087d`/`0x0000`/`0x097d`, `USER admin`, `PASS Sup3rS3cr3t!`, `admin:s3cr3t`, `vault.lab.local`.
- Independent tools: `cmp` → `IDENTICAL`. `strings -n 4` lists the FTP lines, the HTTP request and header, and `vault`/`local`. The real `hexdump -C` is byte-identical to the stand-in `run.sh` uses on Windows.
- Phase 7 closed: CI green on the PR rerun and on `main`. The 3.8 job really ran (`Ran 92 tests … OK`). PR #1 merged with a merge commit, `64bb1a0`.

## Phase 7: Quality gate and CI

Branch `ci/phase-7-quality-gate`. This is the first phase to reach `main` through a pull request.

- Local gate, run from a clean `artifacts/`:
  - `run.sh test` → 92 tests OK
  - `run.sh verify` → 6 checked, 0 failed
  - `run.sh all` → exit 0, with a 211-line log in `artifacts/logs/`
- `.github/workflows/ci.yml` runs on every push to `main`, every PR and on demand, with read-only permissions. Two jobs:
  - **Lab on Python 3.12** (`ubuntu-latest`): installs the real `hexdump`/`strings` if missing, then runs `doctor`, `test`, `verify` and `all`, and uploads the run log.
  - **Unit tests on Python 3.8** (`python:3.8-slim` container): `test` and `verify`. Until now, `>= 3.8` had only been checked as syntax.
  - Action versions pinned to the current majors, checked against GitHub: `checkout@v7`, `setup-python@v7`, `upload-artifact@v7`.
- README finished:
  - a CI badge, Windows clone and venv steps
  - Git Bash vs PowerShell, the WSL/VM steps through `run.sh doctor`/`setup`
  - the banner/`PYTHON`/`NO_COLOR` switches, running a script by hand from `artifacts/`
  - a Tests section that covers CI
- `PLAN.md`: the CI description updated in §3.2, §5 and §7. Phase 7's local-gate and README items ticked; "Actions green" and the PR stay open until the PR's run.
- `CLAUDE.md`: a CI rule. Job names are the required checks, and the 3.8 job guards the version rule.
- First CI run on PR #1:
  - **Lab on Python 3.12** was green: 92 tests, 6/6 golden files, `IDENTICAL`, with the real `hexdump` and `strings`.
  - **Unit tests on Python 3.8** stopped before any test. Container jobs run as root, and `run.sh` refuses root by design.
  - Fix: the 3.8 job creates a `lab` user and runs `test`/`verify` through `runuser`. `run.sh`'s root rule is unchanged.
- PR plan for the rest of the project (PLAN §9):
  - PR #1 is Phase 7.
  - PR #2 bundles Phases 10–12 (screenshots, recording script, report) with the results of 8–9.
  - Phases 8, 9 and 13 get no PR: they change no files, and 13 is a tag.
  - A `fix/` PR only if WSL or the VM finds a bug.

## Phase 6: Task 4, cleartext payloads

Branch `feat/phase-6-payload-harvester`.

- `src/payload_harvester.py` is the TA's starter, extracted byte-for-byte, with its 2 TODOs filled in:
  - ports from the first 4 transport bytes; payload start from the TCP data offset, or `+ 8` for UDP; other protocols reported
  - payload ends at `14 + total_length`, never at the end of the 128-byte slot
- Added the banner/footer and clear exits for a missing file or a capture shorter than one slot. Three more failure cases are reported without stopping the walk:
  - a total length that runs past its slot
  - trailing bytes that don't fill a slot
  - a Basic token that isn't valid base64 (the starter's decode line now sits in a `try`)
- With the banner off, the output is identical to the Home Task's 23-line expected run. `tests/expected/task4_harvest.txt` is that block, taken from the guide.
- `tests/helpers.guide_block()` now keeps a leading blank line when it is real output inside the block.
- `tests/test_payload_harvester.py`:
  - the PLAN §5 row: slots 0–2 TCP, slot 3 UDP, credentials in slots 0–2, `admin:s3cr3t`, no marker in slot 4
  - TCP options moving the payload start, and payloads that never include slot slack
  - the exact guide output and the failure paths
- `PLAN.md`: Phase 6 and two success criteria (harvester, banner in every task script) ticked.
- Verified:
  - `run.sh task4` recovers `USER admin`, `PASS Sup3rS3cr3t!`, `admin:s3cr3t` and `vault.lab.local`; the TLS slot stays unreadable.
  - `strings -n 4` agrees.
  - `run.sh verify` → 6 checked, 0 failed.
  - `run.sh all` finishes with no `[SKIP]`.
  - `run.sh test` → `Ran 92 tests … OK`.

## Docs: plan at the root, study guide kept local

Branch `docs/plan-to-root`.

- `PLAN.md` moved from `docs/` to the repository root. Your pending `python3.12` edits were committed first, so the move is a clean rename.
- The plan is now version 4:
  - Phases 0–5 ticked off, plus the done success criteria and the Windows prerequisites.
  - The layout shows `PLAN.md`, `CLAUDE.md`, `CHANGELOG.md`, `test_header_forger.py` and `task3_forge.txt`.
  - The runner section describes what `run.sh` actually does.
  - The test matrix gains the forger row.
  - Five pitfalls found while building were added.
  - §9 states the git rule: PRs start at Phase 7.
- `STUDY_GUIDE.md` is git-ignored and no longer tracked. It stays on disk and in earlier history.
- README, `CLAUDE.md` and this file now point at `PLAN.md` and say the study guide is local only.

## Phase 5: Task 3, IPv4 checksum

Branch `feat/phase-5-ip-checksum`.

- `src/ip_checksum.py` was written from scratch to the Exercise 3 requirements:
  - functions `ones_complement_sum`, `checksum`, `read_ip_header` (length from IHL), `show_words`, `receiver_check`, `tamper_ttl`
  - prints each word with its running sum and field name, then sum, computed and carried checksum, and whether they match
  - receiver check, then TTL 63 and the edited header verifying again
  - clear exits for a missing file, a short file, a non-IPv4 frame or a bad IHL
- The guide's four "reproduce exactly" lines appear verbatim (Practical Guide spacing, not STUDY_GUIDE's). The running sums match STUDY_GUIDE step 3 (`452d` … `f782`).
- `src/header_forger.py` (optional) is the Home Task starter, extracted byte-for-byte, with its 3 TODOs filled in, plus the banner and a missing-input exit. Its output is identical to the Home Task's printed run, including `forged_spoof.bin … src 10.0.0.99 … cksum 0x081e  valid`.
- `tests/helpers.guide_block()` reads expected output straight from `docs/reference/`. The guide-derived tests can't drift from the TA's text.
- Golden files: `task3_checksum.txt` (from the run, checked above) and `task3_forge.txt` (the Home Task's own block). `run.sh verify` now also checks the forger.
- `tests/test_ip_checksum.py`: the PLAN §5 row, plus carry folding, the guide lines, a stale-checksum mismatch, IHL 6 (12 words) and the failure paths.
- `tests/test_header_forger.py`: the exact guide output, which forgeries verify and which don't, and that `recompute()` makes any edit valid.
- Verified:
  - `run.sh task3` → `0xf782`, `0x087d`, `0xffff -> 0x0000`, `0x097d`.
  - `run.sh forge` → the five guide rows.
  - `run.sh verify` → 5 checked, 0 failed.
  - `run.sh test` → `Ran 72 tests … OK`.

## Phase 4: Task 2, parse the frame

Branch `feat/phase-4-parse-frame`.

- `src/parse_frame.py` is the TA's starter, extracted byte-for-byte, with only its 9 placeholder lines replaced by the 4 TODOs:
  - nibble split: `>> 4` and `& 0x0F`
  - boundaries `off + header_len` / `off + total_length`
  - TCP data offset and `"+".join(...) or "none"` flag names
  - `frame[start:end]`
- It also has the banner/footer (still printed when the chain stops early), a `not found — run: scripts/run.sh gen` exit, and a `need()` length check. That check names the header and both lengths, including a capture cut shorter than the IPv4 total length.
- `tests/expected/task2_parse.txt` and `task2_parse_padded.txt` come from the run. Before saving, every printed field was checked against the STUDY_GUIDE §A3 tables and the Task 2 value list: 26 checks per file, 0 mismatches.
- `tests/test_parse_frame.py`: the PLAN §5 row, plus IPv4 options (IHL 6 moves TCP to offset 38), flag names `none` and `SYN+FIN`, ARP and UDP stopping the chain, and the truncated/missing-file exits.
- Verified:
  - `run.sh task2` prints `b'hello'` twice, with the padding line only for the 60-byte file.
  - `run.sh verify` → 3 checked, 0 failed.
  - `run.sh test` → `Ran 46 tests … OK`.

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
