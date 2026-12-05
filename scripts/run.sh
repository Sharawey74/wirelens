#!/usr/bin/env bash
# run.sh — WireLens runner: generators, the four tasks, tests and checks.
#
# Runs on Windows Git Bash, WSL, the Ubuntu VM and GitHub Actions. Every path
# is resolved from this file's own location, so it works from any folder:
#
#   bash scripts/run.sh help
#
# Standard library Python only; nothing here installs packages.

set -euo pipefail

# ─── User-editable block ────────────────────────────────────────────────────
# PYTHON: force an interpreter (e.g. PYTHON=python3.12). Empty = auto-detect.
PYTHON="${PYTHON:-}"
MIN_PY="3.8"
# Task scripts: command → "script|args|phase that delivers it".
TASK1="build_frame.py||3"
TASK2A="parse_frame.py||4"
TASK2B="parse_frame.py|ref_frame_padded.bin|4"
TASK3="ip_checksum.py||5"
TASK4="payload_harvester.py||6"
FORGE="header_forger.py||5, optional"
# Golden outputs for verify: "expected file|task spec".
VERIFY_CASES=(
    "task1_build.txt|$TASK1"
    "task2_parse.txt|$TASK2A"
    "task2_parse_padded.txt|$TASK2B"
    "task3_checksum.txt|$TASK3"
    "task3_forge.txt|$FORGE"
    "task4_harvest.txt|$TASK4"
)
# ────────────────────────────────────────────────────────────────────────────

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC="$ROOT/src"
ART="$ROOT/artifacts"
LOGS="$ART/logs"
EXPECTED="$ROOT/tests/expected"

# The banner and the guide's output use ═, — and ·; a legacy Windows code page
# or a pipe would otherwise raise UnicodeEncodeError (PLAN §2.3).
export PYTHONUTF8=1

# Colour only on a real terminal, so logs and CI output stay clean. `all`
# decides once and exports the answer before piping through tee.
if [[ -z "${WL_COLOR:-}" ]]; then
    if [[ -t 1 && -z "${NO_COLOR:-}" ]]; then WL_COLOR=1; else WL_COLOR=0; fi
fi
export WL_COLOR
if [[ "$WL_COLOR" == 1 ]]; then
    C_GRN=$'\e[32m' C_RED=$'\e[31m' C_YEL=$'\e[33m' C_DIM=$'\e[2m' C_OFF=$'\e[0m'
else
    C_GRN="" C_RED="" C_YEL="" C_DIM="" C_OFF=""
fi

pass() { printf '  %s[PASS]%s %s\n' "$C_GRN" "$C_OFF" "$*"; }
fail() { printf '  %s[FAIL]%s %s\n' "$C_RED" "$C_OFF" "$*"; }
warn() { printf '  %s[WARN]%s %s\n' "$C_YEL" "$C_OFF" "$*"; }
skip() { printf '  %s[SKIP]%s %s\n' "$C_YEL" "$C_OFF" "$*"; }
hint() { printf '         %s%s%s\n' "$C_DIM" "$*" "$C_OFF"; }
die()  { fail "$1"; [[ $# -gt 1 ]] && hint "$2"; exit 1; }

section() {
    printf '\n%s\n' "$1"
    printf '%s\n' "$(printf '%*s' "${#1}" '' | tr ' ' '-')"
}

# ─── Python ─────────────────────────────────────────────────────────────────

py_ok() {
    # Run the candidate for real rather than trusting `command -v`: on Windows
    # `python3` is often the Microsoft Store stub, which exists but only
    # prints an install hint and exits non-zero.
    "$1" -c "import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)" \
        >/dev/null 2>&1
}

find_python() {
    if [[ -n "$PYTHON" ]]; then
        py_ok "$PYTHON" || die "PYTHON=$PYTHON is not a working Python >= $MIN_PY"
        return
    fi
    # The project venv first, so `setup` makes every later run use it.
    # Plain `python` is last: on the Windows dev box it is 3.10, not 3.12.
    local c
    for c in "$ROOT/.venv/Scripts/python.exe" "$ROOT/.venv/bin/python" \
             python3.12 python3 python; do
        if [[ "$c" == /* || "$c" == ?:* ]]; then
            [[ -x "$c" ]] || continue
        else
            command -v "$c" >/dev/null 2>&1 || continue
        fi
        if py_ok "$c"; then PYTHON="$c"; return; fi
    done
    die "No Python >= $MIN_PY found" \
        "Install Python 3.12 (Ubuntu: sudo apt install python3 python3-venv)"
}

py_version() { "$PYTHON" -c 'import sys; print(sys.version.split()[0])'; }
py_path()    { "$PYTHON" -c 'import sys; print(sys.executable)'; }
in_venv()    { "$PYTHON" -c 'import sys; sys.exit(0 if sys.prefix != sys.base_prefix else 1)'; }

# ─── Byte tools, with Python stand-ins ──────────────────────────────────────
# Git Bash ships cmp and diff but not hexdump; strings may be missing too.
# The stand-ins reproduce the real tools' output so screenshots look the same.

show_hex() {
    if command -v hexdump >/dev/null 2>&1; then
        hexdump -C "$1"
    else
        hint "(hexdump not installed; Python stand-in, same format as hexdump -C)"
        "$PYTHON" - "$1" <<'PY'
import sys
data = open(sys.argv[1], "rb").read()
prev, star = None, False
for off in range(0, len(data), 16):
    row = data[off:off + 16]
    if row == prev and len(row) == 16:
        if not star:
            print("*")
            star = True
        continue
    prev, star = row, False
    cells = [f"{b:02x}" for b in row] + ["  "] * (16 - len(row))
    hexpart = " ".join(cells[:8]) + "  " + " ".join(cells[8:])
    text = "".join(chr(b) if 0x20 <= b < 0x7F else "." for b in row)
    print(f"{off:08x}  {hexpart}  |{text}|")
print(f"{len(data):08x}")
PY
    fi
}

show_strings() {
    if command -v strings >/dev/null 2>&1; then
        strings -n 4 "$1"
    else
        hint "(strings not installed; Python stand-in for strings -n 4)"
        "$PYTHON" -c '
import re, sys
for m in re.finditer(rb"[\x20-\x7e\t]{4,}", open(sys.argv[1], "rb").read()):
    print(m.group().decode("ascii"))' "$1"
    fi
}

# ─── Running scripts inside artifacts/ (PLAN §3.3) ──────────────────────────

in_artifacts() { (cd "$ART" && "$@"); }

have_inputs() {
    [[ -f "$ART/ref_frame.bin" && -f "$ART/ref_frame_padded.bin" \
       && -f "$ART/lab_capture.bin" ]]
}

ensure_inputs() {
    # The tasks read the generators' files; make them rather than fail.
    if ! have_inputs; then
        printf '  Input files missing; generating them first.\n'
        cmd_gen
    fi
}

# run_task "script|args|phase" — runs it, or reports the phase that adds it.
run_task() {
    local script args phase
    IFS='|' read -r script args phase <<<"$1"
    if [[ ! -f "$SRC/$script" ]]; then
        skip "src/$script not written yet (Phase $phase)"
        SKIPPED=$((SKIPPED + 1))
        return 0
    fi
    # shellcheck disable=SC2086  # args is a single plain filename or empty
    in_artifacts "$PYTHON" "../src/$script" $args
}

SKIPPED=0

# ─── Commands ───────────────────────────────────────────────────────────────

cmd_doctor() {
    section "Checking the environment"
    local bad=0 v

    if [[ "$(id -u)" == 0 ]]; then
        fail "Running as root"; hint "Run as your normal user; nothing here needs root"
        bad=1
    fi

    v="$(py_version)"
    pass "Python $v: $(py_path)"
    if in_venv; then hint "running inside a virtualenv"; else hint "no virtualenv (run: bash scripts/run.sh setup)"; fi
    [[ "$v" == 3.12.* ]] || warn "Python $v works (>= $MIN_PY), but every stage is meant to run 3.12"

    if "$PYTHON" -c "import venv, ensurepip" >/dev/null 2>&1; then
        pass "venv module"
    else
        fail "venv module (or ensurepip) missing"; hint "Ubuntu: sudo apt install python3-venv"
        bad=1
    fi

    local tool
    for tool in git cmp diff; do
        if command -v "$tool" >/dev/null 2>&1; then
            pass "$tool"
        else
            fail "$tool not found"; hint "Ubuntu: sudo apt install git diffutils"
            bad=1
        fi
    done
    # Optional: both have Python stand-ins, so missing is a warning only.
    command -v hexdump >/dev/null 2>&1 && pass "hexdump" \
        || warn "hexdump missing; a Python stand-in will be used (Ubuntu: sudo apt install bsdextrautils)"
    command -v strings >/dev/null 2>&1 && pass "strings" \
        || warn "strings missing; a Python stand-in will be used (Ubuntu: sudo apt install binutils)"

    local f
    for f in make_ref_frame.py make_lab_capture.py signature.py; do
        if [[ -f "$SRC/$f" ]]; then pass "src/$f"; else fail "src/$f missing"; bad=1; fi
    done
    if "$PYTHON" -c "import sys; sys.path.insert(0, sys.argv[1]); import signature" "$SRC" 2>/dev/null; then
        pass "signature.py imports cleanly"
    else
        fail "signature.py fails to import"; hint "Run: $PYTHON $SRC/signature.py"
        bad=1
    fi

    if [[ "$bad" == 0 ]]; then
        printf '\n  Environment ready.\n'
    else
        printf '\n  %sEnvironment has problems; fix the [FAIL] lines above.%s\n' "$C_RED" "$C_OFF"
        return 1
    fi
}

cmd_setup() {
    section "Setting up the virtualenv"
    if [[ -x "$ROOT/.venv/Scripts/python.exe" || -x "$ROOT/.venv/bin/python" ]]; then
        pass ".venv already exists"
    else
        "$PYTHON" -m venv "$ROOT/.venv" \
            || die "Could not create .venv" "Ubuntu: sudo apt install python3-venv"
        pass "Created .venv with Python $(py_version)"
    fi
    # A script cannot activate a venv in the caller's shell, but every later
    # run.sh call picks .venv up on its own (see find_python).
    hint "run.sh now uses .venv automatically. To use it in your own shell:"
    if [[ -f "$ROOT/.venv/Scripts/activate" ]]; then
        hint "  source .venv/Scripts/activate   (PowerShell: .venv\\Scripts\\Activate.ps1)"
    else
        hint "  source .venv/bin/activate"
    fi
    hint "Nothing to install: the lab uses the standard library only."
}

cmd_gen() {
    section "Generating the lab files in artifacts/"
    in_artifacts "$PYTHON" ../src/make_ref_frame.py
    in_artifacts "$PYTHON" ../src/make_lab_capture.py
}

cmd_task1() {
    section "Task 1: build the frame"
    ensure_inputs
    run_task "$TASK1"
    [[ -f "$SRC/build_frame.py" ]] || return 0
    # cmp is the independent check: a tool we did not write says the bytes match.
    if in_artifacts cmp built_frame.bin ref_frame.bin; then
        printf 'IDENTICAL\n'
    else
        fail "built_frame.bin differs from ref_frame.bin"; return 1
    fi
    show_hex "$ART/built_frame.bin"
}

cmd_task2() {
    section "Task 2: parse the frame (ref_frame.bin, 59 bytes)"
    ensure_inputs
    run_task "$TASK2A"
    section "Task 2: parse the padded capture (ref_frame_padded.bin, 60 bytes)"
    run_task "$TASK2B"
}

cmd_task3() {
    section "Task 3: IPv4 checksum"
    ensure_inputs
    run_task "$TASK3"
}

cmd_task4() {
    section "Task 4: cleartext payloads"
    ensure_inputs
    run_task "$TASK4"
    [[ -f "$SRC/payload_harvester.py" ]] || return 0
    section "Cross-check: strings -n 4 lab_capture.bin"
    show_strings "$ART/lab_capture.bin"
}

cmd_forge() {
    section "Optional: header forger"
    ensure_inputs
    run_task "$FORGE"
}

cmd_all() {
    mkdir -p "$LOGS"
    local log
    log="$LOGS/run-$(date +%Y%m%d-%H%M%S).log"
    # Re-run this script under tee so the console and the log get the same
    # output; the child inherits WL_COLOR so the console keeps its colours.
    WL_ALL_CHILD=1 bash "$ROOT/scripts/run.sh" _all 2>&1 | tee "$log"
    local status=${PIPESTATUS[0]}
    # The log is for reading later: drop the colour codes.
    sed -i 's/\x1b\[[0-9;]*m//g' "$log"
    printf '\n  Log: %s\n' "$log"
    return "$status"
}

cmd__all() {
    printf 'WireLens: byte-level packet analysis lab (Python %s)\n' "$(py_version)"
    cmd_doctor
    cmd_gen
    cmd_task1
    cmd_task2
    cmd_task3
    cmd_task4
    section "Summary"
    if [[ "$SKIPPED" -gt 0 ]]; then
        warn "$SKIPPED task script(s) not written yet; see the [SKIP] lines"
    fi
    pass "all steps that exist ran without errors"
}

cmd_test() {
    section "Unit tests"
    local status=0
    (cd "$ROOT" && "$PYTHON" -m unittest discover -s tests -v) || status=$?
    explain_tests
    return "$status"
}

# Printed after the run, so the summary is the last thing on screen.
explain_tests() {
    section "What each test file checks"
    cat <<'EOF'
  test_generators.py         The TA's generators write the right input files:
                             ref_frame.bin 59 B, the padded copy 60 B, and
                             lab_capture.bin 640 B with 5 packets inside.
  test_build_frame.py        Task 1: the built frame equals ref_frame.bin byte
                             for byte; 59 bytes; the key bytes are right
                             (0x45, total length 45, TCP length, flags); MATCH.
  test_parse_frame.py        Task 2: every field is read correctly, the payload
                             is b'hello' in both files, the extra byte is named
                             as padding, and short or missing files fail clearly.
  test_ip_checksum.py        Task 3: sum 0xf782, checksum 0x087d, the receiver
                             gets 0x0000, TTL 63 gives 0x097d, and the output
                             matches the TA's guide line by line.
  test_header_forger.py      Optional demo: a header with a forged source IP
                             still passes the checksum; output matches the TA's.
  test_payload_harvester.py  Task 4: each packet's addresses and ports are right,
                             the username and passwords are found, Basic auth
                             decodes to admin:s3cr3t, the encrypted slot shows
                             nothing readable.

  Every test runs in a temporary folder, so artifacts/ is never touched.
EOF
}

cmd_verify() {
    section "Golden-output check (banner off) against tests/expected/"
    ensure_inputs
    local case expected spec script failed=0 checked=0 out
    for case in "${VERIFY_CASES[@]}"; do
        expected="${case%%|*}"
        spec="${case#*|}"
        script="${spec%%|*}"
        if [[ ! -f "$SRC/$script" ]]; then
            skip "$expected: src/$script not written yet (Phase ${spec##*|})"; continue
        fi
        if [[ ! -f "$EXPECTED/$expected" ]]; then
            skip "$expected: golden file not added yet"; continue
        fi
        checked=$((checked + 1))
        # Python on Windows writes CRLF to a pipe; the golden files are LF
        # (.gitattributes), so drop \r or every line would "differ".
        out="$(PACKET_LAB_NO_BANNER=1 run_task "$spec" 2>&1 | tr -d '\r')" || true
        if diff -u --label "expected/$expected" --label "actual output" \
                "$EXPECTED/$expected" <(printf '%s\n' "$out"); then
            pass "$expected"
        else
            fail "$expected differs (diff above)"; failed=1
        fi
    done
    printf '\n  %d checked, %d failed.\n' "$checked" "$failed"
    return "$failed"
}

cmd_clean() {
    section "Cleaning artifacts/"
    # Anchored to this repo's artifacts/ folder, never a relative path, and
    # the placeholders survive so the folders stay in git.
    [[ "$(basename "$ART")" == artifacts && -d "$ART" ]] || die "artifacts/ not found at $ART"
    local n
    n="$(find "$ART" -mindepth 1 -type f ! -name .gitkeep | wc -l | tr -d ' ')"
    find "$ART" -mindepth 1 -type f ! -name .gitkeep -delete
    find "$ART" -mindepth 1 -type d ! -path "$LOGS" -empty -delete
    pass "removed $n file(s); .gitkeep placeholders kept"
}

cmd_help() {
    cat <<'EOF'
WireLens runner

Usage:  bash scripts/run.sh <command>

  doctor   Check Python >= 3.8 (3.12 expected), venv, git, cmp, diff,
           hexdump, strings, and that src/ loads
  setup    Create .venv with the detected Python (later runs use it)
  gen      Run both generators inside artifacts/
  task1    Build the frame, then cmp against ref_frame.bin and hexdump it
  task2    Parse ref_frame.bin, then ref_frame_padded.bin
  task3    IPv4 checksum inspection
  task4    Payload harvester, then a strings -n 4 cross-check
  forge    Optional header_forger.py demo
  all      doctor, gen, task1-4; output also saved to artifacts/logs/
  test     python -m unittest discover -s tests -v
  verify   Run every task with the banner off and diff against tests/expected/
  clean    Empty artifacts/ (keeps the .gitkeep placeholders)
  help     This text

Set PYTHON=... to force an interpreter, NO_COLOR=1 to turn colour off.
EOF
}

main() {
    local cmd="${1:-help}"
    [[ $# -gt 0 ]] && shift
    if [[ "$(id -u)" == 0 && "$cmd" != help && "$cmd" != doctor ]]; then
        die "Refusing to run as root" "Nothing here needs root; run it as your normal user"
    fi
    case "$cmd" in
        help|-h|--help) cmd_help; return ;;
        doctor|setup|gen|task1|task2|task3|task4|forge|all|test|verify|clean) ;;
        _all) [[ -n "${WL_ALL_CHILD:-}" ]] || die "Use: run.sh all" ;;
        *) fail "Unknown command: $cmd"; printf '\n'; cmd_help; return 2 ;;
    esac
    find_python
    "cmd_$cmd" "$@"
}

main "$@"
