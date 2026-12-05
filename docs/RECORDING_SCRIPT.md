# Recording script

The walkthrough video for WireLens: what to show, what to say and how long each part takes. It follows PLAN §10 for the tools and the time budget.

**Recorded as four shots, joined into one video.** Target ≈ 8–9 minutes, hard cap 10.

| Shot | Where | Covers (TA's required items) | Target |
|---|---|---|---:|
| 1 | Windows: browser on the GitHub repo | Introduction · what will be shown · the four tasks named | 1:15 |
| 2 | Ubuntu VM: terminal | Task 1 (code, run, `MATCH`) · Task 2 (code, run, main fields) | 3:30 |
| 3 | Ubuntu VM: terminal | Task 3 (checksum, what it verifies) · Task 4 (payload analysis) | 3:00 |
| 4 | Ubuntu VM: terminal, Task 4 output still on screen | Why cleartext is a risk · why a valid checksum isn't trust · summary | 1:00 |

If you'd rather record all four tasks in one go, run Shots 2 and 3 back to back without stopping. Nothing else changes.

The "Say" lines are talking points, not a script to read. Put them in your own words (§10.4).

---

## Recording setup (once)

- **Tool:** Windows Snipping Tool → Record mode → microphone **on**, system audio **off**.
- **Region:** Shot 1: draw the box around the browser window. Shots 2–4: draw it around the VMware window. A new box per shot is fine, because each shot is its own clip.
- **Editing:** Snipping Tool saves each shot as an MP4. Join the four clips (and trim starts and ends) in **Clipchamp**, then export at 1080p.
- **Test first:** a 10-second clip, played back: the voice is clear and the terminal text is readable.

---

## Before you press Record

### In the VM terminal

```bash
cd ~/wirelens
git pull                                          # the latest main
bash scripts/run.sh doctor                        # every line [PASS]
bash scripts/run.sh clean && bash scripts/run.sh gen
cd artifacts                                      # every command below runs from here
clear
```

`gen` writes `ref_frame.bin` (59 B), `ref_frame_padded.bin` (60 B) and `lab_capture.bin` (640 B). The task scripts read them from the current folder, which is why you stay in `artifacts/`.

### Checklist

- [ ] Terminal zoomed so the longest output (Task 2) fits: **Ctrl + −** once or twice
- [ ] Windows notifications off (Focus / Do not disturb)
- [ ] Browser: only the repo tab open; no email, token or other account visible
- [ ] Phone timer ready; check the time against each **Cue**

**Showing code:** `less -N +<line> ../src/<file>.py` opens the script with line numbers at that line. Scroll with the arrow keys or Space, and press **q** to quit. (Or open it in the Text Editor: `gnome-text-editor ../src/<file>.py &`.)

Each run starts with `clear`, so the banner (name, ID, timestamp) is the first thing on screen.

---

## Shot 1 — Introduction, GitHub repo, the four tasks (Windows, ≈ 1:15)

**Show:** `https://github.com/Sharawey74/wirelens`, scrolled in this order:

1. **The README** (top): title, the green **CI** badge, the **Tasks** table.
2. **`src/`:** the two generators and the four task scripts.
3. **`docs/reference/`:** the TA's guide and home task, unedited.
4. **Actions tab:** the latest run green on both jobs, "Lab on Python 3.12" and "Unit tests on Python 3.8".

**Say:**
- Name and ID. This is WireLens, the packet analysis lab for Security in SE.
- The idea: work with network frames as raw bytes in Python, and show two weaknesses in the protocols themselves: a checksum anyone can forge, and credentials sent in cleartext.
- No real network is used. Two generator scripts from the TA write the frames to files, and my tools only read those files.
- The four tasks, one line each:
  1. **Build:** assemble an Ethernet/IPv4/TCP frame with `struct.pack` and match the reference.
  2. **Parse:** read it back from the outside in and explain the main fields.
  3. **Checksum:** compute the IPv4 checksum and show what happens when a field is changed.
  4. **Cleartext:** pull credentials out of a small capture.
- The tests and CI check every output against the expected values.
- "Now I'll run each one in the Ubuntu VM."

**Cue:** 1:15 → **stop the recording.**

---

## Shot 2 — Task 1 and Task 2 (VM, ≈ 3:30)

### Task 1: Build (≈ 1:30)

**Show the code:**

```bash
less -N +43 ../src/build_frame.py
```

| Line | Say |
|---|---|
| 25–40 | The field values: MACs, IPs, ports, sequence numbers, flags and the payload `hello` |
| TODO 1, 45–58 | The TCP header is packed with `!HHLLBBHHH`: ports, sequence, ack, data offset, flags, window, checksum, urgent pointer. The `!` means network byte order |
| TODO 2, 61–67 | Two fields are computed: `version_ihl` = `(4 << 4) \| 5` = `0x45`, and `total_length` = 20 + 20 + 5 = 45 |
| TODO 3, 81–83 | Each layer wraps the next, so the frame is Ethernet + IP + TCP + payload, in wire order |

Press **q**.

**Run:**

```bash
clear; python3 ../src/build_frame.py
cmp built_frame.bin ref_frame.bin && echo IDENTICAL
```

**Point at:**
- `built 59 bytes`: 14 + 20 + 20 + 5.
- The hex line: every byte in order; `c3 50` is port 50000.
- `MATCH`: my bytes equal the TA's `ref_frame.bin`.
- `IDENTICAL`: `cmp`, a Linux tool I didn't write, agrees.

**Cue:** 2:45

### Task 2: Parse + main fields (≈ 2:00)

**Show the code:**

```bash
less -N +59 ../src/parse_frame.py
```

| Line | Say |
|---|---|
| TODO 1, 64–70 | Byte 14 holds two nibbles: version in the high 4 bits, IHL in the low 4. IHL × 4 is the header length |
| TODO 2, 86–90 | The transport header starts at `off + header_len`. The IP packet ends at `off + total_length`, never at the file's end |
| TODO 3, 99–105 | TCP's data offset is the high nibble of its byte 12, × 4. The flag bits are turned into names: `0x18` → `ACK+PSH` |
| TODO 4, 149–157 | The payload is the slice between the two boundaries; anything after the end is reported as padding |

Press **q**.

**Run 1: the 59-byte frame**

```bash
clear; python3 ../src/parse_frame.py
```

**Point at the header chain.** Each layer names the next:
- EtherType `0x0800` → IPv4
- protocol `6` → TCP
- destination port `80` → the application listening there (HTTP)
- payload `b'hello'`

And the main fields: MACs, `10.0.0.4 → 10.0.2.5`, TTL 64, total length 45, ports `50000 → 80`, flags `ACK+PSH`.

**Run 2: the padded 60-byte frame**

```bash
clear; python3 ../src/parse_frame.py ref_frame_padded.bin
```

**Say:** this file is 60 bytes, but the payload is still `hello`. Ethernet has a minimum frame size, so one zero byte was added after the packet. The parser trusts the IPv4 total length (45), not the file size, so it reports that byte as padding instead of data.

**Cue:** 4:45 → **stop the recording.**

---

## Shot 3 — Task 3 and Task 4 (VM, ≈ 3:00)

### Task 3: Checksum + what it verifies (≈ 1:30)

**Show the code:**

```bash
clear; less -N +45 ../src/ip_checksum.py
```

| Function, line | Say |
|---|---|
| `ones_complement_sum`, 45 | Add the header as 16-bit words, folding any carry back into the low bits |
| `checksum`, 59 | The checksum is the complement (bit flip) of that sum |
| `read_ip_header`, 68 | The header length comes from IHL, not a hard-coded 20 |
| `receiver_check`, 109 | The receiver sums the whole header, checksum included; a clean header gives `0xffff` |
| `tamper_ttl`, 117 | Change the TTL, then recompute the checksum, the way anyone could |

Press **q**.

**Run:**

```bash
clear; python3 ../src/ip_checksum.py
```

**Point at, in order:**
1. The word table: 10 words, the checksum word zeroed, the running sum ends at **`0xf782`**.
2. Computed checksum **`0x087d`**, the same as the value in the packet → match.
3. Receiver: sum `0xffff`, complement **`0x0000`** → valid.
4. TTL lowered to 63 → new checksum **`0x097d`**, and the edited header is **valid again**.

**Say:** the checksum only proves the header wasn't damaged by accident. It has no secret key, so anyone who edits a header can recompute it.

*(Optional, if you're ahead of time: `clear; python3 ../src/header_forger.py` shows a spoofed source `10.0.0.99` with a recomputed checksum that still reads `valid`.)*

**Cue:** 6:15

### Task 4: Payload analysis (≈ 1:30)

**Show the code:**

```bash
clear; less -N +33 ../src/payload_harvester.py
```

| Line | Say |
|---|---|
| 33–43 | Each 128-byte slot is read like Task 2: EtherType, IHL, total length, protocol, IPs |
| TODO 1, 45–58 | TCP and UDP both start with the two ports. TCP's header length comes from its data offset; UDP's header is always 8 bytes |
| TODO 2, 60–69 | The payload ends at `14 + total_length`, never at the end of the slot, so the zero slack is never read as data |
| 96–106 | HTTP Basic auth is only Base64 of `user:pass`, so it decodes straight back |

Press **q**.

**Run:**

```bash
clear; python3 ../src/payload_harvester.py
```

**Walk the slots:**
- **Slot 0 (FTP, port 21):** `USER admin`.
- **Slot 1 (FTP):** `PASS Sup3rS3cr3t!`. The password is on the wire exactly as typed.
- **Slot 2 (HTTP, port 80):** `Authorization: Basic …` decodes to **`admin:s3cr3t`**.
- **Slot 3 (DNS, UDP 53):** the name being looked up, `vault.lab.local`. The dots around it are binary fields shown as `.`.
- **Slot 4 (port 443, TLS):** unreadable bytes.

**Cross-check:**

```bash
strings -n 4 lab_capture.bin
```

**Say:** a standard Linux tool, with no parsing at all, finds the same secrets. Nothing comes out of the TLS slot.

**Cue:** 7:45 → **stop the recording, but leave this output on screen** for Shot 4.

---

## Shot 4 — The two risks and the summary (VM, ≈ 1:00)

**Show:** the `strings` output still on screen from Shot 3. Don't run anything.

**Say: Risk 1, cleartext:**
- Anyone on the path (shared Wi-Fi, a switch mirror port, a compromised router) can read slots 0–3: a username, a password and the server they belong to.
- Base64 is encoding, not encryption.
- Slot 4 is the same kind of traffic over TLS, and it's unreadable. The fix is encryption in transit: SFTP or FTPS instead of FTP, HTTPS instead of HTTP, DNS over HTTPS or TLS.

**Say: Risk 2, the checksum:**
- A valid checksum means "not damaged by accident", not "trustworthy". It has no key, so a forged header still verifies. Proving who sent something needs cryptography: TLS or IPsec.

**Say: Summary, in your own words** (what you learned):
- A packet is just bytes in a fixed layout. With `struct` and the header lengths you can build or read any layer.
- The protocols trust their own fields: a checksum anyone can recompute, and payloads anyone can read. Integrity and confidentiality have to come from cryptography, not from the headers.

**End:** stop on the terminal, not on a notification or another window.

**Cue:** 8:45. Hard stop 10:00.

---

## After recording

1. In Clipchamp: import the four MP4s in order (Shot 1 → 4), trim the dead seconds at each start and end, export at 1080p.
2. Play the whole video once: audio is clear; the banner and the key values are readable; nothing private is on screen.
3. Upload the MP4 to Google Drive → **Share** → *Anyone with the link* → *Viewer* → copy the link.
4. Open the link in a private window to confirm it plays without signing in.
5. Paste the link into the report cover (`report/report.md`) and into the Classroom submission.

---

## All commands, in order

Run from `~/wirelens/artifacts` unless the comment says otherwise.

```bash
# Prepare (VM, from ~/wirelens)
cd ~/wirelens
git pull
bash scripts/run.sh doctor
bash scripts/run.sh clean && bash scripts/run.sh gen
cd artifacts
clear

# Shot 2: Task 1
less -N +43 ../src/build_frame.py
clear; python3 ../src/build_frame.py
cmp built_frame.bin ref_frame.bin && echo IDENTICAL

# Shot 2: Task 2
less -N +59 ../src/parse_frame.py
clear; python3 ../src/parse_frame.py
clear; python3 ../src/parse_frame.py ref_frame_padded.bin

# Shot 3: Task 3
clear; less -N +45 ../src/ip_checksum.py
clear; python3 ../src/ip_checksum.py
clear; python3 ../src/header_forger.py          # optional

# Shot 3: Task 4
clear; less -N +33 ../src/payload_harvester.py
clear; python3 ../src/payload_harvester.py
strings -n 4 lab_capture.bin

# Not on camera: the runner equivalents (from ~/wirelens)
bash scripts/run.sh task1     # build + cmp + hexdump -C
bash scripts/run.sh task2     # both parses
bash scripts/run.sh task3     # checksum
bash scripts/run.sh forge     # optional forger
bash scripts/run.sh task4     # harvester + strings -n 4
bash scripts/run.sh test      # unit tests
bash scripts/run.sh verify    # every task vs tests/expected/
```
