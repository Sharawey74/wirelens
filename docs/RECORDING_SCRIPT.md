# Recording script

The walkthrough video for WireLens: what to show, what to say and how long each part takes. It follows PLAN §10, which covers the approach, the time budget and the tools.

**Target ≈ 8 minutes, hard cap 10.** Record in the Ubuntu VM with the Windows Snipping Tool (Record mode, microphone on, system audio off), with a box drawn around the VMware window.

The "Say" lines are talking points, not a script to read. Put them in your own words (§10.4).

---

## Before you press Record

Run in the VM terminal:

```bash
cd ~/wirelens
git pull                                  # the latest main
bash scripts/run.sh clean && bash scripts/run.sh gen
clear
```

- [ ] Terminal zoomed so the longest output (Task 2) fits: **Ctrl + −** once or twice
- [ ] A second terminal tab, or the Text Editor, ready to scroll the scripts (`gnome-text-editor src/build_frame.py &`), or use `less -N src/<file>.py`
- [ ] Windows notifications off (Focus / Do not disturb); no browser, email or token on screen
- [ ] A 10-second test clip played back: the voice is clear and the text is readable
- [ ] Phone timer ready; check the time against the **Cue** at the end of each segment

Each task run starts with `clear` so the banner (name, ID, timestamp) is the first thing on screen.

---

## 1. Introduction (target 0:30, max 0:45)

**Show:** the repo in the terminal.

```bash
clear; ls; ls src
```

**Say:**
- Name and ID. This is the WireLens lab for Security in SE.
- Four tasks: build a frame byte by byte, parse it back, check the IPv4 checksum, and pull cleartext credentials out of a capture.
- Everything is plain Python standard library. The two generators in `src/` are the TA's code, unchanged. Each task script prints a banner with my name and the run time.

**Cue:** 0:30

---

## 2. Task 1: Build (target 1:30, max 2:00)

**Show the code:** `src/build_frame.py`. Scroll, one sentence per TODO:

| Where | Say |
|---|---|
| TODO 1, line ~45 | The TCP header is packed with `!HHLLBBHHH`: ports, sequence, ack, data offset, flags, window, checksum, urgent pointer, in network byte order |
| TODO 2, line ~61 | Two fields are computed. `version_ihl` is `(4 << 4) | 5`, so IPv4 with a 20-byte header. `total_length` is 20 + TCP header + payload = 45 |
| TODO 3, line ~81 | Each layer wraps the next, so the frame is Ethernet + IP + TCP + payload, in wire order |

**Run:**

```bash
clear; bash scripts/run.sh task1
```

**Point at:**
- `built 59 bytes`: 14 + 20 + 20 + 5.
- `MATCH`: my bytes equal the TA's `ref_frame.bin`.
- `IDENTICAL`: `cmp`, an independent Linux tool, agrees.
- The hexdump ends in `hello`: the payload sits at the very end.

**Cue:** 2:00

---

## 3. Task 2: Parse + main fields (target 2:00, max 2:30)

**Show the code:** `src/parse_frame.py`. It reads outside-in, one layer at a time.

| Where | Say |
|---|---|
| TODO 1, line ~64 | Byte 14 holds two nibbles: version in the high 4 bits, IHL in the low 4. IHL × 4 is the header length |
| TODO 2, line ~86 | The transport header starts after the IP header, at `off + header_len`. The IP packet ends at `off + total_length` |
| TODO 3, line ~99 | TCP's data offset is also a nibble, the high 4 bits of byte 12, × 4 |
| TODO 4, line ~149 | The payload is the slice between the end of the TCP header and the end of the IP packet |

**Run 1:**

```bash
clear; cd artifacts && python3 ../src/parse_frame.py; cd ..
```

**Point at the header chain.** Each layer names the next:
- EtherType `0x0800` → IPv4
- protocol `6` → TCP
- destination port `80` → HTTP
- payload `b'hello'`

Also point at the main fields: MACs, `10.0.0.4 → 10.0.2.5`, TTL 64, total length 45, flags `ACK+PSH`.

**Run 2: the padded frame:**

```bash
clear; cd artifacts && python3 ../src/parse_frame.py ref_frame_padded.bin; cd ..
```

**Say:** this frame is 60 bytes, but the payload is still `hello`. The extra byte is Ethernet padding: a frame has a minimum size, so the sender adds bytes after the packet. The parser trusts IPv4 total length, not the file size, so it reports the padding instead of treating it as data.

**Cue:** 4:00

---

## 4. Task 3: Checksum + what it verifies (target 1:30, max 2:00)

**Show the code:** `src/ip_checksum.py`, written from scratch. Scroll the function names:

| Function | Say |
|---|---|
| `ones_complement_sum` (line ~45) | Add the header as 16-bit words, folding any carry back into the low bits |
| `checksum` (line ~59) | The checksum is the complement of that sum |
| `receiver_check` (line ~109) | The receiver sums the whole header, checksum included; a clean header gives `0xffff` |
| `tamper_ttl` (line ~117) | Change the TTL, then recompute the checksum the way any attacker could |

**Run:**

```bash
clear; bash scripts/run.sh task3
```

**Point at, in order:**
1. The word table: 10 words, the checksum word set to zero, the running sum ends at **`0xf782`**.
2. Computed checksum **`0x087d`**, the same as the value in the packet → match.
3. Receiver: sum `0xffff`, complement **`0x0000`** → valid.
4. TTL lowered to 63 → new checksum **`0x097d`**, and the edited header is **valid again**.

**Say:** the checksum only proves the header wasn't damaged in transit. It has no key, so anyone who edits the header can recompute it. **Valid is not the same as trustworthy.**

*(Optional, only if you're ahead of time: `clear; bash scripts/run.sh forge` shows a spoofed source `10.0.0.99` that still checks out as valid.)*

**Cue:** 5:30

---

## 5. Task 4: Payload analysis (target 1:30, max 1:45)

**Show the code:** `src/payload_harvester.py`.

| Where | Say |
|---|---|
| TODO 1, line ~45 | TCP and UDP both start with source and destination port. TCP's header length comes from its data offset; UDP's header is always 8 bytes |
| TODO 2, line ~60 | The payload ends at `14 + total_length`, never at the end of the slot, so padding is never read as data |
| line ~96 | HTTP Basic auth is only base64 of `user:pass`, so it decodes straight back |

**Run:**

```bash
clear; bash scripts/run.sh task4
```

**Walk the slots:**
- **Slot 0 (FTP, port 21):** `USER admin`.
- **Slot 1 (FTP):** `PASS Sup3rS3cr3t!`. The password is on the wire as typed.
- **Slot 2 (HTTP, port 80):** `Authorization: Basic …` decodes to **`admin:s3cr3t`**.
- **Slot 3 (DNS, UDP 53):** the name being looked up, `vault.lab.local`. That shows where the user is going.
- **Slot 4 (port 443, TLS):** unreadable bytes.

The `strings -n 4` cross-check at the end finds the same secrets with a standard tool and no parsing at all.

**Cue:** 7:00

---

## 6. Why cleartext is a risk (target 0:30, max 0:30)

**Keep the Task 4 output on screen.**

**Say:**
- Anyone on the path (shared Wi-Fi, a switch mirror port, a compromised router) can read slots 0–3. That gives them a login, a password and the server they belong to.
- Base64 is encoding, not encryption.
- Slot 4 carries the same kind of traffic over TLS, and it's noise. The fix is encryption in transit: SFTP or FTPS instead of FTP, HTTPS instead of HTTP, DoH or DoT for DNS.

**Cue:** 7:30

---

## 7. Summary (target 0:30, max 0:30)

**Say, in your own words** (one or two sentences on what you learned). For example, the points to touch:
- A packet is just bytes in a fixed layout. With `struct` and the header lengths you can build or read any layer.
- The protocols trust their own fields: a checksum anyone can recompute, and payloads anyone can read. Integrity and confidentiality have to come from cryptography, not from the headers.

**End:** stop the recording on the terminal, not on a notification or another window.

**Cue:** 8:00. Hard stop 10:00.

---

## After recording

1. Play the whole file once: audio is clear; the banner and the key values are readable; nothing private is on screen.
2. If it was recorded in segments, join them in Clipchamp and export at 1080p.
3. Upload the MP4 to Google Drive → **Share** → *Anyone with the link* → *Viewer* → copy the link.
4. Open the link in a private window to confirm it plays without signing in.
5. Paste the link into the report cover (`report/report.md`) and into the Classroom submission.
