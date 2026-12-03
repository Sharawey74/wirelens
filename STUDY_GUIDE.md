# Study Guide — WireLens: Byte-Level Packet Analysis Lab (Security in SE)

**Student:** Abdelrhman Mohamed · **ID:** 231027247
**Assignment:** Python for network packet analysis & security inspection
**Source material:** `Module1_Session1_Practical_Guide.md` (Tasks 1–3) and `Module1_Session1_Home_Task.md` (Task 4)

> Read Part A once to understand the ideas. Use Part B while you code each task.
> Part C is the quick-reference cheat sheet for the recording and the report.

---

## Contents

- [Part A — Core concepts](#part-a--core-concepts)
  - [A1. Raw bytes](#a1-raw-bytes)
  - [A2. What a network frame is](#a2-what-a-network-frame-is)
  - [A3. The headers you build and read](#a3-the-headers-you-build-and-read)
  - [A4. How you build and read them (`struct`)](#a4-how-you-build-and-read-them-struct)
  - [A5. Bit tricks you will use](#a5-bit-tricks-you-will-use)
  - [A6. Where the packets come from](#a6-where-the-packets-come-from)
  - [A7. Where the security weaknesses are](#a7-where-the-security-weaknesses-are)
- [Part B — Every task, item by item](#part-b--every-task-item-by-item)
  - [Task 1 — Build the frame](#task-1--build-the-frame)
  - [Task 2 — Parse the frame](#task-2--parse-the-frame)
  - [Task 3 — Checksum inspection](#task-3--checksum-inspection)
  - [Task 4 — Detect cleartext information](#task-4--detect-cleartext-information)
- [Part C — Cheat sheet](#part-c--cheat-sheet)

---

# Part A — Core concepts

## A1. Raw bytes

- A **bit** is a single 0 or 1. A **byte** is 8 bits: a number from 0 to 255.
- Files and network traffic are nothing but long runs of bytes.
- **"Working with raw bytes"** means reading and writing those numbers directly, at exact positions, instead of letting a library hide them.

Bytes are written in **hexadecimal** (base 16): exactly **two hex digits per byte**. `0x` in front means "this is hex".

| Decimal | Hex    | Binary      |
|--------:|--------|-------------|
| 10      | `0x0a` | `0000 1010` |
| 69      | `0x45` | `0100 0101` |
| 80      | `0x50` | `0101 0000` |
| 255     | `0xff` | `1111 1111` |

So `ref_frame.bin` is **59 bytes** (not bits) = 118 hex digits.

**Byte order (endianness).** A 2-byte number like port 50000 is stored as two bytes: `c3 50`.
Networks always put the **big end first** (big-endian, "network byte order"): `0xc350` = 50000.
Your PC's CPU uses the other order (little-endian); reading the same bytes that way gives `0x50c3` = 20675 — a believable but wrong port. That is why every format string starts with `!`.

## A2. What a network frame is

When an application sends data, each network layer wraps it in its own **header**, like envelopes inside envelopes. This is **encapsulation**. The full package on the wire is a **frame**.

```
 ┌───────────────────────── FRAME: 59 bytes ─────────────────────────┐
 │ Ethernet header │ IPv4 header    │ TCP header     │ Payload        │
 │ 14 bytes        │ 20 bytes       │ 20 bytes       │ 5 bytes        │
 │ bytes [0:14]    │ bytes [14:34]  │ bytes [34:54]  │ bytes [54:59]  │
 │ "which network  │ "which IP      │ "which port /  │ "hello"        │
 │  card on LAN"   │  on the net"   │  which app"    │ (app data)     │
 └─────────────────┴────────────────┴────────────────┴────────────────┘
     Layer 2            Layer 3          Layer 4          Application
```

There are **no separators** between parts. Each field sits at an agreed **offset** (byte position). Count right and every field falls out; be off by one byte and everything after it is garbage.

`frame[a:b]` in Python = the bytes from position `a` up to (not including) `b`.

## A3. The headers you build and read

### Ethernet header — 14 bytes — gets the frame across the local network

| Offset | Field           | Size | Value               | Meaning                            |
|-------:|-----------------|-----:|---------------------|------------------------------------|
| 0      | Destination MAC | 6    | `08:00:27:ab:cd:ef` | Network card of the receiver       |
| 6      | Source MAC      | 6    | `08:00:27:12:34:56` | Network card of the sender         |
| 12     | EtherType       | 2    | `0x0800`            | **Next-layer pointer:** "IPv4 inside" |

### IPv4 header — 20 bytes — routes the packet between networks

| Offset | Field            | Size | Value      | Meaning                                         |
|-------:|------------------|-----:|------------|-------------------------------------------------|
| 14     | Version + IHL    | 1    | `0x45`     | Version 4 · header = 5 words = 20 bytes         |
| 15     | DSCP / ECN       | 1    | `0x00`     | Priority / congestion bits (unused)             |
| 16     | Total length     | 2    | `45`       | IP header + everything it carries (20+20+5)     |
| 18     | Identification   | 2    | `0x1C46`   | Packet ID (used to reassemble fragments)        |
| 20     | Flags + frag off | 2    | `0x4000`   | "Don't Fragment" (DF) bit set                   |
| 22     | TTL              | 1    | `64`       | Hops left; every router lowers it by 1          |
| 23     | Protocol         | 1    | `6`        | **Next-layer pointer:** "TCP inside"            |
| 24     | Header checksum  | 2    | `0x087D`   | Error check over this header only               |
| 26     | Source IP        | 4    | `10.0.0.4` | Sender                                          |
| 30     | Destination IP   | 4    | `10.0.2.5` | Receiver                                        |

### TCP header — 20 bytes — delivers reliably to the right application

| Offset | Field           | Size | Value        | Meaning                                        |
|-------:|-----------------|-----:|--------------|------------------------------------------------|
| 34     | Source port     | 2    | `50000`      | Client's temporary (ephemeral) port            |
| 36     | Destination port| 2    | `80`         | **Next pointer:** HTTP server                  |
| 38     | Sequence number | 4    | `0x001A2B3C` | Position of this data in the sender's stream   |
| 42     | Ack number      | 4    | `0x00E5F6A7` | Next byte expected from the other side         |
| 46     | Data offset     | 1    | `0x50`       | Top 4 bits = 5 words = 20-byte header          |
| 47     | Flags           | 1    | `0x18`       | ACK + PSH                                      |
| 48     | Window          | 2    | `0xFFFF`     | Free receive buffer: 65,535 bytes              |
| 50     | Checksum        | 2    | `0x6F69`     | Error check over TCP header + data             |
| 52     | Urgent pointer  | 2    | `0`          | Urgent-data feature, unused                    |

### Payload — 5 bytes — offset 54
`68 65 6c 6c 6f` = ASCII `hello`. This is what the application actually sent.

### The next-layer chain (what Task 2 must explain)

```
EtherType 0x0800 ──► IPv4      protocol 6 ──► TCP      dst port 80 ──► HTTP application
```

Each header carries a number naming what it wraps. You follow the chain; you never guess.
The numbers are public standards (IANA registries): `0x0806` = ARP, `0x86DD` = IPv6, protocol `17` = UDP, port `443` = HTTPS, port `21` = FTP, port `53` = DNS.

## A4. How you build and read them (`struct`)

- **Build** — `struct.pack(fmt, v1, v2, …)` turns numbers into bytes of fixed widths.
- **Read** — slice the bytes, then `struct.unpack(fmt, data)` turns them back into numbers (returns a tuple).

**Format string = a width recipe, read left to right:**

| Code      | Width        | Used for                                   |
|-----------|--------------|--------------------------------------------|
| `!`       | —            | Network byte order (big-endian). Always first. Also pins exact widths. |
| `B`       | 1 byte       | Small fields: TTL, flags, version/IHL      |
| `H`       | 2 bytes      | Ports, lengths, checksums, EtherType       |
| `L`       | 4 bytes      | Sequence / acknowledgment numbers          |
| `6s`/`4s` | 6 / 4 bytes  | MAC / IPv4 address as raw bytes            |

Check by adding the widths:
- Ethernet `'!6s6sH'` = 6 + 6 + 2 = **14**
- IPv4 `'!BBHHHBBH4s4s'` = 1+1+2+2+2+1+1+2+4+4 = **20**
- TCP `'!HHLLBBHHH'` = 2+2+4+4+1+1+2+2+2 = **20**

Small example:

```python
import struct
struct.pack("!H", 80)            # b'\x00P'   -> bytes 00 50
struct.unpack("!H", b"\x00\x50") # (80,)
```

## A5. Bit tricks you will use

Some fields are smaller than a byte (4-bit "nibbles") or single bits.

| Operation  | Example                         | Result | Used for                         |
|------------|---------------------------------|--------|----------------------------------|
| `x << 4`   | `4 << 4` → `0100` → `0100 0000` | `0x40` | Put a value in the **top** nibble |
| `a \| b`   | `0x40 \| 0x05`                  | `0x45` | Combine two nibbles into a byte  |
| `x >> 4`   | `0x45 >> 4`                     | `4`    | Read the **top** nibble          |
| `x & 0x0F` | `0x45 & 0x0F`                   | `5`    | Read the **bottom** nibble       |
| `x & bit`  | `0x18 & 0x10`                   | non-zero = set | Test one flag bit         |
| `~x & 0xFFFF` | flip all 16 bits             |        | Checksum complement              |

TCP flag bits: `0x20` URG · `0x10` ACK · `0x08` PSH · `0x04` RST · `0x02` SYN · `0x01` FIN.
`0x18` = `0001 1000` = `0x10` + `0x08` = **ACK + PSH**.

## A6. Where the packets come from

**Not from a real network.** Small *generator* scripts (given by the TA, copied unchanged) write the bytes into `.bin` files on your machine. Those files play the role of captured traffic.

| Generator             | Writes                                   | Used by        |
|-----------------------|------------------------------------------|----------------|
| `make_ref_frame.py`   | `ref_frame.bin` (59 B), `ref_frame_padded.bin` (60 B) | Tasks 1, 2, 3 |
| `make_lab_capture.py` | `lab_capture.bin` (640 B = 5 × 128-byte slots) | Task 4 |

Why: safe, legal (no real traffic is read), and identical bytes for every student, so outputs can be checked exactly.

## A7. Where the security weaknesses are

The weaknesses are in the **protocols**, not in your code:

1. **The IPv4 checksum is not security** (Task 3). It is arithmetic with no secret key. Anyone can edit a field (e.g. spoof the source IP) and recompute it, so a forged header still reads "valid". It proves *no accidental corruption*, not *honesty* or *who sent it*. **Integrity ≠ authenticity.**
2. **Cleartext protocols** (Task 4). FTP, HTTP Basic auth and DNS send usernames, passwords and hostnames as readable bytes. Anyone on the path (public Wi-Fi, a compromised router, an ISP) can read them with the same parser you wrote. Only TLS-encrypted traffic stays unreadable. **Confidentiality needs encryption.**

---

# Part B — Every task, item by item

## Task 1 — Build the frame

**Goal:** build the 59-byte reference frame yourself with `struct.pack` and prove it is byte-for-byte identical to the answer key.
**Source:** Practical Guide → Setup Step 4 + *Exercise 1: Build the Frame From the Inside Out*.

### `make_ref_frame.py` — the answer key
- Writes `ref_frame.bin`: **59 bytes** = 14 (Ethernet) + 20 (IPv4) + 20 (TCP) + 5 (`hello`), exactly as transmitted.
- Writes `ref_frame_padded.bin`: **60 bytes**. Ethernet refuses to send a frame under 60 bytes, so the network card appends zero bytes. That last `00` is **padding, not payload** — Task 2 must tell the difference.

### `build_frame.py` — what you complete (3 TODOs)

**TODO 1 — pack the TCP header**

```python
data_offset = (5 << 4)                # 0x50
tcp = struct.pack(
    "!HHLLBBHHH",
    SRC_PORT, DST_PORT,               # H, H : 50000 -> 80
    SEQ, ACK,                         # L, L : 0x001A2B3C, 0x00E5F6A7
    data_offset, FLAGS,               # B, B : 0x50, 0x18
    WINDOW, TCP_CHECKSUM, 0,          # H, H, H : 0xFFFF, 0x6F69, urgent 0
)
```

| Item | Explanation |
|------|-------------|
| `'!HHLLBBHHH'` | 9 fields, widths 2+2+4+4+1+1+2+2+2 = 20 bytes, big-endian |
| Ports 50000 → 80 | Client's random high port → server's HTTP port |
| SEQ / ACK | Byte-stream positions both sides use to keep data in order |
| Data offset `5 << 4` | TCP header length in 4-byte words (5 × 4 = 20 B), stored in the **top** 4 bits; `<< 4` shifts `0101` to `0101 0000` = `0x50`; bottom 4 bits are reserved = 0 |
| Flags `0x18` | `0x10` ACK ("my ack number is valid") + `0x08` PSH ("hand this to the app now") |
| Window `0xFFFF` | 65,535 bytes of free receive space |
| Checksum `0x6F69` | TCP checksum, *given* — computing it needs a "pseudo-header" from a later lesson |
| Urgent pointer `0` | Feature not used |

**TODO 2 — the two computed IPv4 fields**

```python
version_ihl  = (4 << 4) | 5                  # 0100 0000 | 0000 0101 = 0x45
total_length = 20 + len(tcp) + len(PAYLOAD)  # 20 + 20 + 5 = 45
```

- One byte holds two 4-bit fields: version 4 (top) and IHL 5 (bottom, = 20 bytes).
- Total length = IP header + everything inside it. The Ethernet header is **not** counted.
- The rest of the IPv4 fields are given: `0x00` DSCP/ECN, ID `0x1C46`, `0x4000` (DF), TTL 64, protocol 6, checksum `0x087D`, the two IPs as `4s` raw bytes.

**TODO 3 — assemble**

```python
return eth + ip + tcp + PAYLOAD
```

You **built** inside-out (payload → TCP → IPv4 → Ethernet), but each wrap goes in *front*, so the wire order is Ethernet first.

### Expected output

```
[*] built 59 bytes                                   ← correct length
    08 00 27 ab cd ef 08 00 27 12 34 56 08 00 45 ... ← every byte in hex
[+] MATCH: built_frame.bin is byte-for-byte identical to ref_frame.bin
```

On error it prints `[!] MISMATCH` and the **first differing offset**, which names the broken field:
offset 14 → version/IHL · 16–17 → total length · 34–35 → source port · 46 → data offset.

### Extra checks (independent proof)

| Command | What it does |
|---------|--------------|
| `cmp built_frame.bin ref_frame.bin && echo "IDENTICAL"` | `cmp` compares two files byte by byte and prints **nothing** when equal. `&&` runs `echo` only on success. |
| `hexdump -C built_frame.bin` | Shows `offset │ 16 bytes in hex │ printable text`. `hello` appears in the right column at the end. |

---

## Task 2 — Parse the frame

**Goal:** read the bytes back into fields, outside-in, following each header's next-layer pointer.
**Source:** Practical Guide → *Exercise 2: Parse the Frame From the Outside In*.

`parse_frame.py` has 4 functions: `parse_ethernet` (done for you), `parse_ipv4`, `parse_tcp`, `main`.

**TODO 1 — split the version/IHL byte** (in `parse_ipv4`)

```python
version    = version_ihl >> 4     # 0x45 -> 4
ihl        = version_ihl & 0x0F   # 0x45 -> 5
header_len = ihl * 4              # 20
```

**TODO 2 — compute boundaries from the headers** (in `parse_ipv4`)

```python
transport_off = off + header_len    # 14 + 20 = 34  (where TCP starts)
end           = off + total_length  # 14 + 45 = 59  (where the IP packet ends)
```

Never hard-code `34` or use `len(frame)`: options can widen headers, and padding can lengthen frames.

**TODO 3 — TCP header length and flag names** (in `parse_tcp`)

```python
data_offset = offset_reserved >> 4          # 0x50 -> 5
header_len  = data_offset * 4               # 20
named = "+".join(name for bit, name in TCP_FLAGS if flags & bit) or "none"   # "ACK+PSH"
```

**TODO 4 — slice the payload** (in `main`)

```python
payload = frame[start:end]     # frame[54:59] = b'hello'
```

### Runs and expected output

```bash
python3 parse_frame.py                        # 59-byte file
python3 parse_frame.py ref_frame_padded.bin   # 60-byte file
```

Four blocks are printed — **Link [0:14]**, **Internet [14:34]**, **Transport [34:54]**, **Application [54:59]** — with the values from the tables in A3:

- MACs `08:00:27:ab:cd:ef` / `08:00:27:12:34:56`, EtherType `0x0800 -> IPv4`
- version/IHL `4 / 5 -> 20 bytes`, total length 45, ID `0x1c46`, flags `0x4000 (DF)`, TTL 64, protocol `6 -> TCP`, checksum `0x087d`, `10.0.0.4 -> 10.0.2.5`
- ports `50000 -> 80`, seq `0x001a2b3c`, ack `0x00e5f6a7`, data offset `5 -> 20 bytes`, flags `0x18 -> ACK+PSH`, window `0xffff`, checksum `0x6f69`, urgent `0x0000`
- payload `5 bytes: b'hello'`

The padded file prints the same `b'hello'` **plus**: `(1 trailing byte(s) at [59:60] are padding, not payload)`.

### What to explain
How each header identifies the next protocol — EtherType `0x0800` → IPv4, protocol `6` → TCP, destination port `80` → HTTP. The payload's end comes from the IP **total length**, not from the file size, which is how padding is ignored.

---

## Task 3 — Checksum inspection

**Goal:** compute the IPv4 header checksum yourself, show what happens when a field changes, and explain why "valid" ≠ "trustworthy".
**Source:** Practical Guide → *Exercise 3: Compute the IPv4 Checksum by Hand* (from scratch).

### What a checksum is
A 2-byte value computed over the header so the receiver can detect **accidental** damage (a bit flipped on the wire).

### The algorithm (one's-complement sum)

1. Copy the header and set its checksum field (bytes 10–11) to `00 00`.
2. Split the 20 bytes into ten 16-bit big-endian words:
   `4500 002d 1c46 4000 4006 0000 0a00 0004 0a00 0205`
3. Add them. Whenever the total exceeds 16 bits, fold the carry back in: `total = (total & 0xFFFF) + (total >> 16)`.

   ```
   4500+002d=452d  +1c46=6173  +4000=a173  +4006=e179  +0000=e179
   +0a00=eb79  +0004=eb7d  +0a00=f57d  +0205=f782      → sum = 0xf782
   ```
4. Flip every bit: `~0xf782 & 0xFFFF` = **`0x087d`** → matches the packet.

**Receiver's check:** add all ten words *including* the real checksum → `0xffff` → complement **`0x0000`** = valid.

**Modify a field:** TTL 64 → 63 changes word `4006` to `3f06`, the sum drops to `0xf682`, new checksum = **`0x097d`**. The edited header is valid again.

### `ip_checksum.py` — what it must do (your design)

| Function / step | Requirement |
|-----------------|-------------|
| `ones_complement_sum(data)` | Add 16-bit big-endian words, fold carries, pad odd length with one zero byte |
| `checksum(data)` | `~ones_complement_sum(data) & 0xFFFF` |
| Read header | From `ref_frame.bin`, length from IHL (`ihl * 4`), not hard-coded 20 |
| Print | The ten words with checksum zeroed |
| Print | Sum, computed checksum, packet's checksum, match yes/no |
| Receiver check | Sum of unmodified header → `0xffff` → `0x0000` |
| Tamper | Set TTL to 63, recompute, print new checksum |

### Expected values

```
sum with the checksum field zeroed  : 0xf782
computed checksum                   : 0x087d   (the value in the packet)
receiver's sum over the whole header: 0xffff  ->  complement 0x0000
after lowering the TTL to 63        : 0x097d
```

### What to explain
The checksum is public arithmetic with **no secret key**. An attacker who edits a header (e.g. spoofs the source IP) simply recomputes it, and the packet still verifies. It detects accidental corruption, not tampering, and says nothing about who sent the packet. Trust needs cryptography: a keyed MAC or digital signature, as in **TLS** or **IPsec**.

**Optional stronger demo:** Home Task → Task 1 `header_forger.py` rewrites the source to `10.0.0.99`, recomputes, and the row reads `valid`.

---

## Task 4 — Detect cleartext information

**Goal:** carve every application payload out of a capture and show which secrets are readable.
**Source:** Home Task → *Task 3: Read the Payloads Out of a Capture*.

### `make_lab_capture.py` — the fake capture

Writes `lab_capture.bin`: 5 frames, each in a fixed **128-byte slot** padded with zeros (the way a capture tool with a fixed buffer stores them). Slot *n* = `blob[n*128 : (n+1)*128]`.

| Slot | Frame size | Protocol  | Port | Contains                                   |
|-----:|-----------:|-----------|-----:|--------------------------------------------|
| 0    | 66 B       | FTP (TCP) | 21   | `USER admin`                               |
| 1    | 73 B       | FTP (TCP) | 21   | `PASS Sup3rS3cr3t!`                        |
| 2    | 116 B      | HTTP (TCP)| 80   | `Authorization: Basic YWRtaW46czNjcjN0`    |
| 3    | 75 B       | DNS (UDP) | 53   | query for `vault.lab.local`                |
| 4    | 91 B       | TLS (TCP) | 443  | encrypted application data                 |

Anything in a slot after the frame is **buffer slack**, not packet data.

### `payload_harvester.py` — what you complete (2 TODOs, inside `carve()`)

**TODO 1 — ports and payload start**

```python
src_port, dst_port = struct.unpack("!HH", s[transport:transport + 4])
if proto == 6:                                    # TCP: header length varies
    start = transport + (s[transport + 12] >> 4) * 4
elif proto == 17:                                 # UDP: header is always 8 bytes
    start = transport + 8
else:
    return f"protocol {proto} — no ports to read", None
```

Both TCP and UDP begin with source port + destination port, so one `!HH` unpack works for either.

**TODO 2 — payload end and summary**

```python
end = 14 + total_length                           # NOT len(s): the rest is slack
name = PROTOCOLS.get(proto, str(proto))
return f"{src}:{src_port} -> {dst}:{dst_port}  {name}", s[start:end]
```

`main()` (given) then prints each payload line, flags markers (`USER `, `PASS `, `Authorization:` …), and base64-decodes HTTP Basic credentials.

### Expected output (summary)

```
[slot 0] 10.0.0.4:50101 -> 10.0.0.9:21  TCP
    | USER admin
    [!] contains 'USER' — in the clear
[slot 1] ... :21  TCP     | PASS Sup3rS3cr3t!          [!] contains 'PASS'
[slot 2] ... :80  TCP     | GET /admin HTTP/1.1
                          | Authorization: Basic YWRtaW46czNjcjN0
                          [!] decoded credentials: 'admin:s3cr3t'
[slot 3] ... :53  UDP     | *............vault.lab.local.....
[slot 4] ... :443 TCP     | .... ...x..L.c......n..?.%.h...*..HA.
```

- Dots = bytes that are not printable (binary fields).
- **Base64 is encoding, not encryption** — anyone can decode it.
- DNS is "partial": mostly binary, but the hostname leaks what the user was looking for.
- TLS is the only conversation the tool cannot read.

### What to explain
- **Cleartext:** the bytes on the wire are the bytes the app wrote. Anyone on the path can read passwords with a 50-line script — exactly what you just did.
- **Encrypted (TLS):** the bytes on the wire are ciphertext; without the session key they are meaningless.
- **Why HTTPS/TLS matters:** confidentiality (nobody reads it), integrity (nobody silently changes it), authentication (you talk to the real server). Replace FTP with SFTP/FTPS, HTTP with HTTPS, and plain DNS with DNS-over-HTTPS/TLS.

---

# Part C — Cheat sheet

### Boundary formulas (memorize)

```
transport starts at   14 + IHL × 4
payload   starts at   14 + IHL × 4 + data_offset × 4      (TCP)
                      14 + IHL × 4 + 8                    (UDP)
payload   ends   at   14 + total_length                   (never len(frame))
```

### Key numbers

| Thing | Value |
|-------|-------|
| Frame / padded frame | 59 B / 60 B |
| Header sizes | Ethernet 14 · IPv4 20 · TCP 20 · UDP 8 |
| Payload | `[54:59]` = `b'hello'` |
| IPv4 checksum | `0x087d` (sum `0xf782`; receiver `0xffff` → `0x0000`; TTL 63 → `0x097d`) |
| Recovered secrets | `admin` / `Sup3rS3cr3t!` (FTP) · `admin:s3cr3t` (HTTP Basic) · `vault.lab.local` (DNS) |

### One-sentence answers

- **Header chain:** each header contains a pointer field naming the next protocol — EtherType → protocol number → port.
- **Checksum:** detects accidental corruption; anyone can recompute it, so it proves neither honesty nor origin.
- **Cleartext risk:** anyone on the network path reads credentials directly; only encryption (TLS) prevents it.

### Signature banner (printed by every task script)

```
══════════════════════════════════════════════════════════════
  Security in SE · WireLens · Task 1 — Build the Frame
  Abdelrhman Mohamed · ID 231027247 · run 2026-12-05 21:14:07
══════════════════════════════════════════════════════════════
```

It changes nothing that is graded: `MATCH` compares file bytes, and everything between the banners is exactly the guide's output.
