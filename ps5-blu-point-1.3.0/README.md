# PS5 Blu-Point (DHCPv6 Pre-Authentication Remote Code Execution)

Pre-authentication remote code execution chain for the PlayStation 5, exploiting vulnerabilities in the DHCPv6 client within `libSceNet.sprx`. Works from the local network with no user interaction beyond the PS5 initiating a network connection.

https://github.com/user-attachments/assets/3fa6a87e-b61e-4d9c-bab6-b09c4fc2942c

**Patched in PS5 system software 14.42.** The OOB read and stack overflow are both fixed. This release is for educational and archival purposes — if your PS5 is on 14.42 or later, these vulnerabilities no longer exist.

> **System stability is not guaranteed.** The exploit hijacks a DHCPv6 timer callback inside `libSceNet`'s timer manager thread and corrupts the timer chain and session list via heap unlink. While `repair_net_state` zeroes the corrupted data structures and releases the sceNetSync(3) mutex, the hijacked thread either halts in an infinite sleep or exits via `scePthreadExit`, and the network stack internals remain in a non-standard state. PSN sign-in, "Test Internet Connection", and network-heavy operations after exploitation may behave unexpectedly or crash. A full power cycle restores normal operation.

## Vulnerabilities

Three chained bugs in `libSceNet.sprx`:

1. **Out-of-bounds read** in IA_NA option parsing — leaks heap metadata, defeating ASLR in one exchange
2. **Stack buffer overflow** in DNS server address processing — 9 DNS options overflow a 16-entry buffer via MOVBE indexed store, overwriting a pointer passed to `FreeChunk`
3. **Unsafe unlink** in NetPool allocator — no fd/bk validation, giving a write-what-where primitive

## Supported Firmware

All three vulnerabilities confirmed present via static analysis (MOVBE cluster + unlink pattern + IA_NA parsing) in every libSceNet binary from **2.00 through 14.23**. Patched in 14.42.

| Range | Versions | Chain | Hardware-confirmed |
|-------|----------|-------|--------------------|
| **2.00–5.50** | 19 versions | **Full jailbreak** (mov_rdx_rsi fallback, LC R8 JOP) | 4.51, 5.02 |
| **6.00–7.61** | 9 versions | **Full jailbreak** (LC R8 JOP fallback) | 7.20, 7.40, 7.61 |
| **8.00–13.60** | 28 versions | **Full jailbreak** (DHCPv6 → KASLR → relapse → kexec) | 9.40, 11.40, 12.00, 12.70, 13.20, 13.40, 13.60 |
| **14.00** | 1 version | **DHCPv6 RCE** (userland PoC) | Notification RCE live-tested on retail. Relapse patched on 14.00 |
| 14.10–14.23 | — | Vulns confirmed, offsets not derived | — |
| 14.40 | — | **Unknown** | Needs vuln test to determine if patched |
| **14.42+** | — | **Patched** | OOB read and stack overflow both fixed |

57 firmware versions in `offsets.py` with userland offsets (2.00–14.00); 56 with relapse kernel offsets (2.00–13.60). All firmwares with SPRX dumps pass automated ROP chain replay with full syscall argument validation, GOT resolution, and NID verification (2.20/2.25/2.26 and 13.40/13.42 lack SPRX dumps — userland assumed identical to adjacent versions).


## Network Setup

The tools act as a rogue DHCPv6 server on your computer. The PS5 must be on the same Layer 2 network (same switch or direct Ethernet cable).

### Quick Setup

1. **Connect your PS5 directly to your computer** via Ethernet, or put both on the same switch/VLAN with no router between them.

2. **On the PS5**, go to Settings > Network > Settings > Set Up Internet Connection. Select your connection and configure it with **Manual** IP settings:
   - IP Address: `10.77.0.2`
   - Subnet Mask: `255.255.255.0`
   - Default Gateway: `10.77.0.1`
   - Primary DNS: `10.77.0.1` (or any value)
   - Leave MTU and Proxy as default

3. **On your computer**, assign a static IP on the same subnet:
   ```bash
   # Linux
   sudo ip addr add 10.77.0.1/24 dev eth0
   sudo ip link set eth0 up

   # Windows (admin PowerShell)
   New-NetIPAddress -InterfaceAlias "Ethernet" -IPAddress 10.77.0.1 -PrefixLength 24
   ```

4. **Verify connectivity**:
   ```bash
   ping 10.77.0.2
   ```

When the PS5 performs "Test Internet Connection" (or boots with networking enabled), it sends a DHCPv6 Solicit. The tool responds with crafted Advertise/Reply packets to trigger the vulnerabilities.

## Files

| File | Purpose |
|------|---------|
| `vuln_test.py` | Firmware-independent vulnerability tester — confirms OOB read and DNS overflow, no offsets needed |
| `poc.py` | Proof-of-concept RCE — displays an attacker-controlled notification on the PS5 screen |
| `exploit.py` | Full exploit chain — ASLR bypass, GOT leak, ROP, TCP pivot, KASLR leak, kernel exploit, jailbreak |
| `offsets.py` | Firmware-specific offsets for libSceNet, libSceLibcInternal, libkernel_sys, and kernel (57 versions) |
| `rop.py` | ROP chain builder with firmware-aware gadget selection (`set_r8`, `set_args`, `pop_rdx` fallbacks) |
| `kaslr_leak.py` | KASLR leak payload (route socket trick) |
| `chains/` | Relapse kernel exploit (AIO multi-wait UAF, sysctl R/W, priv esc, direct elfldr load via JIT ELF parser) |
| `tools/verify.py` | Unified offset verification: NID resolution, byte patterns, chain structure, Unicorn emulation |
| `tools/replay_chain.py` | ROP chain replay in Unicorn with GOT resolution, syscall hooks, and fd tracking |
| `external/elfldr/` | [elfldr](https://github.com/Gl0ttis/elfldr) ELF loader source (GPL-3.0, submodule — [fork](https://github.com/Gl0ttis/elfldr) of [ps5-payload-dev/elfldr](https://github.com/ps5-payload-dev/elfldr) with IPv6 + SceRemotePlay changes) |
| `external/elfldr-ps5.elf` | Pre-built elfldr binary, built from the submodule source above |
| `external/post_esc_nkexp.*` | Post-escalation shellcode (kernel exploit bootstrap) |
| `external/post_return_repair.*` | Post-return repair shellcode (SceShellCore text segment restore) |

## Usage

All tools require root/admin for raw socket access. On Linux, use `sudo`. On Windows, run from an admin PowerShell and install [Scapy](https://scapy.readthedocs.io/) + [Npcap](https://npcap.com/) for Router Advertisement support.

### Vulnerability Test (any firmware)

Confirms whether the OOB read and DNS stack overflow exist. No offsets needed.

```bash
# Linux
sudo python3 vuln_test.py --iface eth0

# Windows (admin PowerShell)
python vuln_test.py --ifindex 2

# Test OOB leak only (non-destructive)
sudo python3 vuln_test.py --iface eth0 --test oob

# Test DNS overflow only (crashes the PS5 network stack)
sudo python3 vuln_test.py --iface eth0 --test overflow
```

Then trigger **"Test Internet Connection"** on the PS5.

### Proof-of-Concept RCE

Displays an attacker-controlled notification on the PS5 screen.

```bash
# Linux (defaults to 13.20, or specify firmware)
sudo python3 poc.py --iface eth0
sudo python3 poc.py --iface eth0 --firmware 12.70

# Windows (admin PowerShell)
python poc.py --ifindex 2
```

Then trigger **"Test Internet Connection"** on the PS5.

### Full Exploit

Runs the complete chain: ASLR bypass, code execution, KASLR leak, kernel privilege escalation, jailbreak payload delivery.

```bash
# Linux (defaults to 13.20, specify --firmware for others)
sudo python3 exploit.py --iface eth0 --payload relapse

# Specify firmware explicitly
sudo python3 exploit.py --iface eth0 --firmware 9.00

# Dry run (stop after GOT leak, print library bases)
sudo python3 exploit.py --iface eth0 --dry-run

# Forever mode — persistent server, jailbreaks any PS5 that connects
sudo python3 exploit.py --iface eth0 --forever

# Send ELF payloads after jailbreak (via IPv6 link-local)
sudo python3 exploit.py --iface eth0 --send ftpsrv.elf
sudo python3 exploit.py --iface eth0 --forever --send ps5-mcp.elf --send ftpsrv.elf
```

Then trigger **"Test Internet Connection"** on the PS5. The exploit completes in ~3 seconds from first Solicit.

### Payload Delivery (`--send`)

`--send` sends ELF payloads to the PS5 over IPv6 link-local after a successful jailbreak. It connects to elfldr's listening port (9021) using the same link-local address and interface from the exploit exchange — no IPv4 or manual IP configuration needed. Repeatable: payloads are sent in the order specified. Combine with `--forever` to automatically deliver payloads to every PS5 that connects.

### Forever Mode

`--forever` runs a persistent DHCPv6 server that stays up and jailbreaks any PS5 that sends a Solicit. Each PS5's TCP exploit phase runs in a background thread so the server can handle multiple consoles simultaneously. If a PS5 is already jailbroken (elfldr's port 9021 is open), it's skipped. Press Ctrl+C to stop.

### Finding Your Interface (Windows)

```powershell
Get-NetAdapter | Format-Table Name, InterfaceIndex, Status, LinkSpeed
```

Use the `InterfaceIndex` value with `--ifindex`.

## Requirements

- Python 3.8+
- Linux: root/sudo for raw sockets
- Windows: admin PowerShell, [Scapy](https://scapy.readthedocs.io/) (`pip install scapy`), [Npcap](https://npcap.com/)
- PS5 and host on the same L2 network segment

## How It Works

The full exploit completes in a single DHCPv6 exchange:

1. **Router Advertisement** — PS5 initiates DHCPv6, sends a Solicit
2. **OOB Advertise** — Oversized IA_NA leaks heap pointers, defeating ASLR
3. **Exploit Reply** — PS5 sends a Request (leak extracted), we reply with DNS overflow + fake chunk unlink + timer chain — GOT leak reveals `libSceLibcInternal` and `libkernel` bases
4. **ROP Overwrite** — Buffer overwrite arms a delayed timer with `LC_PIVOT`, stack pivot into ROP chain
5. **TCP Pivot** — ROP opens a TCP listener, accepts a connection, reads the next-stage payload
6. **KASLR Leak** — Route socket trick leaks a kernel return address
7. **Relapse** — AIO multi-wait mode-0 UAF, sysctl OID corruption, kernel read/write, privilege escalation, direct elfldr load via JIT ELF parser (no kexp intermediate)

## Credits

- Relapse kernel exploit (AIO multi-wait mode-0 UAF) by [ntfargo](https://github.com/ntfargo) and [soniciso1](https://github.com/soniciso1)
- [wobkot](https://github.com/ufm42/wobkot) jailbreak tools by [ufm42](https://github.com/ufm42)
- [elfldr](https://github.com/ps5-payload-dev/elfldr) ELF loader by [John Törnblom](https://github.com/john-tornblom) / ps5-payload-dev (GPL-3.0; this repo uses a [fork](https://github.com/Gl0ttis/elfldr) with IPv6 and SceRemotePlay modifications)
- [Dr.Yenyen](https://github.com/DrYenyen) for domain knowledge and testing
- [Singh2996](https://github.com/Singh2996) for 7.61 relapse fixes (firmware-aware buffers, proc_aio_info, post_esc patching, gadget lookups)
- [15432](https://github.com/15432) for 4.51 relapse fixes (RSI/RDX ordering, CONN_FD relocation, oid_c/walk_counter corrections, derive_N alternate slot, GOT leak retry)

## License

This project is released for educational and research purposes. Use responsibly.

The bundled `external/elfldr-ps5.elf` binary and its source in `external/elfldr/` are derived from [ps5-payload-dev/elfldr](https://github.com/ps5-payload-dev/elfldr) by John Törnblom, licensed under the [GNU General Public License v3.0](https://www.gnu.org/licenses/gpl-3.0.html). The complete modified source is available in the submodule and at [Gl0ttis/elfldr](https://github.com/Gl0ttis/elfldr).
