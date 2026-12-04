# Lab 6 — Scanning and Vulnerability Analysis

**Name:** Noor Izzati Nadzirah Binti Suratman
**Subject / code:** Vulnerability Analysis — IKB21004 & IKB21403
**Class / group:** *L01-B03*
**Date performed:** *3-4 December 2026*
**Platform:** Wireshark, Nessus, Kali Linux 

## Objective

Analyse the supplied packet captures (`packet1.pcap`, `packet2.pcap`), interpret a supplied Nmap output, identify operating systems from TTL values, and analyse the supplied Nessus file (`Network_Scan.nessus`) for the Ghostcat finding.

## Scope and authorization

All files were supplied in the course task. They were analysed offline or imported as existing results. No third-party system was scanned.

## Part A — Nmap

Target: **localhost (127.0.0.1)**, scanned with Nmap 7.95 on 4 December 2026. A Python test server was started with `python3 -m http.server 8000`; it reported serving HTTP on 0.0.0.0 port 8000.

| Command | Purpose | Observed result |
|---|---|---|
| `nmap -p 8000 localhost` | Check port 8000 | **8000/tcp open http-alt**; `::1` was not scanned |
| `nmap -sV -p 8000 localhost` | Service and version detection | **8000/tcp open http SimpleHTTPServer 0.6 (Python 3.13.7)** |
| `nmap -v -p 8000 localhost` | Verbose output | Port 8000 open; verbose output showed a SYN Stealth Scan, 1 packet sent and 2 received |
| `nmap -sT -p 8000 localhost` | TCP connect scan | **8000/tcp open http-alt** |
| `nmap -p 1-100 localhost` | Ports 1–100 | All 100 scanned ports closed (reset); no open ports |
| `nmap -p 1-1000 localhost` | Ports 1–1000 | All 1000 scanned ports closed (reset); no open ports |

**Comparison:** every scan aimed at port 8000 reported it open. `-sV` added the service name and version, `-v` added scan progress and packet counts without changing the result, and `-sT` used a full TCP connect instead of a SYN scan. The two range scans found no open ports because port 8000 lies outside ports 1–100 and 1–1000 and nothing else was listening in those ranges. The Python server log also recorded the HTTP requests sent by the `-sV` probes, and one probe ended with a "connection reset by peer" message, which is expected when Nmap closes a probe connection.

## Part B — Metasploit SYN scan

Module `auxiliary/scanner/portscan/syn` was configured with `RHOSTS 127.0.0.1`, `PORTS 8000`, `THREADS 20` and `INTERFACE lo` (loopback). The default options showed the interface empty and ports `1-10000`.

**Result:** the run completed with "Scanned 1 of 1 hosts (100% complete)" and "Auxiliary module execution completed", but it did not list port 8000 as open, unlike Nmap.

**Comparison:** Nmap reported port 8000 open while the Metasploit run listed no open port. The two results do not match. A completed one-host scan does not prove that Metasploit detected the service, so this is recorded as a discrepancy/inconclusive result rather than a confirmed finding.

## Part C — Supplied files

## Question 1 — packet1.pcap

The capture contains 41 ICMP packets between 172.24.20.31 and 171.64.20.62. Packets 1–36 and 38–41 are normal echo request/reply pairs carrying the standard ping padding. **Packet 37** is different: it is an ICMP packet from 172.24.20.31 with a short text payload instead of the usual padding:

`U1VDVEYyMDIze2FpX2lzX2Nvb2x9`

This is Base64. Decoded:

**`SUCTF2023{ai_is_cool}`**

*Wireshark filter used: `icmp`, then check packet 37 → Data.*

## Question 2 — packet2.pcap

The capture has 794 packets: 668 ICMP and 126 TCP (filter `tcp`; 24 are FTP control packets, filter `ftp`).

The FTP session (client 172.24.20.31 → server 171.64.20.62):

1. `USER anonymous` / empty `PASS` → `230 Login OK` (anonymous login allowed)
2. `TYPE I`, `SIZE global_thermonuclear_war.gamerules.txt` → 29 bytes
3. `PASV` → data connection on port 37697
4. `RETR global_thermonuclear_war.gamerules.txt` → `226 Transfer complete`

The 29-byte file (follow TCP stream of the data connection, or File → Export Objects → FTP-DATA) contains one line:

`https://tinyurl.com/yr5zprz4`

Opening the TinyURL preview shows that it redirects to a Google Doc, titled "Club Tux", containing 12 cipher symbols arranged as words of 2, 7 and 3 symbols. 

The symbols are a Pigpen-style tic-tac-toe cipher: each symbol shows the borders of one cell of a `#` grid, and a mark inside the cell selects the grid (no mark = letters A–I, X = letters J–R, circle = letters S–Z). Decoding by cell position:

| Word | Symbols | Decoded |
|---|---|---|
| 1 | centre cell (no mark), right-hand cell with circle | **E X** |
| 2 | X-marked left cell, then plain top-left, top-right, bottom-middle, bottom-right cells, X-marked centre, plain top-left | **M A C H I N A** |
| 3 | plain top-left, circle left cell, plain top-left | **A V A** |

**Decoded message:** **EX MACHINA AVA**

The worksheet does not state a flag format. If the lecturer expects the `SUCTF2023{...}` format used in Question 1, the same message is `SUCTF2023{EX MACHINA AVA}`.

## Question 3 — Interpret the Nmap output

| Port | Service | What an attacker can do | Likely issues based on version |
|---|---|---|---|
| 21/tcp | FTP, vsftpd 2.3.4 | Probe for anonymous login, brute-force credentials, sniff cleartext credentials/files | vsftpd 2.3.4 has a known backdoored release (**CVE-2011-2523**): a username ending in `:)` opens a root shell on port 6200 |
| 22/tcp | SSH, OpenSSH 5.3p1 | Brute-force/credential stuffing, user enumeration, remote admin access if credentials obtained | Old, unsupported release; weak legacy algorithms and several known flaws depending on distro patches |
| 80/tcp | HTTP, Apache 2.2.8 | Web enumeration, exploit web apps, directory/file disclosure, DoS | Apache 2.2 is end-of-life; many unpatched CVEs (e.g. CVE-2011-3192 range-header DoS) |
| 139/tcp | NetBIOS-SSN | Enumerate hostnames, shares, users; null sessions | Legacy exposure; no version given in output |
| 445/tcp | SMB, Windows 7 SP1 (7601) | Enumerate shares, relay/brute-force credentials, remote code execution | Windows 7 with SMBv1 may be vulnerable to **MS17-010 / EternalBlue (CVE-2017-0144)** |

**Highest risk:** Port 445 (SMB). A remote, unauthenticated code-execution flaw (MS17-010) gives full SYSTEM-level control and is a worm-style, widely exploited vulnerability. Port 21 is a close second because the vsftpd 2.3.4 backdoor also gives a remote root shell. Banners alone do not prove either flaw is present; both need validation.

**Attack path (hypothetical):**
1. Scan → find FTP, SSH, HTTP, SMB.
2. Check vsftpd 2.3.4 for the backdoor and SMB for MS17-010.
3. Gain a shell through whichever works.
4. Escalate privileges, dump credentials/hashes.
5. Reuse credentials on SSH/SMB to move laterally and access shares.

**Note:** vsftpd/OpenSSH/Apache are Unix-like services, but port 445 reports Windows 7. A real host is unlikely to be both, so the fingerprint should be rechecked.

**Remediation:**
- Disable FTP or replace it with SFTP; upgrade vsftpd.
- Upgrade OpenSSH; disable password login, use keys, restrict by firewall.
- Upgrade Apache to a supported version; remove unused modules.
- Disable SMBv1, apply MS17-010 and later Windows updates (or migrate off Windows 7), block 139/445 from untrusted networks.
- Close unused ports, and re-scan (within authorised scope) to verify.

## Question 4 — OS fingerprinting using TTL

TTL values are clues only: each router hop lowers the TTL, and different OSes can share an initial value.

| Image | TTL | Likely OS / device | Reason |
|---|---:|---|---|
| 1 | 64 | Linux / Unix-like | Default initial TTL 64; the screenshot is a Linux shell pinging localhost |
| 2 | 255 | Network device (e.g. Cisco router) | Initial TTL 255 is typical of router/network equipment; source 10.1.4.100 in a GNS3-style lab |
| 3 | 128 | Windows | Default initial TTL 128 |

## Question 5 — Nessus Ghostcat finding

`Network_Scan.nessus` describes one host, 192.168.232.139 (Nessus identifies it as Linux Kernel 2.6 on Ubuntu 8.04), scanned on 21 Oct 2021. The finding is **Apache Tomcat AJP Connector Request Injection (Ghostcat)**, plugin ID 134862.

| Question | Answer |
|---|---|
| 1. Affected port | **8009** |
| 2. Affected protocol | **AJP (Apache JServ Protocol, `ajp13`) over TCP** |
| 3. CVSS score | **9.8 Critical (CVSS v3.0 base)**; CVSS v2 base 7.5; Nessus risk factor: High |
| 4. Exploit available? | **Yes.** Nessus marks `exploit_available: true` (PoC maturity) and `exploited_by_nessus: true`; the plugin output shows the request it used to read a file. Public tooling exists, e.g. the Metasploit module `auxiliary/admin/http/tomcat_ghostcat` and Exploit-DB PoCs *(sahkan sendiri di exploit-db.com / searchsploit sebelum submit)* |
| 5. CVE | **CVE-2020-1938** (the plugin also lists CVE-2020-1745) |

**Impact:** a remote, unauthenticated attacker can read web-application files (e.g. `WEB-INF/web.xml`, config files). If file upload is possible, this can lead to remote code execution.

**Solution (from Nessus):** require authorisation on the AJP connector or disable it if unused, and upgrade Tomcat to 7.0.100, 8.5.51, 9.0.31 or later.

**Context:** after import, Nessus (severity base CVSS v3.0) showed 1 host, 72 grouped vulnerabilities, and 183 individual results: 13 Critical, 7 High, 26 Medium, 7 Low and 130 Info. In the grouped Vulnerabilities view the Ghostcat finding sits inside the "Web Servers" family group.

## Limitations

- Banners and TTL values suggest, but do not prove, a vulnerability or OS.
- The Nessus results describe the supplied 2021 scan file, not a new scan.
- The flag in Question 2 depends on viewing the external Google Doc.

## Evidence

### Part A — Nmap
![Server start](evidence/server-start.png)
![Nmap port 8000](evidence/nmap-port-8000.png)
![Nmap service/version](evidence/nmap-service-version.png)
![Nmap verbose](evidence/nmap-verbose.png)
![Nmap TCP connect](evidence/nmap-tcp-connect.png)
![Nmap ports 1-100](evidence/nmap-ports-1-100.png)
![Nmap ports 1-1000](evidence/nmap-ports-1-1000.png)
![Python server log showing Nmap probes](evidence/server-log-nmap-probes.png)

### Part B — Metasploit
![Module default options](evidence/metasploit-default-options.png)
![Interface lo and scan result](evidence/metasploit-loopback-result.png)

### Part C — Packet captures
![packet1 ICMP](evidence/packet1-wireshark.png)
![Base64 decoded](evidence/packet1-base64-decoded.png)
![packet2 FTP filter](evidence/packet2-ftp-filter.png)
![FTP-DATA object](evidence/ftp-exported-object.png)
![TinyURL preview](evidence/tinyurl-preview.png)
![Club Tux cipher](evidence/club-tux-cipher.png)

### Question 4 — TTL
![TTL examples](evidence/ttl-examples.png)
![Kali ping localhost](evidence/ttl-kali-.png.png)

### Part C — Nessus
![Imported summary](evidence/nessus-Imported-summary.png)
![Ghostcat details](evidence/nessus-Ghostcat-Details.png)
![Ghostcat plugin output](evidence/nessus-Ghostcat-plugin-output.png)
![Ghostcat XML](evidence/nessus-ghostcat-xml.png)

## References

- [NVD: CVE-2020-1938 (Ghostcat)](https://nvd.nist.gov/vuln/detail/CVE-2020-1938)
- [NVD: CVE-2011-2523 (vsftpd 2.3.4 backdoor)](https://nvd.nist.gov/vuln/detail/CVE-2011-2523)
- [NVD: CVE-2017-0144 (SMB / EternalBlue)](https://nvd.nist.gov/vuln/detail/CVE-2017-0144)
- TASK W6/W7 worksheet (IKB21004 & IKB21403)
