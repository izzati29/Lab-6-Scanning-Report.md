# Lab 6 — Scanning and Vulnerability Analysis

**Student:** Noor Izzati Nadzirah 
**Class / group:** *L01-B03*

This repository contains my Lab 6 report on Nmap scanning, Metasploit port scanning, packet-capture analysis, and Nessus findings.

## Scope

The active scans targeted my local Kali host at `localhost` (`127.0.0.1`). The Nessus and PCAP files were supplied for the lab and analyzed as course materials. No third-party website was scanned.

## Key results

- Nmap found the local Python web server open on `8000/tcp`; service detection identified SimpleHTTPServer 0.6 (Python 3.13.7).
- Scans of ports 1–100 and 1–1000 found no open ports (all scanned ports were closed). Port 8000 is outside those ranges.
- The Metasploit SYN scan completed for one host but did not report port 8000 open, unlike Nmap.
- `packet1.pcap` contained ICMP traffic with a Base64 payload that decoded to `SUCTF2023{ai_is_cool}`.
- `packet2.pcap` contained an anonymous FTP session that retrieved a file with a TinyURL, leading to a cipher message that decoded to `EX MACHINA AVA`.
- The supplied Nessus report identified the Ghostcat finding on `8009/tcp`, using AJP, with CVSS 9.8 and CVE-2020-1938.

## Files

- `Lab-6-Scanning-Report.md` — full report and analysis
- `evidence/` — screenshots

## Notes

Version banners and TTL values provide clues, not definitive proof of vulnerability or operating system. Nessus findings describe the supplied scan file; they are not results of a new scan performed for this report.
