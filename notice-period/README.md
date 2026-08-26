<p align="center"><img src="assets/banner.svg" width="820"></p>

<p align="center">
  <img src="https://img.shields.io/badge/PLATFORM-TryHackMe-1a0633?style=for-the-badge&labelColor=FF2A6D">
  <img src="https://img.shields.io/badge/CATEGORY-DFIR-1a0633?style=for-the-badge&labelColor=A479C4">
  <img src="https://img.shields.io/badge/DIFFICULTY-Medium-1a0633?style=for-the-badge&labelColor=FF2A6D">
  <img src="https://img.shields.io/badge/FOCUS-Insider_Threat-1a0633?style=for-the-badge&labelColor=00F0FF">
  <img src="https://img.shields.io/badge/OS-Windows_artifacts-1a0633?style=for-the-badge&labelColor=00F0FF">
</p>

> [!WARNING]
> **SPOILER** — full solution and flag below. Try the room first:
> `https://tryhackme.com/room/noticeperiod` *(update after publishing)*

## Overview

An analyst is handed a KAPE triage collection from a departed employee's
workstation and has to prove, from Windows exhaust alone, that he took the
company's Q4 forecasting model on his way out — and disprove the two things that
*look* like the answer but aren't.

**Path in one line:** browser history -> archive staging -> USB attribution via LNK
volume serial -> physical-copy timestamp -> rule out the RDP session -> deletions ->
seal. Two artifacts agreeing is proof; one artifact shouting is a lead.

> [!NOTE]
> **What it teaches** — reconstructing a Windows artifact timeline to prove
> insider data exfiltration, and why correlation beats counting.

---

## Recon

```bash
ssh sift@MACHINE_IP          # password: forensics
cd ~/cases/IR-2024-1187
ls
# README.txt  case_seal.txt  evidence_manifest.txt  mft_timeline.csv  Security.csv  triage/
```

`triage/` mirrors the workstation filesystem; the two `.csv` files are parsed tool
output. No internet, no sudo — everything needed is on disk. You log in as the
analyst account `sift`; the admin account can't read the case, and that's by design.

## Task 2 · Chain of Custody

Confirm you're looking at the right machine before touching evidence.

```bash
head evidence_manifest.txt
# Case IR-2024-1187 | Subject dvos | Host MER-WKS-07
grep -i asset case_seal.txt
# Workstation : MER-WKS-07  Asset MER-ASSET-4471
```

**2.1 · Asset tag -> `MER-ASSET-4471`**

## Task 3 · The Browser Never Forgets

Edge history is a SQLite DB. Timestamps are Chrome epoch (µs since 1601), so
convert on the fly:

```bash
H="triage/C/Users/dvos/AppData/Local/Microsoft/Edge/User Data/Default/History"
sqlite3 "$H" \
"SELECT datetime(last_visit_time/1000000-11644473600,'unixepoch') t, title, url
 FROM urls ORDER BY last_visit_time;"
```

He logged into Proton Mail (`mail.proton.me`) — the distractor — but the file left
via Google Drive, and the Drive page **title** names it:

```
2024-11-14 09:52:47 | q4_model_final.7z - Google Drive | https://drive.google.com/...
```

Intent is in the search terms:

```bash
sqlite3 "$H" "SELECT term FROM keyword_search_terms;"
# how to compress a folder from command line
```

> [!TIP]
> Read the page **titles**, not just the domains. Personal webmail is noise here;
> the upload channel is the one whose title carries the filename.

**3.1 -> `Google Drive`  ·  3.2 -> `q4_model_final.7z`  ·  3.3 -> `how to compress a folder from command line`**

## Task 4 · Staged

Before exfil, the data was collected into one container. Process auditing caught it.

```bash
csvgrep -c EventID -m 4688 Security.csv | csvcut -c TimeCreated,Process,Message
# 2024-11-14 09:27:14 | 7z.exe | "7z.exe" a -t7z ...\q4_model_final.7z C:\Projects\Forecast\*
```

**4.1 · Archiver -> `7-Zip`**

## Task 5 · Two Sticks — the trap

Two removable devices are in setupapi. Both look suspicious. Only one carried data.

```bash
grep -iE "VID_(0781|0951)" triage/C/Windows/INF/setupapi.dev.log -A1
# USB\VID_0951&PID_1666\0019E06B9C85BF31174902A7  Section start 2024/11/08 19:52:40  (Kingston)
# USB\VID_0781&PID_5583\4C530001110523118501      Section start 2024/11/14 09:34:11  (SanDisk)
```

Vendor ID resolves the model: `0781` = SanDisk, `0951` = Kingston. The Kingston
connected on **11-08**, six days before staging, and only ever held JPEGs — a decoy.
The SanDisk connected at **09:34:11**, bracketing the archive build (09:27) and the
copy (09:38). Confirm with the volume serial the LNK records:

```bash
lnkinfo triage/C/Users/dvos/AppData/Roaming/Microsoft/Windows/Recent/q4_model_final.7z.lnk \
 | grep -iE "drive serial|local path|drive type"
# Drive type          : Removable (2)
# Drive serial number : 0xa4e719c2
# Local path          : E:\q4_model_final.7z
```

> [!WARNING]
> Don't pick the first or the most recent device — that's the trap. The LNK points
> at `E:\q4_model_final.7z` on a **removable** volume, serial `A4E7-19C2`. Two
> independent artifacts (setupapi time + LNK serial) agree on the SanDisk. `lnkinfo`
> prints `0xa4e719c2`; Windows shows it as `A4E7-19C2` — same value, split and dashed.

**5.1 -> `SanDisk Ultra USB 3.0`  ·  5.2 -> `4C530001110523118501`  ·  5.3 -> `A4E7-19C2`**

## Task 6 · Physical Proof

An export sitting in Temp isn't a breach. Prove the data physically left.

```bash
grep "^E:\\\\q4_model_final.7z" mft_timeline.csv
# 2024-11-14 09:38:02,...,MACB,E:\q4_model_final.7z,84213760,ARCHIVE COPIED TO REMOVABLE MEDIA
```

> [!TIP]
> Key it to the **Created** column — one Defender-log noise row has a later Modified
> time and reorders a naive `sort`.

**6.1 · Copy-to-USB (UTC) -> `2024-11-14 09:38:02`**

## Task 7 · Who Was Really There

There's a remote logon inside the window. Account for it before attributing the theft.

```bash
csvgrep -c EventID -m 4624 Security.csv | csvcut -c TimeCreated,Account,LogonType,SourceIP
# 08:41:03  dvos      2   -           <- interactive console = the theft session
# 10:05:18  helpdesk  10  10.10.5.12  <- RDP during IT patch window = red herring
```

Staging (09:27) and copy (09:38) sit inside the type-2 session. The type-10 RDP from
an internal IT host is legitimate and ruled out.

**7.1 · RDP red-herring account -> `helpdesk`**

## Task 8 · Covering Up

Copying is an accident; deleting the originals is a decision.

```bash
grep -i "DELETED" mft_timeline.csv
# ...\$RQ4FORE.xlsx  ... DELETED Q4_Forecast_Model_v9.xlsx   (10:18:33)
# ...\$RFENGINE.py   ... DELETED forecast_engine.py          (10:18:34)
# ...\$RWEIGHTS.csv  ... DELETED client_weights_2024.csv     (10:18:34)
```

**8.1 · A deleted source file -> `Q4_Forecast_Model_v9.xlsx`** *(or `forecast_engine.py` / `client_weights_2024.csv`)*

## Task 9 · Seal the Case

```bash
grep -A1 base64 case_seal.txt | tail -1 | base64 -d
```

**9.1 · Flag -> `THM{n0t1ce_p3r10d***************}`**

---

## Lessons learned

- **Correlate, don't count.** Two removable devices and a remote logon all look
  guilty; only the ones that agree across artifacts in time and serial are proof.
- **Titles and command lines carry the story.** The uploaded filename hid in a
  browser page title; the archiver's intent hid in a 4688 command line.
- **The LNK volume serial is the attribution anchor.** It ties a file to a specific
  physical volume — the single strongest link between "a file" and "that USB".
- **One control breaks the chain.** Removable-media device control stops the physical
  branch at 09:34:11, before the copy. Egress/DLP on personal cloud stops the other.
  Nothing exotic — just someone watching removable media and outbound uploads.

## Answer key

| Task | Question | Answer |
|---|---|---|
| 2.1 | Asset tag | `MER-ASSET-4471` |
| 3.1 | Cloud service | `Google Drive` |
| 3.2 | Uploaded filename | `q4_model_final.7z` |
| 3.3 | Intent search | `how to compress a folder from command line` |
| 4.1 | Archiver | `7-Zip` |
| 5.1 | USB model | `SanDisk Ultra USB 3.0` |
| 5.2 | USB serial | `4C530001110523118501` |
| 5.3 | Volume serial | `A4E7-19C2` |
| 6.1 | Copy-to-USB time (UTC) | `2024-11-14 09:38:02` |
| 7.1 | RDP red-herring account | `helpdesk` |
| 8.1 | A deleted source file | `Q4_Forecast_Model_v9.xlsx` |
| 9.1 | Flag | `THM{n0t1ce_p3r10d***************}` |

---

<p align="center">
  <a href="https://github.com/AnimSparrow">
    <img src="assets/more_writeups.svg" width="360" alt="More write-ups">
  </a>
</p>

<p align="center">
  <sub>All data in this room is synthetic. Company, personnel, identifiers and addresses are invented.</sub>
</p>
