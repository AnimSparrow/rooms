<p align="center">
  <img src="assets/banner.svg" width="820" alt="Look Behind You — TryHackMe write-up">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/TRYHACKME-1a0633?style=for-the-badge&labelColor=FF2A6D">
  <img src="https://img.shields.io/badge/EASY-1a0633?style=for-the-badge&labelColor=00F0FF">
  <img src="https://img.shields.io/badge/WEB-1a0633?style=for-the-badge&labelColor=A479C4">
  <img src="https://img.shields.io/badge/BLUE_TEAM-1a0633?style=for-the-badge&labelColor=A479C4">
</p>

> [!WARNING]
> **Spoiler warning.** This is the full solution for the [Look Behind You](https://tryhackme.com/room/lookbehindyou) room on TryHackMe.
> If you haven't attempted it yet, stop here — the second half only lands if you make the noise yourself first.

---

## Overview

> [!NOTE]
> **TL;DR** — Five tasks of ordinary web enumeration get you an admin panel through an exposed pre-migration backup — no exploit, just a `.php` renamed to `.old` and a reused password. Then the room hands you SSH access and asks you to read the log you just filled with garbage. Buried in it is a **second, older intrusion**: fourteen quiet requests at 02:00 that succeeded where four hundred noisy ones would have tripped every alert.

The room's structure is the lesson: you break in loudly, then you sit in the defender's chair and watch what quiet actually looks like.

---

## Task 2 · Knock Knock

```bash
nmap -p- -T4 -sV MACHINE_IP
```

```text
22/tcp   open  ssh     OpenSSH 8.9p1 Ubuntu
8080/tcp open  http    nginx 1.18.0 (Ubuntu)
```

**Port 8080**, **nginx**. The full port scan matters — nothing is on 80 or 443, so anyone who scanned the default range came up empty and assumed the box was broken.

---

## Task 3 · What Else Is There

The landing page is a brochure. Before scanning, the free answer:

```bash
curl -s http://MACHINE_IP:8080/robots.txt
```

```text
User-agent: *
Disallow: /admin/
Disallow: /uploads/
```

**`robots.txt`** hands you two directories without a single request against a wordlist. It is meant to keep crawlers out, and it does — while telling everyone else exactly what is worth looking at. That is not a flaw in the file, it is a flaw in treating it as a security control.

Then the scan:

```bash
gobuster dir -u http://MACHINE_IP:8080 -w /usr/share/wordlists/dirb/common.txt
```

```text
/admin                (Status: 301)
/backup               (Status: 301)
/index.html           (Status: 200)
/robots.txt           (Status: 200)
/uploads              (Status: 301)
```

**`/backup`** is the one that was not in robots.txt, and the one with directory listing left switched on:

```text
Index of /backup/
    config.php.old        11-Feb-2026 09:14    1.0K
    notes.txt             11-Feb-2026 09:14     302
    portal_users.csv      11-Feb-2026 09:14     421
```

Nobody linked to it. Nobody meant for it to be reachable. It is reachable.

---

## Task 4 · Left Behind

`notes.txt` explains itself:

> Pre-migration snapshot taken 2026-02-11 by IT. This directory is scheduled for deletion once migration completes. Ticket IT-2291.

The migration finished. The directory did not get deleted. Tickets like that stay open for years.

```bash
curl -s http://MACHINE_IP:8080/backup/config.php.old
```

```php
define('ADMIN_USER', 'portal_admin');
define('ADMIN_PASS', 'Sh1pping!2026');
```

**`portal_admin` / `Sh1pping!2026`**.

> [!TIP]
> Worth pausing on *why* this is readable. It is a PHP file — nginx should have handed it to the interpreter and returned nothing. But renamed to `.old` it no longer matches the `\.php$` location block, so the server treats it as a static file and serves the source. Renaming a config file does not hide it — it removes the only thing protecting it.

---

## Task 5 · Front Door

`/admin/` was in robots.txt back in Task 3.

```text
THM{supplier_portal_admin***********}
```

No exploit anywhere in that chain. An exposed backup, a rename instead of a move, and a password reused verbatim in production.

---

## Task 6 · Now Look At Yourself

```bash
ssh analyst@MACHINE_IP        # Analyst2026!
```

No sudo, and none needed. One file matters:

```bash
wc -l /var/log/nginx/access.log
```

Roughly nine hundred lines of history — plus several hundred of yours, timestamped minutes ago.

```bash
awk '{print $1}' /var/log/nginx/access.log | sort | uniq -c | sort -rn | head
```

Your address is at the top by a wide margin. Look at what it actually produced:

```text
10.10.x.x - - [.../...] "GET /.bash_history HTTP/1.1" 404 162 "-" "gobuster/3.6"
10.10.x.x - - [.../...] "GET /.bashrc HTTP/1.1" 404 162 "-" "gobuster/3.6"
10.10.x.x - - [.../...] "GET /.cache HTTP/1.1" 404 162 "-" "gobuster/3.6"
```

**`gobuster`**, and **`404`** on nearly every line.

This is the part of the room that does not come across in a write-up. Seeing your own scan sitting in a defender's log — hundreds of identical failures in under a minute, from one address, announcing the tool by name in the user agent — reframes what "noisy" means. Every one of those characteristics is something a SOC alerts on, and all three are on by default in the tool you just ran.

---

## Task 7 · Someone Was Here First

Now the history. Strip out your own address and the pattern changes shape.

Sorting by request count is not enough — legitimate suppliers sit at 80–97 requests each, and the intruder made fourteen. They are nowhere near the top.

The second criterion is what finds them:

```bash
grep -v "YOUR_IP" /var/log/nginx/access.log | grep -v " 404 " | \
  awk '{print $1}' | sort | uniq -c | sort -rn
```

Scanners generate errors. Suppliers generate a steady trickle across office hours. One external address produced **fourteen requests, every single one a 200, all inside half an hour, at two in the morning**.

**`45.144.30.19`**, on **2026-03-11**.

```bash
grep "45.144.30.19" /var/log/nginx/access.log
```

The user agent is an ordinary Chrome string on Linux. Nothing about the traffic looks automated. If you were watching a dashboard that night you would have seen nothing at all.

---

## Task 8 · What They Took

Their session in order:

```text
02:14:07  GET  /robots.txt              200
02:14:41  GET  /                        200
02:16:03  GET  /uploads/                200
02:17:22  GET  /admin/                  200
02:19:08  POST /admin/                  200   1902
02:20:55  POST /admin/                  200   1902
02:26:30  GET  /backup                  301
02:26:31  GET  /backup/                 200
02:27:14  GET  /backup/notes.txt        200
02:28:02  GET  /backup/config.php.old   200
02:29:47  GET  /backup/portal_users.csv 200
02:33:19  POST /admin/                  200   1615
02:34:06  GET  /admin/                  200   1615
02:41:52  GET  /uploads/README.txt      200
```

They started with `robots.txt`, exactly as you should have.

Two login attempts, six minutes apart, then nothing. Both returned **1902** bytes. They stopped rather than brute forcing — which is why no alert fired. Six minutes later they are in `/backup/`, pulling three files. Then back to `/admin/`, and the same POST now returns **1615** bytes.

> [!NOTE]
> That difference is the whole intrusion. Both requests returned HTTP 200, so status code tells you nothing — 1902 is the login form re-rendered with an error, 1615 is the page after authentication. **Response size is what reveals a successful login when the status code does not.**

The file that matters is **`portal_users.csv`** — five staff accounts with names, roles and departments. Worse than the credentials file, because credentials get rotated and staff lists get used for the next phishing round.

---

## Task 9 · Write The Rule

```bash
cd ~/detection && cat README.txt
```

Four attack events to catch, forty-seven clean ones to leave alone. The clean set is built to break the obvious attempts.

**Path only** — matches all four, but also three internet scanners probing `/backup/db.sql` and getting 404s, plus the internal admin reading the directory legitimately. Five false positives.

**IP only** — misses nothing in the attack set but fires on the same address browsing the homepage and reading robots.txt. Three false positives, and the rule is worthless the moment they change address.

**Path plus status, no exclusion** — down to two false positives, both the internal administrator from `10.20.0.15`, whose job includes looking in that directory.

What passes:

```yaml
detection:
  selection:
      cs_uri_stem|startswith: '/backup/'
      sc_status: 200
  filter:
      c_ip|startswith: '10.20.'
  condition: selection and not filter
```

```text
[1] Attack detection    4 / 4 events
[2] False positives     0 / 47 events

 RESULT: RULE PASSES

 Your flag:

   THM{detection_written_backup***********}
```

Note what is *absent* from that rule: no IP address, no user agent, no timestamp, nothing tying it to this incident. It says *someone outside the organisation successfully read a file from a directory that should not be publicly reachable* — and that fires on the next intruder, from an address nobody has seen yet. Writing a rule that matched those four exact log lines would also have caught the attack. It would have caught nothing else, ever.

---

## Both intrusions, side by side

|                | Yours                  | Theirs               |
| -------------- | ---------------------- | -------------------- |
| Requests       | ~400 in under a minute | 14 over 28 minutes   |
| Status codes   | almost all 404         | zero 404s            |
| User agent     | `gobuster/3.6`         | ordinary Chrome      |
| Time           | working hours          | 02:14                |
| Login attempts | —                      | two, then stopped    |
| Outcome        | admin panel            | admin panel          |

Same destination. One of you would have tripped every alert in the building.

---

## Lessons learned

- **`robots.txt` is a signpost, not a lock.** Disallow entries advertise exactly what's worth looking at. Access control belongs on the resource, not in a file that lists it.
- **Renaming is not removing.** `config.php.old` fell out of the `\.php$` handler and got served as source. A backup inside the web root is reachable whether or not anything links to it — move it out, don't rename it.
- **Status code lies; response size doesn't.** Two identical `200` POSTs, 1902 vs 1615 bytes — the byte count is the difference between a failed and a successful login. Baseline response sizes, not just codes.
- **Quiet beats clever.** Fourteen requests at 02:00 with a plain Chrome UA left no trace on any dashboard; four hundred `gobuster` 404s would have lit up a SOC. Detection has to describe *behaviour* (external read of a non-public dir), not indicators, to catch the quiet one.

---

## Loot

| | |
|---|---|
| 🚩 Admin panel flag | `THM{supplier_portal_admin***********}` |
| 🚩 Checker flag | `THM{detection_written_backup***********}` |

---

<p align="center">
  <a href="https://github.com/AnimSparrow">
    <img src="assets/more_writeups.svg" width="360" alt="More write-ups">
  </a>
</p>

<p align="center">
  <sub>All data in this room is synthetic. The company, the staff and the addresses are invented.</sub>
</p>
