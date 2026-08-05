<p align="center">
  <img src="assets/banner.svg" width="820" alt="TryHackMe rooms I built">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/TRYHACKME-1a0633?style=for-the-badge&labelColor=FF2A6D">
  <img src="https://img.shields.io/badge/ROOM_AUTHOR-1a0633?style=for-the-badge&labelColor=00F0FF">
  <img src="https://img.shields.io/badge/DETECTION_ENGINEERING-1a0633?style=for-the-badge&labelColor=A479C4">
</p>

TryHackMe rooms I designed and built — blue-team scenarios where the point is to
work an intrusion from artifacts to a detection rule that generalises. Each folder
holds the full write-up (spoilers) for its room.

> [!NOTE]
> These are **my** rooms. Write-ups for rooms *other* people built live in a
> separate repo. Flags below are masked on purpose.

---

## Rooms

| Room | Focus | Difficulty | Write-up |
| ---- | ----- | ---------- | -------- |
| [Invoice 1487](https://tryhackme.com/room/invoice1487) | DFIR · offline artifact analysis · Sigma | Easy | [→ read](invoice-1487/) |
| [Look Behind You](https://tryhackme.com/room/lookbehindyou) | Web enum → log forensics · Sigma | Easy | [→ read](look-behind-you/) |

---

## The thread through both

Neither room is exploited with a payload. Both walk a defender from raw artifacts
to a **behavioural** detection rule — one that describes *what the attacker did*
(account creation from outside the perimeter; an external read of a non-public
directory) rather than *who they were this time*. The takeaway each room is built
around: a rule tied to indicators catches one incident; a rule tied to behaviour
catches the next one.

---

## Repo layout

```text
rooms/
├── assets/               shared banners / buttons
├── invoice-1487/
│   ├── README.md         write-up
│   └── assets/           room banner
└── look-behind-you/
    ├── README.md         write-up
    └── assets/           room banner
```

---

<p align="center">
  <a href="https://github.com/AnimSparrow">
    <img src="assets/more_writeups.svg" width="360" alt="AnimSparrow on GitHub">
  </a>
</p>

<p align="center">
  <sub>All room data is synthetic — companies, people, identifiers and addresses are invented.</sub>
</p>
