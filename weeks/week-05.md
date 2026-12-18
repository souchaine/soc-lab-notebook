# Week 05 · Files hidden in a TFTP capture: export, decode, extract

Sprint 2 · 18 Dec 2026 · Matching TEK-UP course: Réseaux IP-1

## Goal

Solve a packet-capture forensics challenge on my own, without a walkthrough: find what was transferred, get the files out of the capture, and follow the trail to a hidden flag. The challenge is "Trivial Flag Transfer Protocol" from the Forensics in CTFs learning path on CyLab Security Academy (picoCTF).

## What I learned (3 sentences, notes closed)

1. TFTP (Trivial File Transfer Protocol) transfers files between devices over UDP with no login and no encryption, so anyone capturing the traffic can read the files without a password or key.
2. Wireshark can rebuild the files a protocol carried with File → Export Objects, and Follow → UDP Stream shows a conversation's raw content when the export misses a file.
3. Steganography hides secret information inside an ordinary file: steghide embedded flag.txt into the data of a BMP picture, protected by a passphrase.

## What I built

Everything ran on my Kali VM, on the challenge's capture file (`tftp.pcapng`). The 10.10.10.x addresses below belong to the challenge capture, not to my lab.

```bash
mkdir -p ~/ctf/tftp && cd ~/ctf/tftp
wireshark tftp.pcapng &
# Statistics → Protocol Hierarchy
# File → Export Objects → TFTP → Save All
# packet 3: Follow → UDP Stream (stream 1)

ls -la && file *
cat plan                         # ROT13, decoded in CyberChef
dpkg-deb -I program.deb          # read the package info without installing it
for i in picture*.bmp; do steghide extract -sf "$i" -p <passphrase from the plan>; done
```

What I saw:

* **All traffic is UDP, and half the packets are TFTP.** TFTP has no login and no encryption, so every file it moves sits in the capture in clear text.
* **Wireshark exported 5 files:** `plan` (59 bytes), `program.deb` (138 kB) and three BMP pictures (824 kB, 36 MB, 1,466 kB).
* **A sixth file, `instructions.txt`, was missing from the export.** Packet 1 asks to write it, but its content in packet 3 shows as plain UDP. Following that UDP stream gave the text.
* **The messages are ROT13.** `instructions.txt` says TFTP doesn't encrypt, so the flag must be hidden. `plan` says a program was used with a passphrase, and to check the photos.
* **`program.deb` is steghide,** a tool that hides data inside pictures and sound files. `dpkg-deb -I` showed it without installing anything.
* **Only one picture held data.** steghide with the passphrase failed on two pictures and extracted `flag.txt` from the third.

## What broke and how I fixed it

1. **My first steghide loop extracted nothing.** I wrote `for i in …` but used `"$f"` inside the loop, so steghide got an empty file name. Fix: use the same variable, `"$i"`.
2. **Following stream 0 showed only a file name.** Stream 0 is packet 1, the write request. The file's content is in packet 3, stream 1.
3. **Packet 3 shows as UDP, not TFTP.** TFTP uses port 69 only for the first request (packet 1, 34790 → 69). The server then answers from a new random port (packet 2, 52355 → 34790), so the data in packet 3 (34790 → 52355) never touches port 69. Wireshark recognises TFTP by that port, so it labelled packet 3 plain UDP and left it out of Export Objects. Lesson: a protocol label in Wireshark is a guess based on ports, not a fact.

## Proof

Protocol Hierarchy: all UDP, half the packets TFTP:

![Protocol Hierarchy of the capture](img/week05-protocol-hierarchy.png)

File → Export Objects → TFTP finds 5 files:

![TFTP object list](img/week05-export-objects.png)

Packet 3 is plain UDP; following it shows the ROT13 text of instructions.txt:

![instructions.txt in the UDP stream](img/week05-instructions-stream.png)

The flag itself isn't on this page.

## Next

Network intrusion analysis: run Suricata on my own captures and see which alerts the week 4 scans raise.

## Privacy check (before every commit and post)

* [x] No real IP addresses, hostnames or usernames
* [x] No passwords, keys or tokens
* [x] No school or employer data
* [x] Screenshots cropped to what matters
* [x] gitleaks passed on commit
