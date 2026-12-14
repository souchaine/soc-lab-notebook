# Week 04 · TCP vs UDP on the wire: a conversation, a datagram and three port states

Sprint 2 · 8 Dec 2026 · Matching TEK-UP course: Réseaux IP-1

## Goal

See with my own captures what I kept getting wrong in quizzes: TCP opens and closes a conversation, UDP just sends datagrams, and a closed port answers differently for each. Then check what open, closed and filtered look like to Nmap.

## What I learned (3 sentences, notes closed)

1. TCP uses a three-way handshake to guarantee reliable, ordered delivery, while UDP sends data immediately, without a connection or delivery checks.
2. In a SYN scan, an open port sends back a SYN/ACK, a closed port sends back an RST, and a filtered port sends nothing back at all, as my DROP rule showed (some firewalls answer with an ICMP unreachable error instead).
3. A SYN scan is a half-open scan: it never finishes the three-way handshake (it sends an RST right after the SYN/ACK), so the application never receives a connection to log, but the packets are still visible on the network.

## What I built

Kali (.129) and the Target (.130) on my host-only network (VMnet1, 192.168.13.0/24, private and not reachable from the internet). Wireshark ran on Kali's eth1 for parts 1 to 3, and on Kali's NAT card for part 4. Snapshot of both VMs first.

```bash
# Part 1: a TCP conversation (Target listens, Kali connects and sends one line)
nc -lvnp 4444                      # on the Target
nc 192.168.13.130 4444             # on Kali, type a line, then Ctrl+C

# Part 2: UDP (same idea, -u), then close the listener and send again
nc -lvnup 5555                     # on the Target, Ctrl+C after two messages
nc -u 192.168.13.130 5555          # on Kali

# Part 3: open, closed, then filtered
sudo nmap -sS -p 22,4444,8080 192.168.13.130                # scan 1
sudo iptables -A INPUT -p tcp --dport 8080 -j DROP          # on the Target
sudo nmap -sS -p 22,4444,8080 192.168.13.130                # scan 2
sudo iptables -D INPUT -p tcp --dport 8080 -j DROP          # clean-up

# Part 4: the same DNS question over UDP, then over TCP
dig example.com
dig +tcp example.com
```

What I saw:

* **TCP is a conversation in 8 packets.** SYN (Seq=0, MSS=1460), SYN-ACK (Ack=1), ACK; then 13 bytes of data (PSH, ACK) and an ACK back with Ack=14; then FIN, FIN and a last ACK. The SYN and the FIN each count as one byte, which is why the numbers jump by one. Follow TCP Stream showed my message in clear text: anyone on the link can read unencrypted traffic.
* **UDP is one packet per message.** No handshake before it and no goodbye after it.
* **A closed UDP port answers with ICMP, not UDP.** After I stopped the listener, the Target sent back ICMP type 3, code 3 (port unreachable), with a copy of my UDP header inside, and Kali's `nc` quit.
* **The three port states:**

|Port|Scan 1 (no firewall)|Scan 2 (DROP on 8080)|
|-|-|-|
|22 (sshd)|SYN-ACK, then Nmap's RST: **open**|open|
|4444 (nc)|SYN-ACK, then Nmap's RST: **open**|open|
|8080 (nothing)|RST, ACK: **closed**|silence, one retry after about 1 s: **filtered**|

* **A SYN scan never finishes the handshake.** Nmap sends an RST right after the SYN-ACK, so `nc` and sshd never saw a connection. The scan is invisible in the application logs but obvious on the wire: many SYNs, RSTs straight after the SYN-ACKs, and Nmap's fingerprint `Win=1024` with only the MSS option.
* **DNS can use TCP too.** `dig example.com` took 2 packets (query and response). `dig +tcp example.com` took 10 for the same answer: handshake, query, ACK, response, then the teardown, with the DNS server closing first.

## What broke and how I fixed it

1. **The first TCP capture had no handshake.** I started Wireshark after `nc` had already connected, so the capture began with the data. Fix: start the capture first, then connect.
2. **`ufw: command not found`.** I tried to build the firewall with ufw, which isn't installed on my Target (and the Target has no internet). Fix: `iptables`, built into Ubuntu, blocking only port 8080.
3. **My DNS capture showed the wrong machine.** I captured on eth1, the host-only card, and saw the Target's own lookups instead of my `dig`. Fix: capture on Kali's NAT card. Side find: the Target's DNS server on the host-only network never answers, and its resolver fell back to TCP 53 with SYN retransmissions.

## Proof

TCP from start to finish (packets 33–35 handshake, 49–50 data, 55–57 teardown):

!\[A full TCP conversation](img/week04-tcp-conversation.png)

UDP: three datagrams with no handshake, then ICMP port unreachable once the listener was closed (packet 67):

!\[UDP and ICMP port unreachable](img/week04-udp-icmp.png)

Nmap SYN scans: scan 1 (290–297) gets RST, ACK from 8080; scan 2 (369–376) gets silence from 8080 and retries it:

!\[Open, closed and filtered](img/week04-nmap-states.png)

The capture files stay on my lab machine; they aren't in this repo.

## Next

Network intrusion analysis: run Suricata on these same captures and see which alerts the scans raise.

## Privacy check (before every commit and post)

* \[x] No real IP addresses, hostnames or usernames
* \[x] No passwords, keys or tokens
* \[x] No school or employer data
* \[x] Screenshots cropped to what matters
* \[x] gitleaks passed on commit

