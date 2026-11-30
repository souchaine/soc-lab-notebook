# Week 03 · IP addressing and subnetting: two subnets and a router in my lab

Sprint 1 · 23–25 Nov 2026 · Matching TEK-UP course: Réseaux IP-1

## Goal

Prove on my own VMs what the subnet math predicts: two hosts on different /26 subnets can't reach each other until a router sits between them. Then watch a DNS lookup on the wire.

## What I learned (3 sentences, notes closed)

1. Subnetting divides a large network into smaller subnetworks, and the subnet mask decides which part of an IP address is the network and which part is the host, so /26 means the first 26 bits are the network.
2. In each subnet, the first address is the network address and the last is the broadcast.
3. Devices on the same subnet talk directly, while devices on different subnets need a router to forward traffic between them.

## The math, by hand

A /26 mask is 255.255.255.192, so the block size is 256 − 192 = 64 and each subnet has 2^6 − 2 = 62 usable hosts.

| Host | Address | Subnet | Network | Broadcast | Usable hosts | Gateway |
| --- | --- | --- | --- | --- | --- | --- |
| Target2 | .70/26 | .64–.127 | .64 | .127 | .65–.126 | .65 |
| Target | .130/26 | .128–.191 | .128 | .191 | .129–.190 | .129 |

.70 and .130 fall in different blocks, so they need a router.

## What I built

Three VMs on the same host-only network (VMnet1, 192.168.13.0/24, private and not reachable from the internet), split into two /26 subnets. Target2 is a linked clone of the Target, and Kali is the router, with one address in each subnet on the same network card.

```
Target2  192.168.13.70/26   ─┐
                             ├── VMnet1 ── Kali (router): .65/26 and .129/26 on eth1
Target   192.168.13.130/26  ─┘
```

```bash
# Ubuntu VMs: keep NetworkManager from overwriting the manual settings during the lab
sudo nmcli device set ens33 managed no

# Target2
sudo ip addr flush dev ens33
sudo ip addr add 192.168.13.70/26 dev ens33
# Target
sudo ip addr flush dev ens33
sudo ip addr add 192.168.13.130/26 dev ens33

# Test 1, no router yet (from Target2)
ip route                    # only 192.168.13.64/26
ping -c 3 192.168.13.130    # ping: connect: Network is unreachable

# Kali becomes the router
sudo ip addr add 192.168.13.65/26 dev eth1
sudo ip addr add 192.168.13.129/26 dev eth1
sudo sysctl -w net.ipv4.ip_forward=1
sudo sysctl -w net.ipv4.conf.all.send_redirects=0 net.ipv4.conf.eth1.send_redirects=0

# Each host points at the gateway inside its own subnet
sudo ip route add default via 192.168.13.65     # on Target2
sudo ip route add default via 192.168.13.129    # on Target

# Test 2, through the router (from Target2, Wireshark on Kali's eth1)
ping -c 3 192.168.13.130
tracepath 192.168.13.130

# Listening ports on the Target
sudo ss -tulpn

# DNS lookup (Wireshark on Kali's NAT interface, eth0, filter: dns)
dig example.com
```

What I saw:

- **Without a router**, the ping never left Target2. Its only route was its own /26, so the kernel answered "Network is unreachable" before sending anything.
- **With the router**, every ping showed up 4 times on Kali's eth1: the request arriving from .70, the request forwarded to .130, the reply arriving from .130 and the reply forwarded to .70.
- **The TTL drops by one at the router.** The request arrives with TTL 64 and leaves with TTL 63. The IP ID is the same in both copies, so it's the same packet, forwarded once.
- **The MAC addresses change at each hop, but the IP addresses don't.** Arriving, the frame goes from Target2's MAC to Kali's MAC; forwarded, from Kali's MAC to the Target's MAC. The IPs stay .70 → .130 the whole way: Layer 2 is local to each link, Layer 3 is end to end.
- **tracepath** sends its first probe with TTL 1, and the router (.65) answers "Time-to-live exceeded": that proves .65 is hop 1.
- **`ss -tulpn`** on the Target: sshd listens on 0.0.0.0:22, every interface, so the network can reach it. The local DNS stub (127.0.0.53:53) and the printing service (127.0.0.1:631) listen on loopback only, so nothing on the network can reach them. The 0.0.0.0 lines are the machine's attack surface.
- **The DNS lookup** is two UDP packets: the query from a random high port on Kali to port 53 on the resolver, and the response from port 53 back to that same high port. Both carry the same transaction ID (0x95cf), which is how the client matches the answer to its question, and the response holds the A records for example.com.

## What broke and how I fixed it

1. **`syntax error near unexpected token 'newline'`**: I typed `<IF>` literally. It was a placeholder for the interface name; `ip -br a` showed mine is `ens33`.
2. **An IP conflict.** Target2 is a clone, so both VMs show the same prompt, and I gave .70 to both. The Target needed .130.
3. **`Nexthop has invalid gateway`**: a gateway must be inside the host's own subnet. The Target still held .70 next to .130, because I had skipped the flush. `ip addr del` on the old address fixed it.
4. **My manual address disappeared.** On Ubuntu Desktop, NetworkManager owns the network card: a few seconds later it put back its own DHCP address and route. `nmcli device set ens33 managed no` stops that for the lab, and `managed yes` gives it back afterwards.
5. **Replies appeared only once in the capture.** Requests went through the router, but replies didn't. The Target still had a leftover /24 address, so it believed .70 was directly reachable and answered it straight, skipping the router: asymmetric routing. Removing the /24 gave 4 packets per ping. In a SOC, asymmetric routing is one reason a sensor sees only half of a conversation.
6. **No snapshot before starting.** Every change was runtime only (`ip`, `sysctl -w`), so a reboot reset the lab. From now on: a snapshot at the start of every Build session.

## Proof

The ping through the router (Wireshark on Kali's eth1, filter `icmp && ip.addr==192.168.13.70`). From frame 1603 on, each request and each reply appears twice, with ttl=64 arriving and ttl=63 forwarded. Frames 53 and 86 are tracepath's "Time-to-live exceeded" from the router; frame 51 is an earlier ping, before I removed the leftover /24, when the reply skipped the router:

![Ping through the router](img/week03-routed-ping.png)

The DNS lookup: the query and its response, with the same transaction ID 0x95cf (example.com's public address blanked):

![DNS query and response](img/week03-dns.png)

The capture files stay on my lab machine; they aren't in this repo.

## Next

Sprint 2, networking II (from 30 Nov): TCP and UDP, ports and DNS in more depth, then routing, NAT and firewalls. Target2 stays in the lab for that.

## Privacy check (before every commit and post)

- [ ] No real IP addresses, hostnames or usernames
- [ ] No passwords, keys or tokens
- [ ] No school or employer data
- [ ] Screenshots cropped to what matters
- [ ] gitleaks passed on commit
