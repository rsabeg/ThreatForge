# Threat Model

Scope: an isolated Layer-2 lab subnet (two "victim" VMs and one attacker
VM), no production or shared network traffic. The purpose is to demonstrate,
attack-by-attack, why unauthenticated Layer-2/Layer-4 protocols are
exploitable, and what a minimal signature-based detector can and can't
catch for each.

## Module 1 — ARP poisoning / MITM

- **Attacker goal:** become the man-in-the-middle between SEED A and SEED B
  by convincing each that the attacker's MAC owns the other's IP.
- **Mechanism:** forged, unsolicited ARP replies (`op=2`) sent directly to
  each victim (unicast, not broadcast — closer to how a real poisoning tool
  behaves). With IP forwarding + `iptables FORWARD ACCEPT` on the attacker,
  this becomes a full bidirectional relay.
- **Detection signature:** a first-seen-wins trusted IP→MAC table. The first
  MAC seen for an IP is trusted; any later ARP reply claiming a different
  MAC for that IP is an `ARP_POISON` alert.
- **Known weakness:** trust-on-first-use means the detector itself can be
  poisoned if it starts *after* the attack — the sniffer must always start
  first.
- **Mitigation (not implemented):** static ARP entries for known hosts, or
  dynamic ARP inspection at the switch.

## Module 2 — SYN flood

- **Attacker goal:** exhaust SEED A's half-open TCP connection backlog on a
  target port.
- **Mechanism:** a high rate of TCP SYNs with randomized, spoofed source
  IPs, sent directly at Layer 2 to avoid kernel routing issues with
  non-local source addresses.
- **Detection signature:** two sliding 5-second counters — SYNs per source
  IP, and a *global* SYN count across all sources. Spoofed sources defeat
  the per-source threshold (no single fake IP repeats enough to trip it),
  so the global threshold (50 SYNs / 5s) is what actually fires
  (`SYN_FLOOD_SPOOFED`).
- **Known weakness:** a global threshold can't attribute the flood to a
  specific attacker, only detect that one is happening.
- **Mitigation (not implemented):** SYN cookies.

## Module 3 — TCP RST injection

- **Attacker goal:** kill an active TCP connection between SEED A and SEED B
  from off-path, without being either endpoint.
- **Mechanism:** sniff the live connection for a real in-window sequence
  number, then inject a forged RST, Ethernet-addressed to only one victim.
- **Detection signature:** scoped specifically to `MONITORED_LINK` (the
  known SEED A ↔ SEED B pair) — on that link the only expected traffic is
  the deliberate test connection, and a normal close ends in a FIN, not a
  bare RST, so **any** RST seen there (forged or genuine) is flagged,
  de-duplicated per flow over a 5-second window.
- **Known weakness:** this heuristic only works *because* it's scoped to a
  fully known two-host link with no legitimate RST traffic — it would not
  generalize to an arbitrary network.
- **Observed behavior:** asymmetric by nature — the side the forged RST is
  addressed to drops immediately; the other side only notices once it sends
  more data and gets a real RST back.
- **Mitigation (not implemented):** sequence-window validation, TCP
  authentication options.

## Module 4 — TCP session hijacking (not started)

Would extend the RST detector's flow-tracking pattern: instead of flagging
a bare RST, flag conflicting data arriving on an already-established
sequence number for a monitored flow.

## Out of scope

- Any attack requiring traffic outside the isolated lab subnet.
- Application-layer attacks (this project is protocol-level: ARP/TCP).
- Detector evasion / adversarial robustness against an attacker aware of
  these specific heuristics.
