<h1 align="center">ThreatForge — A Modular Attack-Detection Toolkit for Network Security</h1>

<div align="center">

![Domain](https://img.shields.io/badge/Domain-Cybersecurity-red)
![Language](https://img.shields.io/badge/Language-Python-blue)
![Focus](https://img.shields.io/badge/Focus-Network%20Intrusion%20Detection-green)
![Approach](https://img.shields.io/badge/Approach-Attack%20%2B%20Detect%20pairing-orange)
![Status](https://img.shields.io/badge/Status-3%2F5%20modules%20complete-yellow)

</div>

A course project (CySE 227 — Networking and Internet Security, University of
Frontier Technology, Bangladesh) that pairs each network-layer attack with a
matching real-time detector, modeled as a miniature Security Operations
Centre (SOC) pipeline, with results surfaced on a live Flask + Socket.IO web
dashboard instead of only a terminal log.

- [Source Code](src/)
- [Architecture Flow](ARCHITECTURE_FLOW.md)
- [Sample Alerts](sample_logs/)
- [Threat Model](THREAT_MODEL.md)
- [Technologies Used](Technologies.md)
- [Safety Notice](Safety_Notice.md)

## Project Goal

Attacks on ARP, TCP's handshake, and TCP's connection-teardown mechanism
remain effective because the underlying protocols were never designed with
authentication in mind. ThreatForge demonstrates that gap practically: each
module launches a real attack on an isolated lab network, a matching
detector flags it from live traffic, and the result is shown on a web
dashboard.

## Modules

| # | Module | Attack | Detection | Mitigation | Status |
|---|--------|--------|-----------|------------|--------|
| 1 | ARP poisoning / MITM | Done | Done | Not started | Attack + Detect complete |
| 2 | SYN flood | Done | Done | Not started | Attack + Detect complete |
| 3 | TCP RST injection | Done | Done | Not started | Attack + Detect complete |
| 4 | TCP session hijacking | — | — | — | Not started |
| 5 | Final mapping report | — | — | — | Not started |

- **ARP poisoning** — forged ARP replies make both victims route through the
  attacker; the detector keeps a first-seen-wins trusted IP→MAC table and
  alerts on any later contradiction.
- **SYN flood** — a high rate of spoofed-source SYNs targets a victim port;
  since per-source counting is defeated by spoofing, detection uses a
  *global* cross-source SYN counter instead.
- **TCP RST injection** — a forged, in-window RST is injected into an active
  connection; because the only expected traffic on the monitored link is the
  test connection, any RST seen there is flagged. One side of a test
  connection died immediately; the other didn't react until it tried to
  send more data and got a real RST back.

The web dashboard includes login/registration, a live Socket.IO alert feed,
per-module detail pages, a filterable/exportable alert history (capped at 50
rows), and a read-only settings page showing the detector's thresholds.

## Limitations / Future Work

- Session hijacking (Module 4) was not reached — it would reuse the RST
  detector's flow-tracking pattern but flag conflicting data on an
  established sequence number instead of a RST.
- No mitigations were built for any of the three completed modules (static
  ARP entries / SYN cookies / sequence-window validation are the natural
  next step).
- The RST-injection heuristic is scoped to one fully known two-host link and
  wouldn't generalize as-is to a network with legitimate RSTs.
- The Reports page is capped at the 50 most recent alerts; real pagination
  would be needed to browse further back.
- Known clean-up items: a `User.query.get()` deprecation warning, and
  `rst_injection.py`'s sniff filter has no host restriction yet.

## Author

<p align="center">
  <strong>Ragib Shahriar Abeg</strong> · ID 2304017<br>
  <a href="https://www.linkedin.com/in/rsabeg"><img src="https://img.shields.io/badge/LinkedIn-000000?style=for-the-badge&logo=linkedin&logoColor=white" alt="LinkedIn"></a>
  <a href="https://github.com/rsabeg"><img src="https://img.shields.io/badge/rsabeg-7C3AED?style=for-the-badge&logo=github&logoColor=white" alt="GitHub"></a>
</p>

<p align="center">
  <strong>Joydeb Roy Nitai</strong> · ID 2304030<br>
  <a href="https://www.linkedin.com/in/joydeb-roy-nitai-ba3a71424/"><img src="https://img.shields.io/badge/LinkedIn-000000?style=for-the-badge&logo=linkedin&logoColor=white" alt="LinkedIn"></a>
</p>

<p align="center">
  <strong>MD Harun Or Rashid</strong> · ID 2304002<br>
  <a href="https://www.linkedin.com/in/md-harun-or-rashid-5809a6377/"><img src="https://img.shields.io/badge/LinkedIn-000000?style=for-the-badge&logo=linkedin&logoColor=white" alt="LinkedIn"></a>
</p>

<p align="center">Cybersecurity Engineering, University of Frontier Technology, Bangladesh</p>

Cybersecurity Engineering, University of Frontier Technology, Bangladesh

## References

- S. M. Bellovin, "A Look Back at Security Problems in the TCP/IP Protocol Suite," ACSAC, 2004.
- IETF, RFC 826 — An Ethernet Address Resolution Protocol (ARP).
- IETF, RFC 9293 — Transmission Control Protocol (TCP).
- The Scapy Project, Scapy Documentation.
- K. Scarfone et al., "Technical Guide to Information Security Testing and Assessment," NIST SP 800-115, 2008.
