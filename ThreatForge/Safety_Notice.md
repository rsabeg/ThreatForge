# Safety Notice

**ThreatForge contains working attack tooling (ARP spoofing, a SYN flood
generator, and a TCP RST injector). This is a controlled coursework
project, not a general-purpose security tool.**

- **Run only on an isolated lab network you own or are authorized to test.**
  Every module in this repo was built and verified against three VMs on a
  single, isolated Layer-2 subnet (Kali attacker + two SEED Ubuntu victims).
  None of it was run against production infrastructure, a shared campus
  network, or any system without explicit authorization.
- **ARP poisoning and the SYN flood both disrupt the target(s) they're
  pointed at** — ARP poisoning reroutes traffic (and `arp_poison.py` is
  written to restore the real ARP tables on `Ctrl+C`, but an unclean kill
  will leave victims poisoned); the SYN flood consumes a real victim's
  connection backlog. Don't run either against a host or network that isn't
  yours and isolated.
- **Networking environment matters more than it looks.** All three lab VMs
  use Bridged Adapter networking tied to the host's physical network card.
  On a network with client isolation or 802.1X (common on enterprise/campus
  Wi-Fi), this setup can behave unpredictably or simply fail to get an IP —
  it does not mean the attacks are "sandboxed" by that network; it means
  they didn't get a chance to run on it. See the run manual's networking
  section for the specific workaround used here (a local Wi-Fi hotspot as a
  bridgeable virtual adapter).
- **Ordering matters for the detector, not just the attacks.** The sniffer
  must be started before any attack script, or its trust-on-first-use
  tables learn the attacker's state as legitimate. This is a correctness
  note, not a safety one, but a detector that silently fails to detect is
  worth being explicit about.
- **No mitigations are implemented.** This project demonstrates attack +
  detection only; none of the three completed modules includes a working
  mitigation (static ARP entries, SYN cookies, sequence-window validation),
  so nothing here should be mistaken for a defensive tool as shipped.
- **Default credentials/config are placeholders.** `app.py`'s
  `SECRET_KEY` is left as a literal placeholder string — change it before
  running this anywhere beyond a local, throwaway lab instance.

If you fork or extend this project: keep the same boundary. Test against
hosts and networks you control or are explicitly authorized to test, never
anything else.
