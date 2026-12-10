# Architecture Flow

## Lab topology

Three VMs on one Layer-2 subnet, all with root/raw-socket access so Scapy
can craft and sniff packets directly:

| Machine | Role | Interface |
|---|---|---|
| SEED A | Victim/server; hosts the Flask app, sniffer, and dashboard | `enp0s3` |
| SEED B | Second victim (ARP/MITM + RST injection modules) | `enp0s3` |
| Kali | Attacker | `eth0` |

IPs and MACs are DHCP-assigned and change between sessions, so they're
reconfirmed with `ip addr` before every run and hardcoded into the attack
scripts and `sniffer_core.py`'s `KNOWN_HOSTS` / `MONITORED_LINK`.

## Per-module pipeline

Each module follows the same four-step pattern:

1. **Attack** — a Scapy script on Kali (`arp_poison.py`, `syn_flood.py`,
   `rst_injection.py`) crafts and sends the malicious traffic. Frames are
   built with an explicit destination MAC and sent on a named interface
   rather than relying on Scapy's routing, because Kali's routing table has
   no entry for the lab subnet.
2. **Detect** — `sniffer_core.py` runs a single shared Scapy `sniff()` loop
   on SEED A (`filter="arp or tcp"`), dispatching each packet to
   `handle_arp()` or `handle_tcp()` (which calls `handle_rst()` for RST-flag
   packets). Each handler implements that attack's detection signature.
3. **Verify** — the attack is confirmed both effective (packet captures,
   target behavior) and caught (an alert appears).
4. **Surface** — a confirmed detection calls `emit_alert()`, which writes an
   `Alert` row to SQLite via Flask-SQLAlchemy and pushes it to any connected
   browser over Socket.IO (`new_alert` event), so it shows up live without a
   page reload.

```
 Kali (attacker)                SEED A (sniffer + web app)        Browser
 ─────────────────              ──────────────────────────        ───────
 arp_poison.py    ─┐
 syn_flood.py      ├─ raw pkts ─▶ sniff(filter="arp or tcp")
 rst_injection.py ─┘                 │
                                      ▼
                              packet_handler(pkt)
                                 ├─ handle_arp()
                                 └─ handle_tcp() ─▶ handle_rst()
                                      │ (on detection)
                                      ▼
                                 emit_alert()
                                 ├─ Alert row → SQLite (threatforge.db)
                                 └─ socketio.emit('new_alert', …) ──────▶ live dashboard row
```

## Critical ordering rule

The sniffer's ARP handler is **first-seen-wins**: the first MAC seen for an
IP is learned silently as trusted. If an attack is already running when the
sniffer starts, it learns the attacker's spoofed state as legitimate and
will never alert on it. `app.py` always starts the sniffer thread
(`run_sniffer_thread`, backed by `sniffer_core.start_sniffing()`) before any
attack script should be run — the run manual's recovery step
(`sudo ip neigh flush all`, then restart clean) exists for when this
ordering is violated.

## Web application layer

`app.py` is a single-process Flask + Flask-SocketIO + Flask-Login app:

- `models.py` defines `User` (auth) and `Alert` (one row per detection,
  serialized via `to_dict()` for both Jinja templates and the Socket.IO
  payload).
- Routes: `/login`, `/register`, `/logout`, `/` (live dashboard),
  `/modules/arp`, `/modules/syn`, `/modules/rst` (per-module alert views,
  filtered with `Alert.alert_type.like('%...%')`), `/reports` (full,
  filterable/exportable history, capped at 50 rows), `/settings`
  (read-only detector-threshold reference).
- The sniffer runs in a background daemon thread (`run_sniffer_thread`)
  inside the same Flask app context, so it can share the SQLAlchemy session
  and the Socket.IO instance with the request-handling threads.
- `debug=False` is deliberate — Flask's reloader would otherwise spawn a
  second sniffer thread on every code change.
