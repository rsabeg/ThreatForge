# Technologies Used

## Attack / detection core
- **Python 3**
- **Scapy** — packet crafting (ARP, SYN floods, RST injection) and live
  sniffing (`sniff(filter="arp or tcp", prn=packet_handler, store=False)`)

## Web application
- **Flask** — application framework
- **Flask-SQLAlchemy** — ORM for `User` and `Alert` models, backed by SQLite
  (`instance/threatforge.db`)
- **Flask-Login** — session-based authentication (`login_required`,
  `current_user`)
- **Flask-SocketIO** (server) + **Socket.IO client v4.7.2** (via CDN) — push
  live alerts to the dashboard without polling
- **Werkzeug security helpers** — password hashing
  (`generate_password_hash` / `check_password_hash`)

## Frontend
- **Jinja2** templates (`base.html` + page templates + shared
  `_sidebar.html` / `_topbar.html` partials)
- Hand-written **CSS** (dark / mint-green theme, CSS custom properties, no
  framework) and vanilla **JavaScript** (`sidebar.js`, inline dashboard/
  reports scripts — no build step)
- Inline **SVG** icons throughout (no icon library dependency)

## Lab infrastructure
- **VirtualBox** — three VMs: Kali Linux (attacker), two SEED Ubuntu VMs
  (victims)
- **Bridged networking** via a Windows Mobile Hotspot virtual adapter
  (worked around campus Wi-Fi client isolation / 802.1X — see the run
  manual for the full fix)
- **DHCP-assigned addressing**, reconfirmed with `ip addr` every session

## Why these choices

- Scapy over raw sockets: declarative packet construction without hand
  building headers, while still allowing explicit `Ether(dst=mac)` +
  `iface=` control where the OS's own routing/ARP resolution can't be
  trusted (Kali's routing table has no entry for the lab subnet).
- Socket.IO over polling: alerts need to appear the moment they're detected,
  not on a fixed refresh interval, and the same event (`new_alert`) updates
  the live feed, the running total, and the detail panel in one push.
- SQLite over a heavier DB: single-process, single-file persistence is
  enough for a lab project where the dashboard and the sniffer share one
  Flask process and one developer's laptop.
