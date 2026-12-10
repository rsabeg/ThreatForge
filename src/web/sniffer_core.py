from scapy.all import sniff, ARP, IP, TCP
from datetime import datetime
import time

KNOWN_HOSTS = {
    "192.168.137.188": "SEED-A (this machine)",
    "192.168.137.152": "SEED-B",
    "192.168.137.176": "Kali (attacker box)",
}
MONITORED_LINK = {"192.168.137.188", "192.168.137.152"}

trusted_table = {}

WINDOW_SECONDS = 5
SYN_ALERT_THRESHOLD = 30
GLOBAL_SYN_THRESHOLD = 50
syn_events = {}
ack_events = {}
alerted_recently = {}
global_syn_events = []
global_alert_last = 0

rst_alerted_recently = {}   # per-flow dedupe, same WINDOW_SECONDS pattern as SYN alerts

# These get set from app.py when the sniffer thread starts
_db = None
_Alert = None
_socketio = None


def init(db, Alert, socketio):
    global _db, _Alert, _socketio
    _db = db
    _Alert = Alert
    _socketio = socketio


def label(ip):
    return KNOWN_HOSTS.get(ip, ip)


def emit_alert(alert_type, source, description):
    """Replaces the old log() — saves to DB and pushes to any connected browser."""
    ts = datetime.now().strftime("%H:%M:%S")
    print(f"[{ts}] [ALERT] {description}")  # keep console logging too

    if _db and _Alert:
        alert = _Alert(alert_type=alert_type, source=source, description=description)
        _db.session.add(alert)
        _db.session.commit()

        if _socketio:
            _socketio.emit('new_alert', alert.to_dict())


def handle_arp(pkt):
    ip = pkt[ARP].psrc
    mac = pkt[ARP].hwsrc

    if pkt[ARP].op != 2:
        return

    if ip not in trusted_table:
        trusted_table[ip] = mac
        print(f"[LEARN] {label(ip)} -> MAC {mac} (added to trusted table)")
        return

    if trusted_table[ip] != mac:
        emit_alert(
            "ARP_POISON",
            ip,
            f"Possible ARP POISONING! {label(ip)} was {trusted_table[ip]}, now claimed by {mac}"
        )


def prune_old(events, now):
    return [t for t in events if now - t <= WINDOW_SECONDS]


def handle_rst(pkt):
    """
    Detects TCP RST injection on the monitored SEED A <-> SEED B link.

    In this lab, the only expected traffic on that link is the test
    connection used for the RST-injection module, and a normal close ends
    in a FIN, not an abrupt RST. So any RST seen here — forged or real —
    is treated as worth flagging. Scoped to MONITORED_LINK only, so RSTs
    on unrelated connections elsewhere don't trigger this.
    """
    ip = pkt[IP]
    tcp = pkt[TCP]

    if {ip.src, ip.dst} != MONITORED_LINK:
        return

    flow_key = tuple(sorted([(ip.src, tcp.sport), (ip.dst, tcp.dport)]))
    now = time.time()

    last_alert = rst_alerted_recently.get(flow_key, 0)
    if now - last_alert <= WINDOW_SECONDS:
        return  # already alerted on this flow recently, don't spam

    rst_alerted_recently[flow_key] = now
    emit_alert(
        "RST_INJECTION",
        f"{ip.src}:{tcp.sport}",
        f"Possible RST INJECTION! Unexpected TCP RST on monitored link "
        f"{label(ip.src)} <-> {label(ip.dst)} "
        f"({ip.src}:{tcp.sport} -> {ip.dst}:{tcp.dport}, seq={tcp.seq})"
    )


def handle_tcp(pkt):
    if not pkt.haslayer(IP):
        return

    src = pkt[IP].src
    flags = pkt[TCP].flags
    now = time.time()

    if flags.R:
        # RST bit set — check regardless of whether it's combined with
        # ACK (a real "RA" close) or sent bare (how our forged RST looks).
        handle_rst(pkt)
        return

    if flags == "S":
        global global_alert_last

        syn_events.setdefault(src, []).append(now)
        syn_events[src] = prune_old(syn_events[src], now)
        syn_count = len(syn_events[src])
        ack_count = len(prune_old(ack_events.get(src, []), now))

        last_alert = alerted_recently.get(src, 0)
        if syn_count >= SYN_ALERT_THRESHOLD and (now - last_alert) > WINDOW_SECONDS:
            emit_alert(
                "SYN_FLOOD",
                src,
                f"Possible SYN FLOOD from {label(src)}! {syn_count} SYNs in last {WINDOW_SECONDS}s, only {ack_count} completed handshakes"
            )
            alerted_recently[src] = now

        global_syn_events.append(now)
        del global_syn_events[:-1000]
        recent_global = prune_old(global_syn_events, now)
        if len(recent_global) >= GLOBAL_SYN_THRESHOLD and (now - global_alert_last) > WINDOW_SECONDS:
            unique_sources = len(syn_events)
            emit_alert(
                "SYN_FLOOD_SPOOFED",
                "multiple",
                f"Possible SYN FLOOD (spoofed sources)! {len(recent_global)} total SYNs in last {WINDOW_SECONDS}s from {unique_sources} distinct source IPs"
            )
            global_alert_last = now

    elif flags == "A":
        ack_events.setdefault(src, []).append(now)
        ack_events[src] = prune_old(ack_events[src], now)


def packet_handler(pkt):
    if pkt.haslayer(ARP):
        handle_arp(pkt)
    elif pkt.haslayer(TCP):
        handle_tcp(pkt)


def start_sniffing():
    print("ThreatForge sniffer starting (web-integrated)...")
    sniff(filter="arp or tcp", prn=packet_handler, store=False)
