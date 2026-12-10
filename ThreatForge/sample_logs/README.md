# Sample alerts

`sample_alerts.csv` is a representative excerpt (15 of ~32 rows from one run)
decoded from the `alert` table in `instance/threatforge.db`, captured during
an ARP poisoning test run on 26 Nov 2026 against the post-hotspot-fix IPs
(SEED-B at `192.168.137.152`).

The repeated identical rows every ~2 seconds aren't a logging bug — that's
`arp_poison.py`'s poisoning loop re-sending its forged ARP reply on a
`time.sleep(2)` cycle, and `handle_arp()` alerting on each contradiction since
the trusted table never re-learns a poisoned MAC as legitimate once it's
flagged a mismatch.

Full alert history (all three alert types across all runs) lives in
`instance/threatforge.db`, which isn't checked in (see `.gitignore`) since
it's a local SQLite file — regenerate it by running the app, or export your
own via the Reports page's "Export CSV" button.
