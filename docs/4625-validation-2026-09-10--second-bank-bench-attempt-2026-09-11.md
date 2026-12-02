# Force 4625 bench validation — 2026-09-10

## Second-bank bench attempt — 2026-09-11

After the operator confirmed a reset, a fresh factory login succeeded on the
port-5 4625. Authenticated preflight again reported active 5.11.1 and alternate
5.9.0. Automatic provisioning was stopped while these operations ran. Earlier
login failures included transport timeouts; they do not establish rejection of
the factory credentials.

The literal legacy upload request ended with curl exit 52 after HTTP 100
Continue. A later authenticated `get_upload_status` request returned HTTP 404.
Further inspection of entry 321 in the supplied HAR found the post-upgrade
`cambium.399d22adfa.js` UI bundle: it contains `upload_sw_image_local`,
`upgrade_sw_image_local` and `get_upgrade_status`. Thus the capture contains
both the older executed upload sequence and the newer UI implementation; the
old endpoint sequence is not a supported second-pass assumption on 5.11.1.

The explicit upload was attempted with the `image` multipart field and
`Expect` suppressed. It also ended with curl exit 52, before the explicit
upgrade trigger. A 512 KiB/s capped retry failed the same way. TCP inspection
showed repeated retransmissions and little acknowledged upload data, rather
than a completed upload or flash-completion response. Suppressing Expect did
not resolve the failure; do not describe it as a proven handshake fix.

A controlled PoE cycle between attempts verified port-5 link loss and restored
power with competing automatic clients paused. It restored responsive login
and configuration readback, but did not resolve uploads. Snapshot Ethernet
counters showed two receive FCS/alignment errors on ether5 and no reported
queue drops; without a counter delta these do not establish a bad cable.

No explicit flash trigger or post-upload reboot was issued. The last confirmed
banks remain 5.11.1 / 5.9.0. The next physical isolation check is a known-good
cable, followed by another verified bench port if needed. This remains an
unqualified second-bank update, not a provisioning pass. Sanitized preflight
metadata is retained under the private `second-bank-2026-09-11/` evidence
directory; the diagnostic executor does not persist login values or configs.
