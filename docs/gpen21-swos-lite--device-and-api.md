# MikroTik GPEN21 SwOS Lite bench notes

## Device and API

The GPEN21 runs SwOS Lite, not RouterOS. The provisioner's MikroTik handler
cannot log in and times out. Configure it through the SwOS Lite HTTP API.
There is no GPEN21 handler or committed bench tool yet; the one-off script and
raw evidence remain on the bench host in `~/bench-evidence`.

Factory settings on the tested unit were `192.168.88.1`, user `admin`, blank
password and HTTP Digest authentication. The unit ran SwOS Lite 2.17. Ports
are Port1 (PoE in), Port2 (PoE out) and SFP1.

`GET /<page>.b` returns a JavaScript-like object. Strings use hex-encoded ASCII
in single quotes, numbers use `0x` hex, and IPv4 addresses are little-endian
uint32 (`192.168.10.4` is `0x040aa8c0`). POST editable page fields as
`text/plain` in the same format. Field IDs come from the device's own
gzip-compressed `engine.js`.

The field map used was:

- `sys.b`: `i05` identity; `i0a` address mode (0 DHCP with fallback, 1 static,
  2 DHCP only); `i09` static IP; `i1b` allow-from-VLAN; `i1c` PoE out mode
  (0 auto on, 1 force on, 2 off); `i1d` PoE out status (read-only); `i06`
  version (hex ASCII); `i0c` upgrade staged flag.
- `fwd.b`: `i1f` set-as-uplink port bitmask (SFP1 is `0x4`); `i15` VLAN mode
  per port (0 disabled, 1 optional, 2 strict); `i17` VLAN receive (0 any);
  `i18` default VLAN ID per port.
- `vlan.b`: rows with `i01` VLAN ID and `i02` member-port bitmask.
- `snmp.b`: `i01` enabled.
