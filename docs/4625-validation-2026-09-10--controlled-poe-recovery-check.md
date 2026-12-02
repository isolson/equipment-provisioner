# Force 4625 bench validation — 2026-09-10

## Controlled PoE recovery check

A subsequent controlled test confirmed recovery. Automatic provisioning was
paused and the diagnostic browsers were closed. With `ether5` PoE off for ten
seconds, the switch reported link down and an interface-bound HTTP probe no
longer received a response. PoE was restored to `auto-on`. After boot, one
fresh factory login succeeded and authenticated configuration readback worked;
the banks still reported 5.9.0 and 5.9.2. The test session was explicitly
logged out. Evidence is in `verified-power-cycle.private.json`,
`after-verified-cycle.private.json`, and `after-verified-cycle-summary.json`.

The earlier browser retries did not isolate the interval between reboot and
new session creation. They must not be cited as evidence that a real PoE
restart fails to clear session exhaustion. Recovery SOP: pause automated
clients, close diagnostic browsers, verify both power/link loss and loss of
device reachability, restore power, wait for boot, then verify a single fresh
login and readback before resuming other clients. This recovery check does
not establish firmware-upgrade or provisioning success.

Private captures and deployment hashes:
`/var/lib/provisioner/bench-evidence/cambium/ePMP-4625/live-2026-09-10/`.
The earlier port identification/reset records are under the sibling private
`port5-identification-2026-09-10` directory at the evidence root.

This model is **not qualified**: successful dual-bank upgrade, baseline/secrets
readback, fresh standard-login/default-login rejection, AP/VLAN/traffic and
cold-power persistence remain acceptance gates. Do not mark it passed based
on model detection, an upload response, or software tests.
