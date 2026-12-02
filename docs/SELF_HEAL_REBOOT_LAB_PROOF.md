# Self-heal reboot lab proof

Run this proof after merge on the operator bench. Do not run it against a
customer radio. The target is a Cambium ePMP 4518 SM on firmware 5.11.1.

## Steps

1. Confirm the bench radio is isolated and reachable from the provisioner
   host. Record its model and firmware before the action.
2. Run `provisioner-cli reboot-verify <bench-ip> --type cambium --dry-run` with the
   approved bench credentials supplied through the normal credential method.
3. Confirm the result is `verified` and the snapshot records the radio serial
   or MAC address and firmware. The radio must not reboot.
4. Run `provisioner-cli reboot-verify <bench-ip> --type cambium --timeout 180`
   with the approved bench credentials.
5. Confirm the result is `verified`, the radio returns within 180 seconds, and
   the action logs in again. Confirm the returned serial or MAC address and
   both firmware read-backs match the snapshot.
6. Save the command output, timestamps, target model and firmware, and the
   observed return time in the secure bench evidence location. Do not record
   credentials or include them in logs.

The expected reboot result has status `verified`, a pre-action snapshot, a
duration for each completed phase, and matching identity and firmware values.
A timeout or unconfirmed reboot request is `unknown`. A missing return,
re-login failure, or mismatched identity or firmware is not a pass.

The handler wait methods check readiness but do not restore the saved session.
Cambium checks ping, web, and login-ready status. MikroTik opens a fresh SSH
connection to check authentication, then closes it. Tarana checks an
authenticated gNMI request. Tachyon and Ubiquiti check ping and web readiness.
The self-heal action calls `connect()` after the wait for every handler before
it reads the returned radio.

## PR evidence

After the operator run, add this line to the PR thread with the actual commit,
target, versions, scenario, and evidence link:

`Bench: <SHA> | Cambium ePMP 4518 SM | 5.11.1 | self-heal reboot and dry-run | PASS | <log link>`
