# Self-heal reboot lab proof

Run this proof after merge on the operator bench. Do not run it against a
customer radio. The target is a Cambium ePMP 4518 SM on firmware 5.11.1.

## Steps

1. Confirm the bench radio is isolated and reachable from the provisioner
   host. Record its model and firmware before the action.
2. Run `provisioner-cli reboot-verify <bench-ip> --type cambium --dry-run` with the
   approved bench credentials supplied through the normal credential method.
3. Confirm the result is `verified`, both firmware read-backs match, and the
   radio did not reboot.
4. Run `provisioner-cli reboot-verify <bench-ip> --type cambium --timeout 180`
   with the approved bench credentials.
5. Confirm the result is `verified`, the radio returns within 180 seconds, and
   both firmware read-backs match the recorded version.
6. Save the command output, timestamps, target model and firmware, and the
   observed return time in the secure bench evidence location. Do not record
   credentials or include them in logs.

The expected reboot result has status `verified`, a duration for each completed
phase, and equal values for `device_info_firmware` and `firmware_version`. A
timeout is `unknown`; a failed reboot command, missing return, or mismatched
read-back is not a pass.

## PR evidence

After the operator run, add this line to the PR thread with the actual commit,
target, versions, scenario, and evidence link:

`Bench: <SHA> | Cambium ePMP 4518 SM | 5.11.1 | self-heal reboot and dry-run | PASS | <log link>`
