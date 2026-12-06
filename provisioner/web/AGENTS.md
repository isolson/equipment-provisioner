# Web UI instructions

- Check `last_result` before `link_up` or `device_detected`, so link loss after config still shows "COMPLETE".
- Do not clear `last_result` or `checklist` in `_clear_port_state_on_disconnect()` without checking the three-minute post-provisioning grace period.
- Call `display.wake()` in device-detect callbacks without checking `display.is_sleeping()`. Native X DPMS may turn off the screen without changing `_sleeping`; `wake()` is idempotent.

For `provisioner/web/templates/`, read `.claude/skills/frontend-design/SKILL.md`. `STANDARDS.md` section 3 takes precedence. Also read `STANDARDS.md` for interface binding and VLAN isolation. Use [Fable UI review checks](https://github.com/isolson/agentic-processes/blob/master/docs/ui-review-checks.md) for mockups and pages.
