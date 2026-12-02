# TNA-303L-65 bench validation — 2026-09-09

## Remaining acceptance checks

0. Root credential factory provisioning and independent authentication passed
   in run 5. Final power-removal persistence passed on 2026-09-10.

1. Validate association and management VLAN 12 DHCP/reachability against a
   compatible AP. The bench's isolation interfaces alone do not prove this.
2. Final full PoE power-cycle persistence passed on 2026-09-10. The earlier
   heat report remains an unmeasured observation, not a thermal qualification.
3. Test the final revision's complete upgrade path from the older firmware if
   qualifying migration as well as configuration on 1.15.1.
4. Finish the required network/persistence checks before recording `fresh->sm`
   as fully qualified. The captured factory configuration run is a scoped pass.

Do not treat a dashboard pass, browser capture, or recovery-only run as all of
these checks. Record the scope and outcome of each run separately.
