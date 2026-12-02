# Business wired profiles — hEX S bench release

## Advanced management

**RoMON** is opt-in, limited to ether3. The wildcard entry forbids all other
ports. The provisioner creates and stores a per-device secret before enabling
it. A peer needs that same secret; it is not the fleet-wide RoMON domain secret.
RoMON is off at the end of the bench tests.

**Prepare and store a WireGuard key** creates the disabled `wg-management`
interface and stores its key pair. Repeating the operation retains the same
key. The UI displays only the public key. The private key and RoMON secret
live in `/var/lib/provisioner/device-secrets/mikrotik/`, in mode-0600 files under
a mode-0700 directory, named by a hash of device serial. Back up that private
store using the host's secret-handling process; never commit or include it in
HAR exports.

No tunnel peer, tunnel address, route or default-route change is created.
Ops [issue #666](https://github.com/sixtyops/treehouse-architecture/issues/666)
tracks the management concentrator separately from the existing exit VPN.
An endpoint, public peer key, assigned tunnel address and allowed management
prefixes are required before enabling a tunnel. Reachability to syslog/NTP must
be verified over the actual deployment path.
