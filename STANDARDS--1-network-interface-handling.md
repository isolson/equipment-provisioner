# Network Provisioner Development Standards

## 1. Network Interface Handling

### VLAN Isolation
- Each physical port maps to a dedicated VLAN interface (eth0.1991-eth0.1996 for ports 1-6)
- Devices on different ports MUST be completely isolated from each other
- Never assume traffic will route correctly based on IP alone

### Interface Binding
- **CRITICAL**: When making network connections to devices, you MUST bind to the specific interface, not just the local IP address
- Python's `socket.bind()` or aiohttp's `local_addr` parameter is NOT sufficient when multiple interfaces share the same subnet (e.g., 169.254.x.x link-local addresses)
- Use `SO_BINDTODEVICE` socket option or subprocess tools with `--interface` flag (e.g., `curl --interface eth0.1992`)
- Always pass the interface name through the handler chain - never lose track of which interface a device was discovered on

### Link-Local Addressing
- Devices use link-local addresses (169.254.x.x) which are interface-scoped
- The same IP (e.g., 169.254.1.1) may exist on multiple interfaces simultaneously
- Routing tables cannot distinguish between same-subnet destinations on different interfaces without explicit interface binding
