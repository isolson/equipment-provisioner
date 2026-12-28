# Network Provisioner Development Standards

## 4. Security Requirements

### Credential Storage
- Never store credentials in code, templates, fixtures, or version control
- Store host environment secrets in `/etc/provisioner/provisioner.env` (root-owned, mode `0600`)
- Keep `/etc/provisioner/config.yaml` root-owned with mode `0600` (it can store host device credentials set via the web UI)
- Keep custom fallback credentials (`/var/lib/provisioner/repo/credentials.json`) and raw bench captures (`/var/lib/provisioner/bench-evidence/`) out of git with restricted permissions

### Network Security
- Provisioner operates on isolated per-port VLANs (`1991-1996`)
- Device traffic never crosses VLAN boundaries and devices never receive an internet path through the provisioner
- Outbound internet access from the host is optional and used only for firmware auto-downloads, configured ZTP/registry endpoints, or webhook notifications

### Input Validation
- Validate all user inputs before use
- Sanitize filenames and paths to prevent directory traversal
- Validate IP addresses and network parameters

### Firmware Handling
- Verify firmware checksums before upload
- Store firmware files with restricted permissions
- Log all firmware operations for audit trail
