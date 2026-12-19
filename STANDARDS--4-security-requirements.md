# Network Provisioner Development Standards

## 4. Security Requirements

### Credential Storage
- Never store credentials in code or version control
- Use the secrets management system (`/var/lib/provisioner/secrets/`)
- Credentials file permissions: 600 (owner read/write only)

### Network Security
- Provisioner operates on isolated management VLANs
- Device traffic never crosses VLAN boundaries
- No internet access required or expected from provisioner

### Input Validation
- Validate all user inputs before use
- Sanitize filenames and paths to prevent directory traversal
- Validate IP addresses and network parameters

### Firmware Handling
- Verify firmware checksums before upload
- Store firmware files with restricted permissions
- Log all firmware operations for audit trail
