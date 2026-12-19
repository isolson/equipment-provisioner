# Network Provisioner Development Standards

## 6. Testing Requirements

### Before Deployment
- Test with actual hardware when possible
- Verify interface binding works correctly
- Test concurrent operations on multiple ports
- Verify UI at target screen resolution

### Device Testing Checklist
- [ ] Device detection works
- [ ] Login/authentication succeeds
- [ ] Device info retrieval works
- [ ] Config backup works
- [ ] Config apply works (if implemented)
- [ ] Firmware upload works
- [ ] Firmware activation works
- [ ] Device reboot and reconnection works
