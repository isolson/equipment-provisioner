# Network Provisioner Development Standards

## 8. Common Pitfalls (All Vendors)

### Avoid These Mistakes
1. **Assuming routing works**: Always explicitly bind to interface
2. **Hardcoding IPs**: Devices may have different IPs in different states
3. **Ignoring timeouts**: Network operations need appropriate timeouts
4. **Blocking the event loop**: Use async I/O for all network operations
5. **Losing interface context**: Always pass interface through the call chain
6. **Small touch targets**: Test button sizes on actual touchscreen
7. **Vendor-specific code in shared modules**: Keep vendor logic isolated
8. **Breaking the post-config link-loss pattern**: Devices using `config_after_all_firmware` go unreachable after config apply. The port manager's grace period preserves `last_result`/`checklist`, and the UI checks `last_result` before `link_up`. See `docs/HANDLER_DEVELOPMENT.md` "Post-Config Link Loss" for the full chain

---

*Last updated: 2026-04-09*
*Review this document when making architectural changes or adding new device support.*
