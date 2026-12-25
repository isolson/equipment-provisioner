# Network Provisioner Development Standards

## 5. Code Organization

### Directory Structure
```
provisioner/
├── handlers/              # Vendor-specific device handlers
│   ├── base.py            # Base handler interface and shared flow
│   ├── cambium.py         # Cambium device handler
│   ├── evolution_digital.py # Evolution Digital passive handler
│   ├── mikrotik.py        # MikroTik RouterOS & Netinstall handler
│   ├── mikrotik_business.py # MikroTik business wired-mode helper
│   ├── tachyon.py         # Tachyon device handler
│   ├── tarana.py          # Tarana device handler
│   ├── ubiquiti.py        # Ubiquiti Wave & AirOS handler
│   └── mock.py            # Mock handler for testing
├── firmware_sources/      # Vendor firmware downloaders
├── web/                   # Web UI, REST API, WebSocket
│   ├── api.py             # REST API endpoints
│   ├── app.py             # FastAPI application and page routes
│   ├── network_modes.py   # Wired network-mode API and page
│   ├── snapshots.py       # Redacted snapshot API
│   ├── websocket.py       # Real-time WebSocket broadcaster
│   └── templates/         # HTML templates
├── vendor_registry.py     # Single VendorSpec registration source
├── port_manager.py        # Port/VLAN state machine and BOOTP listeners
├── config_resolver.py     # Layer/overlay config resolution
├── config_store.py        # Local template and credential asset store
└── db.py                  # SQLite job history database
```

### Naming Conventions
- Handlers: `{Vendor}Handler` (e.g., `TaranaHandler`)
- API endpoints use the `/api/{resource}/{action}` format.
- Config files: `{vendor}-{serial}.json`

### Error Handling
- Log all errors with sufficient context for debugging
- Include device IP, interface, and operation in error messages
- Never silently swallow exceptions
- Provide user-friendly error messages in UI

### Logging
- Use structured logging with consistent format
- Log levels: DEBUG for development, INFO for operations, ERROR for failures
- Include timestamp, component, and context in all log messages
