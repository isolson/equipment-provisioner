# Network Provisioner Development Standards

## 5. Code Organization

### Directory Structure
```
provisioner/
├── handlers/          # Vendor-specific device handlers
│   ├── base.py       # Base handler interface
│   ├── cambium.py    # Cambium device handler
│   ├── tarana.py     # Tarana device handler
│   └── tachyon.py    # Tachyon device handler
├── web/              # Web UI and API
│   ├── api.py        # REST API endpoints
│   └── templates/    # HTML templates
├── port_manager.py   # Port/VLAN management
├── device_db.py      # Device database
└── github_sync.py    # Config/firmware sync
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
