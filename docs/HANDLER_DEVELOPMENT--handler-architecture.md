# Handler Development Guide

## Handler Architecture

Each vendor handler inherits from `BaseHandler` and implements vendor-specific API communication.

See [Vendor Hardware Notes](VENDOR_HARDWARE_NOTES.md) for verified vendor API shapes,
firmware behavior, and bench recovery notes.

```
provisioner/handlers/
├── base.py          # Base class with provisioning orchestration + property defaults
├── cambium.py       # Cambium Networks (ePMP, Force)
├── mikrotik.py      # MikroTik RouterOS (SSH-based)
├── tachyon.py       # Tachyon Networks (TNA APs)
├── tarana.py        # Tarana Wireless (gRPC-web)
├── ubiquiti.py      # Ubiquiti (Wave + AirOS)
└── mock.py          # Mock handler for testing
```
