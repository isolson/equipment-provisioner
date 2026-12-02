# AP Configuration Selection Feature - Implementation Plan

## User Flow

1. The system detects the device.
2. The system provisions the device with the SM configuration.
3. Provisioning completes successfully.
4. The port card shows a "Configure as AP" button.
5. The operator selects the button. A dialog requests:
   - Tower number (1-99, displayed as tw01-tw99)
   - Direction: North / South / East / West (dropdown or buttons)
6. The system generates the names:
   - Hostname: `tw{tower:02d}-{direction}` (e.g., "tw05-north")
   - Systemname: same as hostname
   - SSID (device-specific):
     - **Tachyon**: Just the direction uppercase → `NORTH`, `SOUTH`, `EAST`, `WEST`
     - **Cambium**: Tower plus direction, such as `tw05-north` or `tw05-south`.
7. The system loads the AP mode template, renders the approved variables, and applies the configuration.
