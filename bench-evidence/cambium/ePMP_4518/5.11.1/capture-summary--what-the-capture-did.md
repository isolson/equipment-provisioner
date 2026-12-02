# Capture summary: ePMP 4518: upgrade at 5.10.4, factory reset, first-boot setup, config import (2026-09-02)

## What the capture did

- Unit: ePMP 4518 (SKU 53544) at 169.254.1.1, cabled to a laptop, starting on firmware 5.10.4.
- Login with the factory password, then the first-boot set_param wrote admin_password, wirelessInterfaceEncryptionKey, and crashReporterEnable.
- Firmware 5.11.1 uploaded with local_upload_image and polled with get_upload_status, then reboot. This is the upgrade path for firmware older than 5.11; upload_sw_image_local answered 404 on this firmware the same day.
- reset_to_def with mask=1 then reboot returned the unit to factory state (login with the factory password worked again).
- After the reset the UI ran set_param (wirelessInterfaceEncryptionKey, crashReporterEnable) and set_account_params (admin_password): the first-boot setup is two calls.
- config_import (multipart) applied the known-good SM export, then reboot. The UI reboots after import; the provisioner polls applyFinished instead.
- After one upgrade pass the banks read 5.11.1 and 5.10.4. A second pass fills the other bank.
- No config export was taken on the factory unit, so the 4518 no-config backup is still missing.
