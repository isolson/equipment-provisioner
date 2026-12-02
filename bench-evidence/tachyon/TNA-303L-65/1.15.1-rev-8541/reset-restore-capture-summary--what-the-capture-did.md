# Capture summary: TNA-303L-65: config restore, factory reset, first-boot, export, config restore on 1.15.1 (2026-09-02)

## What the capture did

- Unit: the bench TNA-303L-65 at 169.254.1.1 on 1.15.1 rev 8541, cabled to a laptop. Times in the table are UTC; local is UTC minus five.
- 15:26 local: export of the populated post-migration configuration (4 SM profiles, 3 users, remote syslog target, SNMPv3 encryption mode). Filed as before-reset.device-backup.tar.
- 15:41 local: POST /cgi.lua/config with loginUpdate (password change), POST /cgi.lua/snapshot, then POST /cgi.lua/config with the full populated configuration (4 profiles, 3 users, syslog target present in the request).
- 15:42 local: POST /cgi.lua/reset is the factory reset. The device dropped the session, answered 401 until the first-boot login page returned.
- 15:44 local: first-boot POST /cgi.lua/config with loginUpdate (admin password), login, POST /cgi.lua/snapshot with a cfg form (the export), then POST /cgi.lua/config with the full populated configuration again. The 15:44:32 export was taken seven seconds before that restore, so it is the exact post-reset no-config backup on 1.15.1: 0 profiles, 1 user, no syslog target. Filed as after-reset-restore.device-backup.tar and reduced to the no-config fixture.
- No export exists after the 15:44:39 restore. Whether the restore keeps the 4 profiles on 1.15.1 is still unproven; one more export from the unit settles it.
- Endpoint facts: POST /cgi.lua/reset (factory reset), POST /cgi.lua/config with loginUpdate (first-boot password), POST /cgi.lua/snapshot (export), POST /cgi.lua/config with data (full apply), GET /cgi.lua/bootbank and /cgi.lua/firmwares (bank state).
