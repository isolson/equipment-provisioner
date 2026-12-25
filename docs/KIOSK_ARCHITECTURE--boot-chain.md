# Kiosk Architecture

## Boot chain

```
┌──────────────────────────────────────────────────────────────────┐
│ 1. getty@tty1.service → autologin as `kiosk` user                │
│    /etc/systemd/system/getty@tty1.service.d/autologin.conf       │
└────────────────────┬─────────────────────────────────────────────┘
                     │
                     ▼
┌──────────────────────────────────────────────────────────────────┐
│ 2. /home/kiosk/.bash_profile → `exec startx -- -nocursor`        │
└────────────────────┬─────────────────────────────────────────────┘
                     │
                     ▼
┌──────────────────────────────────────────────────────────────────┐
│ 3. startx → reads .xinitrc → `exec openbox-session`              │
└────────────────────┬─────────────────────────────────────────────┘
                     │
                     ▼
┌──────────────────────────────────────────────────────────────────┐
│ 4. openbox autostart                                             │
│    /home/kiosk/.config/openbox/autostart                         │
│    - Configures X DPMS (2 min blank / 5 min off)                 │
│    - Hides cursor via unclutter                                  │
│    - Waits for http://localhost:8080/                            │
│    - Launches chromium --kiosk with Web Bluetooth enabled        │
└──────────────────────────────────────────────────────────────────┘
```

The kiosk does not use a display manager such as LightDM or GDM. The Xorg
authorization file is at `/tmp/serverauth.XXXXXX` and changes for each session.
Do not hardcode `XAUTHORITY`.

### Same-uid X access

This X server accepts local connections from the same uid **without** `XAUTHORITY` set. That's why every helper just does:

```bash
sudo -u kiosk env DISPLAY=:0 <xclient>
```

No authorization file is required. The `provisioner-web` service runs as root
and uses the same `sudo` transition. See [Display sleep/wake](KIOSK_ARCHITECTURE--display-sleepwake.md).
