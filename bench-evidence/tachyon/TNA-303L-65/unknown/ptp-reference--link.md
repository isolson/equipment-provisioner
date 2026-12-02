# TNA-303L-65 customer-network PTP reference (2026-09-27)

## Link

| Setting | Path | Value |
|---|---|---|
| Role | `wireless.radios.wlan0.vaps[0].mode` | `ap` |
| PTP mode | `wireless.radios.wlan0.vaps[0].ptp` | `true` |
| Channel | `wireless.radios.wlan0.channel.number` | `3` |
| Automatic channel | `wireless.radios.wlan0.channel.auto` | `false` |
| Channel width | `wireless.radios.wlan0.channel.width` | `2160` (MHz) |
| Data rate | `wireless.radios.wlan0.datarate` | automatic |
| Transmit power | `wireless.radios.wlan0.txpower` | `14` |
| Sensitivity | `wireless.radios.wlan0.sensitivity` | `high` |
| Link security | `wireless.radios.wlan0.vaps[0].security.mode` | `wpapsk` |
| SM profile list | `wireless.radios.wlan0.vaps[0].sta_profiles.enabled` | `false` |
| Country | `wireless.country` | `US` |

The channel is per link, not fleet policy. Two links in sight of each other need different channels.

The export still holds the 4 fleet SM profiles, with profile use turned off.
