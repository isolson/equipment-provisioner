# Capture summary: TNA-303L-65: config restore, factory reset, first-boot, export, config restore on 1.15.1 (2026-09-02)

## Request sequence

| Time | Method | Path and form field names | Status |
| --- | --- | --- | --- |
| 23:59:59 |  | `/ws.lua/heartbeat`  | 0 |
| 23:59:59 |  | `/ws.lua/notify`  | 0 |
| 23:59:59 |  | `/ws.lua/periodic_stats`  | 0 |
| 23:59:59 |  | `/ws.lua/notify`  | 0 |
| 23:59:59 |  | `/ws.lua/heartbeat`  | 0 |
| 23:59:59 |  | `/ws.lua/periodic_stats`  | 0 |
| 23:59:59 |  | `/ws.lua/heartbeat`  | 0 |
| 23:59:59 |  | `/ws.lua/notify`  | 0 |
| 23:59:59 |  | `/ws.lua/periodic_stats`  | 0 |
| 20:41:09 | POST | `/cgi.lua/config` json:address,ageing_time,alias,alias6,alt_local_ip,antenna,auto,autoneg,block_mgmt_access,block_rogue_servers_enabled,boresight_lock,broadcast | 200 |
| 20:41:12 | DELETE | `/cgi.lua/login`  | 200 |
| 20:41:18 | POST | `/cgi.lua/login` json:password,username | 200 |
| 20:41:18 | GET | `/cgi.lua/status`  | 200 |
| 20:41:18 | GET | `/cgi.lua/config`  | 200 |
| 20:41:18 | GET | `/cgi.lua/capabilities`  | 200 |
| 20:41:18 | GET | `/cgi.lua/config`  | 200 |
| 20:41:18 | GET | `/ws.lua/notify`  | 101 |
| 20:41:18 | GET | `/ws.lua/periodic_stats`  | 101 |
| 20:41:18 | GET | `/cgi.lua/status`  | 200 |
| | repeated | `/cgi.lua/status` x2 more | |
| 20:41:18 | GET | `/cgi.lua/bootbank`  | 200 |
| 20:41:18 | GET | `/cgi.lua/firmwares`  | 200 |
| 20:41:18 | GET | `/ws.lua/heartbeat`  | 101 |
| 20:41:18 | GET | `/cgi.lua/events`  | 200 |
| 20:41:18 | GET | `/cgi.lua/lapse`  | 200 |
| 20:41:32 | POST | `/cgi.lua/snapshot` file field: (multipart) | 200 |
| 20:41:34 | POST | `/cgi.lua/config` json:address,addresses,ageing_time,alias,alias6,alt_local_ip,autoneg,autoupdate,block_mgmt_access,block_rogue_servers_enabled,broadcast,carrier_drop | 200 |
| 20:41:35 | GET | `/cgi.lua/status`  | 200 |
| 20:41:35 | GET | `/cgi.lua/events`  | 200 |
| 20:41:37 | GET | `/cgi.lua/login`  | 0 |
| 20:41:38 | GET | `/cgi.lua/bootbank`  | 0 |
| 20:41:38 | GET | `/cgi.lua/firmwares`  | 0 |
| 20:41:42 | GET | `/ws.lua/heartbeat`  | 101 |
| 20:41:43 | GET | `/ws.lua/notify`  | 101 |
| 20:41:44 | GET | `/cgi.lua/login`  | 200 |
| 20:41:45 | GET | `/ws.lua/periodic_stats`  | 101 |
| 20:41:51 | DELETE | `/cgi.lua/login`  | 200 |
| 20:41:55 | POST | `/cgi.lua/login` json:password,username | 200 |
| 20:41:55 | GET | `/cgi.lua/status`  | 200 |
| 20:41:55 | GET | `/cgi.lua/config`  | 200 |
| | repeated | `/cgi.lua/config` x1 more | |
| 20:41:55 | GET | `/cgi.lua/status`  | 200 |
| | repeated | `/cgi.lua/status` x2 more | |
| 20:41:55 | GET | `/ws.lua/notify`  | 101 |
| 20:41:55 | GET | `/ws.lua/periodic_stats`  | 101 |
| 20:41:56 | GET | `/cgi.lua/events`  | 200 |
| 20:41:56 | GET | `/cgi.lua/bootbank`  | 200 |
| 20:41:56 | GET | `/cgi.lua/firmwares`  | 200 |
| 20:41:56 | GET | `/cgi.lua/lapse`  | 200 |
| 20:41:56 | GET | `/ws.lua/heartbeat`  | 101 |
| 20:42:01 | POST | `/cgi.lua/reset`  | 200 |
| 20:42:16 | GET | `/cgi.lua/status`  | 0 |
| 20:42:16 | GET | `/cgi.lua/bootbank`  | 0 |
| 20:42:16 | GET | `/cgi.lua/firmwares`  | 0 |
| 20:42:36 | GET | `/cgi.lua/status`  | 0 |
| 20:42:36 | GET | `/cgi.lua/bootbank`  | 0 |
| 20:42:36 | GET | `/cgi.lua/firmwares`  | 0 |
| 20:42:56 | GET | `/cgi.lua/status`  | 401 |
| 20:42:56 | GET | `/cgi.lua/bootbank`  | 401 |
| 20:42:56 | GET | `/cgi.lua/firmwares`  | 401 |
| 20:43:01 | GET | `/cgi.lua/login`  | 200 |
| 20:43:01 | GET | `/index.html`  | 304 |
| 20:43:01 | GET | `/app.jsx`  | 304 |
| 20:43:01 | GET | `/cgi.lua/login`  | 200 |
| 20:44:07 | POST | `/cgi.lua/login` json:password,username | 200 |
| 20:44:07 | GET | `/cgi.lua/config`  | 200 |
| | repeated | `/cgi.lua/config` x3 more | |
| 20:44:17 | POST | `/cgi.lua/config` json:address,ageing_time,alias,alias6,alt_local_ip,antenna,auto,autoneg,block_mgmt_access,block_rogue_servers_enabled,boresight_lock,broadcast | 200 |
| 20:44:19 | DELETE | `/cgi.lua/login`  | 200 |
| 20:44:21 | POST | `/cgi.lua/login` json:password,username | 200 |
| 20:44:21 | GET | `/cgi.lua/status`  | 200 |
| 20:44:21 | GET | `/cgi.lua/config`  | 200 |
| 20:44:21 | GET | `/cgi.lua/capabilities`  | 200 |
| 20:44:21 | GET | `/cgi.lua/config`  | 200 |
| 20:44:21 | GET | `/ws.lua/notify`  | 101 |
| 20:44:21 | GET | `/ws.lua/periodic_stats`  | 101 |
| 20:44:22 | GET | `/cgi.lua/status`  | 200 |
| | repeated | `/cgi.lua/status` x2 more | |
| 20:44:22 | GET | `/cgi.lua/bootbank`  | 200 |
| 20:44:22 | GET | `/cgi.lua/firmwares`  | 200 |
| 20:44:22 | GET | `/ws.lua/heartbeat`  | 101 |
| 20:44:22 | GET | `/cgi.lua/events`  | 200 |
| 20:44:22 | GET | `/cgi.lua/lapse`  | 200 |
| 20:44:37 | POST | `/cgi.lua/snapshot` cfg file field: (multipart) | 200 |
| 20:44:39 | POST | `/cgi.lua/config` json:address,addresses,ageing_time,alias,alias6,alt_local_ip,autoneg,autoupdate,block_mgmt_access,block_rogue_servers_enabled,broadcast,carrier_drop | 200 |
| 20:44:40 | GET | `/cgi.lua/status`  | 200 |
| 20:44:40 | GET | `/cgi.lua/events`  | 200 |
| 20:44:41 | GET | `/cgi.lua/login`  | 0 |
| 20:44:42 | GET | `/cgi.lua/bootbank`  | 0 |
| 20:44:42 | GET | `/cgi.lua/firmwares`  | 0 |
| 20:44:47 | GET | `/ws.lua/heartbeat`  | 101 |
| 20:44:47 | GET | `/ws.lua/notify`  | 101 |
| 20:44:48 | GET | `/cgi.lua/login`  | 200 |
| 20:44:49 | GET | `/ws.lua/periodic_stats`  | 101 |
| 20:44:58 | DELETE | `/cgi.lua/login`  | 200 |
