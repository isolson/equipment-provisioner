# Capture summary: ePMP 4616: upgrade 5.11.0 to 5.11.1, export, hand configuration in the UI, export (2026-09-02)

## Request sequence

| Time | Method | Path and form field names | Status |
| --- | --- | --- | --- |
| 19:51:49 | POST | `/cgi-bin/luci` username, password | 200 |
| 19:51:49 | POST | `/cgi-bin/luci/;stok=***/admin/test_connect` debug=true | 200 |
| 19:51:50 | POST | `/cgi-bin/luci/;stok=***/admin/get_param` act=config_regular, debug=true | 200 |
| 19:51:50 | POST | `/cgi-bin/luci/;stok=***/admin/get_single_radio_spectrum_result` debug=true | 200 |
| 19:51:55 | POST | `/cgi-bin/luci/;stok=***/admin/get_param` act=status, debug=true | 200 |
| 19:51:55 | POST | `/cgi-bin/luci/;stok=***/admin/get_single_radio_spectrum_result` debug=true | 200 |
| 19:51:59 | POST | `/cgi-bin/luci/;stok=***/admin/get_param` act=status, debug=true | 200 |
| | repeated | `/cgi-bin/luci/;stok=***/admin/get_param` x1 more | |
| 19:52:06 | POST | `/cgi-bin/luci/;stok=***/admin/upload_sw_image_local` file field: (multipart) | 200 |
| 19:52:09 | POST | `/cgi-bin/luci/;stok=***/admin/get_param` act=status, debug=true | 200 |
| | repeated | `/cgi-bin/luci/;stok=***/admin/get_param` x1 more | |
| 19:52:15 | POST | `/cgi-bin/luci/;stok=***/admin/upgrade_sw_image_local` type=device, debug=true | 200 |
| 19:52:16 | POST | `/cgi-bin/luci/;stok=***/admin/get_upgrade_status` type=device, debug=true | 200 |
| | repeated | `/cgi-bin/luci/;stok=***/admin/get_upgrade_status` x4 more | |
| 19:52:19 | POST | `/cgi-bin/luci/;stok=***/admin/get_param` act=status, debug=true | 200 |
| 19:52:19 | POST | `/cgi-bin/luci/;stok=***/admin/get_upgrade_status` type=device, debug=true | 200 |
| | repeated | `/cgi-bin/luci/;stok=***/admin/get_upgrade_status` x7 more | |
| 19:52:24 | POST | `/cgi-bin/luci/;stok=***/admin/get_param` act=status, debug=true | 200 |
| 19:52:24 | POST | `/cgi-bin/luci/;stok=***/admin/get_upgrade_status` type=device, debug=true | 200 |
| | repeated | `/cgi-bin/luci/;stok=***/admin/get_upgrade_status` x7 more | |
| 19:52:29 | POST | `/cgi-bin/luci/;stok=***/admin/get_param` act=status, debug=true | 200 |
| 19:52:30 | POST | `/cgi-bin/luci/;stok=***/admin/get_upgrade_status` type=device, debug=true | 200 |
| | repeated | `/cgi-bin/luci/;stok=***/admin/get_upgrade_status` x6 more | |
| 19:52:34 | POST | `/cgi-bin/luci/;stok=***/admin/get_param` act=status, debug=true | 200 |
| 19:52:34 | POST | `/cgi-bin/luci/;stok=***/admin/get_upgrade_status` type=device, debug=true | 200 |
| | repeated | `/cgi-bin/luci/;stok=***/admin/get_upgrade_status` x6 more | |
| 19:52:39 | POST | `/cgi-bin/luci/;stok=***/admin/get_param` act=status, debug=true | 200 |
| 19:52:39 | POST | `/cgi-bin/luci/;stok=***/admin/get_upgrade_status` type=device, debug=true | 200 |
| | repeated | `/cgi-bin/luci/;stok=***/admin/get_upgrade_status` x6 more | |
| 19:52:44 | POST | `/cgi-bin/luci/;stok=***/admin/get_param` act=status, debug=true | 200 |
| 19:52:44 | POST | `/cgi-bin/luci/;stok=***/admin/get_upgrade_status` type=device, debug=true | 200 |
| | repeated | `/cgi-bin/luci/;stok=***/admin/get_upgrade_status` x6 more | |
| 19:52:49 | POST | `/cgi-bin/luci/;stok=***/admin/get_param` act=status, debug=true | 200 |
| 19:52:49 | POST | `/cgi-bin/luci/;stok=***/admin/get_upgrade_status` type=device, debug=true | 200 |
| | repeated | `/cgi-bin/luci/;stok=***/admin/get_upgrade_status` x6 more | |
| 19:52:54 | POST | `/cgi-bin/luci/;stok=***/admin/get_param` act=status, debug=true | 200 |
| 19:52:54 | POST | `/cgi-bin/luci/;stok=***/admin/get_upgrade_status` type=device, debug=true | 200 |
| | repeated | `/cgi-bin/luci/;stok=***/admin/get_upgrade_status` x5 more | |
| 19:52:59 | POST | `/cgi-bin/luci/;stok=***/admin/get_param` act=status, debug=true | 200 |
| | repeated | `/cgi-bin/luci/;stok=***/admin/get_param` x1 more | |
| 19:53:05 | POST | `/cgi-bin/luci/;stok=***/admin/reboot` debug=true | 200 |
| 20:07:31 | POST | `/cgi-bin/luci` username, password | 200 |
| 20:07:31 | POST | `/cgi-bin/luci/;stok=***/admin/get_param_prior` debug=true | 200 |
| 20:07:35 | POST | `/cgi-bin/luci` username, password | 401 |
| | repeated | `/cgi-bin/luci` x2 more | |
| 20:07:51 | POST | `/cgi-bin/luci/;stok=***/admin/test_connect` debug=true | 200 |
| 20:07:51 | POST | `/cgi-bin/luci/;stok=***/admin/get_param` act=config_regular, debug=true | 200 |
| 20:07:52 | POST | `/cgi-bin/luci/;stok=***/admin/get_freq` cc, devmode, drivermode, debug=true | 200 |
| 20:07:52 | POST | `/cgi-bin/luci/;stok=***/admin/get_single_radio_spectrum_result` debug=true | 200 |
| | repeated | `/cgi-bin/luci/;stok=***/admin/get_single_radio_spectrum_result` x1 more | |
| 20:07:56 | POST | `/cgi-bin/luci/;stok=***/admin/get_param` act=status, debug=true | 200 |
| 20:08:04 | POST | `/cgi-bin/luci/;stok=***/admin/config_export` opts=json | 200 |
| 20:08:19 | POST | `/cgi-bin/luci/;stok=***/admin/get_param` act=status, debug=true | 200 |
| 20:08:22 | POST | `/cgi-bin/luci/;stok=***/admin/get_single_radio_spectrum_result` debug=true | 200 |
| 20:08:24 | POST | `/cgi-bin/luci/;stok=***/admin/get_param` act=status, debug=true | 200 |
| | repeated | `/cgi-bin/luci/;stok=***/admin/get_param` x15 more | |
| 20:09:57 | POST | `/cgi-bin/luci/;stok=***/admin/set_account_params` changed_elements, debug=true | 200 |
| 20:09:58 | POST | `/cgi-bin/luci/;stok=***/admin/get_param` act=status, debug=true | 200 |
| | repeated | `/cgi-bin/luci/;stok=***/admin/get_param` x1 more | |
| 20:09:59 | POST | `/cgi-bin/luci/;stok=***/admin/get_single_radio_spectrum_result` debug=true | 200 |
| 20:10:03 | POST | `/cgi-bin/luci/;stok=***/admin/get_param` act=status, debug=true | 200 |
| 20:10:07 | POST | `/cgi-bin/luci/;stok=***/admin/set_account_params` changed_elements, debug=true | 200 |
| 20:10:08 | POST | `/cgi-bin/luci/;stok=***/admin/get_param` act=status, debug=true | 200 |
| | repeated | `/cgi-bin/luci/;stok=***/admin/get_param` x1 more | |
| 20:10:09 | POST | `/cgi-bin/luci/;stok=***/admin/get_single_radio_spectrum_result` debug=true | 200 |
| 20:10:13 | POST | `/cgi-bin/luci/;stok=***/admin/get_param` act=status, debug=true | 200 |
| | repeated | `/cgi-bin/luci/;stok=***/admin/get_param` x2 more | |
| 20:10:27 | POST | `/cgi-bin/luci/;stok=***/admin/set_param` changed_elements, debug=true | 200 |
| 20:10:30 | POST | `/cgi-bin/luci/;stok=***/admin/get_single_radio_spectrum_result` debug=true | 200 |
| 20:10:33 | POST | `/cgi-bin/luci/;stok=***/admin/get_param` act=status, applyStatusNeeded=true, debug=true | 200 |
| | repeated | `/cgi-bin/luci/;stok=***/admin/get_param` x2 more | |
| 20:10:54 | POST | `/cgi-bin/luci/;stok=***/admin/get_single_radio_spectrum_result` debug=true | 200 |
| 20:10:59 | POST | `/cgi-bin/luci/;stok=***/admin/set_param` changed_elements, debug=true | 200 |
| 20:11:19 | POST | `/cgi-bin/luci/;stok=***/admin/get_param` act=status, applyStatusNeeded=true, debug=true | 200 |
| | repeated | `/cgi-bin/luci/;stok=***/admin/get_param` x1 more | |
| 20:11:20 | POST | `/cgi-bin/luci/;stok=***/admin/get_single_radio_spectrum_result` debug=true | 200 |
| | repeated | `/cgi-bin/luci/;stok=***/admin/get_single_radio_spectrum_result` x1 more | |
| 20:11:39 | POST | `/cgi-bin/luci/;stok=***/admin/get_param` act=status, debug=true | 200 |
| | repeated | `/cgi-bin/luci/;stok=***/admin/get_param` x4 more | |
| 20:12:03 | POST | `/cgi-bin/luci/;stok=***/admin/set_param` changed_elements, debug=true | 200 |
| 20:12:08 | POST | `/cgi-bin/luci/;stok=***/admin/get_param` act=status, applyStatusNeeded=true, debug=true | 200 |
| | repeated | `/cgi-bin/luci/;stok=***/admin/get_param` x1 more | |
| 20:12:09 | POST | `/cgi-bin/luci/;stok=***/admin/get_single_radio_spectrum_result` debug=true | 200 |
| 20:12:13 | POST | `/cgi-bin/luci/;stok=***/admin/get_param` act=status, debug=true | 200 |
| | repeated | `/cgi-bin/luci/;stok=***/admin/get_param` x3 more | |
| 20:12:29 | POST | `/cgi-bin/luci/;stok=***/admin/get_single_radio_spectrum_result` debug=true | 200 |
| 20:12:33 | POST | `/cgi-bin/luci/;stok=***/admin/get_param` act=status, debug=true | 200 |
| 20:12:41 | POST | `/cgi-bin/luci/;stok=***/admin/reboot` debug=true | 200 |
| 20:15:01 | POST | `/cgi-bin/luci` username, password | 200 |
| 20:15:02 | POST | `/cgi-bin/luci/;stok=***/admin/get_param_prior` debug=true | 200 |
| 20:15:04 | POST | `/cgi-bin/luci` username, password | 200 |
| 20:15:04 | POST | `/cgi-bin/luci/;stok=***/admin/test_connect` debug=true | 200 |
| 20:15:04 | device reports | `cambiumCurrentuImageIVersion` = `5.11.0` | |
| 20:15:04 | device reports | `cambiumCurrentuImageVersion` = `5.11.1` | |
| 20:15:04 | device reports | `cambiumDAVersion` = `2.105.48` | |
| 20:15:04 | device reports | `version` = `5.11.1` | |
| 20:15:04 | POST | `/cgi-bin/luci/;stok=***/admin/get_param` act=config_regular, debug=true | 200 |
| 20:15:05 | POST | `/cgi-bin/luci/;stok=***/admin/get_freq` cc, devmode, drivermode, debug=true | 200 |
| 20:15:05 | POST | `/cgi-bin/luci/;stok=***/admin/get_single_radio_spectrum_result` debug=true | 200 |
| 20:15:09 | POST | `/cgi-bin/luci/;stok=***/admin/config_export` opts=json | 200 |
| 20:15:09 | POST | `/cgi-bin/luci/;stok=***/admin/get_param` act=status, debug=true | 200 |
| | repeated | `/cgi-bin/luci/;stok=***/admin/get_param` x1 more | |
