# Bench Evidence SOP

## Current Cambium bench records

Known-good SM export records exist for `ePMP 4518` and `ePMP 4616` on `5.11.1`
(`fixture_witness: baseline`) and for `Force 300-25` on `5.11.1`
(`fixture_witness: role`). Their `values` maps are the source for the family
SM baselines and the handler role table. The `ePMP 4518` record also has a
factory no-config backup (5.10.4, after only the forced first-boot password
and WPA2 key). It proves the factory radio role is already SM, that antenna
gain and GPS priority are hardware defaults, and that nine fleet-policy
fields differ at factory, so a clean-device result cannot pass by accident.
No bench transition is recorded yet, so no Cambium post-provision mode is
offered. The Force 300-25 record also indexes the reset process HAR.
