# AP Configuration Selection Feature - Implementation Plan

## Implementation Order

1. **Phase 1: Backend**
   - [ ] Create `ap_config.py` module with template loading/rendering
   - [ ] Add API endpoint `/api/ports/{port}/apply-mode`
   - [ ] Add reconnect logic for idle devices

2. **Phase 2: Config Templates**
   - [ ] Create example AP config template for Tachyon
   - [ ] Create example AP config template for Cambium
   - [ ] Document template variable syntax

3. **Phase 3: Frontend**
   - [ ] Add "Configure as AP" button to port card (post-provisioning)
   - [ ] Create AP config modal component
   - [ ] Wire up API call and result handling

4. **Phase 4: Testing**
   - [ ] Test with Tachyon device
   - [ ] Test with Cambium device
   - [ ] Test error cases (no template, device offline, invalid input)
