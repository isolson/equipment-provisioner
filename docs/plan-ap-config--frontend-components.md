# AP Configuration Selection Feature - Implementation Plan

## Frontend Components

### 1. Port Card Enhancement

After successful provisioning, show:
```
[Configure as AP]  [Re-provision]
```

### 2. AP Config Modal

```
┌─────────────────────────────────────┐
│  Configure as Access Point          │
├─────────────────────────────────────┤
│                                     │
│  Tower Number: [___] (1-99)         │
│                                     │
│  Direction:                         │
│    [North] [South] [East] [West]    │
│                                     │
│  Preview:                           │
│    Hostname: tw05-north             │
│    SSID: NORTH (Tachyon)            │
│                                     │
│  [Cancel]            [Apply Config] │
└─────────────────────────────────────┘
```

### 3. Progress/Result Display

Show spinner during config apply, then success/error message.
