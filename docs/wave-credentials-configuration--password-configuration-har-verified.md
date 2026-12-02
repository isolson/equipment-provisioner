# Ubiquiti Wave Device Configuration

## Password Configuration (HAR Verified)

Wave devices use a dedicated user endpoint for password changes. The password is sent in **cleartext** - the device handles hashing internally.

### API Endpoint
```
PUT /api/v1.0/system/users
x-auth-token: <token>
Content-Type: application/json

{
  "username": "ubnt",
  "displayName": "ubnt",
  "password": "newpassword",
  "readOnly": false
}
```

### Response on Success
```json
{
  "readOnly": false,
  "sshKeys": [],
  "username": "ubnt"
}
```

Note: The response does NOT include the password - it's stored internally as a hash.

### Key Points
- **Cleartext password** - No need to hash; device handles it
- **No reboot required** - Password takes effect immediately
- **Separate from config** - Users are managed via `/system/users`, not `/system/airos/configuration`
