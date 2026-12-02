# Vendor Hardware Notes

## Tachyon

### Config request shape

Tachyon uses HTTPS and a session token cookie.

- `GET /cgi.lua/config` returns the config document directly.
- `POST /cgi.lua/config` requires `{"data": <config-document>}`.
- A raw config document returns HTTP 400 with a configuration conversion error.
- The device can return HTTP 200 with an error object. Check the response body.
- Read the config after apply and compare non-secret fields.

The 2026-08-31 TNA-303L-65 HAR contains an accepted config POST with the
`data` wrapper. The handler applies this wrapper on both transport paths.
