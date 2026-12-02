# Ubiquiti Wave Device Configuration

## Implementation Plan for set_password()

```python
async def set_password(self, new_password: str, username: str = None) -> bool:
    """Change the device password.

    For Wave devices, this updates the user credentials via the
    configuration API.
    """
    if self._api_style != "wave":
        return False

    target_user = username or self.credentials.get("username", "ubnt")

    # Approach 1: Try dedicated user password endpoint (if exists)
    try:
        result = await self._api_post(
            "/api/v1.0/user/password",
            {
                "username": target_user,
                "currentPassword": self.credentials.get("password"),
                "newPassword": new_password,
            }
        )
        if result.get("error", 0) == 0:
            logger.info(f"Password changed for {target_user}")
            self.credentials["password"] = new_password
            return True
    except Exception:
        pass

    # Approach 2: Config-based password change
    try:
        # Get current config
        config = await self._get_config()

        # Generate password hash
        import crypt
        password_hash = crypt.crypt(new_password, crypt.mksalt(crypt.METHOD_SHA512))

        # Update user password in config
        if "users" in config:
            for user in config["users"]:
                if user.get("name") == target_user:
                    user["password"] = password_hash
                    break
        else:
            # Create users section
            config["users"] = [{"name": target_user, "password": password_hash}]

        # Apply config
        if await self.apply_config(config):
            logger.info(f"Password changed for {target_user} via config")
            self.credentials["password"] = new_password
            return True

    except Exception as e:
        logger.error(f"Failed to change password: {e}")

    return False
```
