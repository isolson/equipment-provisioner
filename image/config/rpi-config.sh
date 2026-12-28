#!/bin/bash
#
# Raspberry Pi platform-specific configuration
#
# Sourced by build.sh after chroot installation.
# Expects: $ROOTFS, $BOOT_DIR, $KIOSK, $PLATFORM
#

log_info "Applying Raspberry Pi configuration"

# Enable SSH on first boot
touch "${BOOT_DIR}/ssh"
log_info "SSH enabled"

# Set hostname
echo "provisioner" > "${ROOTFS}/etc/hostname"
sed -i 's/raspberrypi/provisioner/g' "${ROOTFS}/etc/hosts" 2>/dev/null || true
log_info "Hostname set to 'provisioner'"

# Configure initial user without a hardcoded default password.
if [[ -n "${PROVISIONER_PI_PASSWORD_HASH:-}" ]]; then
    printf 'pi:%s\n' "${PROVISIONER_PI_PASSWORD_HASH}" > "${BOOT_DIR}/userconf.txt"
    chmod 600 "${BOOT_DIR}/userconf.txt"
    log_info "Initial user password hash written from build environment"
else
    log_info "No build-time password hash set; configure SSH key via PROVISIONER_SSH_PUBKEY or console login"
fi

if [[ -n "${PROVISIONER_SSH_PUBKEY:-}" ]]; then
    install -d -m 700 "${ROOTFS}/home/pi/.ssh"
    printf '%s\n' "${PROVISIONER_SSH_PUBKEY}" > "${ROOTFS}/home/pi/.ssh/authorized_keys"
    chmod 600 "${ROOTFS}/home/pi/.ssh/authorized_keys"
    chroot "$ROOTFS" chown -R pi:pi /home/pi/.ssh 2>/dev/null || true
    log_info "Authorized SSH key installed for pi"
fi

# Enforce key-based SSH authentication on built images.
install -d -m 755 "${ROOTFS}/etc/ssh/sshd_config.d"
cat > "${ROOTFS}/etc/ssh/sshd_config.d/90-provisioner-hardening.conf" << 'EOF'
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
EOF
chmod 644 "${ROOTFS}/etc/ssh/sshd_config.d/90-provisioner-hardening.conf"

# HDMI display settings for 7" touchscreen (kiosk mode)
if [[ "$KIOSK" == true ]]; then
    CONFIG_TXT="${BOOT_DIR}/config.txt"
    if [[ -f "$CONFIG_TXT" ]]; then
        cat >> "$CONFIG_TXT" << 'EOF'

# Provisioner display settings (7" touchscreen)
hdmi_force_hotplug=1
hdmi_group=2
hdmi_mode=87
hdmi_cvt=1024 600 60 6 0 0 0
max_usb_current=1
EOF
        log_info "HDMI display configured for 7\" touchscreen"
    fi
fi

# Ensure SSH service is enabled
chroot "$ROOTFS" systemctl enable ssh 2>/dev/null || true

log_info "Raspberry Pi configuration complete"
