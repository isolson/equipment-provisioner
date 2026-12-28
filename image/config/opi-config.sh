#!/bin/bash
#
# Orange Pi platform-specific configuration
#
# Sourced by build.sh after chroot installation.
# Expects: $ROOTFS, $BOOT_DIR, $KIOSK, $PLATFORM
#

log_info "Applying Orange Pi / Armbian configuration"

# Disable Armbian's first-run wizard (conflicts with ours)
rm -f "${ROOTFS}/root/.not_logged_in_yet"
log_info "Disabled Armbian first-run wizard"

# Configure root login without a hardcoded default password.
if [[ -n "${PROVISIONER_ROOT_PASSWORD_HASH:-}" ]]; then
    printf 'root:%s\n' "${PROVISIONER_ROOT_PASSWORD_HASH}" | chroot "$ROOTFS" chpasswd -e
    log_info "Root password hash applied from build environment"
else
    chroot "$ROOTFS" passwd -l root 2>/dev/null || true
    log_info "Root password locked (set PROVISIONER_SSH_PUBKEY or PROVISIONER_ROOT_PASSWORD_HASH at build time)"
fi

if [[ -n "${PROVISIONER_SSH_PUBKEY:-}" ]]; then
    install -d -m 700 "${ROOTFS}/root/.ssh"
    printf '%s\n' "${PROVISIONER_SSH_PUBKEY}" > "${ROOTFS}/root/.ssh/authorized_keys"
    chmod 600 "${ROOTFS}/root/.ssh/authorized_keys"
    log_info "Authorized SSH key installed for root"
fi

# Enforce key-based SSH authentication on built images.
install -d -m 755 "${ROOTFS}/etc/ssh/sshd_config.d"
cat > "${ROOTFS}/etc/ssh/sshd_config.d/90-provisioner-hardening.conf" << 'EOF'
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
EOF
chmod 644 "${ROOTFS}/etc/ssh/sshd_config.d/90-provisioner-hardening.conf"

# Set hostname
echo "provisioner" > "${ROOTFS}/etc/hostname"
sed -i 's/orangepi[^ ]*/provisioner/g' "${ROOTFS}/etc/hosts" 2>/dev/null || true
# Also handle generic armbian hostname
sed -i 's/armbian/provisioner/g' "${ROOTFS}/etc/hosts" 2>/dev/null || true
log_info "Hostname set to 'provisioner'"

# Ensure SSH is enabled
chroot "$ROOTFS" systemctl enable ssh 2>/dev/null || \
    chroot "$ROOTFS" systemctl enable sshd 2>/dev/null || true
log_info "SSH enabled"

# Disable Armbian MOTD generation on first login (optional, keeps console clean)
rm -f "${ROOTFS}/etc/update-motd.d/10-armbian-header" 2>/dev/null || true

log_info "Orange Pi configuration complete"
