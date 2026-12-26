# Changelog — safenexar-pc-boot-amd64.iso Release

## [1.0.0] - 2026-12-26

- **ISO Image**: `safenexar-pc-boot-amd64.iso`
- **Base OS**: Debian `trixie` (`amd64`, `iso-hybrid`)
- **Boot Mode**: `uefi-bios` | **Secure Boot**: `auto` | **GRUB Timeout**: `5s`
- **Installer**: `calamares` | **Partition Layout**: `GPT / ext4 / swap=4G`
- **Total Packages**: 45 | **Drivers & Firmware**: 9

### Added Packages (vs. Safenexar Baseline)
- `network-manager`
- `network-manager-gnome`
- `firefox-esr`
- `pavucontrol`
- `gparted`
- `calamares`
- `calamares-settings-debian`

### Added Drivers & Firmware
- `firmware-linux-nonfree`
- `firmware-iwlwifi`
- `firmware-realtek`
- `firmware-amd-graphics`
- `firmware-sof-signed`
- `intel-media-va-driver`
- `mesa-vulkan-drivers`
- `bluez`
- `exfatprogs`
