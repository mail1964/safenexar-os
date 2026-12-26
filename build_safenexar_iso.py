#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import py_compile
import shutil
import struct
import subprocess
import sys
import zlib

SUBI_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Subi — Safenexar Search Engine & Talking Web Browser</title>
  <style>
    :root {
      --bg: #0f172a; --panel: #1e293b; --panel-light: #334155;
      --accent: #2563eb; --cyan: #38bdf8; --text: #f1f5f9; --muted: #94a3b8; --success: #10b981;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; font-family: system-ui, sans-serif; }
    body { background: var(--bg); color: var(--text); display: flex; flex-direction: column; height: 100vh; overflow: hidden; }
    .titlebar { background: #090d16; padding: 8px 16px; display: flex; justify-content: space-between; border-bottom: 1px solid #1e293b; font-weight: 700; }
    .navbar { background: var(--panel); padding: 10px 14px; display: flex; gap: 8px; border-bottom: 1px solid #334155; flex-wrap: wrap; }
    button { background: var(--panel-light); color: var(--text); border: none; padding: 8px 12px; border-radius: 8px; cursor: pointer; font-weight: 600; }
    button.primary { background: var(--accent); }
    .url-box { flex: 1; display: flex; background: var(--bg); border: 1px solid #475569; border-radius: 8px; overflow: hidden; }
    .protocol-tag { padding: 0 10px; font-size: 12px; font-weight: 700; color: var(--cyan); background: #162033; display: flex; align-items: center; }
    .url-box input { flex: 1; background: transparent; border: none; color: var(--text); padding: 8px 12px; outline: none; }
    select { background: var(--panel-light); color: var(--text); border: 1px solid #475569; border-radius: 8px; padding: 7px 10px; }
    .workspace { flex: 1; display: flex; flex-direction: column; position: relative; }
    .search-home { display: flex; flex-direction: column; align-items: center; justify-content: center; height: 100%; gap: 16px; text-align: center; padding: 20px; }
    .search-home.hidden { display: none; }
    .subi-logo { font-size: 44px; font-weight: 800; color: var(--cyan); }
    iframe { width: 100%; height: 100%; border: none; background: #fff; display: none; }
    iframe.visible { display: block; }
    .speech-bar { background: #090d16; padding: 8px 16px; font-size: 13px; color: var(--cyan); display: flex; justify-content: space-between; }
  </style>
</head>
<body>
  <div class="titlebar"><span>S — Subi Search &amp; Talking Browser</span><span id="statusLabel">🔊 Word Talking: ON</span></div>
  <div class="navbar">
    <button onclick="showHome()">⌂ Home</button>
    <form class="url-box" onsubmit="navigate(event)">
      <span id="protoBadge" class="protocol-tag">SEARCH</span>
      <input id="urlInput" type="text" placeholder="Search or type http://, https://, https://example.com..." oninput="detectProto(this.value)" />
      <button type="submit" class="primary">Search / Go</button>
    </form>
    <select id="langSelect">
      <option value="en-US">English</option><option value="ml-IN">Malayalam</option>
      <option value="hi-IN">Hindi</option><option value="ta-IN">Tamil</option>
      <option value="ar-AE">Arabic</option><option value="es-ES">Spanish</option>
      <option value="fr-FR">French</option><option value="de-DE">German</option>
    </select>
    <button onclick="toggleTalk()">🔊 Toggle Voice</button>
  </div>
  <div class="workspace">
    <div id="searchHome" class="search-home">
      <div class="subi-logo">Subi Search</div>
      <p style="color: var(--muted);">Supports http://, https://, www. URLs &amp; speaks any highlighted word aloud.</p>
      <form style="display:flex; gap:8px; width:100%; max-width:560px;" onsubmit="homeSearch(event)">
        <input id="homeQuery" style="flex:1; padding:12px; border-radius:999px; border:1px solid #3b82f6; background:#1e293b; color:#fff;" placeholder="Search with Subi..." />
        <button type="submit" class="primary" style="border-radius:999px; padding:0 22px;">Search</button>
      </form>
    </div>
    <iframe id="webFrame" title="Subi Viewport"></iframe>
  </div>
  <div class="speech-bar"><span id="spokenText">🔊 Highlight any word to hear it spoken aloud.</span><span>Safenexar OS</span></div>
  <script>
    let talkOn = true, lastWord = "";
    const frame = document.getElementById("webFrame"), home = document.getElementById("searchHome");
    const urlInput = document.getElementById("urlInput"), badge = document.getElementById("protoBadge");
    function speak(t) {
      const c = (t || "").trim();
      if (!c || !talkOn || !("speechSynthesis" in window)) return;
      document.getElementById("spokenText").textContent = '🔊 Speaking: "' + c.slice(0, 80) + '"';
      window.speechSynthesis.cancel();
      const u = new SpeechSynthesisUtterance(c);
      u.lang = document.getElementById("langSelect").value;
      window.speechSynthesis.speak(u);
    }
    function toggleTalk() {
      talkOn = !talkOn;
      document.getElementById("statusLabel").textContent = talkOn ? "🔊 Word Talking: ON" : "🔇 Word Talking: OFF";
    }
    function resolve(raw) {
      const v = (raw || "").trim();
      if (!v) return { m: "home", u: "" };
      if (/^https?:\/\//i.test(v)) return { m: v.startsWith("https") ? "HTTPS" : "HTTP", u: v };
      if (/^www\./i.test(v)) return { m: "HTTPS", u: "https://" + v };
      if (!v.includes(" ") && /^[a-z0-9-]+\.[a-z]{2,}/i.test(v)) return { m: "HTTPS", u: "https://" + v };
      return { m: "SEARCH", u: "https://duckduckgo.com" + encodeURIComponent(v) };
    }
    function detectProto(v) { const r = resolve(v); badge.textContent = r.m === "home" ? "SEARCH" : r.m; }
    function load(raw) {
      const r = resolve(raw);
      if (r.m === "home") { showHome(); return; }
      home.classList.add("hidden"); frame.classList.add("visible");
      badge.textContent = r.m; frame.src = r.u; speak(r.m === "SEARCH" ? "Searching " + raw : "Opening site");
    }
    function navigate(e) { e.preventDefault(); load(urlInput.value); }
    function homeSearch(e) { e.preventDefault(); load(document.getElementById("homeQuery").value); }
    function showHome() { frame.classList.remove("visible"); home.classList.remove("hidden"); }
    document.addEventListener("mouseup", () => {
      const s = window.getSelection ? window.getSelection().toString().trim() : "";
      if (s && s !== lastWord) { lastWord = s; speak(s); }
    });
  </script>
</body>
</html>
"""

FILES: dict[str, tuple[str, int]] = {
    "build/config/package-lists/safenexar.list.chroot": (
        """xfce4
xfce4-goodies
xfce4-pulseaudio-plugin
xfce4-taskmanager
xfce4-screenshooter
xfce4-clipman
xfce4-clipman-plugin
xfce4-notes
mousepad
thunar
thunar-archive-plugin
thunar-volman
gvfs
gvfs-backends
gvfs-fuse
trash-cli
xdg-user-dirs
lightdm
arc-theme
papirus-icon-theme
sqlite3
python3
python3-tk
python3-cryptography
openssl
util-linux
zstd
realmd
sssd
sssd-ad
sssd-tools
adcli
samba
samba-common-bin
cifs-utils
krb5-user
dconf-cli
unattended-upgrades
ufw
nftables
clamav
dnsmasq
isc-dhcp-client
dnsutils
net-tools
iproute2
wondershaper
vnstat
wireless-tools
iw
wpasupplicant
curl
libnotify-bin
wine
winetricks
firejail
qemu-system-x86
virt-manager
cryptsetup
cryptsetup-initramfs
fprintd
libpam-fprintd
timeshift
vlc
ristretto
cheese
gnome-sound-recorder
kolourpaint
gucharmap
remmina
remmina-plugin-rdp
remmina-plugin-vnc
galculator
orage
gnome-clocks
vokoscreen-ng
engrampa
p7zip-full
unzip
zip
gnome-disk-utility
gparted
ntfs-3g
dosfstools
exfatprogs
hdparm
nvme-cli
brightnessctl
upower
acpi
power-profiles-daemon
docker.io
git
build-essential
python3-pip
python3-venv
nodejs
npm
geany
openssh-server
locales
locales-all
ibus
ibus-m17n
fonts-noto
fonts-noto-cjk
fonts-noto-color-emoji
fonts-lohit-mlym
fonts-lohit-taml
fonts-lohit-deva
fonts-arabeyes
orca
speech-dispatcher
speech-dispatcher-espeak-ng
espeak-ng
xclip
xsel
zenity
alsa-utils
pipewire-audio
cups
system-config-printer
printer-driver-all
hplip
fwupd
network-manager
network-manager-gnome
blueman
bluez
firefox-esr
pavucontrol
calamares
calamares-settings-debian
libreoffice
stellarium
kalzium
marble
gcompris-qt
kdeconnect
catfish
evince
simple-scan
xserver-xorg-core
xserver-xorg-video-all
xserver-xorg-video-intel
xserver-xorg-video-amdgpu
xserver-xorg-video-nouveau
xserver-xorg-video-vesa
xserver-xorg-video-fbdev
xserver-xorg-video-vmware
xserver-xorg-video-qxl
libgl1-mesa-dri
mesa-vulkan-drivers
intel-media-va-driver
firmware-linux
firmware-linux-nonfree
firmware-misc-nonfree
firmware-iwlwifi
firmware-realtek
firmware-atheros
firmware-amd-graphics
firmware-sof-signed
shim-signed
grub-efi-amd64-signed
""",
        0o644,
    ),
    "build/config/includes.chroot/opt/safenexar/subi/subi.html": (SUBI_HTML, 0o644),
    "build/config/includes.chroot/etc/safenexar/ai-policy.json": (
        """{
  "enabled": true,
  "mode": "hybrid",
  "local_endpoint": "http://127.0.0.1:11434",
  "default_model": "qwen2.5:3b",
  "allow_external_fallback": true,
  "cloud_endpoint": "https://openai.com",
  "cloud_model": "gpt-4o-mini"
}
""",
        0o644,
    ),
    "build/config/includes.chroot/etc/safenexar/edition.conf": (
        """SAFENEXAR_EDITION=standard
SAFENEXAR_EDITION_LABEL="Safenexar OS Standard Edition"
SAFENEXAR_ENTERPRISE_PROFILE=none
SAFENEXAR_ORG="Safenexar Global Services"
""",
        0o644,
    ),
    "build/config/includes.chroot/usr/local/bin/safenexar-create-users": (
        """#!/usr/bin/env bash
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Must run as root" >&2; exit 1; }

create_account() {
  local user="$1" full="$2" pass="$3" groups="$4"
  if ! id "$user" >/dev/null 2>&1; then
    useradd -m -s /bin/bash -c "$full" "$user"
  fi
  echo "${user}:${pass}" | chpasswd
  [ -n "$groups" ] && usermod -aG "$groups" "$user" 2>/dev/null || true
}

