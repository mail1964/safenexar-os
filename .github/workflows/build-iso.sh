#!/usr/bin/env bash
set -euo pipefail

echo "Installing Debian live-build prerequisites..."
sudo apt-get update
sudo apt-get install -y live-build xorriso zstd python3 squashfs-tools

echo "Staging and building safenexar-pc-boot-amd64.iso (trixie / amd64)..."
python3 build_safenexar_iso.py --suite trixie

if [ -f "build/iso/safenexar-pc-boot-amd64.iso.sha256" ]; then
  echo "ISO checksum:"
  cat "build/iso/safenexar-pc-boot-amd64.iso.sha256"
fi
