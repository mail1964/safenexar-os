#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import py_compile
import re
import shutil
import struct
import subprocess
import sys
import zlib

FILES: dict[str, tuple[str, int]] = {
    "build/config/package-lists/safenexar.list.chroot": (
        """xfce4
xfce4-goodies
lightdm
arc-theme
papirus-icon-theme
sqlite3
libsqlite3-0
python3
python3-cryptography
openssl
util-linux
zstd
realmd
sssd
sssd-ad
sssd-tools
adcli
samba-common-bin
krb5-user
dconf-cli
unattended-upgrades
ufw
curl
libnotify-bin
wine
orca
speech-dispatcher
speech-dispatcher-espeak-ng
espeak-ng
xclip
xsel
zenity
alsa-utils
pipewire-audio
fonts-noto-core
fonts-lohit-mlym
cups
system-config-printer
network-manager
network-manager-gnome
firefox-esr
pavucontrol
gparted
calamares
calamares-settings-debian
firmware-linux-nonfree
firmware-iwlwifi
firmware-realtek
firmware-amd-graphics
firmware-sof-signed
intel-media-va-driver
mesa-vulkan-drivers
bluez
exfatprogs
shim-signed
grub-efi-amd64-signed
""",
        0o644,
    ),
    "build/config/includes.chroot/etc/safenexar/ai-policy.json": (
        """{
  "enabled": false,
  "mode": "local-only",
  "endpoint": "http://127.0.0.1:11434",
  "default_model": "qwen2.5:3b",
  "allow_external_fallback": false
}
""",
        0o644,
    ),
    "build/config/includes.chroot/etc/safenexar/sql.conf": (
        """SAFENEXAR_SQL_ENGINE=sqlite3
SAFENEXAR_SQL_DIR=/var/lib/safenexar/db
SAFENEXAR_SQL_JOURNAL=WAL
""",
        0o644,
    ),
    "build/config/includes.chroot/etc/udev/rules.d/99-safenexar-biometric.rules": (
        """ACTION=="add|change", SUBSYSTEM=="usb", ATTR{idVendor}=="0483", MODE="0660", GROUP="plugdev", TAG+="uaccess"
ACTION=="add|change", SUBSYSTEM=="usb", ATTR{idVendor}=="147e", MODE="0660", GROUP="plugdev", TAG+="uaccess"
ACTION=="add|change", SUBSYSTEM=="usb", ATTR{idVendor}=="05ba", MODE="0660", GROUP="plugdev", TAG+="uaccess"
ACTION=="add|change", SUBSYSTEM=="usb", ATTR{idVendor}=="08ff", MODE="0660", GROUP="plugdev", TAG+="uaccess"
KERNEL=="pcscd", MODE="0660", GROUP="scard"
""",
        0o644,
    ),
    "build/config/includes.chroot/etc/systemd/system/safenexar-mdm-agent.service": (
        """[Unit]
Description=Safenexar OS MDM Policy & Posture Agent
After=network-online.target
Wants=network-online.target
ConditionPathExists=/etc/safenexar/mdm.env

[Service]
Type=simple
EnvironmentFile=/etc/safenexar/mdm.env
ExecStart=/usr/bin/python3 /opt/safenexar/campus-app/mdm_agent.py
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
""",
        0o644,
    ),
    "build/config/includes.chroot/etc/systemd/system/safenexar-ai.service": (
        """[Unit]
Description=Safenexar Local AI Runtime (Ollama)
After=network-online.target
Wants=network-online.target
ConditionPathExists=/usr/local/bin/ollama

[Service]
Type=simple
Environment=OLLAMA_HOST=127.0.0.1:11434
ExecStart=/usr/local/bin/ollama serve
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
""",
        0o644,
    ),
    "build/config/includes.chroot/etc/systemd/system/safenexar-ai.service.d/override.conf": (
        """[Service]
Environment=OLLAMA_MODELS=/var/lib/safenexar/ollama/models
""",
        0o644,
    ),
    "build/config/includes.chroot/etc/systemd/system/safenexar-campus-sync.service": (
        """[Unit]
Description=Safenexar Campus Sync Placeholder Service
After=network-online.target
Wants=network-online.target
ConditionPathExists=/opt/safenexar/campus-app/campus_sync.py

[Service]
Type=simple
ExecStart=/usr/bin/python3 /opt/safenexar/campus-app/campus_sync.py
Restart=on-failure
RestartSec=10

[Install]
WantedBy=multi-user.target
""",
        0o644,
    ),
    "build/config/includes.chroot/opt/safenexar/campus-app/license_manager.py": (
        """from __future__ import annotations

import base64
import json
from pathlib import Path
import time
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key

TIER_CAPS = {
    "single-seat": 1,
    "campus-volume": 50,
    "enterprise-volume": 500,
}


def verify_license(license_path: Path, pubkey_path: Path) -> dict:
    raw = json.loads(license_path.read_text(encoding="utf-8"))
    payload = raw["payload"]
    sig_b64 = raw["signature_ed25519_b64"]

    pub = load_pem_public_key(pubkey_path.read_bytes())
    if not isinstance(pub, Ed25519PublicKey):
        raise ValueError("Expected Ed25519 public key")

    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    try:
        pub.verify(base64.b64decode(sig_b64), canonical)
    except InvalidSignature as exc:
        raise PermissionError("Invalid Ed25519 license signature") from exc

    now = int(time.time())
    if payload.get("exp", 0) < now:
        raise PermissionError("License expired")

    tier = payload.get("tier", "single-seat")
    seats = int(payload.get("seats", TIER_CAPS.get(tier, 1)))
    return {"valid": True, "tier": tier, "seats": seats, "org": payload.get("org", "")}
""",
        0o644,
    ),
    "build/config/includes.chroot/opt/safenexar/campus-app/seat_tracker.py": (
        """from __future__ import annotations

from pathlib import Path
import sqlite3
import time


class SeatLimitExceeded(PermissionError):
    status_code = 402


def _default_db_path() -> Path:
    conf = Path("/etc/safenexar/sql.conf")
    db_dir = "/var/lib/safenexar/db"
    if conf.is_file():
        for line in conf.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line.startswith("SAFENEXAR_SQL_DIR="):
                db_dir = line.split("=", 1)[1].strip().strip('"').strip("'")
    return Path(db_dir) / "seats.db"


class SeatTracker:
    def __init__(self, db_path: Path | None = None) -> None:
        target = db_path or _default_db_path()
        target.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(target), timeout=10, isolation_level=None)
        self.conn.execute("PRAGMA journal_mode=WAL;")
        self.conn.execute("PRAGMA synchronous=NORMAL;")
        self.conn.execute(
            \"\"\"
            CREATE TABLE IF NOT EXISTS leases (
                client_id TEXT PRIMARY KEY,
                expires_at INTEGER NOT NULL
            )
            \"\"\"
        )

    def lease(self, client_id: str, max_seats: int, ttl_sec: int = 300) -> int:
        now = int(time.time())
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            self.conn.execute("DELETE FROM leases WHERE expires_at <= ?", (now,))
            active = self.conn.execute(
                "SELECT COUNT(*) FROM leases WHERE client_id != ?", (client_id,)
            ).fetchone()[0]
            if active >= max_seats:
                raise SeatLimitExceeded(f"Seat cap reached ({max_seats}); HTTP 402 required.")
            self.conn.execute(
                \"\"\"
                INSERT INTO leases (client_id, expires_at) VALUES (?, ?)
                ON CONFLICT(client_id) DO UPDATE SET expires_at = excluded.expires_at
                \"\"\",
                (client_id, now + ttl_sec),
            )
            count = self.conn.execute("SELECT COUNT(*) FROM leases").fetchone()[0]
            self.conn.execute("COMMIT")
            return count
        except Exception:
            self.conn.execute("ROLLBACK")
            raise
""",
        0o644,
    ),
    "build/config/includes.chroot/opt/safenexar/campus-app/mdm_agent.py": (
        """from __future__ import annotations

import base64
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
import time
import urllib.request

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key

ENV_PATH = Path("/etc/safenexar/mdm.env")
STATE_PATH = Path("/var/lib/safenexar/mdm-state.json")
SECTION_RE = re.compile(r"^\\[[A-Za-z0-9._/-]+\\]$", re.MULTILINE)
KEY_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def load_env(path: Path = ENV_PATH) -> dict[str, str]:
    data: dict[str, str] = {}
    if not path.is_file():
        return data
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        val = v.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        data[k.strip()] = val
    return data


def _unit_state(unit: str) -> str:
    try:
        res = subprocess.run(["systemctl", "is-active", unit], capture_output=True, text=True, timeout=5)
        return (res.stdout or res.stderr).strip() or "inactive"
    except Exception:
        return "unavailable"


def verify_ed25519(payload: bytes, sig_b64: str, pubkey: Path) -> bool:
    if not pubkey.is_file() or not sig_b64:
        return False
    try:
        pub = load_pem_public_key(pubkey.read_bytes())
        if not isinstance(pub, Ed25519PublicKey):
            return False
        sig = base64.b64decode(sig_b64, validate=True)
        pub.verify(sig, payload)
        return True
    except (InvalidSignature, ValueError, OSError):
        return False


def write_dconf_bundle(raw_ini: str) -> bool:
    stripped = raw_ini.strip()
    if not stripped or not SECTION_RE.search(stripped):
        return False
    policy_path = Path("/etc/dconf/db/local.d/95-safenexar-intune.ini")
    lock_path = Path("/etc/dconf/db/local.d/locks/95-safenexar-intune")
    policy_path.parent.mkdir(parents=True, exist_ok=True)
    lock_path.parent.mkdir(parents=True, exist_ok=True)

    locks, section = [], ""
    clean_lines = []
    for line in stripped.splitlines():
        s = line.strip()
        if not s or s.startswith(("#", ";")):
            continue
        if s.startswith("[") and s.endswith("]"):
            cand = s[1:-1].strip()
            if not re.fullmatch(r"[A-Za-z0-9._/-]+", cand):
                return False
            section = cand
            clean_lines.append(f"[{section}]")
        elif "=" in s and section:
            key, val = s.split("=", 1)
            key = key.strip()
            if not KEY_RE.fullmatch(key):
                return False
            clean_lines.append(f"{key}={val.strip()}")
            locks.append(f"/{section}/{key}")
    if not clean_lines:
        return False

    policy_path.write_text("\\n".join(clean_lines) + "\\n", encoding="utf-8")
    lock_path.write_text("\\n".join(dict.fromkeys(locks)) + ("\\n" if locks else ""), encoding="utf-8")
    return subprocess.run(["dconf", "update"], timeout=15).returncode == 0


def collect_posture(cfg: dict) -> dict:
    erp_unit = cfg.get("SAFENEXAR_ERP_UNIT", "safenexar-campus-sync.service")
    mid = Path("/etc/machine-id").read_text(encoding="utf-8").strip() if Path("/etc/machine-id").is_file() else ""
    return {
        "hostname": os.uname().nodename,
        "machine_fp": hashlib.sha256(mid.encode("utf-8")).hexdigest(),
        "erp_daemon": _unit_state(erp_unit),
        "firewall": _unit_state("ufw"),
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }


def apply_policy(policy: dict, cfg: dict) -> list[str]:
    applied = []
    for prof in policy.get("gpo_profiles") or []:
        if prof in ("kiosk", "usb-lock"):
            cmd = "apply-kiosk" if prof == "kiosk" else "lock-usb"
            subprocess.run(["/usr/local/bin/safenexar-gpo", cmd], check=False, timeout=15)
            applied.append(prof)
    raw_ini = policy.get("dconf_ini")
    if raw_ini:
        payload = raw_ini.encode("utf-8")
        sha_ok = (not policy.get("bundle_sha256")) or (hashlib.sha256(payload).hexdigest() == policy["bundle_sha256"])
        pub = Path(cfg.get("SAFENEXAR_MDM_PUBKEY", "/etc/safenexar/mdm_pubkey.pem"))
        if sha_ok and verify_ed25519(payload, policy.get("bundle_sig_ed25519_b64", ""), pub):
            if write_dconf_bundle(raw_ini):
                applied.append("dconf-signed")
        else:
            applied.append("dconf-rejected")
    return applied


def _write_state(payload: dict) -> None:
    STATE_PATH.parent.mkdir(parents=True, exist_ok=True)
    STATE_PATH.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def sync_once(cfg: dict) -> dict:
    url = cfg.get("SAFENEXAR_MDM_URL", "").rstrip("/")
    posture = collect_posture(cfg)
    if not url:
        return {"status": "offline", "posture": posture, "applied": [], "policy": {}, "error": None}
    ctx = ssl.create_default_context()
    headers = {"Content-Type": "application/json"}
    if cfg.get("SAFENEXAR_MDM_TOKEN"):
        headers["Authorization"] = f"Bearer {cfg['SAFENEXAR_MDM_TOKEN']}"
    req = urllib.request.Request(f"{url}/api/v1/mdm/checkin", data=json.dumps(posture).encode(), headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=10, context=ctx) as resp:
        policy = json.loads(resp.read().decode() or "{}")
    applied = apply_policy(policy, cfg)
    state = {"status": "synced", "posture": posture, "applied": applied, "policy": policy, "error": None}
    _write_state(state)
    return state


def main() -> None:
    while True:
        cfg = load_env()
        interval = max(30, int(cfg.get("SAFENEXAR_MDM_INTERVAL_SEC", "300") or "300"))
        try:
            sync_once(cfg)
        except Exception as exc:
            _write_state(
                {
                    "status": "error",
                    "posture": collect_posture(cfg),
                    "applied": [],
                    "policy": {},
                    "error": str(exc),
                }
            )
        time.sleep(interval)


if __name__ == "__main__":
    main()
""",
        0o644,
    ),
    "build/config/includes.chroot/opt/safenexar/scripts/join-ad-mdm.sh": (
        """#!/usr/bin/env bash
set -euo pipefail

DOMAIN="${1:-}"
ADMIN_USER="${2:-Administrator}"
MDM_URL="${3:-}"
MDM_TOKEN="${4:-}"

[ -n "$DOMAIN" ] || { echo "Usage: join-ad-mdm.sh <domain> [admin_user] [mdm_url] [mdm_token]" >&2; exit 1; }

escape_env() {
  local v="$1"
  v="${v//\\\\/\\\\\\\\}"
  v="${v//\\"/\\\\\\"}"
  printf '"%s"' "$v"
}

systemctl restart systemd-timesyncd 2>/dev/null || true
realm discover "$DOMAIN"
realm join --verbose -U "$ADMIN_USER" "$DOMAIN"
command -v pam-auth-update >/dev/null 2>&1 && DEBIAN_FRONTEND=noninteractive pam-auth-update --enable mkhomedir || true
systemctl enable --now sssd

if [ -n "$MDM_URL" ]; then
  mkdir -p /etc/safenexar
  STAMP="$(date -u +%FT%TZ)"
  {
    printf 'SAFENEXAR_MDM_URL=%s\\n' "$(escape_env "$MDM_URL")"
    printf 'SAFENEXAR_MDM_TOKEN=%s\\n' "$(escape_env "$MDM_TOKEN")"
    printf 'SAFENEXAR_MDM_INTERVAL_SEC=300\\n'
    printf 'SAFENEXAR_MDM_ENROLLED_AT=%s\\n' "$(escape_env "$STAMP")"
  } > /etc/safenexar/mdm.env
  chmod 0600 /etc/safenexar/mdm.env
  systemctl enable --now safenexar-mdm-agent.service 2>/dev/null || true
fi
""",
        0o755,
    ),
    "build/config/includes.chroot/opt/safenexar/scripts/capture_golden_image.sh": (
        """#!/usr/bin/env bash
set -euo pipefail

TARGET_DEV="${1:-}"
OUT_DIR="${2:-/var/backups/safenexar/images}"
[ -b "$TARGET_DEV" ] || { echo "Usage: capture_golden_image.sh /dev/sdX [out_dir]" >&2; exit 1; }

mkdir -p "$OUT_DIR"
IMG="$OUT_DIR/safenexar-golden-$(date -u +%Y%m%d-%H%M%S).img.zst"
dd if="$TARGET_DEV" bs=4M status=progress | zstd -T0 -3 -o "$IMG"
sha256sum "$IMG" > "$IMG.sha256"
echo "Captured $IMG"
""",
        0o755,
    ),
    "build/config/includes.chroot/opt/safenexar/scripts/restore_golden_image.sh": (
        """#!/usr/bin/env bash
set -euo pipefail

IMG="${1:-}"
RAW_TARGET="${2:-}"
CONFIRM="${3:-}"

for cmd in zstd lsblk dd sha256sum readlink findmnt; do
  command -v "$cmd" >/dev/null 2>&1 || { echo "Missing tool: $cmd" >&2; exit 1; }
done

[ -f "$IMG" ] || { echo "Image not found: $IMG" >&2; exit 1; }
TARGET_DEV="$(readlink -f "$RAW_TARGET" 2>/dev/null || true)"
[ -n "$TARGET_DEV" ] && [ -b "$TARGET_DEV" ] || { echo "Usage: restore_golden_image.sh <img.zst> /dev/sdX --yes-wipe-disk" >&2; exit 1; }

TARGET_PK="$(lsblk -no PKNAME "$TARGET_DEV" 2>/dev/null | head -n1 || true)"
TARGET_DISK="/dev/${TARGET_PK:-$(basename "$TARGET_DEV")}"

ROOT_SRC="$(findmnt -n -o SOURCE / 2>/dev/null || true)"
ROOT_REAL="$( [ -n "$ROOT_SRC" ] && readlink -f "$ROOT_SRC" 2>/dev/null || true )"
ROOT_PK="$( [ -n "$ROOT_REAL" ] && lsblk -no PKNAME "$ROOT_REAL" 2>/dev/null | head -n1 || true )"
ROOT_DISK="/dev/${ROOT_PK:-$(basename "${ROOT_REAL:-}")}"

if [ -n "$ROOT_REAL" ] && { [ "$ROOT_REAL" = "$TARGET_DEV" ] || [ "$ROOT_DISK" = "$TARGET_DISK" ]; }; then
  echo "Refusing to overwrite active root disk ($ROOT_DISK)." >&2
  exit 1
fi

[ "$CONFIRM" = "--yes-wipe-disk" ] || { echo "Pass --yes-wipe-disk to confirm." >&2; exit 1; }
[ -f "$IMG.sha256" ] && (cd "$(dirname "$IMG")" && sha256sum -c "$(basename "$IMG.sha256")")
zstd -d -c "$IMG" | dd of="$TARGET_DEV" bs=4M conv=fsync status=progress
sync
echo "Restored $IMG -> $TARGET_DEV"
""",
        0o755,
    ),
    "build/config/includes.chroot/opt/safenexar/scripts/classroom_student_agent.py": (
        """#!/usr/bin/env python3
import hashlib
import hmac
import json
import os
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SECRET = os.environ.get("SAFENEXAR_LAB_SECRET", "").encode()
ALLOWED = {"show-alert", "lock-screen", "unlock-screen", "status"}
MAX_BODY_BYTES = 16384


def verify(body: bytes, sig: str) -> bool:
    if not SECRET or not sig:
        return False
    expected = hmac.new(SECRET, body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, sig)


def dispatch(action: str, msg: str) -> dict:
    if action == "status":
        return {"ok": True, "action": "status"}
    if action == "show-alert":
        env = os.environ.copy()
        env.setdefault("DISPLAY", ":0")
        subprocess.run(["notify-send", "-u", "critical", "Safenexar Teacher Alert", msg or "Check with instructor."], env=env, check=False, timeout=5)
        return {"ok": True, "action": "show-alert"}
    if action == "lock-screen":
        subprocess.run(["xflock4"], check=False, timeout=5)
        return {"ok": True, "action": "lock-screen"}
    if action == "unlock-screen":
        return {"ok": True, "action": "unlock-screen", "note": "Local session unlock required"}
    return {"ok": False, "error": "unsupported_action"}


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path != "/api/v1/control":
            self.send_response(404); self.end_headers(); return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self.send_response(400); self.end_headers(); return
        if length < 0 or length > MAX_BODY_BYTES:
            self.send_response(413); self.end_headers(); return
        body = self.rfile.read(length)
        if not verify(body, self.headers.get("X-Safenexar-Sig", "")):
            self.send_response(401); self.end_headers(); return
        try:
            data = json.loads(body.decode("utf-8") or "{}")
        except json.JSONDecodeError:
            self.send_response(400); self.end_headers(); return
        action = data.get("action", "")
        if action not in ALLOWED:
            self.send_response(400); self.end_headers(); return
        out = json.dumps(dispatch(action, data.get("message", ""))).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", 9443), Handler).serve_forever()
""",
        0o755,
    ),
    "build/config/includes.chroot/usr/local/bin/safenexar-gpo": (
        """#!/usr/bin/env bash
set -euo pipefail

POLICY_DIR="/etc/dconf/db/local.d"
LOCK_DIR="/etc/dconf/db/local.d/locks"
XDG_XFCE="/etc/xdg/xfce4/xfconf/xfce-perchannel-xml"
SKEL_PANEL="/etc/skel/.config/xfce4/xfconf/xfce-perchannel-xml/xfce4-panel.xml"
MDM_ENV="/etc/safenexar/mdm.env"

case "${1:-help}" in
  list)
    ls -la "$POLICY_DIR" "$LOCK_DIR" 2>/dev/null || true
    ;;
  apply-kiosk)
    mkdir -p "$POLICY_DIR" "$LOCK_DIR" "$XDG_XFCE" "$(dirname "$SKEL_PANEL")"
    cat > "$POLICY_DIR/90-safenexar-kiosk.ini" <<'EOF'
[org/gnome/desktop/lockdown]
disable-user-switching=true
disable-print-setup=false

[org/gnome/desktop/media-handling]
automount=false
automount-open=false
EOF
    cat > "$LOCK_DIR/safenexar-kiosk" <<'EOF'
/org/gnome/desktop/lockdown/disable-user-switching
/org/gnome/desktop/media-handling/automount
/org/gnome/desktop/media-handling/automount-open
EOF
    if [ ! -f "$SKEL_PANEL" ]; then
      cat > "$SKEL_PANEL" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<channel name="xfce4-panel" version="1.0">
  <property name="configver" type="int" value="2"/>
  <property name="panels" type="array">
    <value type="int" value="1"/>
    <property name="panel-1" type="empty">
      <property name="locked" type="bool" value="true"/>
    </property>
  </property>
</channel>
EOF
    fi
    cp "$SKEL_PANEL" "$XDG_XFCE/xfce4-panel.xml"
    chmod 0444 "$XDG_XFCE/xfce4-panel.xml"
    dconf update
    echo "Applied Safenexar GPO kiosk + XFCE panel locks."
    ;;
  lock-usb)
    mkdir -p "$POLICY_DIR" "$LOCK_DIR"
    cat > "$POLICY_DIR/92-safenexar-usb.ini" <<'EOF'
[org/gnome/desktop/media-handling]
automount=false
automount-open=false
EOF
    cat > "$LOCK_DIR/safenexar-usb" <<'EOF'
/org/gnome/desktop/media-handling/automount
/org/gnome/desktop/media-handling/automount-open
EOF
    dconf update
    echo "Locked removable media."
    ;;
  mdm-sync)
    if [ -f "$MDM_ENV" ]; then
      systemctl restart safenexar-mdm-agent.service 2>/dev/null || true
    else
      echo "Offline campus mode (no $MDM_ENV)."
    fi
    ;;
  status)
    ls -la "$POLICY_DIR" "$LOCK_DIR" "$XDG_XFCE" 2>/dev/null || true
    cat /var/lib/safenexar/mdm-state.json 2>/dev/null || true
    ;;
  *)
    echo "Usage: safenexar-gpo {list|apply-kiosk|lock-usb|mdm-sync|status}" >&2
    exit 2
    ;;
esac
""",
        0o755,
    ),
    "build/config/includes.chroot/usr/local/bin/safenexar-ai": (
        """#!/usr/bin/env bash
set -euo pipefail

POLICY_FILE="/etc/safenexar/ai-policy.json"
ENDPOINT="${SAFENEXAR_AI_URL:-http://127.0.0.1:11434}"
MODEL="${SAFENEXAR_AI_MODEL:-qwen2.5:3b}"

enabled() {
  [ -f "$POLICY_FILE" ] && grep -qE '"enabled"[[:space:]]*:[[:space:]]*true' "$POLICY_FILE"
}

case "${1:-status}" in
  status)
    enabled && echo "AI Gate: ENABLED ($ENDPOINT / $MODEL)" || echo "AI Gate: DISABLED"
    systemctl is-active safenexar-ai.service 2>/dev/null || true
    ;;
  ask)
    shift
    prompt="${*:-}"
    [ -n "$prompt" ] || { echo "Usage: safenexar-ai ask \\"<prompt>\\"" >&2; exit 2; }
    enabled || { echo "Blocked by policy." >&2; exit 42; }
    curl -fsS -X POST "$ENDPOINT/api/generate" \\
      -H "Content-Type: application/json" \\
      -d "$(python3 -c 'import json,sys; print(json.dumps({"model":sys.argv[1],"prompt":sys.argv[2],"stream":False}))' "$MODEL" "$prompt")" \\
      | python3 -c 'import json,sys; print(json.load(sys.stdin).get("response",""))'
    ;;
  *)
    echo "Usage: safenexar-ai {status|ask <prompt>}" >&2
    exit 2
    ;;
esac
""",
        0o755,
    ),
    "build/config/includes.chroot/usr/local/bin/safenexar-ai-auto": (
        """#!/usr/bin/env bash
set -euo pipefail

POLICY_FILE="/etc/safenexar/ai-policy.json"
ENDPOINT="${SAFENEXAR_AI_URL:-http://127.0.0.1:11434}"
MODEL="${SAFENEXAR_AI_MODEL:-qwen2.5:3b}"
PULL_IF_MISSING="${1:-no}"

[ -f "$POLICY_FILE" ] || exit 0
grep -qE '"enabled"[[:space:]]*:[[:space:]]*true' "$POLICY_FILE" || exit 0

if command -v systemctl >/dev/null 2>&1; then
  systemctl start safenexar-ai.service 2>/dev/null || true
fi

for _ in $(seq 1 15); do
  if curl -fsS "$ENDPOINT/api/tags" >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

if [ "$PULL_IF_MISSING" = "--pull" ] && command -v ollama >/dev/null 2>&1; then
  if ! curl -fsS "$ENDPOINT/api/tags" 2>/dev/null | grep -q "$MODEL"; then
    ollama pull "$MODEL" || true
  fi
fi
""",
        0o755,
    ),
    "build/config/includes.chroot/usr/local/bin/safenexar-ai-net": (
        """#!/usr/bin/env bash
set -euo pipefail

LOG_FILE="/var/log/safenexar/ai-control.log"
mkdir -p "$(dirname "$LOG_FILE")"
log() { printf '%s %s\\n' "$(date -u +%FT%TZ)" "$*" | tee -a "$LOG_FILE"; }

case "${1:-status}" in
  status)
    systemctl is-active unattended-upgrades ufw nftables systemd-resolved 2>/dev/null || true
    ;;
  update-check)
    apt-get update -qq && apt-get -s upgrade | awk '/^Inst / {print $2}' | head -n 50
    ;;
  update-apply)
    unattended-upgrade -v
    log "Applied unattended security updates."
    ;;
  firewall-lab)
    IFACE="${2:-$(ip route show default 2>/dev/null | awk '{print $5; exit}')}"
    [ -n "$IFACE" ] || IFACE="eth0"
    ufw --force reset
    ufw default deny incoming
    ufw default allow outgoing
    ufw allow in on "$IFACE" to any port 22 proto tcp comment "lab-ssh"
    ufw --force enable
    log "Applied ICT lab UFW baseline on interface $IFACE."
    ;;
  net-check)
    ip -br addr
    ss -tulnp | head -n 30
    ;;
  *)
    echo "Usage: safenexar-ai-net {status|update-check|update-apply|firewall-lab [iface]|net-check}" >&2
    exit 2
    ;;
esac
""",
        0o755,
    ),
    "build/config/includes.chroot/usr/local/bin/safenexar-sql": (
        """#!/usr/bin/env bash
set -euo pipefail

SQL_CONF="/etc/safenexar/sql.conf"
DB_DIR="/var/lib/safenexar/db"
[ -f "$SQL_CONF" ] && source "$SQL_CONF"
DB_DIR="${SAFENEXAR_SQL_DIR:-$DB_DIR}"
BACKUP_DIR="/var/backups/safenexar/sql"
mkdir -p "$DB_DIR" "$BACKUP_DIR"

case "${1:-help}" in
  init)
    db="${2:-$DB_DIR/safenexar.db}"
    sqlite3 "$db" "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON;"
    echo "Initialized WAL DB: $db"
    ;;
  query)
    db="${2:-}"; sql="${3:-}"
    [ -n "$db" ] && [ -n "$sql" ] || { echo "Usage: safenexar-sql query <db> \\"<SQL>\\"" >&2; exit 2; }
    sqlite3 -header -column "$db" "$sql"
    ;;
  backup)
    db="${2:-}"
    [ -f "$db" ] || { echo "Not found: $db" >&2; exit 1; }
    out="$BACKUP_DIR/$(basename "$db" .db)-$(date -u +%Y%m%d-%H%M%S).db"
    sqlite3 "$db" ".backup '$out'"
    sha256sum "$out" > "$out.sha256"
    echo "Backed up -> $out"
    ;;
  check)
    db="${2:-}"
    [ -f "$db" ] || { echo "Not found: $db" >&2; exit 1; }
    sqlite3 "$db" "PRAGMA integrity_check;"
    ;;
  *)
    echo "Usage: safenexar-sql {init [db]|query <db> <sql>|backup <db>|check <db>}" >&2
    exit 2
    ;;
esac
""",
        0o755,
    ),
    "build/config/includes.chroot/usr/local/bin/safenexar-translate": (
        """#!/usr/bin/env bash
set -euo pipefail

FROM_LANG="${1:-auto}"
TO_LANG="${2:-ml}"
SPEAK="${3:-speak}"
LOG_FILE="/var/log/safenexar/translate.log"
mkdir -p "$(dirname "$LOG_FILE")"

TEXT="$(xclip -o -selection primary 2>/dev/null || xsel -op 2>/dev/null || true)"
[ -n "${TEXT// /}" ] || { echo "No highlighted text found." >&2; exit 1; }

translate_with_fallback() {
  local src="$1" dst="$2" text="$3"
  if command -v argos-translate >/dev/null 2>&1; then
    if OUT="$(argos-translate --from-lang "$src" --to-lang "$dst" "$text" 2>/dev/null)" && [ -n "$OUT" ]; then
      printf '%s' "$OUT"
      return 0
    fi
  fi

  if [ -f /etc/safenexar/ai-policy.json ] && grep -qE '"enabled"[[:space:]]*:[[:space:]]*true' /etc/safenexar/ai-policy.json; then
    /usr/local/bin/safenexar-ai-auto >/dev/null 2>&1 || true
    curl -fsS -X POST "http://127.0.0.1:11434/api/generate" \\
      -H "Content-Type: application/json" \\
      -d "$(python3 -c 'import json,sys; print(json.dumps({"model":sys.argv[1],"prompt":f"Translate strictly from {sys.argv[2]} to {sys.argv[3]}. Return only the translation:\\n{sys.argv[4]}","stream":False}))' "qwen2.5:3b" "$src" "$dst" "$text")" \\
      | python3 -c 'import json,sys; print(json.load(sys.stdin).get("response","").strip())'
    return 0
  fi

  printf '%s' "$text"
}

OUT="$(translate_with_fallback "$FROM_LANG" "$TO_LANG" "$TEXT")"
printf '%s\\n' "$OUT"
printf '%s [%s->%s] %s\\n' "$(date -u +%FT%TZ)" "$FROM_LANG" "$TO_LANG" "$OUT" >> "$LOG_FILE"

if [ "$SPEAK" = "speak" ] && command -v spd-say >/dev/null 2>&1; then
  spd-say -l "$TO_LANG" "$OUT" >/dev/null 2>&1 || spd-say "$OUT" >/dev/null 2>&1 || true
fi
""",
        0o755,
    ),
    "build/config/includes.chroot/usr/local/bin/safenexar-voice-setup": (
        """#!/usr/bin/env bash
set -euo pipefail

CFG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/safenexar"
CFG_FILE="$CFG_DIR/voice.conf"
mkdir -p "$CFG_DIR"

LANG_CODE="en"
SPEECH_RATE="0"
SPEECH_PITCH="0"
ENABLE_ORCA="false"
TARGET_LANG="ml"
AUTO_AI_ASSIST="false"

[ -f "$CFG_FILE" ] && source "$CFG_FILE"

save_cfg() {
  cat > "$CFG_FILE" <<EOF
LANG_CODE="$LANG_CODE"
SPEECH_RATE="$SPEECH_RATE"
SPEECH_PITCH="$SPEECH_PITCH"
ENABLE_ORCA="$ENABLE_ORCA"
TARGET_LANG="$TARGET_LANG"
AUTO_AI_ASSIST="$AUTO_AI_ASSIST"
EOF
  chmod 0600 "$CFG_FILE"
}

speak_test() {
  if command -v spd-say >/dev/null 2>&1; then
    spd-say -l "$LANG_CODE" -r "$SPEECH_RATE" -p "$SPEECH_PITCH" "$1" >/dev/null 2>&1 || \\
    spd-say -r "$SPEECH_RATE" -p "$SPEECH_PITCH" "$1" >/dev/null 2>&1 || true
  fi
}

apply_orca() {
  if [ "$ENABLE_ORCA" = "true" ]; then
    pgrep -x orca >/dev/null 2>&1 || (nohup orca >/dev/null 2>&1 &)
  else
    pkill -x orca >/dev/null 2>&1 || true
  fi
}

if command -v zenity >/dev/null 2>&1 && [ -n "${DISPLAY:-}" ]; then
  LANG_CODE="$(zenity --list --radiolist --title="Safenexar Voice Setup" \\
    --text="Select your speaking language:" \\
    --column="Pick" --column="Code" --column="Language" \\
    TRUE en "English" \\
    FALSE ml "Malayalam" \\
    FALSE hi "Hindi" \\
    FALSE ta "Tamil" \\
    2>/dev/null || echo "$LANG_CODE")"

  TARGET_LANG="$(zenity --list --radiolist --title="Safenexar Translation Target" \\
    --text="Select default language for selected-text translation:" \\
    --column="Pick" --column="Code" --column="Language" \\
    TRUE ml "Malayalam" \\
    FALSE en "English" \\
    FALSE hi "Hindi" \\
    FALSE ta "Tamil" \\
    2>/dev/null || echo "$TARGET_LANG")"

  SPEECH_RATE="$(zenity --scale --title="Speech Speed" \\
    --text="Adjust speaking speed (-100 slow to 100 fast):" \\
    --min-value=-100 --max-value=100 --value="$SPEECH_RATE" --step=10 \\
    2>/dev/null || echo "$SPEECH_RATE")"

  SPEECH_PITCH="$(zenity --scale --title="Voice Pitch" \\
    --text="Adjust voice pitch (-100 low to 100 high):" \\
    --min-value=-100 --max-value=100 --value="$SPEECH_PITCH" --step=10 \\
    2>/dev/null || echo "$SPEECH_PITCH")"

  if zenity --question --title="Screen Reader (Orca)" \\
    --text="Turn ON the Orca screen reader for this session?" 2>/dev/null; then
    ENABLE_ORCA="true"
  else
    ENABLE_ORCA="false"
  fi

  if zenity --question --title="Automatic Local AI Assist" \\
    --text="Enable automatic local AI help for unknown voice commands (requires ai-policy.json enabled)?" 2>/dev/null; then
    AUTO_AI_ASSIST="true"
  else
    AUTO_AI_ASSIST="false"
  fi
else
  echo "=== Safenexar Voice Setup (CLI) ==="
  read -r -p "Speaking language [en/ml/hi/ta] ($LANG_CODE): " in_lang || true
  [ -n "$in_lang" ] && LANG_CODE="$in_lang"
  read -r -p "Default translate target [ml/en/hi/ta] ($TARGET_LANG): " in_tgt || true
  [ -n "$in_tgt" ] && TARGET_LANG="$in_tgt"
  read -r -p "Speech speed -100..100 ($SPEECH_RATE): " in_rate || true
  [ -n "$in_rate" ] && SPEECH_RATE="$in_rate"
  read -r -p "Voice pitch -100..100 ($SPEECH_PITCH): " in_pitch || true
  [ -n "$in_pitch" ] && SPEECH_PITCH="$in_pitch"
  read -r -p "Enable Orca screen reader? [true/false] ($ENABLE_ORCA): " in_orca || true
  [ -n "$in_orca" ] && ENABLE_ORCA="$in_orca"
  read -r -p "Enable auto local AI assist? [true/false] ($AUTO_AI_ASSIST): " in_ai || true
  [ -n "$in_ai" ] && AUTO_AI_ASSIST="$in_ai"
fi

save_cfg
apply_orca
speak_test "Voice setup saved and ready."
echo "Saved voice setup to $CFG_FILE"
""",
        0o755,
    ),
    "build/config/includes.chroot/usr/local/bin/safenexar-voice": (
        """#!/usr/bin/env bash
set -euo pipefail

CFG_FILE="${XDG_CONFIG_HOME:-$HOME/.config}/safenexar/voice.conf"
LANG_CODE="en"
SPEECH_RATE="0"
SPEECH_PITCH="0"
TARGET_LANG="ml"
AUTO_AI_ASSIST="false"
[ -f "$CFG_FILE" ] && source "$CFG_FILE"

CMD_TEXT="${*:-}"
LOG_FILE="/var/log/safenexar/voice.log"
mkdir -p "$(dirname "$LOG_FILE")"

log() { printf '%s %s\\n' "$(date -u +%FT%TZ)" "$*" | tee -a "$LOG_FILE"; }

say() {
  if command -v spd-say >/dev/null 2>&1; then
    spd-say -l "$LANG_CODE" -r "$SPEECH_RATE" -p "$SPEECH_PITCH" "$1" >/dev/null 2>&1 || \\
    spd-say -r "$SPEECH_RATE" -p "$SPEECH_PITCH" "$1" >/dev/null 2>&1 || true
  fi
}

case "${CMD_TEXT,,}" in
  ""|"help"|"status")
    echo "Usage: safenexar-voice {lock|read-selection|translate|translate-ml|translate-en|open-browser|orca-toggle|setup}"
    say "Voice assistant ready"
    ;;
  "setup"|"voice setup")
    /usr/local/bin/safenexar-voice-setup
    ;;
  "lock"|"lock screen")
    log "Action: lock-screen"
    xflock4 >/dev/null 2>&1 || true
    ;;
  "read"|"read selection")
    log "Action: read-selection"
    TEXT="$(xclip -o -selection primary 2>/dev/null || xsel -op 2>/dev/null || true)"
    [ -n "$TEXT" ] && say "$TEXT" || say "No text selected"
    ;;
  "translate")
    log "Action: translate-$TARGET_LANG"
    /usr/local/bin/safenexar-translate auto "$TARGET_LANG" speak
    ;;
  "translate malayalam"|"translate-ml")
    log "Action: translate-ml"
    /usr/local/bin/safenexar-translate en ml speak
    ;;
  "translate english"|"translate-en")
    log "Action: translate-en"
    /usr/local/bin/safenexar-translate ml en speak
    ;;
  "open browser"|"open-browser"|"browser")
    log "Action: open-browser"
    xdg-open "https://localhost" >/dev/null 2>&1 || true
    ;;
  "orca"|"screen reader"|"orca-toggle")
    log "Action: orca-toggle"
    if pgrep -x orca >/dev/null 2>&1; then
      pkill -x orca || true
      say "Screen reader off"
    else
      nohup orca >/dev/null 2>&1 &
      say "Screen reader on"
    fi
    ;;
  *)
    if [ "${AUTO_AI_ASSIST:-false}" = "true" ] && [ -x /usr/local/bin/safenexar-ai ]; then
      /usr/local/bin/safenexar-ai-auto >/dev/null 2>&1 || true
      REPLY="$(/usr/local/bin/safenexar-ai ask "Give a short, calm 1-sentence help reply for a student: $CMD_TEXT" 2>/dev/null || true)"
      if [ -n "$REPLY" ]; then
        log "AI assist: $CMD_TEXT"
        say "$REPLY"
        exit 0
      fi
    fi
    log "Rejected unknown command: $CMD_TEXT"
    say "Command not allowed"
    exit 2
    ;;
esac
""",
        0o755,
    ),
    "build/config/includes.chroot/etc/skel/.config/xfce4/xfconf/xfce-perchannel-xml/accessibility.xml": (
        """<?xml version="1.0" encoding="UTF-8"?>
<channel name="accessibility" version="1.0">
  <property name="assistive-technologies" type="bool" value="true"/>
</channel>
""",
        0o644,
    ),
    "build/config/includes.chroot/etc/skel/.config/autostart/safenexar-a11y-ready.desktop": (
        """[Desktop Entry]
Type=Application
Name=Safenexar Accessibility Ready
Exec=sh -c "command -v spd-say >/dev/null 2>&1 && spd-say 'Accessibility ready' || true"
OnlyShowIn=XFCE;
X-GNOME-Autostart-enabled=true
""",
        0o644,
    ),
    "build/config/includes.chroot/etc/skel/.local/share/applications/safenexar-voice-setup.desktop": (
        """[Desktop Entry]
Type=Application
Name=Voice Setup (SEN / Accessibility)
Comment=Configure speaking language, speed, pitch, translation target, and Orca screen reader
Exec=/usr/local/bin/safenexar-voice-setup
Icon=preferences-desktop-accessibility
Terminal=false
Categories=Settings;Accessibility;
""",
        0o644,
    ),
    "build/config/hooks/live/010-safenexar-defaults.hook.chroot": (
        """#!/usr/bin/env bash
set -euo pipefail
mkdir -p /var/lib/safenexar/db /var/lib/safenexar/ollama/models /var/backups/safenexar/sql /var/backups/safenexar/images /var/log/safenexar
chmod 0755 /usr/local/bin/safenexar-* /opt/safenexar/scripts/* 2>/dev/null || true
chmod 1777 /var/log/safenexar
if [ -f /usr/local/bin/ollama ]; then
  chmod 0755 /usr/local/bin/ollama
fi
if [ -f /etc/systemd/system/safenexar-mdm-agent.service ]; then
  systemctl enable safenexar-mdm-agent.service 2>/dev/null || true
fi
""",
        0o755,
    ),
    "build/config/hooks/live/015-safenexar-uefi-grub.hook.binary": (
        """#!/usr/bin/env bash
set -euo pipefail

# Applied to the binary ISO tree before xorriso builds the hybrid image
for GRUB_CFG in binary/boot/grub/grub.cfg boot/grub/grub.cfg; do
  if [ -f "$GRUB_CFG" ]; then
    if grep -qE '^set timeout=' "$GRUB_CFG"; then
      sed -i -E 's/^set timeout=.*/set timeout=5/' "$GRUB_CFG"
    else
      sed -i '1i set timeout=5' "$GRUB_CFG"
    fi
    if ! grep -q 'safenexar-uefi-gfx' "$GRUB_CFG"; then
      {
        printf '# safenexar-uefi-gfx\\n'
        printf '%s\\n' 'set gfxmode=auto'
        printf '%s\\n' 'set gfxpayload=keep'
        cat "$GRUB_CFG"
      } > "$GRUB_CFG.tmp" && mv "$GRUB_CFG.tmp" "$GRUB_CFG"
    fi
    if ! grep -q 'safenexar-grub-theme' "$GRUB_CFG"; then
      {
        printf '# safenexar-grub-theme\\n'
        printf '%s\\n' 'insmod all_video'
        printf '%s\\n' 'insmod gfxterm'
        printf '%s\\n' 'insmod png'
        printf '%s\\n' 'insmod jpeg'
        printf '%s\\n' 'terminal_output gfxterm'
        printf '%s\\n' 'set theme=/boot/grub/themes/safenexar/theme.txt'
        printf '%s\\n' 'export theme'
        cat "$GRUB_CFG"
      } > "$GRUB_CFG.tmp" && mv "$GRUB_CFG.tmp" "$GRUB_CFG"
    fi
    if ! grep -q "Safe Graphics (nomodeset)" "$GRUB_CFG"; then
      cat >> "$GRUB_CFG" <<'EOF'

menuentry "Safenexar OS — Safe Graphics (nomodeset)" {
  linux /live/vmlinuz boot=live components nomodeset
  initrd /live/initrd.img
}
EOF
    fi
  fi
done
""",
        0o755,
    ),
    "build/config/includes.binary/boot/grub/themes/safenexar/theme.txt": (
        """# Generated by Safenexar ISO Studio
# Installed to /boot/grub/themes/safenexar/theme.txt

title-text: ""
desktop-image: "background.png"
desktop-image-scale-method: "crop"
desktop-color: "#0f172a"
terminal-box: "terminal_*.png"
terminal-font: "DejaVu Sans Mono Regular 14"
terminal-left: "0"
terminal-top: "0"
terminal-width: "100%"
terminal-height: "100%"
terminal-border: "0"

+ image {
  left = 50%-48
  top = 12%
  file = "logo.png"
}

+ label {
  top = 24%
  left = 10%
  width = 80%
  align = "center"
  text = "Safenexar OS"
  color = "#f1f5f9"
  font = "DejaVu Sans Bold 26"
}

+ label {
  top = 31%
  left = 10%
  width = 80%
  align = "center"
  text = "Direct Boot Live Environment & Hard-Disk Installer"
  color = "#cbd5e1"
  font = "DejaVu Sans Regular 14"
}

+ boot_menu {
  left = 20%
  width = 60%
  top = 40%
  height = 38%
  item_font = "DejaVu Sans Regular 16"
  item_color = "#f1f5f9"
  selected_item_color = "#ffffff"
  selected_item_bg_color = "#1d4ed8"
  item_height = 36
  item_padding = 12
  item_spacing = 6
  icon_width = 24
  icon_height = 24
  scrollbar = true
  scrollbar_width = 6
  scrollbar_thumb = "thumb.png"
}

+ progress_bar {
  id = "__timeout__"
  left = 20%
  width = 60%
  top = 82%
  height = 14
  fg_color = "#3b82f6"
  bg_color = "#1e293b"
  border_color = "#3b82f6"
  text_color = "#f1f5f9"
  text = "@TIMEOUT_NOTIFICATION_SHORT@"
  show_text = true
}

+ label {
  top = 89%
  left = 10%
  width = 80%
  align = "center"
  text = "Use ↑/↓ to select an entry · Press Enter to boot · E to edit kernel flags"
  color = "#94a3b8"
  font = "DejaVu Sans Regular 12"
}

""",
        0o644,
    ),
    "build/config/includes.chroot/etc/calamares/modules/partition.conf": (
        """# Generated by Safenexar ISO Studio
# Installed to /etc/calamares/modules/partition.conf
---
efiSystemPartition: "/boot/efi"
efiSystemPartitionSize: 512M
efiSystemPartitionName: EFI
userSwapChoices:
    - none
    - small
    - suspend
    - file
initialSwapChoice: small
drawNestedPartitions: false
alwaysShowPartitionLabels: true
defaultFileSystemType: "ext4"
availableFileSystemTypes: ["ext4", "btrfs", "xfs"]
enableLuksAutomatedPartitioning: false
preCheckEncryption: false
""",
        0o644,
    ),
}


def write_files(root: Path) -> None:
    for rel, (content, mode) in FILES.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        os.chmod(target, mode)


def _hex_to_rgb(hex_color: str, fallback: tuple[int, int, int]) -> tuple[int, int, int]:
    cleaned = hex_color.strip().lstrip("#")
    if len(cleaned) != 6:
        return fallback
    try:
        return (int(cleaned[0:2], 16), int(cleaned[2:4], 16), int(cleaned[4:6], 16))
    except ValueError:
        return fallback


def _write_png_rgb(path: Path, width: int, height: int, c1: tuple[int, int, int], c2: tuple[int, int, int], accent: tuple[int, int, int]) -> None:
    def chunk(ctype: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)

    raw = bytearray()
    for y in range(height):
        raw.append(0)
        if y < 4:
            raw.extend(bytes(accent) * width)
            continue
        t = y / max(1, height - 1)
        r = int(c1[0] + (c2[0] - c1[0]) * t)
        g = int(c1[1] + (c2[1] - c1[1]) * t)
        b = int(c1[2] + (c2[2] - c1[2]) * t)
        raw.extend(bytes((r, g, b)) * width)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(bytes(raw), level=6)) + chunk(b"IEND", b"")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(png)


def write_grub_theme_assets(root: Path) -> None:
    enabled = True
    if not enabled:
        return
    theme_dir = root / "build/config/includes.binary/boot/grub/themes/safenexar"
    theme_dir.mkdir(parents=True, exist_ok=True)
    bg_path = theme_dir / "background.png"
    if not bg_path.is_file():
        if bg_path.suffix.lower() == ".png":
            c1 = _hex_to_rgb("#0f172a", (15, 23, 42))
            c2 = _hex_to_rgb("#1e293b", (30, 41, 59))
            accent = _hex_to_rgb("#3b82f6", (59, 130, 246))
            _write_png_rgb(bg_path, 1920, 1080, c1, c2, accent)
            print(f"Generated GRUB splash wallpaper: {bg_path}")
        else:
            print(f"Note: place your custom {bg_path.name} in {theme_dir} (included automatically in ZIP export).")


def validate_files(root: Path) -> None:
    for rel, (content, mode) in FILES.items():
        target = root / rel
        if target.suffix == ".py":
            py_compile.compile(str(target), doraise=True)
        elif target.suffix == ".json":
            json.loads(target.read_text(encoding="utf-8"))
        elif mode & 0o111:
            subprocess.run(["bash", "-n", str(target)], check=True)
    udev_rule = root / "build/config/includes.chroot/etc/udev/rules.d/99-safenexar-biometric.rules"
    if udev_rule.is_file():
        text = udev_rule.read_text(encoding="utf-8")
        if re.search(r'ATTR\{id(?:Vendor|Product)\}==?"[^"]*\|[^"]*"', text):
            raise RuntimeError("Invalid pipe syntax inside udev vendor match")


def stage_ollama_assets(root: Path, assets_dir: Path | None) -> None:
    src_dir = assets_dir or (root / "build/assets/ollama")
    ollama_bin = src_dir / "ollama"
    models_dir = src_dir / "models"

    if ollama_bin.is_file():
        dst_bin = root / "build/config/includes.chroot/usr/local/bin/ollama"
        dst_bin.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ollama_bin, dst_bin)
        os.chmod(dst_bin, 0o755)
        print(f"Staged Ollama binary: {dst_bin}")

    if models_dir.is_dir():
        dst_models = root / "build/config/includes.chroot/var/lib/safenexar/ollama/models"
        if dst_models.exists():
            shutil.rmtree(dst_models)
        shutil.copytree(models_dir, dst_models)
        print(f"Staged Ollama models: {dst_models}")


def build_iso(root: Path, suite: str, assets_dir: Path | None = None) -> Path:
    for tool in ("lb", "xorriso", "zstd", "sha256sum"):
        if shutil.which(tool) is None:
            raise RuntimeError(f"Missing required tool: {tool}")

    iso_dir = root / "build/iso"
    iso_dir.mkdir(parents=True, exist_ok=True)

    lb_cfg_cmd = [
        "lb",
        "config",
        "--distribution",
        suite,
        "--architectures",
        "amd64",
        "--binary-images",
        "iso-hybrid",
        "--archive-areas",
        "main contrib non-free non-free-firmware",
        "--bootloaders",
        "syslinux,grub-efi",
        "--iso-volume",
        "SAFENEXAR_OS",
        "--iso-application",
        "Safenexar OS Live",
        "--bootappend-live",
        "boot=live components hostname=safenexar-os username=safenexar quiet splash",
    ]

    if True:
        help_res = subprocess.run(["lb", "config", "--help"], capture_output=True, text=True)
        if "--uefi-secure-boot" in (help_res.stdout + help_res.stderr):
            lb_cfg_cmd.extend(["--uefi-secure-boot", "auto"])

    subprocess.run(lb_cfg_cmd, cwd=iso_dir, check=True)

    # Merge Safenexar overlay into lb config's generated tree without deleting bootstrap/chroot/binary config files
    cfg_dst = iso_dir / "config"
    cfg_dst.mkdir(parents=True, exist_ok=True)
    shutil.copytree(root / "build/config", cfg_dst, dirs_exist_ok=True)

    lb_cmd = ["lb", "build"] if os.geteuid() == 0 else ["sudo", "lb", "build"]
    subprocess.run(lb_cmd, cwd=iso_dir, check=True)

    raw_iso = iso_dir / "live-image-amd64.hybrid.iso"
    if not raw_iso.is_file():
        candidates = sorted(iso_dir.glob("*.iso"))
        if candidates:
            raw_iso = candidates[0]
        else:
            raise RuntimeError(f"Expected ISO output not found under {iso_dir}")
    out_iso = iso_dir / "safenexar-pc-boot-amd64.iso"
    if raw_iso.resolve() != out_iso.resolve():
        raw_iso.replace(out_iso)
    checksum = subprocess.check_output(["sha256sum", out_iso.name], cwd=iso_dir, text=True)
    (iso_dir / "safenexar-pc-boot-amd64.iso.sha256").write_text(checksum, encoding="utf-8")
    return out_iso


def main() -> int:
    parser = argparse.ArgumentParser(description="Generated Safenexar OS ISO builder")
    parser.add_argument("--root", default=".", help="Repository root directory")
    parser.add_argument("--suite", default="trixie", help="Debian suite")
    parser.add_argument("--ollama-assets", type=Path, default=None, help="Directory with pre-staged ollama binary and models/")
    parser.add_argument("--stage-only", action="store_true", default=False, help="Write & validate files without running lb build")
    args = parser.parse_args()

    root = Path(args.root).resolve()
    write_files(root)
    write_grub_theme_assets(root)
    validate_files(root)
    stage_ollama_assets(root, args.ollama_assets)
    print(f"Staged and validated {len(FILES)} Safenexar OS files under {root}")

    if args.stage_only:
        return 0

    iso_path = build_iso(root, args.suite, args.ollama_assets)
    print(f"Built ISO: {iso_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
