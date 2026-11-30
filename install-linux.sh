#!/bin/bash
# Installs Orbi Control for the current Linux user: a Python environment and a systemd user service that
# starts it at boot (lingering, so nobody needs to log in) and restarts it if it ever stops. There's no
# tray icon on Linux: use the web app. No sudo needed, unless your system asks for it to allow lingering.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd -P)"
VENV="$ROOT/.venv"
UNIT="orbi-control.service"
UNIT_DIR="$HOME/.config/systemd/user"

command -v python3 >/dev/null || { echo "python3 is required (e.g. sudo apt install python3 python3-venv)."; exit 1; }
python3 -c 'import sys; sys.exit(sys.version_info < (3, 12))' || { echo "Python 3.12 or newer is required."; exit 1; }
if ! printf 'check' | systemd-creds --user --no-ask-password --with-key=host --name=orbi-control encrypt - - >/dev/null 2>&1; then
  echo "Orbi Control keeps its secrets with 'systemd-creds --user', which needs systemd 256 or newer."
  exit 1
fi
if ! command -v firefox >/dev/null && ! command -v firefox-esr >/dev/null; then
  echo "Note: Firefox isn't installed. Status/devices/family work without it, but the router's"
  echo "      admin-page settings (DNS, Block Sites, schedules, VPN, firewall) need it. Install Firefox."
fi

if [ ! -x "$VENV/bin/python" ]; then
  echo "Creating Python environment..."
  python3 -m venv "$VENV" || { echo "Couldn't: install your distribution's python3-venv package and try again."; exit 1; }
fi
# requirements.txt pins every package with its hash, so pip installs exactly those files or nothing.
"$VENV/bin/python" -m pip install --quiet --upgrade pip
"$VENV/bin/python" -m pip install --quiet -r "$ROOT/requirements.txt"

mkdir -p "$UNIT_DIR"
cat > "$UNIT_DIR/$UNIT" <<UNITEOF
[Unit]
Description=Orbi Control

[Service]
WorkingDirectory=$ROOT
ExecStart="$VENV/bin/python" -m orbi --background
Restart=always
RestartSec=10

[Install]
WantedBy=default.target
UNITEOF

systemctl --user daemon-reload
systemctl --user enable --quiet "$UNIT"
systemctl --user restart "$UNIT"

if [ "$(loginctl show-user "$USER" -p Linger --value 2>/dev/null)" != "yes" ]; then
  loginctl enable-linger "$USER" || echo "Run 'sudo loginctl enable-linger $USER' so Orbi Control also runs while you're logged out."
fi

if [ ! -d /var/log/journal ]; then
  echo "Note: this system doesn't keep its journal across restarts, so the anti-tamper copy of alerts is lost at each restart."
fi
if ! (cd "$ROOT" && "$VENV/bin/python" -c 'import sys; from orbi.osdep import SysLog; sys.exit(not SysLog().verify())'); then
  echo "Note: Orbi Control can't read its own entries back from the journal. Allow it with:"
  echo "      sudo usermod -aG systemd-journal $USER   (then log out and back in)"
fi
if grep -qs '^ENABLED=yes' /etc/ufw/ufw.conf; then
  echo "ufw is on. For phones, allow port 8470 from your home network only, e.g.:"
  echo "      sudo ufw allow from 192.168.1.0/24 to any port 8470 proto tcp"
fi

echo "Orbi Control is installed and running. Open http://localhost:8470 now and choose a PIN:"
echo "until one is set, whoever on your network opens the app first can choose it."
if [ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ] && command -v xdg-open >/dev/null; then
  (sleep 3; xdg-open "http://localhost:8470" >/dev/null 2>&1) &
fi
