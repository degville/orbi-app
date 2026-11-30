#!/bin/bash
# Stops Orbi Control and removes its systemd user service. Keeps your settings, history and database
# under ~/.local/share/OrbiControl. Pass --purge to also remove those, saved secrets included.
set -uo pipefail
UNIT="orbi-control.service"
UNIT_FILE="$HOME/.config/systemd/user/$UNIT"
DATADIR="$HOME/.local/share/OrbiControl"

systemctl --user disable --now "$UNIT" 2>/dev/null || true
rm -f "$UNIT_FILE"
systemctl --user daemon-reload
echo "Stopped and removed auto-start. Lingering stays on; 'loginctl disable-linger' turns it off if nothing else needs it."

if [ "${1:-}" = "--purge" ]; then
  rm -rf "$DATADIR"
  echo "Removed settings, history, database and secrets."
else
  echo "Settings and history kept at: $DATADIR"
  echo "Run with --purge to remove those and the secrets too."
fi
