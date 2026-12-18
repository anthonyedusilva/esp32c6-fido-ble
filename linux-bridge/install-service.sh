#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET_USER="${SUDO_USER:-$USER}"
PY_SITE="$(python3 -c 'import site; print(site.getusersitepackages())' 2>/dev/null || echo "/home/${TARGET_USER}/.local/lib/python3.10/site-packages")"

SERVICE_CONTENT="[Unit]
Description=ESP32-C6 FIDO2 BLE to UHID Bridge
After=bluetooth.target
Wants=bluetooth.service

[Service]
Type=simple
Environment=PYTHONUNBUFFERED=1
Environment=PYTHONPATH=${PY_SITE}
ExecStart=/usr/bin/python3 ${SCRIPT_DIR}/fido2_ble_uhid.py
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
"

echo "$SERVICE_CONTENT" | sudo tee /etc/systemd/system/esp32c6-fido-bridge.service >/dev/null
sudo systemctl daemon-reload
sudo systemctl enable --now esp32c6-fido-bridge
echo "Servico esp32c6-fido-bridge instalado e iniciado!"
