#!/bin/bash

# DeepCytes Kiosk Setup Script for Raspberry Pi 5
# Usage: ./setup_kiosk.sh

set -e

echo "🔹 [1/5] Updating system package list..."
sudo apt update

echo "🔹 [2/5] Installing system dependencies..."
# Core Python & System Utils
sudo apt install -y python3-venv python3-pip python3-dev \
    libimobiledevice-utils libimobiledevice-1.0-6 usbmuxd libusbmuxd-tools \
    ifuse libfuse2 \
    git build-essential

# Qt Compatibility Libraries (Critical for PySide6 on RPi)
sudo apt install -y \
    libxcb-cursor0 libxcb-xinerama0 libxcb-shape0 libxcb-xfixes0 \
    libx11-xcb1 libxrender1 libxext6 libxi6 \
    libgl1

echo "🔹 [3/5] Setting up Python Environment (DeepCytes)..."
BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV_DIR="$BASE_DIR/venv"

if [ ! -d "$VENV_DIR" ]; then
    python3 -m venv "$VENV_DIR"
    echo "✅ Virtual environment created."
fi

# Activate & Install
source "$VENV_DIR/bin/activate"
pip install --upgrade pip
pip install -r "$BASE_DIR/requirements.txt"
# Install specific RPi GPIO or other hardware libs if needed (omitted for now)

echo "🔹 [4/5] Configuring Autostart (Kiosk Mode)..."

# Create the wrapper runner script
WRAPPER_SCRIPT="$BASE_DIR/start_deepcytes.sh"
cat <<EOF > "$WRAPPER_SCRIPT"
#!/bin/bash
export DISPLAY=:0
export XAUTHORITY=/home/\$USER/.Xauthority
cd "$BASE_DIR"
source "$VENV_DIR/bin/activate"
exec python3 deepcytes_gui.py
EOF
chmod +x "$WRAPPER_SCRIPT"

# Setup Autostart entry (Works for Wayfire/X11 standard XDG autostart)
AUTOSTART_DIR="/home/$USER/.config/autostart"
mkdir -p "$AUTOSTART_DIR"

cat <<EOF > "$AUTOSTART_DIR/deepcytes.desktop"
[Desktop Entry]
Type=Application
Name=DeepCytes Kiosk
Exec=$WRAPPER_SCRIPT
Terminal=false
X-GNOME-Autostart-enabled=true
EOF

# Attempt to hide Wayfire panel if on RPi 5 (Wayland)
WAYFIRE_CONFIG="/home/$USER/.config/wayfire.ini"
if [ -f "$WAYFIRE_CONFIG" ]; then
    # Backup existing config
    cp "$WAYFIRE_CONFIG" "${WAYFIRE_CONFIG}.bak"
    
    # We don't want to break the user's config blindly, but for Kiosk, we often remove the [panel] or [autostart] section for the bar.
    # A safe bet is to just run fullscreen overlay.
    echo "⚠️  Note: To fully hide the top bar on RPi 5, you may need to edit ~/.config/wayfire.ini and remove 'wf-panel-pi' from [autostart]."
fi

echo "🔹 [5/5] Setup Complete!"
echo ""
echo "✅ DeepCytes is installed."
echo "✅ Autostart configured at: $AUTOSTART_DIR/deepcytes.desktop"
echo "👉 Reboot your Pi to test Kiosk mode: 'sudo reboot'"
