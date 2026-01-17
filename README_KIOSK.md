# DeepCytes Kiosk Deployment Guide (Raspberry Pi 5)

This package contains everything needed to turn a Raspberry Pi 5 into a dedicated DeepCytes Forensic Kiosk.

## 🚀 Quick Start
1.  Copy the entire `Main_package` folder to your Raspberry Pi user's home directory (e.g., `/home/pi/Main_package`).
2.  Open a terminal inside the folder.
3.  Run the setup script:
    ```bash
    chmod +x setup_kiosk.sh
    ./setup_kiosk.sh
    ```
4.  Reboot the device:
    ```bash
    sudo reboot
    ```

## 🖥️ What to Expect
-   **Boot:** The Pi will boot directly into the DeepCytes application.
-   **Environment:** System toolbars and menus will be hidden or covered by the full-screen app.
-   **Backend:** Automatic hardware detection and pipeline logic runs silently in the background.

## ⚠️ Notes
-   **Hide Desktop Bar:** On RPi 5 (Wayland), you might still see the top bar. To hide it completely, edit `~/.config/wayfire.ini` and remove `wf-panel-pi` from the `[autostart]` section.
-   **Exit Kiosk:** To exit the app, connect a keyboard and press `Alt+F4` or access a TTY with `Ctrl+Alt+F3`.
