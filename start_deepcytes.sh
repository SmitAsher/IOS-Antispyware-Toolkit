#!/bin/bash
export DISPLAY=:0
export XAUTHORITY=/home/$USER/.Xauthority
cd "/home/kali/Ios_sysdiagnoosis/Main_package"
source "/home/kali/Ios_sysdiagnoosis/Main_package/venv/bin/activate"
exec python3 deepcytes_gui.py
