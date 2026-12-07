# Shadow Monitor

Shadow Monitor is a Linux desktop app for nearby WiFi and Bluetooth device awareness. It scans WiFi networks, discovers BLE devices, and can optionally observe WiFi clients on a monitor-capable adapter.

> Inspired by [VolosR/AirSnifMonitor](https://github.com/VolosR/AirSnifMonitor) (ESP32 project). This is a native Linux reimplementation, not ESP32 firmware.

## Screenshots

![Shadow Monitor screenshot 1](screenshots/screenshot-1.jpg)

![Shadow Monitor screenshot 2](screenshots/screenshot-2.jpg)

## Features

- **WiFi network scan** (2.4 GHz / 5 GHz): SSID, BSSID, channel, frequency, signal, security (via `nmcli`)
- **BLE device discovery**: name, MAC, RSSI, manufacturer/service hints (via `bleak`)
- **Optional WiFi monitor mode**: observe nearby WiFi client devices on a non-primary monitor-capable adapter (via `iw`/`ip` + capture helper)
- **Hunt mode**: proximity estimate for a selected device based on RSSI trend (single-receiver estimate, not direction finding)
- **Rename / forget** devices and persist names locally
- **Desktop GUI** (Tkinter), with a `--cli` snapshot mode for JSON output

## Requirements

- Linux
- Python 3.10+ (tested with Python 3)
- System tools/packages:
  - `python3-tk` (Tkinter GUI)
  - NetworkManager / `nmcli` (WiFi scanning)
  - BlueZ / `bluetoothctl` / `hciconfig` (Bluetooth adapter control)
  - `iw` and `ip` (monitor mode)
- Python package:
  - `bleak>=0.21`

### Debian / Ubuntu / Raspberry Pi OS

```bash
sudo apt install python3-tk network-manager bluez iw iproute2
python3 -m pip install --user -r requirements.txt
```

## Run

```bash
python3 airsniff.py
```

### Useful options

```bash
python3 airsniff.py --cli                         # print a JSON snapshot and exit
python3 airsniff.py --wifi-iface wlan0            # choose WiFi scan interface
python3 airsniff.py --ble-adapter hci0            # choose BLE adapter
python3 airsniff.py --monitor                     # start with monitor mode enabled
python3 airsniff.py --monitor-phy phy1 --monitor-if shadowmon1
```

## Monitor mode notes

Monitor mode is optional and off by default.

- It requires a WiFi adapter/driver that supports monitor mode.
- Shadow Monitor will not use the primary WiFi interface for monitor mode.
- Monitor setup/capture may require elevated privileges. If permissions are missing, the app reports an actionable error (run with `sudo` or grant `CAP_NET_RAW`/`CAP_NET_ADMIN` to Python as appropriate for your setup).
- Enabling monitor mode can disrupt normal WiFi behavior on some adapters/drivers. Use a secondary adapter when possible.

## Data and config

Shadow Monitor stores local state in your home directory:

- Config: `~/.config/shadow-monitor/config.json`
- Saved device names: `~/.cache/shadow-monitor/names.json`
- Log: `~/.cache/shadow-monitor/shadow-monitor.log`

## Desktop launcher

A sample desktop entry is included as `shadow-monitor.desktop`. Update the `Exec=`, `Path=`, and `Icon=` values to match where you placed the project, then install it:

```bash
install -Dm644 shadow-monitor.desktop ~/.local/share/applications/shadow-monitor.desktop
```

## Limitations

- WiFi scanning depends on `nmcli`/NetworkManager and local adapter behavior.
- BLE discovery depends on adapter support and OS permissions.
- RSSI-based “Hunt” distance is an estimate (environment/noise/antenna/orientation affect signal).
- Monitor mode support is hardware/driver dependent.

## Safety / legal

Use only on networks and devices you own or have explicit permission to test/observe. You are responsible for complying with local laws and policies.
