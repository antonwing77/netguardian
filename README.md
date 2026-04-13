# NetGuardian

A lightweight network intrusion detection system (IDS) built for Raspberry Pi 5 and Flipper Zero. Monitors a home or small office network in real time, detecting new devices, ARP spoofing attacks, rogue access points, and open ports on unknown hosts.

## Why I Built This

Consumer routers give you zero visibility into what's actually happening on your network. If a new device joins, if someone starts ARP spoofing, or if a rogue access point pops up mimicking your SSID, you'd never know.

NetGuardian runs on a Raspberry Pi 5 and uses a Flipper Zero with an ESP32 Marauder WiFi dev board for wireless scanning. The Pi handles ARP scanning and spoofing detection over ethernet, while the Flipper's Marauder firmware scans the 2.4GHz spectrum for rogue access points and evil twins via serial UART.

## What It Does

- **Device Discovery**: ARP scans the entire subnet every 2 minutes, tracking every device by MAC address, IP, vendor, and hostname
- **ARP Spoofing Detection**: Continuously sniffs ARP replies and alerts if multiple MACs claim the same IP, or if a known device's MAC suddenly changes
- **Rogue AP Detection**: Scans the WiFi spectrum via Flipper Zero + ESP32 Marauder over serial UART, flags evil twins (duplicate SSIDs from unexpected BSSIDs)
- **Port Scanning**: Runs nmap against unknown devices to identify what services they're exposing
- **Web Dashboard**: Real-time view of all devices, alerts, and scan history with the ability to mark devices as known/unknown
- **Alert System**: Severity-based alerts (critical, warning, info) for security events

## Architecture

```
┌──────────────────────────────────────────────────────┐
│  Raspberry Pi 5                                      │
│                                                      │
│  ┌─────────────┐    ┌──────────────────────────────┐ │
│  │  monitor.py  │───▶│  SQLite (netguardian.db)     │ │
│  │  (root)      │    └──────────┬──────────────────┘ │
│  │              │               │                    │
│  │  - ARP scan  │    ┌──────────▼──────────────────┐ │
│  │  - ARP sniff │    │  dashboard.py (Flask)        │ │
│  │  - WiFi scan │    │  port 8085                   │ │
│  │  - Port scan │    │  - REST API                  │ │
│  └──┬───────┬───┘    │  - Web UI                    │ │
│     │       │        └─────────────────────────────┘ │
│     │       │ serial (115200 baud)                    │
│     │       │                                        │
│     │       ▼                                        │
│     │   ┌──────────────────────────────┐             │
│     │   │  Flipper Zero (USB-UART)     │             │
│     │   │  └─ ESP32-S2 WiFi Dev Board  │             │
│     │   │     (Marauder firmware)       │             │
│     │   │     scanap / list -a          │             │
│     │   └──────────────────────────────┘             │
│     │                                                │
│eth0 │  ┌────────────┐                                │
│     └──│  Network   │                                │
│        └────────────┘                                │
└──────────────────────────────────────────────────────┘
```

**monitor.py** runs as root (required for raw packet injection/sniffing via scapy). It performs:
1. ARP scans using scapy's `srp()` to discover all hosts
2. Passive ARP reply sniffing in a background thread to catch spoofing
3. WiFi AP scanning via Flipper Zero serial (ESP32 Marauder: `scanap`, `stopscan`, `list -a`)
4. Port scanning via python-nmap on unknown devices

**dashboard.py** is a Flask web server that reads from the shared SQLite database and serves a single-page dashboard with auto-refresh.

## Setup

### Requirements
- Python 3.9+
- Linux with root access (for raw sockets)
- nmap installed (`apt install nmap`)
- Flipper Zero with ESP32 Marauder WiFi dev board (for rogue AP scanning)
- Flipper USB-UART Bridge app running (GPIO > USB-UART Bridge, 115200 baud, pins 13/14)

### Install

```bash
git clone https://github.com/antonwing77/netguardian.git
cd netguardian
pip install -r requirements.txt
```

### Configure

All configuration is via environment variables:

| Variable | Default | Description |
|----------|---------|-------------|
| `NETGUARD_NETWORK` | `192.168.1.0/24` | Subnet to scan |
| `NETGUARD_IFACE` | `eth0` | Network interface for scanning |
| `NETGUARD_SCAN_INTERVAL` | `120` | Seconds between ARP scans |
| `NETGUARD_PORT_SCAN_INTERVAL` | `3600` | Seconds between port scans |
| `NETGUARD_KNOWN_SSIDS` | ` ` | Comma-separated SSIDs to watch for evil twins |
| `NETGUARD_FLIPPER_PORT` | `/dev/serial/by-id/usb-Flipper_...` | Serial port for Flipper Zero UART bridge |
| `NETGUARD_FLIPPER_BAUD` | `115200` | Baud rate for Flipper serial |
| `NETGUARD_DASH_PORT` | `8085` | Dashboard web server port |

### Run

```bash
# Start the monitor (requires root for raw sockets)
sudo NETGUARD_NETWORK=192.168.1.0/24 NETGUARD_KNOWN_SSIDS=MyWiFi python3 monitor.py

# Start the dashboard (separate terminal)
python3 dashboard.py
```

### Systemd (recommended)

```bash
# /etc/systemd/system/netguardian-monitor.service
[Unit]
Description=NetGuardian Network Security Monitor
After=network-online.target

[Service]
Type=simple
Environment=NETGUARD_NETWORK=192.168.1.0/24
Environment=NETGUARD_IFACE=eth0
Environment=NETGUARD_KNOWN_SSIDS=MyWiFi
ExecStart=/usr/bin/python3 /path/to/netguardian/monitor.py
WorkingDirectory=/path/to/netguardian
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

## Dashboard

The web dashboard runs on port 8085 and provides:

- **Summary cards**: active devices, unknown devices, open alerts, scan count
- **Devices tab**: full device inventory with MAC, IP, vendor, open ports, known/unknown status
- **Alerts tab**: severity-sorted alert feed with acknowledge capability
- **Scan log**: history of all scans with device counts and timing

## Tech Stack

- **Python 3** with scapy (packet crafting/sniffing), python-nmap (port scanning), pyserial (Flipper UART), Flask (web dashboard)
- **SQLite** for persistent storage
- **Vanilla JS** frontend with no dependencies

## Hardware

Built on a Raspberry Pi 5 with a Flipper Zero running the USB-UART Bridge app, connected to an ESP32-S2 WiFi dev board flashed with [Marauder](https://github.com/justcallmekoko/ESP32Marauder) firmware. The Pi handles wired network monitoring over ethernet, while the Flipper/Marauder combo scans the 2.4GHz WiFi spectrum for rogue APs.

Works on any Linux machine for the ARP/port scanning features. The Flipper + Marauder dev board is only needed for WiFi rogue AP detection.

## License

MIT
