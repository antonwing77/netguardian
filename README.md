# NetGuardian

A lightweight network intrusion detection system (IDS) built for Raspberry Pi. Monitors a home or small office network in real time, detecting new devices, ARP spoofing attacks, rogue access points, and open ports on unknown hosts.

## Why I Built This

I wanted network visibility beyond what a consumer router provides. Most home networks have no monitoring at all. If a new device joins, if someone starts ARP spoofing, or if a rogue access point appears mimicking your SSID, you'd never know. NetGuardian fixes that.

It runs on a Raspberry Pi 5 connected to my home network alongside a Flipper Zero with a WiFi dev board. The Flipper's WiFi adapter handles a secondary access point for isolated devices, while NetGuardian monitors the primary network through the Pi's ethernet interface.

## What It Does

- **Device Discovery**: ARP scans the entire subnet every 2 minutes, tracking every device by MAC address, IP, vendor, and hostname
- **ARP Spoofing Detection**: Continuously sniffs ARP replies and alerts if multiple MACs claim the same IP, or if a known device's MAC suddenly changes
- **Rogue AP Detection**: Periodically scans for WiFi access points and flags evil twins (duplicate SSIDs from unexpected BSSIDs)
- **Port Scanning**: Runs nmap against unknown devices to identify what services they're exposing
- **Web Dashboard**: Real-time view of all devices, alerts, and scan history with the ability to mark devices as known/unknown
- **Alert System**: Severity-based alerts (critical, warning, info) for security events

## Architecture

```
┌──────────────────────────────────────────────────┐
│  Raspberry Pi 5                                  │
│                                                  │
│  ┌─────────────┐    ┌──────────────────────────┐ │
│  │  monitor.py  │───▶│  SQLite (netguardian.db)    │ │
│  │  (root)      │    └──────────┬───────────────┘ │
│  │              │               │                 │
│  │  - ARP scan  │    ┌──────────▼───────────────┐ │
│  │  - ARP sniff │    │  dashboard.py (Flask)     │ │
│  │  - WiFi scan │    │  port 8085               │ │
│  │  - Port scan │    │  - REST API              │ │
│  └──────┬───────┘    │  - Web UI                │ │
│         │            └──────────────────────────┘ │
│         │                                         │
│    eth0 │  ┌────────────┐                         │
│         └──│  Network   │                         │
│            └────────────┘                         │
└──────────────────────────────────────────────────┘
```

**monitor.py** runs as root (required for raw packet injection/sniffing via scapy). It performs:
1. ARP scans using scapy's `srp()` to discover all hosts
2. Passive ARP reply sniffing in a background thread to catch spoofing
3. WiFi AP scanning via `iw` to detect rogue access points
4. Port scanning via python-nmap on unknown devices

**dashboard.py** is a Flask web server that reads from the shared SQLite database and serves a single-page dashboard with auto-refresh.

## Setup

### Requirements
- Python 3.9+
- Linux with root access (for raw sockets)
- nmap installed (`apt install nmap`)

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

- **Python 3** with scapy (packet crafting/sniffing), python-nmap (port scanning), Flask (web dashboard)
- **SQLite** for persistent storage
- **Vanilla JS** frontend with no dependencies

## Hardware

Built to run on a Raspberry Pi 5 with a Flipper Zero WiFi dev board, but works on any Linux machine with a network interface. The Flipper's WiFi adapter can optionally run a secondary AP for network segmentation while the Pi's ethernet handles monitoring.

## License

MIT
