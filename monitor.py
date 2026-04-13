#!/usr/bin/env python3
"""
NetGuardian - Network Security Monitor
Monitors the local network for security threats:
  - New/unknown device detection via ARP scanning
  - ARP spoofing detection
  - Rogue AP detection via WiFi scanning
  - Open port scanning on discovered devices
  - Deauth frame detection (when WiFi dev board is in monitor mode)
"""

import json
import time
import os
import subprocess
import threading
import logging
import sqlite3
import hashlib
from datetime import datetime, timedelta
from pathlib import Path

import re

import nmap
import serial
from scapy.all import ARP, Ether, srp, sniff, Dot11, Dot11Deauth, conf

# Suppress scapy warnings
conf.verb = 0
logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

DATA_DIR = Path(__file__).parent / "data"
DATA_DIR.mkdir(exist_ok=True)
DB_PATH = DATA_DIR / "netguard.db"

NETWORK = os.environ.get("NETGUARD_NETWORK", "192.168.1.0/24")
IFACE = os.environ.get("NETGUARD_IFACE", "eth0")
SCAN_INTERVAL = int(os.environ.get("NETGUARD_SCAN_INTERVAL", "120"))  # seconds
PORT_SCAN_INTERVAL = int(os.environ.get("NETGUARD_PORT_SCAN_INTERVAL", "3600"))  # hourly
KNOWN_DEVICES_FILE = DATA_DIR / "known_devices.json"
FLIPPER_PORT = os.environ.get("NETGUARD_FLIPPER_PORT", "/dev/serial/by-id/usb-Flipper_Devices_Inc._Flipper_Oloret_flip_Oloret-if00")
FLIPPER_BAUD = int(os.environ.get("NETGUARD_FLIPPER_BAUD", "115200"))

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)
log = logging.getLogger("netguard")


def init_db():
    conn = sqlite3.connect(str(DB_PATH))
    c = conn.cursor()
    c.execute("""
        CREATE TABLE IF NOT EXISTS devices (
            mac TEXT PRIMARY KEY,
            ip TEXT,
            hostname TEXT,
            vendor TEXT,
            first_seen TEXT,
            last_seen TEXT,
            known INTEGER DEFAULT 0,
            label TEXT DEFAULT ''
        )
    """)
    c.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            severity TEXT,
            type TEXT,
            message TEXT,
            details TEXT,
            acknowledged INTEGER DEFAULT 0
        )
    """)
    c.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            type TEXT,
            device_count INTEGER,
            duration_ms INTEGER
        )
    """)
    c.execute("""
        CREATE TABLE IF NOT EXISTS open_ports (
            mac TEXT,
            port INTEGER,
            service TEXT,
            last_seen TEXT,
            PRIMARY KEY (mac, port)
        )
    """)
    conn.commit()
    conn.close()


def get_db():
    return sqlite3.connect(str(DB_PATH))


def get_vendor(mac):
    """Look up vendor from MAC OUI."""
    try:
        oui = mac.replace(":", "").upper()[:6]
        oui_file = Path("/usr/share/nmap/nmap-mac-prefixes")
        if oui_file.exists():
            with open(oui_file) as f:
                for line in f:
                    if line.startswith(oui):
                        return line.split(" ", 1)[1].strip()
    except Exception:
        pass
    return "Unknown"


def arp_scan(network, iface):
    """Scan the network via ARP to discover active hosts."""
    log.info(f"ARP scanning {network} on {iface}")
    start = time.time()
    try:
        ans, _ = srp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=network),
                      timeout=5, iface=iface, retry=1)
    except PermissionError:
        log.error("Need root for ARP scan")
        return []

    devices = []
    for sent, received in ans:
        devices.append({
            "mac": received.hwsrc.lower(),
            "ip": received.psrc
        })

    duration = int((time.time() - start) * 1000)
    log.info(f"ARP scan found {len(devices)} devices in {duration}ms")

    conn = get_db()
    c = conn.cursor()
    c.execute("INSERT INTO scans (timestamp, type, device_count, duration_ms) VALUES (?, ?, ?, ?)",
              (datetime.now().isoformat(), "arp", len(devices), duration))
    conn.commit()
    conn.close()
    return devices


def update_device(device):
    """Update device in database, create alert if new."""
    conn = get_db()
    c = conn.cursor()
    mac = device["mac"]
    ip = device["ip"]
    now = datetime.now().isoformat()
    vendor = get_vendor(mac)

    # Try to get hostname
    hostname = ""
    try:
        result = subprocess.run(["getent", "hosts", ip], capture_output=True, text=True, timeout=3)
        if result.returncode == 0:
            hostname = result.stdout.strip().split()[-1]
    except Exception:
        pass

    c.execute("SELECT mac, known, ip FROM devices WHERE mac = ?", (mac,))
    existing = c.fetchone()

    if existing is None:
        # New device
        c.execute("""
            INSERT INTO devices (mac, ip, hostname, vendor, first_seen, last_seen, known)
            VALUES (?, ?, ?, ?, ?, ?, 0)
        """, (mac, ip, hostname, vendor, now, now))

        alert_msg = f"New device detected: {mac} ({vendor}) at {ip}"
        if hostname:
            alert_msg += f" [{hostname}]"
        c.execute("""
            INSERT INTO alerts (timestamp, severity, type, message, details)
            VALUES (?, ?, ?, ?, ?)
        """, (now, "warning", "new_device", alert_msg,
              json.dumps({"mac": mac, "ip": ip, "vendor": vendor, "hostname": hostname})))
        log.warning(alert_msg)
    else:
        # Existing device, update last_seen and check for IP change
        old_ip = existing[2]
        c.execute("UPDATE devices SET ip = ?, last_seen = ?, hostname = ?, vendor = ? WHERE mac = ?",
                  (ip, now, hostname or "", vendor, mac))

        if old_ip != ip and old_ip:
            alert_msg = f"Device {mac} ({vendor}) changed IP: {old_ip} -> {ip}"
            c.execute("""
                INSERT INTO alerts (timestamp, severity, type, message, details)
                VALUES (?, ?, ?, ?, ?)
            """, (now, "info", "ip_change", alert_msg,
                  json.dumps({"mac": mac, "old_ip": old_ip, "new_ip": ip})))
            log.info(alert_msg)

    conn.commit()
    conn.close()


def detect_arp_spoofing(devices):
    """Check for multiple MACs claiming the same IP (ARP spoofing indicator)."""
    ip_to_macs = {}
    for d in devices:
        ip = d["ip"]
        mac = d["mac"]
        if ip not in ip_to_macs:
            ip_to_macs[ip] = set()
        ip_to_macs[ip].add(mac)

    conn = get_db()
    c = conn.cursor()
    now = datetime.now().isoformat()

    for ip, macs in ip_to_macs.items():
        if len(macs) > 1:
            alert_msg = f"Possible ARP spoofing: IP {ip} claimed by {len(macs)} MACs: {', '.join(macs)}"
            c.execute("""
                INSERT INTO alerts (timestamp, severity, type, message, details)
                VALUES (?, ?, ?, ?, ?)
            """, (now, "critical", "arp_spoof", alert_msg,
                  json.dumps({"ip": ip, "macs": list(macs)})))
            log.critical(alert_msg)

    conn.commit()
    conn.close()


def scan_ports(mac, ip):
    """Scan common ports on a device."""
    log.info(f"Port scanning {ip} ({mac})")
    try:
        nm = nmap.PortScanner()
        nm.scan(ip, arguments="-F -T4 --host-timeout 30s")

        conn = get_db()
        c = conn.cursor()
        now = datetime.now().isoformat()

        if ip in nm.all_hosts():
            for proto in nm[ip].all_protocols():
                for port in nm[ip][proto]:
                    state = nm[ip][proto][port]["state"]
                    service = nm[ip][proto][port].get("name", "unknown")
                    if state == "open":
                        c.execute("""
                            INSERT OR REPLACE INTO open_ports (mac, port, service, last_seen)
                            VALUES (?, ?, ?, ?)
                        """, (mac, port, service, now))

        conn.commit()
        conn.close()
    except Exception as e:
        log.error(f"Port scan failed for {ip}: {e}")


def scan_wifi_aps():
    """Scan for nearby WiFi access points via Flipper Zero + Marauder."""
    log.info("Scanning for WiFi access points via Flipper/Marauder")
    try:
        ser = serial.Serial(FLIPPER_PORT, FLIPPER_BAUD, timeout=1)
        time.sleep(0.5)

        # Threaded reader to drain buffer and prevent overflow
        output_chunks = []
        stop_reading = False

        def reader():
            while not stop_reading:
                try:
                    if ser.in_waiting:
                        output_chunks.append(ser.read(ser.in_waiting).decode('utf-8', errors='replace'))
                    time.sleep(0.05)
                except Exception:
                    break

        t = threading.Thread(target=reader, daemon=True)
        t.start()

        # Run AP scan for 10 seconds
        ser.write(b'scanap\n')
        time.sleep(10)
        ser.write(b'stopscan\n')
        time.sleep(2)

        # Clear scan output, get clean list
        output_chunks.clear()
        ser.write(b'list -a\n')
        time.sleep(2)

        stop_reading = True
        t.join(timeout=2)
        ser.close()

        list_output = ''.join(output_chunks)

        # Parse Marauder list output: [0][CH:6] SSID -RSSI
        aps = []
        for line in list_output.splitlines():
            m = re.match(r'\[(\d+)\]\[CH:(\d+)\]\s+(.+?)\s+(-\d+)', line)
            if m:
                idx, channel, ssid_or_bssid, rssi = m.groups()
                # Marauder shows BSSID if SSID is hidden
                is_bssid = re.match(r'^[0-9a-f]{2}(:[0-9a-f]{2}){5}$', ssid_or_bssid, re.I)
                aps.append({
                    "bssid": ssid_or_bssid.lower() if is_bssid else "",
                    "ssid": "" if is_bssid else ssid_or_bssid,
                    "signal": f"{rssi} dBm",
                    "channel": channel,
                })

        log.info(f"Found {len(aps)} access points via Flipper/Marauder")

        # Check for evil twins (same SSID, different BSSID)
        ssid_map = {}
        for ap in aps:
            ssid = ap.get("ssid", "")
            if ssid and ssid != "":
                if ssid not in ssid_map:
                    ssid_map[ssid] = []
                ssid_map[ssid].append(ap)

        conn = get_db()
        c = conn.cursor()
        now = datetime.now().isoformat()

        # Alert for known SSID with unexpected BSSID (potential evil twin)
        known_ssids_env = os.environ.get("NETGUARD_KNOWN_SSIDS", "")
        known_ssids = set(s.strip() for s in known_ssids_env.split(",") if s.strip())
        for ssid in known_ssids:
            if ssid in ssid_map and len(ssid_map[ssid]) > 1:
                bssids = [ap["bssid"] for ap in ssid_map[ssid]]
                alert_msg = f"Potential evil twin: SSID '{ssid}' seen from {len(bssids)} BSSIDs: {', '.join(bssids)}"
                c.execute("""
                    INSERT INTO alerts (timestamp, severity, type, message, details)
                    VALUES (?, ?, ?, ?, ?)
                """, (now, "critical", "evil_twin", alert_msg,
                      json.dumps({"ssid": ssid, "bssids": bssids})))
                log.critical(alert_msg)

        conn.commit()
        conn.close()
        return aps

    except serial.SerialException as e:
        log.warning(f"Flipper serial error (is UART bridge running?): {e}")
        return []
    except Exception as e:
        log.error(f"WiFi scan error: {e}")
        return []


def arp_watch_callback(pkt):
    """Callback for continuous ARP monitoring."""
    if ARP in pkt and pkt[ARP].op == 2:  # ARP reply
        conn = get_db()
        c = conn.cursor()
        now = datetime.now().isoformat()

        src_mac = pkt[ARP].hwsrc.lower()
        src_ip = pkt[ARP].psrc

        # Check if the MAC matches what we know for this IP
        c.execute("SELECT mac FROM devices WHERE ip = ? AND mac != ?", (src_ip, src_mac))
        conflict = c.fetchone()
        if conflict:
            alert_msg = f"ARP conflict: {src_ip} claimed by {src_mac}, previously seen as {conflict[0]}"
            c.execute("""
                INSERT INTO alerts (timestamp, severity, type, message, details)
                VALUES (?, ?, ?, ?, ?)
            """, (now, "critical", "arp_spoof", alert_msg,
                  json.dumps({"ip": src_ip, "new_mac": src_mac, "known_mac": conflict[0]})))
            log.critical(alert_msg)

        conn.commit()
        conn.close()


def arp_monitor_thread():
    """Background thread for continuous ARP monitoring."""
    log.info(f"Starting ARP monitor on {IFACE}")
    try:
        sniff(filter="arp", iface=IFACE, prn=arp_watch_callback, store=0)
    except Exception as e:
        log.error(f"ARP monitor error: {e}")


def main_loop():
    """Main scanning loop."""
    log.info(f"NetGuardian starting - monitoring {NETWORK} on {IFACE}")
    log.info(f"Scan interval: {SCAN_INTERVAL}s, Port scan interval: {PORT_SCAN_INTERVAL}s")

    init_db()

    # Start ARP monitor in background
    arp_thread = threading.Thread(target=arp_monitor_thread, daemon=True)
    arp_thread.start()

    last_port_scan = 0
    last_wifi_scan = 0
    scan_count = 0

    while True:
        try:
            # ARP scan
            devices = arp_scan(NETWORK, IFACE)
            for d in devices:
                update_device(d)

            # Check for ARP spoofing
            detect_arp_spoofing(devices)

            scan_count += 1

            # WiFi AP scan every 5 minutes
            now = time.time()
            if now - last_wifi_scan >= 300:
                scan_wifi_aps()
                last_wifi_scan = now

            # Port scan every hour (only scan non-known devices or all if first run)
            if now - last_port_scan >= PORT_SCAN_INTERVAL:
                conn = get_db()
                c = conn.cursor()
                c.execute("SELECT mac, ip FROM devices WHERE known = 0")
                unknown_devices = c.fetchall()
                conn.close()

                for mac, ip in unknown_devices[:10]:  # limit to 10 per cycle
                    scan_ports(mac, ip)
                last_port_scan = now

            log.info(f"Scan #{scan_count} complete. Sleeping {SCAN_INTERVAL}s")
            time.sleep(SCAN_INTERVAL)

        except KeyboardInterrupt:
            log.info("Shutting down")
            break
        except Exception as e:
            log.error(f"Main loop error: {e}")
            time.sleep(30)


if __name__ == "__main__":
    main_loop()
