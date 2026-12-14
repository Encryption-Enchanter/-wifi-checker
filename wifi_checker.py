#!/usr/bin/env python3
"""
WiFi Checker - Encryption Enchanter

See who is really connected to your WiFi.

How it works:
  1. Finds your local IP address and assumes a typical home /24 network
     (override with --network if yours is different).
  2. Runs a real ping sweep of that network (concurrently), which wakes
     devices up and populates your operating system's ARP cache.
  3. Reads the ARP table (`arp -a`) and parses IP -> MAC pairs.
  4. Identifies each device's vendor from the MAC address OUI prefix
     using a small built-in table.
  5. Compares devices against your known_devices.json list (if present).
     Anything not on the list is flagged as UNKNOWN.

Honest limitation: ARP only sees devices that have been active recently.
A sleeping phone or a device that has not talked to your computer yet may
not appear. Some devices block ping but still show up in the ARP table
after any traffic.

Ethical use: scan only your own network, or a network you have explicit
written permission to test.

"Hackers don't break in, they log in."
"""

import argparse
import ipaddress
import json
import platform
import re
import socket
import subprocess
import sys
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

# ---------------------------------------------------------------------------
# Vendor lookup (MAC OUI prefixes)
# ---------------------------------------------------------------------------
# A small built-in table of common vendors. The key is the first three
# octets of the MAC address (the OUI), written as six hex digits.
# This is intentionally short - it covers the devices most people have at
# home. An unmatched prefix simply shows as "Unknown vendor".

OUI_VENDORS = {
    # Apple
    "000393": "Apple", "000A27": "Apple", "000D93": "Apple",
    "0010FA": "Apple", "001124": "Apple", "001451": "Apple",
    "0016CB": "Apple", "0017F2": "Apple", "0019E3": "Apple",
    "001B63": "Apple", "001CB3": "Apple", "001D4F": "Apple",
    "001E52": "Apple", "001EC2": "Apple", "001F5B": "Apple",
    "001FF3": "Apple", "0021E9": "Apple", "002241": "Apple",
    "002312": "Apple", "002332": "Apple", "00236C": "Apple",
    "0023DF": "Apple", "002436": "Apple", "002500": "Apple",
    "00254B": "Apple", "0025BC": "Apple", "002608": "Apple",
    "00264A": "Apple", "0026B0": "Apple", "0026BB": "Apple",
    "3C15C2": "Apple", "A483E7": "Apple", "F01898": "Apple",
    # Samsung
    "001247": "Samsung", "0016DB": "Samsung", "5C3C27": "Samsung",
    "781FDB": "Samsung", "CC07AB": "Samsung", "E8508B": "Samsung",
    # Xiaomi
    "640980": "Xiaomi", "7811DC": "Xiaomi", "8CBEBE": "Xiaomi",
    "F8A45F": "Xiaomi", "286C07": "Xiaomi",
    # Huawei
    "00E0FC": "Huawei", "4846FB": "Huawei", "70723C": "Huawei",
    "F80113": "Huawei", "001882": "Huawei",
    # TP-Link
    "50C7BF": "TP-Link", "54C80F": "TP-Link", "98DAC4": "TP-Link",
    "F4F26D": "TP-Link", "EC086B": "TP-Link", "14CC20": "TP-Link",
    # ASUS
    "0015F2": "ASUS", "04D9F5": "ASUS", "1C872C": "ASUS",
    "2C56DC": "ASUS", "001FC6": "ASUS",
    # Intel
    "001B21": "Intel", "3C970E": "Intel", "8C1645": "Intel",
    "A0369F": "Intel", "001517": "Intel",
    # Dell
    "001422": "Dell", "180373": "Dell", "F8B156": "Dell",
    "B8CA3A": "Dell",
    # HP
    "0017A4": "HP", "3CD92B": "HP", "705A0F": "HP", "001E0B": "HP",
    # Lenovo
    "0021CC": "Lenovo", "54EE75": "Lenovo", "28D244": "Lenovo",
    # Microsoft
    "00155D": "Microsoft", "281878": "Microsoft", "7C1E52": "Microsoft",
    # Google
    "001A11": "Google", "3C5AB4": "Google", "546009": "Google",
    "F4F5D8": "Google",
    # Amazon
    "00FC8B": "Amazon", "44650D": "Amazon", "6854FD": "Amazon",
    "A002DC": "Amazon",
    # Sony
    "001DBA": "Sony", "78C881": "Sony", "FC0FE6": "Sony",
    # LG
    "001C62": "LG", "001E75": "LG", "10683F": "LG", "64995D": "LG",
    # Netgear
    "00146C": "Netgear", "204E7F": "Netgear", "44A56E": "Netgear",
    "9CD36D": "Netgear",
    # D-Link
    "001B11": "D-Link", "14D64D": "D-Link", "28107B": "D-Link",
    "C8D3A3": "D-Link",
    # Raspberry Pi
    "B827EB": "Raspberry Pi", "DCA632": "Raspberry Pi",
    "E45F01": "Raspberry Pi",
    # Espressif (ESP32 / ESP8266 smart-home devices)
    "240AC4": "Espressif (ESP32/ESP8266)", "30AEA4": "Espressif (ESP32/ESP8266)",
    "A4CF12": "Espressif (ESP32/ESP8266)", "CC50E3": "Espressif (ESP32/ESP8266)",
}

SECURITY_TIPS = [
    "Change the default router admin password!",
    "Use WPA3 (or at least WPA2-AES) - never WEP or original WPA.",
    "If you see an unknown device, change the WiFi password immediately "
    "and reconnect only your own devices.",
    "Disable WPS on the router - it is a known weak point.",
    "Keep the router firmware updated.",
    "Use a long, unique WiFi password (12+ characters).",
    "Put guests and smart-home gadgets on a separate guest network if "
    "your router supports it.",
]

LIMITATIONS = [
    "ARP only sees devices that have been active recently - a sleeping "
    "device may not appear.",
    "Some devices block ping but still appear in the ARP table after "
    "any traffic.",
    "Phones often use randomized (private) MAC addresses per network, "
    "so the same phone can look like a new device after reconnecting.",
]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def normalize_mac(mac):
    """Return a MAC address as AA:BB:CC:DD:EE:FF, or None if invalid."""
    if not mac:
        return None
    hex_digits = re.sub(r"[^0-9A-Fa-f]", "", mac)
    if len(hex_digits) != 12:
        return None
    hex_digits = hex_digits.upper()
    return ":".join(hex_digits[i:i + 2] for i in range(0, 12, 2))


def is_randomized_mac(mac):
    """True if the MAC is locally administered (usually a privacy MAC)."""
    normalized = normalize_mac(mac)
    if not normalized:
        return False
    first_octet = int(normalized.split(":")[0], 16)
    # Bit 1 (value 0x02) set = locally administered address.
    # Multicast addresses (bit 0) are not devices, so ignore those here.
    return bool(first_octet & 0x02) and not bool(first_octet & 0x01)


def vendor_for_mac(mac):
    """Identify the vendor from the MAC OUI prefix."""
    normalized = normalize_mac(mac)
    if not normalized:
        return "Unknown vendor"
    if is_randomized_mac(normalized):
        return "Randomized MAC (privacy)"
    oui = normalized.replace(":", "")[:6]
    return OUI_VENDORS.get(oui, "Unknown vendor")


def get_my_ip():
    """Find this machine's local IP address (no traffic is actually sent)."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            # Connecting a UDP socket only picks the outgoing interface;
            # no packet is sent to 8.8.8.8.
            sock.connect(("8.8.8.8", 80))
            return sock.getsockname()[0]
        finally:
            sock.close()
    except OSError:
        try:
            return socket.gethostbyname(socket.gethostname())
        except OSError:
            return "127.0.0.1"


def get_my_mac():
    """Best-effort MAC address of this machine."""
    node = uuid.getnode()
    # uuid.getnode() may return a random value if it cannot find a MAC;
    # that value has the multicast bit set, which a real MAC never does.
    if (node >> 40) & 0x01:
        return None
    return normalize_mac(f"{node:012X}")


def detect_default_gateway():
    """Best-effort default gateway detection. Returns an IP string or None."""
    system = platform.system()
    try:
        if system == "Linux":
            # /proc/net/route: gateway is little-endian hex.
            with open("/proc/net/route", encoding="utf-8") as handle:
                for line in handle.readlines()[1:]:
                    fields = line.split()
                    if len(fields) >= 3 and fields[1] == "00000000":
                        gateway_hex = fields[2]
                        octets = [str(int(gateway_hex[i:i + 2], 16))
                                  for i in (6, 4, 2, 0)]
                        return ".".join(octets)
        elif system == "Windows":
            output = subprocess.run(
                ["ipconfig"], capture_output=True, text=True, timeout=10,
            ).stdout
            for match in re.finditer(
                    r"Default Gateway[.\s]*:\s*(\d+\.\d+\.\d+\.\d+)", output):
                return match.group(1)
        elif system == "Darwin":  # macOS
            output = subprocess.run(
                ["route", "-n", "get", "default"],
                capture_output=True, text=True, timeout=10,
            ).stdout
            match = re.search(r"gateway:\s*(\d+\.\d+\.\d+\.\d+)", output)
            if match:
                return match.group(1)
    except (OSError, subprocess.SubprocessError):
        pass
    return None


# ---------------------------------------------------------------------------
# Real discovery: ping sweep + ARP table
# ---------------------------------------------------------------------------

def ping_once(ip):
    """Ping one host once. Returns True if it replied."""
    system = platform.system()
    if system == "Windows":
        command = ["ping", "-n", "1", "-w", "200", str(ip)]
    elif system == "Darwin":  # macOS: -W is in milliseconds
        command = ["ping", "-c", "1", "-W", "200", str(ip)]
    else:  # Linux: -W is in seconds
        command = ["ping", "-c", "1", "-W", "1", str(ip)]
    try:
        result = subprocess.run(
            command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=3,
        )
        return result.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def ping_sweep(network):
    """Ping every host in the network concurrently. Returns responding IPs."""
    hosts = list(network.hosts())
    if not hosts:
        return set()
    responding = set()
    with ThreadPoolExecutor(max_workers=min(64, len(hosts))) as pool:
        for ip, replied in zip(hosts, pool.map(ping_once, hosts)):
            if replied:
                responding.add(str(ip))
    return responding


def read_arp_table():
    """Read the OS ARP table. Returns {ip: mac}."""
    try:
        output = subprocess.run(
            ["arp", "-a"], capture_output=True, text=True, timeout=15,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return {}

    entries = {}
    # Matches both styles:
    #   Windows:  192.168.1.1          aa-bb-cc-dd-ee-ff     dynamic
    #   Linux/macOS: ? (192.168.1.1) at aa:bb:cc:dd:ee:ff [ether] on eth0
    pattern = re.compile(
        r"(\d{1,3}(?:\.\d{1,3}){3})[^\n]*?"
        r"([0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5})"
    )
    for ip, mac in pattern.findall(output):
        normalized = normalize_mac(mac)
        if normalized and normalized != "FF:FF:FF:FF:FF:FF":
            entries[ip] = normalized
    return entries


# ---------------------------------------------------------------------------
# Known devices
# ---------------------------------------------------------------------------

def load_known_devices(path):
    """
    Load known_devices.json: a list of {"mac": "...", "name": "..."}.
    Returns {normalized_mac: name}. Missing file = empty dict.
    """
    known = {}
    if not path or not Path(path).is_file():
        return known
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        print(f"Warning: could not read {path}: {error}", file=sys.stderr)
        return known
    if isinstance(data, list):
        for entry in data:
            if isinstance(entry, dict):
                mac = normalize_mac(entry.get("mac", ""))
                if mac:
                    known[mac] = entry.get("name") or "Known device"
    return known


# ---------------------------------------------------------------------------
# Scanning / report building
# ---------------------------------------------------------------------------

def build_device(ip, mac, responded, in_arp, my_ip, gateway, known):
    """Build one device record with status, name and vendor."""
    mac = normalize_mac(mac)
    role = None
    name = known.get(mac) if mac else None
    if ip == my_ip:
        role = "this device"
        name = name or "This device (you)"
    elif gateway and ip == gateway:
        role = "gateway / router"
        name = name or "Router / gateway"

    known_device = bool(name)
    return {
        "ip": ip,
        "mac": mac,
        "vendor": vendor_for_mac(mac) if mac else "Unknown vendor",
        "name": name,
        "role": role,
        "status": "known" if known_device else "unknown",
        "responded_to_ping": bool(responded),
        "in_arp_table": bool(in_arp),
        "randomized_mac": is_randomized_mac(mac) if mac else False,
    }


def sort_devices(devices):
    """Sort devices by numeric IP address."""
    def key(device):
        try:
            return int(ipaddress.ip_address(device["ip"]))
        except ValueError:
            return 0
    return sorted(devices, key=key)


def real_scan(network, known, quiet=False):
    """Run the real ping sweep + ARP discovery. Returns (my_ip, gateway, devices)."""
    my_ip = get_my_ip()
    gateway = detect_default_gateway()
    if not gateway:
        # Most home routers sit at .1 - label it as a guess via role only
        # if that address actually shows up.
        guess = str(network.network_address + 1)
        gateway = guess

    if not quiet:
        print(f"Pinging {network} ... (this takes a few seconds)")
    responding = ping_sweep(network)
    arp_entries = read_arp_table()

    devices_by_ip = {}
    for ip, mac in arp_entries.items():
        try:
            if ipaddress.ip_address(ip) in network:
                devices_by_ip[ip] = build_device(
                    ip, mac, ip in responding, True, my_ip, gateway, known)
        except ValueError:
            continue
    for ip in responding:
        if ip not in devices_by_ip:
            devices_by_ip[ip] = build_device(
                ip, None, True, False, my_ip, gateway, known)

    # Always include this machine, even if ARP does not list it.
    if my_ip not in devices_by_ip:
        try:
            if ipaddress.ip_address(my_ip) in network:
                devices_by_ip[my_ip] = build_device(
                    my_ip, get_my_mac(), True, False, my_ip, gateway, known)
        except ValueError:
            pass

    return my_ip, gateway, sort_devices(list(devices_by_ip.values()))


def demo_scan():
    """Simulated sample data, clearly labelled DEMO. No network is touched."""
    my_ip = "192.168.1.20"
    gateway = "192.168.1.1"
    known = {
        "50:C7:BF:11:22:33": "Router / gateway",
        "5C:3C:27:44:55:66": "My phone",
        "B8:27:EB:77:88:99": "Raspberry Pi (home server)",
    }
    sample = [
        # ip, mac, responded_to_ping, in_arp_table
        ("192.168.1.1", "50:C7:BF:11:22:33", True, True),    # TP-Link router
        ("192.168.1.20", "3C:97:0E:AA:BB:CC", True, False),  # this PC (Intel)
        ("192.168.1.35", "5C:3C:27:44:55:66", True, True),   # Samsung phone
        ("192.168.1.40", "B8:27:EB:77:88:99", True, True),   # Raspberry Pi
        ("192.168.1.57", "24:0A:C4:12:34:56", False, True),  # ESP32 gadget?
        ("192.168.1.63", "A2:5F:8C:9D:01:23", True, True),   # randomized MAC
    ]
    devices = [
        build_device(ip, mac, responded, in_arp, my_ip, gateway, known)
        for ip, mac, responded, in_arp in sample
    ]
    return my_ip, gateway, sort_devices(devices)


def build_report(mode, my_ip, network, gateway, devices):
    """Assemble the full report dict (used for both text and JSON output)."""
    unknown = [d for d in devices if d["status"] == "unknown"]
    alerts = []
    for device in unknown:
        label = device["mac"] or "no MAC seen"
        alerts.append(
            f"Unknown device {device['ip']} ({label}, {device['vendor']}) "
            f"is on your network. If it is not yours, change the WiFi "
            f"password immediately and reconnect only your own devices."
        )
    return {
        "tool": "WiFi Checker - Encryption Enchanter",
        "mode": mode,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "my_ip": my_ip,
        "network": str(network),
        "gateway": gateway,
        "device_count": len(devices),
        "unknown_count": len(unknown),
        "devices": devices,
        "alerts": alerts,
        "security_tips": SECURITY_TIPS,
        "limitations": LIMITATIONS,
    }


def print_report(report, header=True):
    """Print the human-readable report."""
    if header:
        print("📶 WIFI CHECKER - Encryption Enchanter")
        print("=" * 45)
    if report["mode"] == "demo":
        print("🧪 DEMO MODE - simulated sample data, no network was scanned.\n")
    print(f"Your IP:  {report['my_ip']}")
    print(f"Network:  {report['network']}")
    print(f"Gateway:  {report['gateway']}\n")

    print(f"Devices found: {report['device_count']} "
          f"({report['unknown_count']} unknown)\n")
    for device in report["devices"]:
        icon = "✅" if device["status"] == "known" else "🚨"
        name = device["name"] or "UNKNOWN DEVICE"
        mac = device["mac"] or "MAC not seen"
        seen = []
        if device["responded_to_ping"]:
            seen.append("ping")
        if device["in_arp_table"]:
            seen.append("ARP")
        seen_text = "+".join(seen) if seen else "-"
        print(f"{icon} {device['status'].upper():7} | {device['ip']:15} | "
              f"{mac:17} | {device['vendor']:28} | {name}  [{seen_text}]")

    print("\n--- ALERTS ---")
    if report["alerts"]:
        for alert in report["alerts"]:
            print(f"🚨 {alert}")
    else:
        print("✅ No unknown devices. Your network looks clean.")

    print("\n--- SECURITY TIPS ---")
    for number, tip in enumerate(report["security_tips"], start=1):
        print(f"{number}. {tip}")

    print("\n--- GOOD TO KNOW ---")
    for limitation in report["limitations"]:
        print(f"- {limitation}")

    print("\n✅ Check complete!")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="See who is really connected to your WiFi "
                    "(ping sweep + ARP table + vendor lookup).",
    )
    parser.add_argument(
        "--demo", action="store_true",
        help="show simulated sample data instead of scanning "
             "(clearly labelled DEMO)",
    )
    parser.add_argument(
        "--json", action="store_true",
        help="print the report as JSON instead of text",
    )
    parser.add_argument(
        "--network", metavar="CIDR",
        help="network to scan, e.g. 192.168.1.0/24 "
             "(default: your IP's /24)",
    )
    parser.add_argument(
        "--known", metavar="FILE",
        help="known-devices JSON file "
             "(default: known_devices.json next to this script)",
    )
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)

    if args.demo:
        my_ip, gateway, devices = demo_scan()
        network = ipaddress.ip_network("192.168.1.0/24")
        report = build_report("demo", my_ip, network, gateway, devices)
    else:
        my_ip = get_my_ip()
        if args.network:
            try:
                network = ipaddress.ip_network(args.network, strict=False)
            except ValueError as error:
                print(f"Error: invalid --network value: {error}",
                      file=sys.stderr)
                return 2
        else:
            network = ipaddress.ip_network(f"{my_ip}/24", strict=False)

        if network.num_addresses > 1024:
            print(f"Error: {network} is larger than a /22 "
                  f"({network.num_addresses} addresses). "
                  f"This tool is built for home networks - "
                  f"please scan a /24 (or similar) instead.",
                  file=sys.stderr)
            return 2

        known_path = args.known or str(
            Path(__file__).resolve().parent / "known_devices.json")
        known = load_known_devices(known_path)

        if not args.json:
            print("📶 WIFI CHECKER - Encryption Enchanter")
            print("=" * 45)
        my_ip, gateway, devices = real_scan(
            network, known, quiet=args.json)
        report = build_report("real", my_ip, network, gateway, devices)

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        # In real mode the header was already printed before the scan.
        print_report(report, header=(report["mode"] == "demo"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
