# 📶 WiFi Checker - Encryption Enchanter

See who is **really** connected to your WiFi.

Many people have neighbours on their WiFi and don't know it. This tool does a
real scan of your home network and tells you which devices are on it, who made
them, and which ones you don't recognize.

> "Hackers don't break in, they log in."

## What it does

- ✅ Finds your IP address and your local network
- ✅ **Real discovery** - ping sweep + ARP table, no simulation
- ✅ Identifies each device's vendor from its MAC address
  (Apple, Samsung, TP-Link, Raspberry Pi, ESP32 gadgets, ...)
- ✅ Flags **unknown devices** that are not on your known-devices list
- ✅ Detects randomized (private) MAC addresses used by modern phones
- ✅ Gives you concrete router security tips
- ✅ Pure Python standard library - nothing to install

## How it works

1. It finds your local IP and assumes a typical home `/24` network
   (e.g. `192.168.1.0/24`). Use `--network` if yours is different.
2. It pings every address in that network concurrently. This wakes devices
   up and populates your operating system's ARP cache.
3. It reads the ARP table (`arp -a`) and parses the IP → MAC pairs.
4. It looks up each MAC's vendor from the OUI prefix using a small built-in
   table, and checks the MAC against your `known_devices.json` list.
5. Anything not on your list (and not you or your router) is reported as an
   **unknown device**, with a recommendation.

## Example usage

Real scan of your network:

```bash
python wifi_checker.py
```

Just want to see what the output looks like, without scanning anything?

```bash
python wifi_checker.py --demo
```

Export the report as JSON (for scripts, dashboards, or saving a baseline):

```bash
python wifi_checker.py --json > report.json
```

Scan a specific network (for example if your router uses `10.0.0.0/24`):

```bash
python wifi_checker.py --network 10.0.0.0/24
```

### What a run looks like

This is the real output of `python wifi_checker.py --demo` (trimmed). A real scan looks exactly the same, just without the DEMO line and with your actual devices:

```text
📶 WIFI CHECKER - Encryption Enchanter
=============================================
🧪 DEMO MODE - simulated sample data, no network was scanned.

Your IP:  192.168.1.20
Network:  192.168.1.0/24
Gateway:  192.168.1.1

Devices found: 6 (2 unknown)

✅ KNOWN   | 192.168.1.1     | 50:C7:BF:11:22:33 | TP-Link                      | Router / gateway  [ping+ARP]
✅ KNOWN   | 192.168.1.20    | 3C:97:0E:AA:BB:CC | Intel                        | This device (you)  [ping]
✅ KNOWN   | 192.168.1.35    | 5C:3C:27:44:55:66 | Samsung                      | My phone  [ping+ARP]
✅ KNOWN   | 192.168.1.40    | B8:27:EB:77:88:99 | Raspberry Pi                 | Raspberry Pi (home server)  [ping+ARP]
🚨 UNKNOWN | 192.168.1.57    | 24:0A:C4:12:34:56 | Espressif (ESP32/ESP8266)    | UNKNOWN DEVICE  [ARP]
🚨 UNKNOWN | 192.168.1.63    | A2:5F:8C:9D:01:23 | Randomized MAC (privacy)     | UNKNOWN DEVICE  [ping+ARP]

--- ALERTS ---
🚨 Unknown device 192.168.1.57 (24:0A:C4:12:34:56, Espressif (ESP32/ESP8266)) is on your network. If it is not yours, change the WiFi password immediately and reconnect only your own devices.
🚨 Unknown device 192.168.1.63 (A2:5F:8C:9D:01:23, Randomized MAC (privacy)) is on your network. If it is not yours, change the WiFi password immediately and reconnect only your own devices.

--- SECURITY TIPS ---
1. Change the default router admin password!
2. Use WPA3 (or at least WPA2-AES) - never WEP or original WPA.
3. If you see an unknown device, change the WiFi password immediately and reconnect only your own devices.
4. Disable WPS on the router - it is a known weak point.
...

✅ Check complete!
```

## Known devices list

So the tool knows which devices are yours, copy the example file and edit it:

```bash
cp known_devices.example.json known_devices.json
```

```json
[
  {"mac": "50:C7:BF:11:22:33", "name": "Router / gateway"},
  {"mac": "5C:3C:27:44:55:66", "name": "My phone"},
  {"mac": "3C:97:0E:AA:BB:CC", "name": "My laptop"}
]
```

Run the checker once, copy the MAC addresses of your own devices from the
report into `known_devices.json`, and from then on anything new on your
network stands out immediately. Without the file, every device except you
and your router is reported as unknown - which is also a fine way to do a
first audit.

## Platform notes

- **Windows / Linux / macOS** are all supported. The ping command and ARP
  parsing adapt per platform.
- **No admin rights needed** - reading the ARP table with `arp -a` works as a
  normal user.
- Some devices (and some firewalls) **block ping replies**. Those devices
  can still appear in the ARP table after any traffic, which is why the tool
  merges both sources and marks how each device was seen: `[ping]`, `[ARP]`
  or `[ping+ARP]`.
- The scan covers one home-sized network (a `/24` by default). Networks
  larger than a `/22` are refused on purpose - this is a home tool, not a
  corporate scanner.

## Honest limitations

- **ARP only sees devices that have been active recently.** A sleeping phone
  or a device that has not talked to your computer yet may not appear. For
  the fullest picture, run the checker while your devices are awake, or
  check your router's own client list as well.
- **Randomized MACs:** modern phones use a private, randomized MAC address
  per WiFi network. The tool labels these as `Randomized MAC (privacy)`, but
  it also means the same phone can look like a new device after reconnecting
  if it rotates its address. If that annoys you, most phones let you turn
  off "private address" for your home network specifically.
- The built-in vendor table covers common home devices, not every vendor on
  Earth. An unmatched device shows as `Unknown vendor` - that alone does not
  mean it is malicious.

## Security tips

1. Change the default router admin password!
2. Use WPA3 (or at least WPA2-AES) - never WEP or original WPA.
3. If you see an unknown device, change the WiFi password immediately and
   reconnect only your own devices.
4. Disable WPS on the router - it is a known weak point.
5. Keep the router firmware updated.
6. Use a long, unique WiFi password (12+ characters).
7. Put guests and smart-home gadgets on a separate guest network if your
   router supports it.

## ⚠️ Ethical use

This tool is for **learning and for defending your own network**. Scan only
networks you own, or networks you have explicit written permission to test.
Scanning other people's networks without permission can be illegal in most
countries, including Romania and the EU. The author is not responsible for
misuse.
