# AirSentinel

WiFi security scanner for macOS. Surfaces threats on public networks before you do something stupid.

## What it does

- **Encryption** — Flags open/WEP, warns on WPA2-PSK, passes WPA3/Enterprise
- **ARP poisoning** — Duplicate MACs, gateway MAC drift vs. history
- **DNS hijacking** — Compares resolver output to trusted (8.8.8.8)
- **SSL interception** — Unexpected cert issuers on google.com/cloudflare.com
- **Evil twin** — Same SSID, different BSSID than last visit
- **Gateway ports** — Telnet, FTP, TR-069, ADB, etc.
- **Captive portal** — Detects when HTTP is being intercepted
- **VPN / firewall / sharing** — Basic host posture

Risk score 0–100. Optional LaunchAgent to auto-scan on WiFi connect.

## Install

```bash
bash install.sh
```

Requires Python 3 and macOS. Uses `rich` for output (auto-installed).

## Usage

```bash
airsentinel              # One-shot scan
airsentinel --notify     # + macOS notification if HIGH/CRITICAL
airsentinel --history    # List previously seen networks
airsentinel --install    # Install LaunchAgent (auto-scan on connect)
airsentinel --uninstall  # Remove LaunchAgent
```

## Caveats

Not a substitute for a VPN. Treat it as situational awareness—helps you decide *when* to trust a network, not *whether* to send secrets over it.
